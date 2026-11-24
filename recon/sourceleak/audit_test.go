package sourceleak

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestGitArtifacts(t *testing.T) {
	body := []byte("password=fixtureValue7890\n")
	loose := append(fmt.Appendf(nil, "blob %d\x00", len(body)), body...)
	sum := sha1.Sum(loose)
	id := hex.EncodeToString(sum[:])
	var compressed bytes.Buffer
	z := zlib.NewWriter(&compressed)
	_, _ = z.Write(loose)
	_ = z.Close()
	index := []byte("DIRC\x00\x00\x00\x02\x00\x00\x00\x02")
	for i, name := range []string{".env", "settings.py"} {
		entry := make([]byte, (62+len(name)+1+7)&^7)
		binary.BigEndian.PutUint32(entry[24:], 0o100644)
		if i == 0 {
			copy(entry[40:], sum[:])
		}
		binary.BigEndian.PutUint16(entry[60:], uint16(len(name)))
		copy(entry[62:], name)
		index = append(index, entry...)
	}
	checksum := sha1.Sum(index)
	index = append(index, checksum[:]...)
	raw, _ := json.Marshal(GitArtifacts{
		Head: "ref: refs/heads/main\n", Config: "[remote \"origin\"]\n url = https://dummyauth:fixturepass@git.example/repo?token=fixturequery",
		Index: index, PackedRefs: id + " refs/heads/packed\n", Refs: map[string]string{"refs/heads/main": id},
		Objects: map[string][]byte{id: compressed.Bytes()},
	})
	r, err := Audit("git", raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Head != "refs/heads/main" || len(r.References) != 2 || len(r.Remotes) != 1 ||
		r.Remotes[0].URL != "https://git.example/repo" || len(r.Files) != 2 ||
		!r.SensitiveContent() || r.Files[0].BlobSHA != id || r.Files[0].SHA256 != digest(body) ||
		len(r.Files[0].Secrets) != 1 || r.Files[0].Secrets[0].Masked != "****7890" || r.Files[1].Recovered {
		t.Fatalf("unexpected audit structure: head=%q files=%d refs=%d", r.Head, len(r.Files), len(r.References))
	}
	for _, rejected := range [][]byte{index[:20], append(bytes.Clone(index[:len(index)-1]), index[len(index)-1]^1)} {
		malformed, _ := json.Marshal(GitArtifacts{Index: rejected})
		if _, err := Audit("git", malformed); err == nil {
			t.Fatal("accepted malformed index")
		}
	}
}

func TestSourceMapAudit(t *testing.T) {
	r, err := Audit("sourcemap", []byte(`{"version":3,"sources":["../src/main.js","C:\\dump\\local.js","%2froot.js"],"sourcesContent":["api_key='fixture12345'; https://backend.internal/path?q=sensitive",null]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Files) != 3 || !r.Files[0].Recovered || r.Files[0].Path != "_parent_/src/main.js" ||
		!r.Files[0].UnsafePath || !r.Files[1].UnsafePath || !r.Files[2].UnsafePath ||
		r.Files[1].Recovered || r.Files[2].Note != "sourcesContent missing" ||
		len(r.Files[0].Endpoints) != 1 || r.Files[0].Endpoints[0] != "https://backend.internal" ||
		len(r.Files[0].Secrets) != 1 || r.Files[0].Secrets[0].Masked != "****2345" {
		t.Fatal("unexpected source-map metadata")
	}
}

func TestSourceMapURLsDoNotExposeUserInfo(t *testing.T) {
	raw := []byte(`{"version":3,"sourceRoot":"//rootuser:rootpass@root.example/base","sources":[
		"//testuser:testpass@host.example/src/file.js?token=example",
		"https://testuser:testpass@host.example/src/other.js",
		"%2f%2ftestuser%3Atestpass%40host.example/src/encoded.js",
		"//testuser:bad%ZZvalue@host.example/src/invalid.js",
		"https://testuser:test%2fpass@host.example/src/escaped.js",
		"%2f%2ftestuser%3Atest%2fpass%40host.example/src/ambiguous.js",
		"relative.js"
	]}`)
	r, err := Audit("sourcemap", raw)
	want := []string{"src/file.js", "src/other.js", "src/encoded.js", "_unnamed_", "src/escaped.js", "_unnamed_", "base/relative.js"}
	if err != nil || len(r.Files) != len(want) {
		t.Fatalf("expected source URL observations: %v", err)
	}
	for i, p := range want {
		if f := r.Files[i]; f.Path != p || !f.UnsafePath {
			t.Fatalf("source %d retained URL authority or lost its path", i)
		}
	}
}

func TestOversizedSourceRootDoesNotReplaceSourcePaths(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"version": 3, "sourceRoot": strings.Repeat("fixture/", maxSourcePath),
		"sources": []string{"first.js", "second.js"}, "sourcesContent": []string{"", ""},
	})
	r, err := Audit("sourcemap", raw)
	if err != nil || len(r.Files) != 2 {
		t.Fatalf("oversized root prevented source audit: %v", err)
	}
	for i, p := range []string{"first.js", "second.js"} {
		if f := r.Files[i]; f.Path != p || !f.UnsafePath || !f.Recovered {
			t.Fatalf("oversized root was used as provenance for source %d", i)
		}
	}
}

func TestSourceMapWithCurrentDirectoryRoot(t *testing.T) {
	for _, root := range []string{".", "./", "././", "_unnamed_"} {
		raw, _ := json.Marshal(map[string]any{
			"version": 3, "sourceRoot": root, "sources": []string{"src/main.js"}, "sourcesContent": []string{"fixture"},
		})
		r, err := Audit("sourcemap", raw)
		want := "src/main.js"
		if root == "_unnamed_" {
			want = root + "/" + want
		}
		if err != nil || len(r.Files) != 1 || r.Files[0].Path != want || r.Files[0].UnsafePath || !r.Files[0].Recovered {
			t.Fatalf("sourceRoot %q: want recovered path %q, got %+v (%v)", root, want, r.Files, err)
		}
	}
}

func TestIndexedSourceMapAuditsInlineSectionsOnly(t *testing.T) {
	input := []byte(`{"version":3,"sections":[
		{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["first.js"],"sourcesContent":["first"]}},
		{"offset":{"line":10,"column":0},"map":{"version":3,"sources":["second.js"],"sourcesContent":["second"]}},
		{"offset":{"line":20,"column":0},"url":"https://fixture.invalid/unfetched.map"}
	]}`)
	r, err := Audit("sourcemap", input)
	if err != nil || len(r.Files) != 2 || r.UnresolvedSections != 1 {
		t.Fatalf("inline or unresolved sections lost: %v", err)
	}
	for i, name := range []string{"first", "second"} {
		if f := r.Files[i]; f.Path != name+".js" || !f.Recovered || f.SHA256 != digest([]byte(name)) {
			t.Fatalf("section %d was not audited", i)
		}
	}
	m := sourceMap{Version: 3, Sources: make([]string, maxFileCount/2+1)}
	raw, _ := json.Marshal(map[string]any{"version": 3, "sections": []map[string]any{{"map": m}, {"map": m}}})
	if _, err := Audit("sourcemap", raw); err == nil {
		t.Fatal("accepted files above the aggregate limit")
	}
}

func TestWXAPKG(t *testing.T) {
	name, body := "/app-config.json", `{"token":"fixture12345","url":"http://10.0.0.8/health"}`
	end := 30 + len(name)
	raw := make([]byte, end)
	raw[0], raw[13], raw[17] = 0xbe, 0xed, 1
	binary.BigEndian.PutUint32(raw[18:], uint32(len(name)))
	copy(raw[22:], name)
	binary.BigEndian.PutUint32(raw[22+len(name):], uint32(end))
	binary.BigEndian.PutUint32(raw[26+len(name):], uint32(len(body)))
	raw = append(raw, body...)
	r, err := Audit("wxapkg", raw)
	if err != nil || len(r.Files) != 1 || r.Files[0].Path != "app-config.json" || r.Files[0].UnsafePath ||
		!r.SensitiveContent() || r.Files[0].SHA256 != digest([]byte(body)) || len(r.Files[0].Endpoints) != 1 {
		t.Fatalf("wxapkg not audited: %v", err)
	}
	r, err = Audit("wxapkg", []byte("V1MMWXopaque"))
	if err != nil || !r.Encrypted || !strings.Contains(r.Note, "existing wxapkg decrypt flow") {
		t.Fatal("encrypted package not identified")
	}
	if _, err := Audit("wxapkg", raw[:end]); err == nil {
		t.Fatal("accepted out-of-bounds entry")
	}
	if _, err := Audit("sourcemap", make([]byte, MaxInputBytes+1)); err == nil {
		t.Fatal("accepted oversized input")
	}
}
