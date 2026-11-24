package sourceleak

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// GitArtifacts is the JSON manifest accepted for Git. Binary inputs use base64.
type GitArtifacts struct {
	Head       string            `json:"head"`
	Config     string            `json:"config"`
	Index      []byte            `json:"index"`
	PackedRefs string            `json:"packed_refs"`
	Refs       map[string]string `json:"refs"`
	Objects    map[string][]byte `json:"objects"`
}

var gitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func gitAudit(r *Report, data []byte) error {
	var a GitArtifacts
	if json.Unmarshal(data, &a) != nil || len(a.Objects) > maxFileCount || len(a.Refs) > maxFileCount {
		return errors.New("invalid or oversized Git artifact manifest")
	}
	head := strings.TrimSpace(a.Head)
	if ref, ok := strings.CutPrefix(head, "ref: "); ok && validRef(ref) {
		r.Head = SafeLabel(ref)
	} else if gitSHA.MatchString(head) {
		r.Head = head
	}
	refs := make(map[string]string, len(a.Refs))
	for line := range strings.SplitSeq(a.PackedRefs, "\n") {
		sha, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && gitSHA.MatchString(sha) && validRef(name) {
			refs[name] = sha
			if len(refs) > maxFileCount {
				return errors.New("too many Git refs")
			}
		}
	}
	for name, sha := range a.Refs {
		if sha = strings.TrimSpace(sha); validRef(name) && gitSHA.MatchString(sha) {
			refs[name] = sha
		}
	}
	if len(refs) > maxFileCount {
		return errors.New("too many Git refs")
	}
	for name, sha := range refs {
		r.References = append(r.References, Ref{SafeLabel(name), sha})
	}
	sort.Slice(r.References, func(i, j int) bool {
		a, b := r.References[i], r.References[j]
		return a.Name < b.Name || a.Name == b.Name && a.SHA < b.SHA
	})
	r.Remotes = gitRemotes(a.Config)
	if len(a.Index) == 0 {
		r.Note = "index not supplied"
		return nil
	}
	files, err := gitIndex(a.Index)
	if err != nil {
		return err
	}
	r.Files = files
	inflateBudget, auditBudget := maxAuditBytes, maxAuditBytes
	cache := make(map[string][]byte)
	for i := range r.Files {
		f := &r.Files[i]
		if f.BlobSHA == "" {
			continue
		}
		if len(a.Objects[f.BlobSHA]) == 0 {
			f.Note = "loose blob not supplied"
			continue
		}
		body, ok := cache[f.BlobSHA]
		if !ok {
			body = looseBlob(f.BlobSHA, a.Objects[f.BlobSHA], &inflateBudget)
			cache[f.BlobSHA] = body
		}
		if body == nil {
			f.Note = "invalid, non-blob or oversized loose object"
			continue
		}
		if len(body) > auditBudget {
			f.Recovered, f.Note = true, "content exceeds the inspection budget"
			continue
		}
		auditFile(f, body, &auditBudget, true)
	}
	return nil
}

func validRef(ref string) bool {
	return len(ref) <= 1024 && strings.HasPrefix(ref, "refs/") && len(ref) > len("refs/") &&
		!strings.ContainsAny(ref, " \t\r\n\x00~^:?*[\\") && !strings.Contains(ref, "..")
}

func gitIndex(data []byte) ([]File, error) {
	if len(data) < 32 || string(data[:4]) != "DIRC" {
		return nil, errors.New("invalid Git index header")
	}
	version, count := binary.BigEndian.Uint32(data[4:8]), binary.BigEndian.Uint32(data[8:12])
	if (version != 2 && version != 3) || count > maxFileCount {
		return nil, errors.New("unsupported Git index version or entry count")
	}
	end := len(data) - sha1.Size
	sum := sha1.Sum(data[:end])
	if !bytes.Equal(sum[:], data[end:]) {
		return nil, errors.New("Git index checksum mismatch")
	}
	files := make([]File, 0, count)
	pos := 12
	for range count {
		start := pos
		if end-pos < 62 {
			return nil, errors.New("truncated Git index entry")
		}
		mode := binary.BigEndian.Uint32(data[pos+24 : pos+28])
		sha := hex.EncodeToString(data[pos+40 : pos+60])
		flags := binary.BigEndian.Uint16(data[pos+60 : pos+62])
		pos += 62
		if version == 3 && flags&0x4000 != 0 {
			pos += 2
		}
		if pos >= end {
			return nil, errors.New("truncated Git index filename")
		}
		n := bytes.IndexByte(data[pos:min(end, pos+1025)], 0)
		if n <= 0 {
			return nil, errors.New("invalid or oversized Git index filename")
		}
		f := fileEntry(string(data[pos : pos+n]))
		switch mode & 0o170000 {
		case 0o100000, 0o120000:
			f.BlobSHA = sha
		default:
			f.Note = "not a blob entry"
		}
		files = append(files, f)
		pos = start + (pos+n+1-start+7)&^7
		if pos > end {
			return nil, errors.New("truncated Git index padding")
		}
	}
	return files, nil
}

func looseBlob(sha string, raw []byte, remaining *int) []byte {
	if *remaining <= 0 {
		return nil
	}
	reader, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer reader.Close()
	limit := min(maxFileBytes+32, *remaining)
	plain, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	*remaining -= len(plain)
	if err != nil || len(plain) > limit {
		return nil
	}
	sep := bytes.IndexByte(plain, 0)
	if sep < 5 || !bytes.HasPrefix(plain, []byte("blob ")) {
		return nil
	}
	size, err := strconv.Atoi(string(plain[5:sep]))
	body := plain[sep+1:]
	sum := sha1.Sum(plain)
	if err != nil || size != len(body) || size > maxFileBytes || hex.EncodeToString(sum[:]) != sha {
		return nil
	}
	return body
}

func gitRemotes(config string) []Remote {
	var name string
	var out []Remote
	for line := range strings.SplitSeq(config, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			name = ""
			if n, ok := strings.CutPrefix(line, `[remote "`); ok {
				name, _, _ = strings.Cut(n, `"`)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || name == "" || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		safe := "[local or unsupported remote]"
		if u, err := url.Parse(value); err == nil && u.Hostname() != "" {
			switch u.Scheme {
			case "https", "http", "ssh", "git":
				safe = u.Scheme + "://" + SafeLabel(u.Host) + SafeLabel(u.Path)
			}
		} else if lhs, p, ok := strings.Cut(value, ":"); ok && !strings.ContainsAny(lhs, "/\\") {
			if _, host, hasUser := strings.Cut(lhs, "@"); hasUser && host != "" && p != "" {
				safe = SafeLabel(host) + ":" + SafeLabel(p)
			}
		}
		out = append(out, Remote{SafeLabel(name), safe})
		if len(out) >= maxFileCount {
			break
		}
	}
	return out
}
