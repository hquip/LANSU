package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"lansu/agent"
)

func wxFixturePackage(name, contents string) []byte {
	off := 30 + len(name)
	data := make([]byte, off+len(contents))
	data[0], data[13] = 0xbe, 0xed
	binary.BigEndian.PutUint32(data[14:], 1)
	binary.BigEndian.PutUint32(data[18:], uint32(len(name)))
	copy(data[22:], name)
	binary.BigEndian.PutUint32(data[22+len(name):], uint32(off))
	binary.BigEndian.PutUint32(data[26+len(name):], uint32(len(contents)))
	copy(data[off:], contents)
	return data
}

func TestWXPackageWorkerStaticRestoreAndBounds(t *testing.T) {
	pkg := wxFixturePackage("/app-service.js", `define("pages/index.js", function(){module.exports = "fixture";});`)
	var out bytes.Buffer
	if err := RunWXPackageWorker("", true, bytes.NewReader(pkg), &out); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil || len(z.File) != 3 || z.File[1].Name != "restored/pages/index.js" {
		t.Fatalf("unexpected reconstruction: %v, %v", z, err)
	}
	for _, name := range []string{"../escape.js", "/a/../../escape.js", "//absolute", `C:\\absolute`, "a/NUL.txt"} {
		if err := RunWXPackageWorker("", false, bytes.NewReader(wxFixturePackage(name, "x")), &bytes.Buffer{}); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	binary.BigEndian.PutUint32(pkg[14:], wxMemberLimit+1)
	if err := RunWXPackageWorker("", false, bytes.NewReader(pkg), &bytes.Buffer{}); err == nil {
		t.Fatal("oversized member count accepted")
	}
}

func TestWXPackageTaskUploadAndResultOwnership(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, finding, _ := trafficEvidenceServer(t)
	task, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := *task.TaskID
	other, err := s.m.CreateTask("second wx fixture", "ownership", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := strconv.ParseInt(other.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(otherID) })
	source := `define("pages/index.js", function(){module.exports = "fixture";});` + "\n//" + strings.Repeat("<中", 2200)
	pkg := wxFixturePackage("/app-service.js", source)
	res := httptest.NewRecorder()
	s.chatUpload(res, uploadFixtureRequest(t, fmt.Sprintf("/api/chat/upload?scope=task&id=%d", id), "mini.wxapkg", string(pkg)))
	if res.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", res.Code, res.Body)
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: id})
	root, _, done, err := s.wxPackageTask(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	up, err := wxOpenDir(root, "uploads")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	receipt, err := wxReadFile(up, wxReceiptName("mini.wxapkg"), 64)
	if err != nil || !bytes.Equal(receipt, s.wxSign(id, "upload", "mini.wxapkg", pkg)) {
		t.Fatalf("operator upload receipt: %s %v", receipt, err)
	}
	if err := up.Remove("mini.wxapkg"); err != nil {
		t.Fatal(err)
	}
	res = httptest.NewRecorder()
	s.chatUpload(res, uploadFixtureRequest(t, fmt.Sprintf("/api/chat/upload?scope=task&id=%d", id), "mini.wxapkg", string(pkg)))
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "mini-1.wxapkg") {
		t.Fatalf("same-name reupload: %d %s", res.Code, res.Body)
	}
	if err := wxWriteNew(up, "forged.wxapkg", pkg); err != nil {
		t.Fatal(err)
	}
	result, err := s.wxPackageUnpack(ctx, []byte(`{"path":"uploads/forged.wxapkg"}`))
	if err != nil || !result.IsError || !strings.Contains(result.Output, "operator-uploaded") {
		t.Fatalf("forged upload result: %+v %v", result, err)
	}
	if err := up.Symlink("mini-1.wxapkg", "linked.wxapkg"); err == nil {
		if _, err := wxReadFile(up, "linked.wxapkg", wxPackageLimit); err == nil {
			t.Fatal("symlink accepted as an upload")
		}
	}
	var archive bytes.Buffer
	if err := RunWXPackageWorker("", true, bytes.NewReader(pkg), &archive); err != nil {
		t.Fatal(err)
	}
	run := strings.Repeat("a", 26)
	for _, target := range []int64{id, otherID} {
		dir := filepath.Join(s.m.dir, "tasks", fmt.Sprint(target), "wxapkg-analysis", run)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "result.zip"), archive.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".receipt"), s.wxSign(id, "result", run, archive.Bytes()), 0600); err != nil {
			t.Fatal(err)
		}
	}
	input := fmt.Appendf(nil, `{"run_id":%q,"member":"restored/pages/index.js"}`, run)
	result, err = s.wxPackageRead(ctx, input)
	if err != nil || result.IsError || !strings.Contains(result.Output, "fixture") {
		t.Fatalf("owned result: %+v %v", result, err)
	}
	var recovered strings.Builder
	for offset := 0; ; {
		request := fmt.Appendf(nil, `{"run_id":%q,"member":"unpacked/app-service.js","offset":%d}`, run, offset)
		page, err := s.wxPackageRead(ctx, request)
		var parsed struct {
			Text string
			Next int `json:"next_offset"`
		}
		if err != nil || page.IsError || len(page.Output) >= 30000 || json.Unmarshal([]byte(page.Output), &parsed) != nil {
			t.Fatalf("source page at %d has invalid output (%d bytes): %v", offset, len(page.Output), err)
		}
		recovered.WriteString(parsed.Text)
		if parsed.Next == 0 {
			break
		}
		if parsed.Next <= offset {
			t.Fatalf("source page did not advance from %d: %d", offset, parsed.Next)
		}
		offset = parsed.Next
	}
	if recovered.String() != source {
		t.Fatal("paginated UTF-8 source did not round-trip")
	}
	result, err = s.wxPackageRead(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: otherID}), input)
	if err != nil || !result.IsError || !strings.Contains(result.Output, "not owned") {
		t.Fatalf("foreign result: %+v %v", result, err)
	}
	for _, name := range []string{"wxapkg_unpack", "wxapkg_read"} {
		row, err := s.m.pg.GetTool(name)
		if err != nil || row == nil || !slices.Contains(row.Agents, "js_analyst") || !slices.Contains(row.Agents, "component_analyst") {
			t.Fatalf("specialist binding missing for %s: %v", name, err)
		}
	}
	row, err := s.m.pg.GetTool("wxapkg_read")
	if err != nil {
		t.Fatal(err)
	}
	agents, err := json.Marshal(row.Agents)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.UpdateTool(row.Key, row.Description, row.Schema, agents, row.Enabled) })
	if err := s.m.pg.UpdateTool(row.Key, "custom guidance", json.RawMessage(`{"type":"object","properties":{"run_id":{"type":"string"}}}`), agents, row.Enabled); err != nil {
		t.Fatal(err)
	}
	if err := s.seedWXPackageBindings(); err != nil {
		t.Fatal(err)
	}
	updated, err := s.m.pg.GetTool(row.Key)
	if err != nil || updated == nil || updated.Description != "custom guidance" || !strings.Contains(string(updated.Schema), `"offset"`) {
		t.Fatalf("pagination schema upgrade: %+v, %v", updated, err)
	}
}
