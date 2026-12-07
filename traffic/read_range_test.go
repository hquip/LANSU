package traffic

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	actool "xbai/tool"
)

func trafficReadTool(t *testing.T, tr *Traffic) actool.Tool {
	t.Helper()
	for _, tool := range tr.Tools() {
		if tool.Spec().Name == "traffic_get" {
			return tool
		}
	}
	t.Fatal("traffic_get is missing")
	return nil
}

func TestTrafficReadToolReassemblesCompleteStoredMessages(t *testing.T) {
	for _, size := range []int{392, 4001, 128 * 1024, maxInlineBody + 1000} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			tr, _ := openTraffic(t)
			body := strings.Repeat("const 中文='完整内容😀';\n", size/32+1) + "END_MARKER"
			tr.record(newFlow("js.test", "POST", "/app.js", []byte(body), []byte(body), withRespType("application/javascript")))
			id := onlyExchangeID(t, tr)
			tool := trafficReadTool(t, tr)
			for _, part := range []string{"request", "response"} {
				column := "req_head"
				if part == "response" {
					column = "resp_head"
				}
				var head string
				if err := tr.db.QueryRow("SELECT "+column+" FROM exchange_bodies WHERE id=?", id).Scan(&head); err != nil {
					t.Fatal(err)
				}
				expected := head + "\n" + body
				var joined strings.Builder
				var offset int64
				for {
					args, _ := json.Marshal(map[string]any{"id": id, "part": part, "offset": offset, "length": 8192})
					result, err := actool.CallResult(context.Background(), tool, args, nil)
					if err != nil || result.IsError {
						t.Fatalf("read tool: %s %v", result.Flatten(), err)
					}
					var page ReadPage
					if err := json.Unmarshal([]byte(result.Flatten()), &page); err != nil {
						t.Fatal(err)
					}
					if page.Encoding != "utf-8" || !utf8.ValidString(page.Content) || page.CaptureTruncated {
						t.Fatalf("unexpected text encoding/truncation: %#v", page)
					}
					if page.Bytes != len(page.Content) || page.Total != int64(len(expected)) || page.Offset != offset {
						t.Fatal("incorrect byte range metadata")
					}
					joined.WriteString(page.Content)
					if page.Complete {
						break
					}
					if page.NextOffset <= offset {
						t.Fatal("pagination made no progress")
					}
					offset = page.NextOffset
				}
				if joined.String() != expected {
					t.Fatalf("paged %s differs from the complete original", part)
				}
			}
		})
	}
}

func TestTrafficReadPreviewProvidesContinuationAndIncompleteWarning(t *testing.T) {
	tr, _ := openTraffic(t)
	flow := newFlow("js.test", "GET", "/app.js", nil, []byte(strings.Repeat("x", 20000)))
	flow.Truncated = true
	tr.record(flow)
	id := onlyExchangeID(t, tr)
	args, _ := json.Marshal(map[string]any{"id": id})
	result, err := actool.CallResult(context.Background(), trafficReadTool(t, tr), args, nil)
	if err != nil || result.IsError {
		t.Fatalf("preview failed: %s %v", result.Flatten(), err)
	}
	for _, need := range []string{"=== REQUEST ===", "=== RESPONSE ===", "traffic_get(", "offset=4000", "原始内容未被完整采集"} {
		if !strings.Contains(result.Flatten(), need) {
			t.Errorf("preview is missing %q", need)
		}
	}
	page, err := tr.ReadRange(id, "response", 0, 8192)
	if err != nil || !page.CaptureTruncated || page.Complete {
		t.Fatalf("incomplete capture was misrepresented: %#v %v", page, err)
	}
	// Oversized length passed to traffic_get tool must clamp gracefully to 8192
	// rather than failing schema preflight and aborting a parallel tool batch.
	clamped, err := actool.CallResult(context.Background(), trafficReadTool(t, tr), []byte(fmt.Sprintf(`{"id":%q,"part":"response","offset":0,"length":32768}`, id)), nil)
	if err != nil || clamped.IsError {
		t.Fatalf("oversized traffic_get length was not clamped: %s %v", clamped.Flatten(), err)
	}
}

func TestTrafficReadRangeHandlesMissingBlobAndLegacyHistory(t *testing.T) {
	tr, dir := openTraffic(t)
	tr.record(newFlow("js.test", "GET", "/big.js", nil, []byte(strings.Repeat("x", maxInlineBody+1))))
	id := onlyExchangeID(t, tr)
	var hash string
	if err := tr.db.QueryRow("SELECT resp_blob FROM exchange_bodies WHERE id=?", id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	path, err := tr.blobPath(hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ReadRange(id, "response", 0, 8192); err == nil {
		t.Fatal("missing complete body was silently served as a preview")
	}
	legacy := filepath.Join("legacy.test", "GET", "old")
	if err := os.MkdirAll(filepath.Join(dir, legacy), 0700); err != nil {
		t.Fatal(err)
	}
	raw := "HTTP 200\n\n完整旧记录"
	if err := os.WriteFile(filepath.Join(dir, legacy, "response.http"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,path,body_truncated) VALUES('legacy',?,0)`, legacy); err != nil {
		t.Fatal(err)
	}
	page, err := tr.ReadRange("legacy", "response", 0, 8192)
	if err != nil || page.Content != raw || !page.Complete {
		t.Fatalf("legacy raw read: %#v %v", page, err)
	}
	page, err = tr.ReadRange("legacy", "response", int64(len(raw)+100), 8192)
	if err != nil || page.Bytes != 0 || !page.Complete {
		t.Fatalf("end-of-message range: %#v %v", page, err)
	}
}

func TestTrafficReadRangePreservesBinaryAndRejectsInvalidBounds(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("bytes.test", "GET", "/binary", nil, []byte{0, 255, 254, 128, 1}))
	id := onlyExchangeID(t, tr)
	page, err := tr.ReadRange(id, "response", 0, 8192)
	if err != nil || page.Encoding != "base64" || !page.Complete {
		t.Fatalf("binary read: %#v %v", page, err)
	}
	data, err := base64.StdEncoding.DecodeString(page.Content)
	if err != nil || len(data) != page.Bytes {
		t.Fatal("binary bytes were lost")
	}
	for _, input := range []struct {
		part           string
		offset, length int64
	}{{"wrong", 0, 8192}, {"response", -1, 8192}, {"response", 0, 0}, {"response", 0, 8193}} {
		if _, err := tr.ReadRange(id, input.part, input.offset, input.length); err == nil {
			t.Fatal("invalid range was accepted")
		}
	}
}
