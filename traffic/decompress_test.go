package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

func gzipBytes(t *testing.T, plain string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func brotliBytes(t *testing.T, plain string) []byte {
	t.Helper()
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	if _, err := bw.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestTrafficReadRangeAndMaterialDecompressGzipAndBrotli(t *testing.T) {
	tr, _ := openTraffic(t)

	jsPlain := `export const rpcPath = "/api/i/community.OrganizationsV2Service/GetOrganizationMembers"; // 中文注释`
	gzFlow := newFlow("cdn.test", "GET", "/static/org.js", nil, gzipBytes(t, jsPlain), withRespType("application/javascript"))
	gzFlow.Response.Header.Set("Content-Encoding", "gzip")
	gzFlow.Provenance = &CaptureProvenance{TaskID: 77, Mode: "proxy", Relation: "task_proxy"}
	tr.record(gzFlow)

	brPlain := `{"service":"discussions.DiscussionsService","method":"GetForum","marker":"BROTLI_OK_MARKER"}`
	brFlow := newFlow("cdn.test", "GET", "/static/forum.json", nil, brotliBytes(t, brPlain), withRespType("application/json"))
	brFlow.Response.Header.Set("Content-Encoding", "br")
	brFlow.Provenance = &CaptureProvenance{TaskID: 77, Mode: "proxy", Relation: "task_proxy"}
	tr.record(brFlow)

	// 1. traffic_search body_contains must match inside gzipped and brotli responses.
	rows, err := tr.query("cdn.test", "", "OrganizationsV2Service", 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("gzipped body_contains search failed: rows=%+v err=%v", rows, err)
	}
	gzID := rows[0].ID

	rowsBr, err := tr.query("cdn.test", "", "BROTLI_OK_MARKER", 0, 10)
	if err != nil || len(rowsBr) != 1 {
		t.Fatalf("brotli body_contains search failed: rows=%+v err=%v", rowsBr, err)
	}
	brID := rowsBr[0].ID

	// 2. ReadRange (traffic_get) must return decoded UTF-8, not base64 gzip bytes.
	page, err := tr.ReadRange(gzID, "response", 0, 8192)
	if err != nil || page.Encoding != "utf-8" || !strings.Contains(page.Content, "OrganizationsV2Service") {
		t.Fatalf("gzipped ReadRange failed: page=%+v err=%v", page, err)
	}
	pageBr, err := tr.ReadRange(brID, "response", 0, 8192)
	if err != nil || pageBr.Encoding != "utf-8" || !strings.Contains(pageBr.Content, "BROTLI_OK_MARKER") {
		t.Fatalf("brotli ReadRange failed: page=%+v err=%v", pageBr, err)
	}

	// 3. TaskResponseMaterialBounded (used by js_analyst) must return decoded UTF-8 JS.
	mat, meta, err := tr.TaskResponseMaterialBounded(context.Background(), 77, gzID, 4<<20)
	if err != nil {
		t.Fatalf("TaskResponseMaterialBounded gzip err: %v", err)
	}
	if string(mat) != jsPlain || meta["decompressed_from"] != "gzip" {
		t.Fatalf("unexpected decoded material: got=%q meta=%+v", string(mat), meta)
	}
}
