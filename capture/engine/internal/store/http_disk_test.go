package store

import (
	"bytes"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"lansu/captureengine/internal/model"
)

func TestHTTPDiskQueryAndDetail(t *testing.T) {
	s := New(10)
	path := filepath.Join(t.TempDir(), "http_history.sqlite")
	if err := s.EnableHTTPDisk(path); err != nil {
		t.Fatal(err)
	}
	defer s.CloseHTTPDisk()

	for i := 0; i < 5; i++ {
		s.AddHTTPTx(&model.HTTPTx{
			TS:        time.Date(2026, 6, 27, 12, i, 0, 0, time.UTC),
			Scheme:    "https",
			Method:    "GET",
			Host:      "example.com",
			Path:      "/api/" + string(rune('a'+i)),
			URL:       "https://example.com/api",
			Status:    200 + i,
			RespLen:   100 + i,
			MIME:      "application/json",
			ReqRaw:    "GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n",
			RespRaw:   "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
			ReqHdr:    map[string]string{"Host": "example.com"},
			RespHdr:   map[string]string{"Content-Type": "application/json"},
			Decrypted: true,
		})
	}

	rows, ok, err := s.QueryHTTPTx(HTTPQuery{Filter: HTTPFilter{Host: "example"}, Limit: 2, Offset: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("disk query not enabled")
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	if rows[0].ID <= rows[1].ID {
		t.Fatalf("rows not newest-first: %d <= %d", rows[0].ID, rows[1].ID)
	}

	got, ok := s.GetHTTPTx(rows[0].ID)
	if !ok {
		t.Fatal("detail not found")
	}
	if got.ReqRaw == "" || got.RespRaw == "" {
		t.Fatalf("detail missing raw request/response: %+v", got)
	}
	if got.ReqHdr["Host"] != "example.com" {
		t.Fatalf("headers not restored: %+v", got.ReqHdr)
	}
}

func TestHasParamsChecksActualBodyBytesMemoryAndDisk(t *testing.T) {
	s := New(20)
	if err := s.EnableHTTPDisk(filepath.Join(t.TempDir(), "has_params.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer s.CloseHTTPDisk()

	cases := []struct {
		name   string
		tx     *model.HTTPTx
		expect bool
	}{
		{
			name:   "get-query",
			tx:     &model.HTTPTx{Scheme: "https", Method: "GET", Host: "p.test", Path: "/items?id=1", URL: "https://p.test/items?id=1", ReqRaw: "GET /items?id=1 HTTP/1.1\r\nHost: p.test\r\n\r\n"},
			expect: true,
		},
		{
			name:   "get-no-query",
			tx:     &model.HTTPTx{Scheme: "https", Method: "GET", Host: "p.test", Path: "/items", URL: "https://p.test/items", ReqRaw: "GET /items HTTP/1.1\r\nHost: p.test\r\n\r\n"},
			expect: false,
		},
		{
			name:   "post-empty-crlf-body",
			tx:     &model.HTTPTx{Scheme: "https", Method: "POST", Host: "p.test", Path: "/logout", URL: "https://p.test/logout", ReqRaw: "POST /logout HTTP/1.1\r\nHost: p.test\r\nContent-Length: 0\r\n\r\n"},
			expect: false,
		},
		{
			name:   "post-with-crlf-body",
			tx:     &model.HTTPTx{Scheme: "https", Method: "POST", Host: "p.test", Path: "/login", URL: "https://p.test/login", ReqRaw: "POST /login HTTP/1.1\r\nHost: p.test\r\n\r\n{\"u\":\"a\"}"},
			expect: true,
		},
		{
			name:   "put-with-lf-body",
			tx:     &model.HTTPTx{Scheme: "https", Method: "PUT", Host: "p.test", Path: "/cfg", URL: "https://p.test/cfg", ReqRaw: "PUT /cfg HTTP/1.1\nHost: p.test\n\nk=v"},
			expect: true,
		},
		{
			name:   "delete-empty-lf-body",
			tx:     &model.HTTPTx{Scheme: "https", Method: "DELETE", Host: "p.test", Path: "/item/1", URL: "https://p.test/item/1", ReqRaw: "DELETE /item/1 HTTP/1.1\nHost: p.test\n\n"},
			expect: false,
		},
	}

	wantPaths := map[string]bool{}
	for _, tc := range cases {
		s.AddHTTPTx(tc.tx)
		if tc.expect {
			wantPaths[tc.tx.Path] = true
		}
	}

	memMatches := s.FilterHTTPTx(HTTPFilter{HasParams: true})
	if len(memMatches) != len(wantPaths) {
		t.Fatalf("memory HasParams matched %d rows, want %d (%+v)", len(memMatches), len(wantPaths), memMatches)
	}
	for _, tx := range memMatches {
		if !wantPaths[tx.Path] {
			t.Fatalf("memory HasParams unexpected match: %s %s", tx.Method, tx.Path)
		}
	}

	diskMatches, total, ok, err := s.QueryHTTPPage(HTTPQuery{Filter: HTTPFilter{HasParams: true}, Summary: true})
	if err != nil || !ok {
		t.Fatalf("disk query failed: ok=%v err=%v", ok, err)
	}
	if total != len(wantPaths) || len(diskMatches) != len(wantPaths) {
		t.Fatalf("disk HasParams matched total=%d len=%d, want %d", total, len(diskMatches), len(wantPaths))
	}
	for _, tx := range diskMatches {
		if !wantPaths[tx.Path] {
			t.Fatalf("disk HasParams unexpected match: %s %s", tx.Method, tx.Path)
		}
	}
}

func TestHTTPDiskSummaryOmitsRawBytesBlobs(t *testing.T) {
	s := New(10)
	if err := s.EnableHTTPDisk(filepath.Join(t.TempDir(), "blobs.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer s.CloseHTTPDisk()

	reqBlob := []byte{0x01, 0x02, 0x03, 0x04}
	respBlob := []byte{0x1f, 0x8b, 0x08, 0x00, 0xaa, 0xbb}
	tx := s.AddHTTPTx(&model.HTTPTx{
		Scheme:       "https",
		Method:       "POST",
		Host:         "blob.test",
		Path:         "/upload",
		URL:          "https://blob.test/upload",
		Status:       200,
		ReqRaw:       "POST /upload HTTP/1.1\r\nHost: blob.test\r\n\r\nreq",
		RespRaw:      "HTTP/1.1 200 OK\r\n\r\nresp",
		ReqRawBytes:  reqBlob,
		RespRawBytes: respBlob,
	})

	summaryRows, _, ok, err := s.QueryHTTPPage(HTTPQuery{Summary: true})
	if err != nil || !ok || len(summaryRows) != 1 {
		t.Fatalf("summary query failed: ok=%v err=%v len=%d", ok, err, len(summaryRows))
	}
	if summaryRows[0].ReqRaw != "" || summaryRows[0].RespRaw != "" || summaryRows[0].ReqRawBytes != nil || summaryRows[0].RespRawBytes != nil {
		t.Fatalf("Summary=true must omit raw text and BLOBs, got reqBytes=%v respBytes=%v", summaryRows[0].ReqRawBytes, summaryRows[0].RespRawBytes)
	}

	fullRows, _, ok, err := s.QueryHTTPPage(HTTPQuery{Summary: false})
	if err != nil || !ok || len(fullRows) != 1 {
		t.Fatalf("full query failed: ok=%v err=%v len=%d", ok, err, len(fullRows))
	}
	if !bytes.Equal(fullRows[0].ReqRawBytes, reqBlob) || !bytes.Equal(fullRows[0].RespRawBytes, respBlob) {
		t.Fatalf("Summary=false did not preserve BLOBs: req=%v resp=%v", fullRows[0].ReqRawBytes, fullRows[0].RespRawBytes)
	}

	got, found := s.GetHTTPTx(tx.ID)
	if !found || !bytes.Equal(got.RespRawBytes, respBlob) {
		t.Fatalf("GetHTTPTx did not preserve BLOBs: found=%v got=%+v", found, got)
	}
}

func TestDeleteHTTPByIDsDeletesFromDiskAndMemory(t *testing.T) {
	s := New(2)
	if err := s.EnableHTTPDisk(filepath.Join(t.TempDir(), "del_ids.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer s.CloseHTTPDisk()

	t1 := s.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "a.test", Path: "/1", URL: "https://a.test/1", Status: 200})
	t2 := s.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "a.test", Path: "/2", URL: "https://a.test/2", Status: 404})
	t3 := s.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "a.test", Path: "/3", URL: "https://a.test/3", Status: 500})

	deleted, err := s.DeleteHTTPByIDs([]int64{int64(t1.ID), int64(t3.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 2 {
		t.Fatalf("deleted = %d, want 2", deleted)
	}
	rows, total, ok, err := s.QueryHTTPPage(HTTPQuery{Summary: true})
	if err != nil || !ok || total != 1 || len(rows) != 1 || rows[0].ID != t2.ID {
		t.Fatalf("remaining disk rows = %+v (total=%d, err=%v), want only ID %d", rows, total, err, t2.ID)
	}
	mem := s.ListHTTPTx("")
	if len(mem) != 1 || mem[0].ID != t2.ID {
		t.Fatalf("remaining memory rows = %+v, want only ID %d", mem, t2.ID)
	}
}

func TestConcurrentDiskReadsAndCloseDoNotRace(t *testing.T) {
	s := New(2)
	path := filepath.Join(t.TempDir(), "race.sqlite")
	if err := s.EnableHTTPDisk(path); err != nil {
		t.Fatal(err)
	}
	t1 := s.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "r1.test", Path: "/a"})
	s.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "r2.test", Path: "/b"})
	s.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "r3.test", Path: "/c"})

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = s.GetHTTPTx(t1.ID)
				_, _ = s.ListHTTPHosts(nil)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = s.CloseHTTPDisk()
	}()
	wg.Wait()
}
