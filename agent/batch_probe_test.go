package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	actool "xbai/tool"
)

func TestDeferredSystemPinnedCrossIntentPrefixIdentical(t *testing.T) {
	static1 := workerStaticSystemForRole("worker", "127.0.0.1:8788", "/tmp/ca.pem", "/data")
	static2 := workerStaticSystemForRole("worker", "127.0.0.1:8788", "/tmp/ca.pem", "/data")
	def := DeferredInfo{GlobalNames: []string{"assetx_search", "cehui_query"}}

	sys1, b1 := deferredSystemPinned(static1, def, workerRunDirDynamicBlock("/data/tasks/1/i101")+"\nintent #101")
	sys2, b2 := deferredSystemPinned(static2, def, workerRunDirDynamicBlock("/data/tasks/1/i202")+"\nintent #202")

	if b1 != 2 || b2 != 2 {
		t.Fatalf("expected static prefix boundary=2, got b1=%d b2=%d", b1, b2)
	}
	if len(sys1) != 3 || len(sys2) != 3 {
		t.Fatalf("expected 3 segments (static + deferred + dynamic), got %d and %d", len(sys1), len(sys2))
	}
	if sys1[0] != sys2[0] || sys1[1] != sys2[1] {
		t.Fatalf("cross-intent static prefix diverged! KV cache would miss")
	}
	if sys1[2] == sys2[2] {
		t.Fatalf("expected per-intent dynamic tail to differ")
	}
	if !strings.Contains(sys1[2], "/data/tasks/1/i101") || !strings.Contains(sys2[2], "/data/tasks/1/i202") {
		t.Fatalf("expected runDir preserved inside dynamic tail")
	}
}

func TestBatchProbeMatrixSoft404BaselineAndOutliers(t *testing.T) {
	var seq atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seq.Add(1)
		id := r.URL.Query().Get("id")
		switch id {
		case "admin_secret":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"role":"superadmin","flags":["internal_access","billing_export"],"records":42}`))
		case "sqli'":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`<html><body>You have an error in your SQL syntax; check the manual near ''' at line 1</body></html>`))
		default:
			// Dynamic Soft-404: 200 OK with changing timestamp + reflected id + random trace_id!
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(200)
			_, _ = fmt.Fprintf(w, `<html><head><title>Not Found</title></head><body><h1>Item Not Found</h1><p>Query: %s</p><span data-ts="2026-11-28T17:20:%02dZ" trace_id="abc%06d">Page does not exist on this portal.</span></body></html>`,
				id, n%60, n)
		}
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "worker")
	tool := ts.batchProbe()

	payloads := []string{
		"foo1", "foo2", "foo3", "foo4", "foo5",
		"foo6", "foo7", "foo8", "foo9", "foo10",
		"admin_secret",
		"sqli'",
		"foo11", "foo12", "foo13", "foo14", "foo15",
		"foo16", "foo17", "foo18",
	}
	args, _ := json.Marshal(map[string]any{
		"mode":            "matrix",
		"base_url":        srv.URL + "/item?id={{payload}}",
		"payloads":        payloads,
		"baseline_probes": 2,
		"concurrency":     6,
	})
	res, err := actool.CallResult(context.Background(), tool, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}

	var out struct {
		Total                 int                `json:"total"`
		OutliersCount         int                `json:"outliers_count"`
		SuppressedNormalCount int                `json:"suppressed_normal_count"`
		Outliers              []batchProbeSample `json:"outliers"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode output: %v\nraw=%s", err, res.Flatten())
	}
	if out.Total != 20 {
		t.Fatalf("expected total=20, got %d", out.Total)
	}
	if out.SuppressedNormalCount != 18 {
		t.Fatalf("expected 18 Soft-404 normals suppressed, got %d (outliers=%+v)", out.SuppressedNormalCount, out.Outliers)
	}
	if out.OutliersCount != 2 {
		t.Fatalf("expected exactly 2 outliers (admin_secret + sqli'), got %d: %+v", out.OutliersCount, out.Outliers)
	}
	seen := map[string]batchProbeSample{}
	for _, o := range out.Outliers {
		seen[o.Payload] = o
	}
	if _, ok := seen["admin_secret"]; !ok {
		t.Fatalf("missing admin_secret outlier")
	}
	if sqli, ok := seen["sqli'"]; !ok || sqli.ErrorSig == "" {
		t.Fatalf("expected sqli' outlier with error_signature, got %+v", sqli)
	}
}

func TestBatchProbeTimingTestAlternatingVerification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sleep") == "1" {
			time.Sleep(1100 * time.Millisecond)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ts := NewToolSet(nil, "worker")
	tool := ts.batchProbe()

	// 1. Positive timing test: real ~1100ms delay vs ~0ms control across 2 alternating rounds.
	posArgs, _ := json.Marshal(map[string]any{
		"mode":              "timing_test",
		"control_url":       srv.URL + "/search?sleep=0",
		"delay_url":         srv.URL + "/search?sleep=1",
		"expected_delay_ms": 1000,
		"rounds":            2,
	})
	posRes, err := actool.CallResult(context.Background(), tool, posArgs, nil)
	if err != nil || posRes.IsError {
		t.Fatalf("positive timing_test failed: err=%v res=%s", err, posRes.Flatten())
	}
	var posOut struct {
		StatisticallyConsistent bool    `json:"statistically_consistent"`
		AllDelayExceeded        bool    `json:"all_delay_exceeded"`
		MedianDeltaMs           float64 `json:"median_delta_ms"`
	}
	if err := json.Unmarshal([]byte(posRes.Flatten()), &posOut); err != nil {
		t.Fatal(err)
	}
	if !posOut.StatisticallyConsistent || !posOut.AllDelayExceeded || posOut.MedianDeltaMs < 800 {
		t.Fatalf("expected statistically_consistent=true for real 1.1s delay, got %+v", posOut)
	}

	// 2. Negative timing test: both URLs fast -> MUST return statistically_consistent=false.
	negArgs, _ := json.Marshal(map[string]any{
		"mode":              "timing_test",
		"control_url":       srv.URL + "/search?sleep=0",
		"delay_url":         srv.URL + "/search?sleep=0",
		"expected_delay_ms": 1000,
		"rounds":            2,
	})
	negRes, err := actool.CallResult(context.Background(), tool, negArgs, nil)
	if err != nil || negRes.IsError {
		t.Fatalf("negative timing_test failed: err=%v res=%s", err, negRes.Flatten())
	}
	var negOut struct {
		StatisticallyConsistent bool `json:"statistically_consistent"`
	}
	_ = json.Unmarshal([]byte(negRes.Flatten()), &negOut)
	if negOut.StatisticallyConsistent {
		t.Fatalf("expected statistically_consistent=false for 0-delay negative control")
	}
}
