package research

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestOnlyLoopbackFixturesAndRequestBudget(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte("fixture")) }))
	defer server.Close()
	input := FixtureRequest{URL: server.URL, Count: 3, TimeoutSeconds: 3}
	result, err := RunLocalFixture(context.Background(), input)
	if err != nil || len(result) != 3 || hits.Load() != 3 {
		t.Fatal(err, hits.Load())
	}
	for _, row := range result {
		if row.Status != 200 || !row.ResultKnown || row.Body != "fixture" {
			t.Fatal(row)
		}
	}
	for _, target := range []string{"http://example.invalid", "http://localhost/", "https://127.0.0.1/", "http://user@127.0.0.1/"} {
		input.URL = target
		if _, err = RunLocalFixture(context.Background(), input); err == nil {
			t.Fatal("nonfixture target accepted", target)
		}
	}
	input.URL = server.URL
	input.Count = 17
	if _, err = RunLocalFixture(context.Background(), input); err == nil {
		t.Fatal("budget ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	input.Count = 2
	if _, err = RunLocalFixture(ctx, input); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 3 {
		t.Fatal("cancelled requests executed later")
	}
}
