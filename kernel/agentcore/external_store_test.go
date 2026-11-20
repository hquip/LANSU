package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	models "xbai/scope"
)

func TestNormalizeExternalArtifactsAcceptsCommonCollections(t *testing.T) {
	arts := NormalizeExternalArtifacts(map[string]any{
		"files": []any{
			map[string]any{"file": "C:/tmp/report.html", "summary": "html report"},
		},
		"screenshots": []any{
			map[string]any{"url": "https://example.test/shot.png", "kind": "screenshot"},
		},
	})
	if len(arts) != 2 {
		t.Fatalf("expected two artifacts, got %#v", arts)
	}
	if arts[0].Path != "C:/tmp/report.html" || arts[0].Summary != "html report" {
		t.Fatalf("unexpected file artifact: %#v", arts[0])
	}
	if arts[1].URL != "https://example.test/shot.png" || arts[1].Kind != "screenshot" {
		t.Fatalf("unexpected screenshot artifact: %#v", arts[1])
	}
}

func TestNormalizeExternalResultAcceptsScannerAliases(t *testing.T) {
	res := NormalizeExternalResult(map[string]any{
		"state":   "completed",
		"message": "scan done",
		"issues": []any{
			map[string]any{"name": "Reflected XSS", "severity": "high", "description": "payload reflected", "confidence": 0.9},
		},
		"reports": []any{
			map[string]any{"path": "C:/tmp/scan.json", "kind": "report"},
		},
	})
	if res == nil {
		t.Fatal("expected normalized result")
	}
	if res.Summary != "scan done" {
		t.Fatalf("unexpected summary: %#v", res)
	}
	if len(res.Findings) != 1 || res.Findings[0].Title != "Reflected XSS" || res.Findings[0].Severity != "high" {
		t.Fatalf("unexpected findings: %#v", res.Findings)
	}
	if len(res.Artifacts) != 1 || res.Artifacts[0].Path != "C:/tmp/scan.json" {
		t.Fatalf("unexpected artifacts: %#v", res.Artifacts)
	}
}

func TestExternalSessionStoreRedactsAndPreservesConcurrentEvents(t *testing.T) {
	store := NewExternalSessionStore(t.TempDir())
	if _, err := store.Upsert(ExternalSession{ID: "scanner", Name: "scanner", Meta: map[string]any{"api_key": "meta-secret"}}); err != nil {
		t.Fatal(err)
	}
	const workers = 24
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_, err := store.Append("scanner", ExternalSessionEvent{Type: "progress", Text: fmt.Sprintf("step-%d token=event-secret-%d", index, index), Data: map[string]any{"password": fmt.Sprintf("data-secret-%d", index)}})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SetResult("scanner", ExternalResult{Summary: "Authorization: Bearer result-secret", Raw: map[string]any{"client_secret": "raw-secret"}}); err != nil {
		t.Fatal(err)
	}
	rec, err := store.Read("scanner")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Events) != workers+1 {
		t.Fatalf("concurrent external session events were lost: got=%d want=%d", len(rec.Events), workers+1)
	}
	body, _ := json.Marshal(rec)
	for _, secret := range []string{"meta-secret", "event-secret", "data-secret", "result-secret", "raw-secret"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("external session persistence leaked %q: %s", secret, body)
		}
	}
}

func TestExternalSessionEndpointRequiresAuthorizedScope(t *testing.T) {
	root := t.TempDir()
	tool := &ExternalSessionUpsertTool{runtimeTool{Root: root}}
	args := `{"id":"external","name":"scanner","endpoint":"http://127.0.0.1:9999"}`
	if _, err := tool.Call(context.Background(), args, models.Scope{AllowedDomains: []string{"example.test"}}); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("out-of-scope external endpoint was registered: %v", err)
	}
	if _, err := tool.Call(context.Background(), args, models.Scope{AllowedDomains: []string{"127.0.0.1"}}); err != nil {
		t.Fatalf("authorized external endpoint was rejected: %v", err)
	}
	store := NewExternalSessionStore(root)
	if _, err := startExternalHandoffTask(context.Background(), store, "external", "thread", "", nil, nil, 1, models.Scope{AllowedDomains: []string{"example.test"}}); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("stored out-of-scope external endpoint was invoked: %v", err)
	}
}
