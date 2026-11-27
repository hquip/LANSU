package wxcdp

import (
	"sync"
	"testing"
)

func TestNetworkTapOnTxAndRepeatedDomains(t *testing.T) {
	tap := NewNetworkTap(nil, 100)
	var mu sync.Mutex
	var got []NetTx
	tap.SetOnTx(func(tx NetTx) {
		mu.Lock()
		got = append(got, tx)
		mu.Unlock()
	})

	// Simulate CDP Network events without requiring a live WebSocket bridge.
	tap.ingest(`{"method":"Network.requestWillBeSent","params":{"requestId":"r1","type":"XHR","request":{"url":"https://api.example.com/v1/items?page=1","method":"POST","headers":{"Content-Type":"application/json"},"postData":"{\"a\":1}"}}}`)
	tap.ingest(`{"method":"Network.responseReceived","params":{"requestId":"r1","type":"XHR","response":{"url":"https://api.example.com/v1/items?page=1","status":200,"mimeType":"application/json","headers":{"Content-Type":"application/json"}}}}`)
	tap.ingest(`{"method":"Network.loadingFinished","params":{"requestId":"r1"}}`)

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("expected 1 NetTx forwarded to HTTP history sink, got %d", len(got))
	}
	tx := got[0]
	if tx.Method != "POST" || tx.URL != "https://api.example.com/v1/items?page=1" || tx.Status != 200 {
		t.Fatalf("unexpected NetTx: %+v", tx)
	}
	if tx.ReqBody != `{"a":1}` {
		t.Fatalf("expected ReqBody preserved, got %q", tx.ReqBody)
	}
}

func TestNetworkTapStartReturnsCachedDomains(t *testing.T) {
	b := New(nil)
	tap := NewNetworkTap(b, 50)
	tap.mu.Lock()
	tap.started = true
	tap.domains = map[string]any{"network": "ok", "page": "ok", "runtime": "ok"}
	tap.mu.Unlock()

	rep, err := tap.Start()
	if err != nil {
		t.Fatalf("unexpected error on repeated Start: %v", err)
	}
	doms, ok := rep["domains"].(map[string]any)
	if !ok || len(doms) != 3 || doms["network"] != "ok" {
		t.Fatalf("expected cached domains on repeated Start, got %#v", rep["domains"])
	}
}

func TestNetworkTapStartArmsWhenDisconnected(t *testing.T) {
	b := New(nil)
	tap := NewNetworkTap(b, 50)
	rep, err := tap.Start()
	if err != nil {
		t.Fatalf("expected auto-follow Start to succeed while disconnected, got: %v", err)
	}
	defer tap.Stop()
	if rep["running"] != true || rep["auto_follow"] != true || rep["waiting_for_miniapp"] != true {
		t.Fatalf("unexpected start report: %#v", rep)
	}
}
