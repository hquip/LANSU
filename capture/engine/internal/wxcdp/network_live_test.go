//go:build windows

package wxcdp

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// fakeMiniapp plays the WMPF runtime side of the debug socket: it accepts the
// CDP commands the bridge sends and answers them, then emits the Network events
// a real mini-program would emit while loading a page.
type fakeMiniapp struct {
	conn *websocket.Conn
	seq  uint32
	op   uint64
}

func (f *fakeMiniapp) send(cdpJSON string) error {
	f.seq++
	f.op++
	return websocket.Message.Send(f.conn, wrapCDP(cdpJSON, f.seq, f.op))
}

func (f *fakeMiniapp) reply(id int, result any) error {
	body, err := json.Marshal(map[string]any{"id": id, "result": result})
	if err != nil {
		return err
	}
	return f.send(string(body))
}

// serve answers commands until stop closes.
func (f *fakeMiniapp) serve(t *testing.T, stop <-chan struct{}) {
	t.Helper()
	for {
		select {
		case <-stop:
			return
		default:
		}
		var raw []byte
		if err := websocket.Message.Receive(f.conn, &raw); err != nil {
			return
		}
		_, cdp := unwrapCDP(raw)
		if cdp == "" {
			continue
		}
		var cmd struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if json.Unmarshal([]byte(cdp), &cmd) != nil || cmd.ID == 0 {
			continue
		}
		if cmd.Method == "Network.getResponseBody" {
			if err := f.reply(cmd.ID, map[string]any{"body": "{\"ok\":true}", "base64Encoded": false}); err != nil {
				return
			}
			continue
		}
		if err := f.reply(cmd.ID, map[string]any{}); err != nil {
			return
		}
	}
}

// TestNetworkTapRecordsMiniappTraffic drives the whole capture path against a
// simulated runtime: bridge on the WMPF debug port, NetworkTap subscribed, and
// a fake mini-program emitting one request/response pair. It proves the URI
// join, the body fetch, and the event bookkeeping work without a real微信.
func TestNetworkTapRecordsMiniappTraffic(t *testing.T) {
	bridge := New(func(string) {})
	if _, err := bridge.Start(); err != nil {
		t.Skipf("debug port unavailable: %v", err)
	}
	defer bridge.Stop()

	conn, err := websocket.Dial(fmt.Sprintf("ws://127.0.0.1:%d/", DebugPort), "", "http://127.0.0.1/")
	if err != nil {
		t.Fatalf("dial debug port: %v", err)
	}
	defer conn.Close()
	mini := &fakeMiniapp{conn: conn}
	stop := make(chan struct{})
	defer close(stop)
	go mini.serve(t, stop)

	deadline := time.Now().Add(3 * time.Second)
	for !bridge.Connected() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !bridge.Connected() {
		t.Fatal("bridge never saw the mini-program connect")
	}

	tap := NewNetworkTap(bridge, 0)
	report, err := tap.Start()
	if err != nil {
		t.Fatalf("tap start: %v", err)
	}
	domains, _ := report["domains"].(map[string]any)
	if domains["network"] != "ok" {
		t.Fatalf("Network.enable not acknowledged: %v", report["domains"])
	}
	defer tap.Stop()

	const url = "https://api.example.com/v1/orders"
	if err := mini.send(`{"method":"Network.requestWillBeSent","params":{"requestId":"r1","type":"XHR",` +
		`"request":{"url":"` + url + `","method":"POST","headers":{"x-token":"abc"},"postData":"{\"n\":1}"}}}`); err != nil {
		t.Fatalf("emit request: %v", err)
	}
	if err := mini.send(`{"method":"Network.responseReceived","params":{"requestId":"r1","type":"XHR",` +
		`"response":{"url":"` + url + `","status":200,"mimeType":"application/json","headers":{"server":"nginx"}}}}`); err != nil {
		t.Fatalf("emit response: %v", err)
	}
	if err := mini.send(`{"method":"Network.loadingFinished","params":{"requestId":"r1","encodedDataLength":42}}`); err != nil {
		t.Fatalf("emit finished: %v", err)
	}

	var events []NetEvent
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		events = tap.Events("", 50, true)
		if len(events) >= 4 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	var sawRequest, sawResponse, sawFinished, sawBody bool
	for _, e := range events {
		switch e.Kind {
		case "request":
			sawRequest = e.URL == url && e.Method == "POST" && e.Type == "XHR"
			if e.PostData != `{"n":1}` {
				t.Fatalf("post data not captured: %q", e.PostData)
			}
		case "response":
			sawResponse = e.URL == url && e.Status == 200 && e.MIME == "application/json"
		case "finished":
			sawFinished = e.RequestID == "r1" || e.URL == url
		case "body":
			sawBody = e.Body == `{"ok":true}`
		}
	}
	if !sawRequest || !sawResponse || !sawFinished {
		t.Fatalf("missing lifecycle events: request=%v response=%v finished=%v (%d events)", sawRequest, sawResponse, sawFinished, len(events))
	}
	if !sawBody {
		t.Fatalf("response body never fetched: %+v", events)
	}

	status := tap.Status()
	if status["events"] != len(events) && status["events"] == 0 {
		t.Fatalf("status did not account for events: %+v", status)
	}
	if urls, ok := status["urls"].(map[string]int); !ok || urls[url] == 0 {
		t.Fatalf("per-url counters missing: %+v", status["urls"])
	}

	stripped := tap.Events("", 0, false)
	for _, e := range stripped {
		if e.Body != "" || e.PostData != "" {
			t.Fatalf("bodies not stripped on request: %+v", e)
		}
	}
	if n := tap.Clear(); n == 0 {
		t.Fatal("clear dropped nothing")
	}
	if got := tap.Events("", 0, true); len(got) != 0 {
		t.Fatalf("events survived clear: %d", len(got))
	}
}
