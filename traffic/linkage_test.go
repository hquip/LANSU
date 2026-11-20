package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"lansu/capture"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func linkedTestStore(t *testing.T) *Traffic {
	t.Helper()
	tr, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}
func linkedTestBinding(t *testing.T, tr *Traffic, task int64, session string, pid uint32) CaptureBinding {
	t.Helper()
	b, err := tr.CreateCaptureBinding(CaptureBinding{TaskID: task, Platform: "browser", HookSession: session, PID: pid})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func waitLinked(t *testing.T, tr *Traffic, binding string, count int) []map[string]any {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		rows, err := tr.CaptureLinks(binding)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) >= count {
			return rows
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("capture channel did not persist expected traffic")
	return nil
}
func TestCaptureLinkageIsolatesChannelsAndHTTPS(t *testing.T) {
	tr := linkedTestStore(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer origin.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("tls")) }))
	defer secure.Close()
	caFile := filepath.Join(t.TempDir(), "fixture-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAPX_UPSTREAM_CA_FILE", caFile)
	first := linkedTestBinding(t, tr, 101, "", 0)
	second := linkedTestBinding(t, tr, 202, "", 0)
	core, _ := tr.CaptureService()
	roots := x509.NewCertPool()
	cert, _ := os.ReadFile(core.CAPath())
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("capture CA missing")
	}

	send := func(b CaptureBinding, target string) {
		t.Helper()
		p, _ := url.Parse(b.Address)
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(p), TLSClientConfig: &tls.Config{RootCAs: roots}}}
		defer client.CloseIdleConnections()
		req, _ := http.NewRequest("GET", target, nil)
		req.Header.Set("X-Lansu-Task-ID", "999")
		req.Header.Set("X-Lansu-Capture-Channel", second.ID)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("request failed %d: %s", resp.StatusCode, data)
		}
	}
	send(first, origin.URL+"/first")
	send(second, origin.URL+"/second")
	send(first, secure.URL+"/secure")
	one := waitLinked(t, tr, first.ID, 2)
	two := waitLinked(t, tr, second.ID, 1)
	if len(one) != 2 || len(two) != 1 {
		t.Fatal("channel traffic crossed tasks")
	}
	for _, row := range one {
		if row["task_id"] != int64(101) || row["relation"] != "channel_observed" {
			t.Fatalf("spoofed or missing task provenance: %v", row)
		}
	}
	addr := strings.TrimPrefix(first.Address, "http://")
	if err := tr.StopCaptureBinding(first.ID); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("stopped capture listener still accepts connections")
	}
}

func TestCaptureLinkageActionsRequireExplicitConfirmation(t *testing.T) {
	tr := linkedTestStore(t)
	first := linkedTestBinding(t, tr, 1, "", 0)
	second := linkedTestBinding(t, tr, 2, "", 0)
	record := func(id string, b CaptureBinding, truncated bool) {
		f := newFlow("actions.test", "GET", "/"+id, nil, []byte("body"))
		f.ID = id
		f.Truncated = truncated
		f.Provenance = &CaptureProvenance{BindingID: b.ID, TaskID: b.TaskID, Relation: "channel_observed"}
		tr.record(f)
	}
	record("before", first, false)
	action, err := tr.BeginCaptureAction(first.ID, "tap login", "call-1")
	if err != nil {
		t.Fatal(err)
	}
	record("during", first, false)
	record("partial", first, true)
	record("other-task", second, false)
	if _, err = tr.FinishCaptureAction(action.ID, ""); err != nil {
		t.Fatal(err)
	}
	record("after", first, false)
	actions, err := tr.CaptureActions(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	relations := actions[0]["traffic"].([]map[string]string)
	if len(relations) != 2 {
		t.Fatalf("operation window included records outside exact window: %v", relations)
	}
	for _, item := range relations {
		if item["relation"] != "candidate" {
			t.Fatal("temporal relation was treated as proof")
		}
	}
	for _, id := range []string{"other-task", "partial"} {
		if err = tr.ConfirmCaptureAction(action.ID, []string{id}); err == nil {
			t.Fatalf("accepted invalid confirmation %s", id)
		}
	}
	if err = tr.ConfirmCaptureAction(action.ID, []string{"during"}); err != nil {
		t.Fatal(err)
	}
	var relation string
	if err = tr.db.QueryRow("SELECT relation FROM capture_action_traffic WHERE action_id=? AND traffic_id='during'", action.ID).Scan(&relation); err != nil || relation != "operator_confirmed" {
		t.Fatal("confirmation missing", err)
	}
	if err = tr.AssignCaptureRecords(first.ID, []string{"other-task"}); err == nil {
		t.Fatal("reassigned another task's traffic")
	}
	f := newFlow("shared.test", "GET", "/shared", nil, nil)
	f.ID = "shared"
	f.Provenance = &CaptureProvenance{Mode: "mobile_vpn", Relation: "unassigned"}
	tr.record(f)
	if err = tr.AssignCaptureRecords(first.ID, []string{"shared"}); err != nil {
		t.Fatal(err)
	}
	source, err := tr.CaptureSource("shared")
	if err != nil || source.Mode != "mobile_vpn" || source.Relation != "operator_assigned" {
		t.Fatal("manual assignment lost original source", err)
	}
}

func TestCaptureHookBytesPairingAndSourceValidation(t *testing.T) {
	tr := linkedTestStore(t)
	b := linkedTestBinding(t, tr, 3, "session-3", 42)
	if _, err := tr.CreateCaptureBinding(CaptureBinding{TaskID: 4, Platform: "wechat", HookSession: "session-3", PID: 42}); err == nil {
		t.Fatal("ambiguous Hook binding accepted")
	}
	var seq uint64
	add := func(dir string, raw []byte, peer string, truncated bool) string {
		seq++
		tr.recordHook(&capture.HookRecord{SessionID: "session-3", EventID: seq, PID: 42, Peer: peer, Dir: dir, Len: len(raw), Raw: raw, Truncated: truncated, TS: time.Now()})
		return "hook-" + tr.links.runtime + "-" + fmtUint(seq)
	}
	req := add("send", []byte("POST /binary HTTP/1.1\r\nHost: hook.test\r\nContent-Length: 3\r\n\r\n\x00\xff\x01"), "peer-1", false)
	resp := add("recv", []byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n\xfe\x00\x02"), "peer-1", false)
	id, err := tr.PromoteHookHTTP(b.ID, req, resp, "https")
	if err != nil {
		t.Fatal(err)
	}
	if err = tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
		r, _ := io.ReadAll(e.Request)
		s, _ := io.ReadAll(e.Response)
		if !bytes.Equal(r, []byte{0, 255, 1}) || !bytes.Equal(s, []byte{254, 0, 2}) {
			t.Fatal("Hook evidence binary bodies changed")
		}
		if e.Provenance == nil || e.Provenance.Relation != "operator_confirmed_pair" {
			t.Fatal("pairing source missing")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, dir, peer string
		raw             []byte
		truncated       bool
	}{
		{"truncated", "recv", "peer-1", []byte("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nx"), true},
		{"partial", "recv", "peer-1", []byte("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nx"), false},
		{"unknown EOF", "recv", "peer-1", []byte("HTTP/1.1 200 OK\r\n\r\nx"), false},
		{"multiple messages", "recv", "peer-1", []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"), false},
		{"other peer", "recv", "peer-2", []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := add(test.dir, test.raw, test.peer, test.truncated)
			if _, err := tr.PromoteHookHTTP(b.ID, req, bad, "https"); err == nil {
				t.Fatal("invalid Hook pair accepted")
			}
		})
	}
	binary := []byte{0, 0xff, 0, 0x80}
	rawID := add("send", binary, "peer-1", false)
	stored, err := tr.ReadCaptureHook(b.ID, rawID, 0, 100)
	if err != nil || !bytes.Equal(stored["content"].([]byte), binary) {
		t.Fatal("raw Hook bytes lost", err)
	}
	sum := sha256.Sum256(binary)
	var hash string
	tr.db.QueryRow("SELECT sha256 FROM capture_hooks WHERE id=?", rawID).Scan(&hash)
	if hash != hex.EncodeToString(sum[:]) {
		t.Fatal("Hook byte hash mismatch")
	}
	if _, err = tr.ReadCaptureHook("different-binding", rawID, 0, 10); err == nil {
		t.Fatal("raw Hook crossed binding")
	}
}
func fmtUint(n uint64) string { return strconv.FormatUint(n, 10) }

func TestCaptureRestartAndArchiveKeepHistoricalSource(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	b := linkedTestBinding(t, tr, 5, "", 0)
	action, err := tr.BeginCaptureAction(b.ID, "tap", "")
	if err != nil {
		t.Fatal(err)
	}
	f := newFlow("history.test", "GET", "/history", nil, []byte("ok"))
	f.ID = "historic"
	f.Provenance = &CaptureProvenance{BindingID: b.ID, TaskID: 5, Mode: "lansu_linked", Relation: "channel_observed"}
	tr.record(f)
	archive := t.TempDir()
	if _, err = tr.ExportHosts([]string{"history.test"}, archive); err != nil {
		t.Fatal(err)
	}
	tr.Close()
	tr, err = Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	got, err := tr.CaptureBinding(b.ID)
	if err != nil || got.State != "interrupted" || got.Address != "" {
		t.Fatal("restart reused stale channel", err)
	}
	a, err := tr.CaptureAction(action.ID)
	if err != nil || a.State != "interrupted" {
		t.Fatal("restart left operation running", err)
	}
	restored, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err = restored.ImportArchive(archive); err != nil {
		t.Fatal(err)
	}
	source, err := restored.CaptureSource("historic")
	if err != nil || source == nil || source.BindingID != b.ID || source.ObservedAt == 0 {
		t.Fatal("archive lost provenance", err)
	}
}

func TestCaptureAndroidRequiresActivePolicyAndExplicitDevice(t *testing.T) {
	tr := linkedTestStore(t)
	b, err := tr.CreateCaptureBinding(CaptureBinding{TaskID: 10, Platform: "android", Device: "fixture-do-not-contact"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tr.StartCaptureAndroid(b.ID, false); err == nil || !strings.Contains(err.Error(), "主动操作") {
		t.Fatal("Android routing bypassed active policy", err)
	}
	if err = tr.StopCaptureBinding(b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = tr.StartCaptureAndroid(b.ID, false); err == nil {
		t.Fatal("stopped capture channel accepted Android routing")
	}
}

func TestCaptureLedgerConcurrencyDoesNotDropHTTP(t *testing.T) {
	tr := linkedTestStore(t)
	b := linkedTestBinding(t, tr, 15, "", 0)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer origin.Close()
	p, _ := url.Parse(b.Address)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(p)}}
	defer client.CloseIdleConnections()
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			action, err := tr.BeginCaptureAction(b.ID, "operation", "")
			if err != nil {
				errs <- err
				return
			}
			resp, err := client.Get(origin.URL + "/" + strconv.Itoa(i))
			if err != nil {
				errs <- err
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			_, err = tr.FinishCaptureAction(action.ID, "")
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	rows := waitLinked(t, tr, b.ID, 32)
	if len(rows) != 32 {
		t.Fatalf("captured %d/32 HTTP transactions during concurrent ledger writes", len(rows))
	}
}
func TestCaptureBindingIncludesEarlierExactHookSession(t *testing.T) {
	tr := linkedTestStore(t)
	tr.recordHook(&capture.HookRecord{EventID: 1, SessionID: "early-session", PID: 17, Dir: "send", Len: 2, Raw: []byte{0, 255}, TS: time.Now()})
	b := linkedTestBinding(t, tr, 17, "early-session", 17)
	hooks, err := tr.CaptureHookRecords(b.ID)
	if err != nil || len(hooks) != 1 {
		t.Fatal("exact Hook session records were not attached", err)
	}
	action, err := tr.BeginCaptureAction(b.ID, "interrupted", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = tr.StopCaptureBinding(b.ID); err != nil {
		t.Fatal(err)
	}
	stopped, err := tr.CaptureAction(action.ID)
	if err != nil || stopped.State != "interrupted" {
		t.Fatal("stopped channel left operation running", err)
	}
}
