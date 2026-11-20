package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"io"
	"lansu/capture"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func addStreamChunks(t *testing.T, tr *Traffic, session, stream, dir string, pid uint32, data []byte, chunk int, seq *uint64) string {
	t.Helper()
	for offset := 0; offset < len(data); offset += chunk {
		end := min(len(data), offset+chunk)
		*seq++
		tr.recordHook(&capture.HookRecord{SessionID: session, StreamID: stream, StreamOffset: int64(offset), EventID: *seq, PID: pid, Dir: dir, Len: end - offset, Raw: data[offset:end], TS: time.Now(), Func: "SSL_fixture"})
	}
	return tr.links.runtime + "/" + session + "/" + stream
}
func TestCaptureStreamHTTP1FragmentsAndTaskArchive(t *testing.T) {
	tr := linkedTestStore(t)
	b := linkedTestBinding(t, tr, 701, "stream-session", 71)
	var seq uint64
	request := []byte("POST /one HTTP/1.1\r\nHost: fragments.test\r\nContent-Length: 3\r\n\r\n\x00\xff\x01GET /two HTTP/1.1\r\nHost: fragments.test\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\xff\x00HTTP/1.1 204 No Content\r\n\r\n")
	stream := addStreamChunks(t, tr, "stream-session", "native-1", "send", 71, request, 7, &seq)
	addStreamChunks(t, tr, "stream-session", "native-1", "recv", 71, response, 5, &seq)
	if _, err := tr.db.Exec("UPDATE capture_hooks SET created=? WHERE binding_id=?", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano), b.ID); err != nil {
		t.Fatal(err)
	}
	action, err := tr.BeginCaptureAction(b.ID, "native fragments", "")
	if err != nil {
		t.Fatal(err)
	}
	result, err := tr.ReassembleCaptureStream(b.ID, stream, "https")
	if err != nil || len(result.TrafficIDs) != 2 {
		t.Fatal(result, err)
	}
	if _, err = tr.FinishCaptureAction(action.ID, ""); err != nil {
		t.Fatal(err)
	}
	if candidates, err := tr.CaptureActionLinks(action.ID); err != nil || len(candidates) != 0 {
		t.Fatal("reconstructing historical bytes falsely attributed them to a new operation", candidates, err)
	}
	if err = tr.ConfirmCaptureAction(action.ID, result.TrafficIDs); err != nil {
		t.Fatal(err)
	}
	second, err := tr.ReassembleCaptureStream(b.ID, stream, "https")
	if err != nil || len(second.TrafficIDs) != 2 {
		t.Fatal(second, err)
	}
	if _, err = tr.StartCaptureDevice(b.ID, DeviceCaptureOptions{PIDs: []uint32{71}}); err != nil {
		t.Fatal(err)
	}
	archive := t.TempDir()
	// Task-bound traffic is exported even before the host becomes an asset.
	if count, err := tr.ExportTask(701, nil, archive); err != nil || count != 2 {
		t.Fatal("task export failed", count, err)
	}
	restored, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err = restored.ImportArchive(archive); err != nil {
		t.Fatal(err)
	}
	if err = restored.ImportCaptureLedger(701, archive); err != nil {
		t.Fatal(err)
	}
	if err = restored.ImportCaptureLedger(701, archive); err != nil {
		t.Fatal("restore is not idempotent", err)
	}
	binding, err := restored.CaptureBinding(b.ID)
	if err != nil || binding.State != "interrupted" || binding.Address != "" {
		t.Fatal("archive reactivated routing", binding, err)
	}
	hooks, err := restored.CaptureHookRecords(b.ID)
	if err != nil || len(hooks) == 0 {
		t.Fatal("raw Hook archive lost", err)
	}
	config, err := restored.CaptureDeviceOptions(b.ID)
	if err != nil || config == nil || len(config.PIDs) != 1 || config.PIDs[0] != 71 {
		t.Fatal("device configuration was not archived", err)
	}
	if hooks[0]["function"] != "SSL_fixture" {
		t.Fatal("Hook function provenance lost")
	}
	actions, err := restored.CaptureActions(b.ID)
	if err != nil || len(actions) != 1 {
		t.Fatal("action archive lost", err)
	}
	for _, link := range actions[0]["traffic"].([]map[string]string) {
		if link["relation"] != "operator_confirmed" {
			t.Fatal("confirmed relation lost")
		}
	}
	if err = restored.ReadEvidence(context.Background(), []string{result.TrafficIDs[0]}, func(e EvidenceExchange) error {
		body, _ := io.ReadAll(e.Request)
		if !bytes.Equal(body, []byte{0, 255, 1}) {
			t.Fatal("binary request changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	other, err := Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err = other.ImportCaptureLedger(999, archive); err == nil {
		t.Fatal("cross-task ledger restore accepted")
	}
	// One altered complete Hook body must roll back the entire ledger import.
	data, err := os.ReadFile(filepath.Join(archive, "capture-ledger.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(data, []byte("\n"))
	for i, line := range lines {
		var row captureArchiveRow
		if json.Unmarshal(line, &row) == nil && row.Hook != nil {
			row.Hook.Raw[0] ^= 1
			lines[i], _ = json.Marshal(row)
			break
		}
	}
	if err = os.WriteFile(filepath.Join(archive, "capture-ledger.ndjson"), bytes.Join(lines, []byte("\n")), 0600); err != nil {
		t.Fatal(err)
	}
	if err = other.ImportCaptureLedger(701, archive); err == nil {
		t.Fatal("tampered Hook archive accepted")
	}
	var count int
	other.db.QueryRow("SELECT count(*) FROM capture_bindings").Scan(&count)
	if count != 0 {
		t.Fatal("failed ledger restore was not atomic")
	}
}
func TestCaptureStreamHTTP2MultiplexedAndIncomplete(t *testing.T) {
	tr := linkedTestStore(t)
	b := linkedTestBinding(t, tr, 702, "h2-session", 72)
	var seq uint64
	var requests, replies bytes.Buffer
	requests.WriteString(http2.ClientPreface)
	requestFramer := http2.NewFramer(&requests, nil)
	responseFramer := http2.NewFramer(&replies, nil)
	requestFramer.WriteSettings()
	responseFramer.WriteSettings()
	var requestHeaders, responseHeaders bytes.Buffer
	encoder := hpack.NewEncoder(&requestHeaders)
	responseEncoder := hpack.NewEncoder(&responseHeaders)
	for _, id := range []uint32{1, 3} {
		requestHeaders.Reset()
		for _, field := range []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: "multiplex.test"}, {Name: ":path", Value: "/test"}} {
			encoder.WriteField(field)
		}
		requestFramer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: requestHeaders.Bytes(), EndHeaders: true, EndStream: true})
		responseHeaders.Reset()
		responseEncoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		responseFramer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: responseHeaders.Bytes(), EndHeaders: true})
	}
	// Interleaved bodies must remain separate by the actual HTTP/2 stream ID.
	responseFramer.WriteData(3, true, []byte{3, 255})
	responseFramer.WriteData(1, true, []byte{1, 0})
	stream := addStreamChunks(t, tr, "h2-session", "tls-context-1", "send", 72, requests.Bytes(), 11, &seq)
	addStreamChunks(t, tr, "h2-session", "tls-context-1", "recv", 72, replies.Bytes(), 13, &seq)
	result, err := tr.ReassembleCaptureStream(b.ID, stream, "https")
	if err != nil || result.Protocol != "HTTP/2" || len(result.TrafficIDs) != 2 {
		t.Fatal(result, err)
	}
	seen := map[string]bool{}
	if err = tr.ReadEvidence(context.Background(), result.TrafficIDs, func(e EvidenceExchange) error {
		body, _ := io.ReadAll(e.Response)
		seen[string(body)] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !seen[string([]byte{3, 255})] || !seen[string([]byte{1, 0})] {
		t.Fatal("multiplexed bodies crossed streams")
	}
	// A gap in one direction cannot be guessed away.
	seq++
	tr.recordHook(&capture.HookRecord{SessionID: "h2-session", StreamID: "broken", StreamOffset: 5, EventID: seq, PID: 72, Dir: "send", Len: 3, Raw: []byte("GET"), TS: time.Now()})
	if _, err = tr.ReassembleCaptureStream(b.ID, tr.links.runtime+"/h2-session/broken", "https"); err == nil {
		t.Fatal("stream gap accepted")
	}
}

func TestTaskExchangePreviewPreservesBytesAndRefusesOtherChannel(t *testing.T) {
	tr := linkedTestStore(t)
	binding := linkedTestBinding(t, tr, 703, "", 0)
	flow := newFlow("read.test", "POST", "/bytes", []byte{0, 255, 2}, []byte("reply"))
	flow.ID = "scoped-preview"
	flow.Provenance = &CaptureProvenance{BindingID: binding.ID, TaskID: 703, Relation: "channel_observed"}
	tr.record(flow)
	preview, err := tr.ReadCaptureExchange(context.Background(), binding.ID, flow.ID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	request := preview["request"].(map[string]any)
	if !bytes.Equal(request["content"].([]byte), []byte{255}) || request["encoding"] != "base64" {
		t.Fatal("binary preview changed")
	}
	if _, err = tr.ReadCaptureExchange(context.Background(), "other-task", flow.ID, 0, 8192); err == nil {
		t.Fatal("preview escaped task channel")
	}
	flow.ID = "partial-preview"
	flow.Truncated = true
	tr.record(flow)
	partial, err := tr.ReadCaptureExchange(context.Background(), binding.ID, flow.ID, 0, 8192)
	if err != nil || partial["body_truncated"] != true {
		t.Fatal("partial capture could not be inspected with its truncation marker", err)
	}
	if err = tr.ReadEvidence(context.Background(), []string{flow.ID}, func(EvidenceExchange) error { return nil }); err == nil {
		t.Fatal("preview support weakened full-evidence checks")
	}
}

func TestTaskArchiveExcludesForeignBindingsAndFreezesLateWrites(t *testing.T) {
	tr := linkedTestStore(t)
	own := linkedTestBinding(t, tr, 901, "", 0)
	foreign := linkedTestBinding(t, tr, 902, "", 0)
	record := func(id string, b CaptureBinding) {
		flow := newFlow("shared-archive.test", "GET", "/"+id, nil, []byte("ok"))
		flow.ID = id
		flow.Provenance = &CaptureProvenance{BindingID: b.ID, TaskID: b.TaskID, Mode: "lansu_linked", Peer: b.ID, Relation: "channel_observed"}
		tr.record(flow)
	}
	record("own-archive", own)
	record("foreign-archive", foreign)
	action, err := tr.BeginCaptureAction(own.ID, "finished operation", "")
	if err != nil {
		t.Fatal(err)
	}
	tr.FinishCaptureAction(action.ID, "")
	if err = tr.FreezeTaskCapture(901); err != nil {
		t.Fatal(err)
	}
	if err = tr.AssignCaptureRecords(own.ID, []string{"own-archive"}); err == nil {
		t.Fatal("frozen task attribution was mutated")
	}
	if err = tr.ConfirmCaptureAction(action.ID, []string{"own-archive"}); err == nil {
		t.Fatal("frozen task confirmation was mutated")
	}
	record("late-after-freeze", own)
	source, err := tr.CaptureSource("late-after-freeze")
	if err != nil || source.BindingID != "" || source.TaskID != 0 || source.Relation != "after_archive_freeze" {
		t.Fatal("late callback changed a frozen task", source, err)
	}
	archive := t.TempDir()
	if count, err := tr.ExportTask(901, []string{"shared-archive.test"}, archive); err != nil || count != 2 {
		t.Fatal("task archive included another bound task", count, err)
	}
	raw, err := os.ReadFile(filepath.Join(archive, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	json.Unmarshal(raw, &snapshot)
	for _, record := range snapshot.Exchanges {
		if record.ID == "foreign-archive" {
			t.Fatal("foreign task traffic leaked into archive")
		}
	}
}
