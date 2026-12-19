package traffic

import (
	"bytes"
	"fmt"
	"lansu/capture"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
)

// captureStateDirectory is owned by the embedded capture engine, including its
// live databases, CA and device configuration. It is never a legacy host tree.
const captureStateDirectory = "capx"

// EnsureProxy returns only after the recording listener is ready. An empty
// launch address allows the capture switch to allocate a private loopback port.
func (t *Traffic) EnsureProxy() error {
	t.proxyStartMu.Lock()
	defer t.proxyStartMu.Unlock()
	core, err := t.CaptureService()
	if err != nil {
		return err
	}
	if running, _ := core.ProxyStatus(); running {
		return nil
	}
	addr := t.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if err := core.StartProxy(addr); err != nil {
		// The workbench may have started the same listener concurrently.
		if running, _ := core.ProxyStatus(); !running {
			return err
		}
	}
	return nil
}

func (t *Traffic) CaptureService() (*capture.Service, error) {
	t.coreMu.Lock()
	defer t.coreMu.Unlock()
	if t.stopping() {
		return nil, fmt.Errorf("capture is closing")
	}
	if t.core != nil {
		return t.core, nil
	}
	core, err := capture.Open(filepath.Join(t.dir, captureStateDirectory), t.recordCapture)
	if err != nil {
		return nil, err
	}
	if upstream := t.upstream.Load(); upstream != nil {
		if err = core.SetUpstream(upstream.String()); err != nil {
			core.Close()
			return nil, err
		}
	}
	// Load already-imported capture IDs in one pass to avoid N+1 SQLite
	// round-trips during startup recovery.
	imported := make(map[string]struct{})
	if rows, qerr := t.db.Query("SELECT id FROM capx_imported"); qerr != nil {
		core.Close()
		return nil, qerr
	} else {
		for rows.Next() {
			var id string
			if serr := rows.Scan(&id); serr != nil {
				rows.Close()
				core.Close()
				return nil, serr
			}
			imported[id] = struct{}{}
		}
		if rerr := rows.Err(); rerr != nil {
			rows.Close()
			core.Close()
			return nil, rerr
		}
		rows.Close()
	}
	err = core.RecoverHTTP(func(meta *capture.Transaction) bool {
		_, exists := imported[captureID(meta)]
		return !exists
	}, func(item *capture.Transaction) error {
		id := captureID(item)
		t.recordCapture(item)
		var count int
		if err := t.db.QueryRow("SELECT count(*) FROM capx_imported WHERE id=?", id).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			// Unparseable/malformed URLs (e.g. raw CRLF fuzzing payloads captured by
			// capx) must not permanently brick server startup on recovery.
			if _, parseErr := parseCaptureURL(item.URL); parseErr != nil {
				_, _ = t.db.Exec("INSERT OR IGNORE INTO capx_imported(id) VALUES(?)", id)
				imported[id] = struct{}{}
				return nil
			}
			return fmt.Errorf("capture recovery was not durably indexed")
		}
		imported[id] = struct{}{}
		return nil
	})
	if err != nil {
		core.Close()
		return nil, err
	}
	core.SetHookObserver(t.recordHook)
	core.SetFailureObserver(t.reportUpstreamFailure)
	t.core = core
	return core, nil
}

func parseCaptureURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err == nil && u.Hostname() != "" {
		return u, nil
	}
	// Sanitize ASCII control characters (e.g. \r/\n from CRLF fuzz probes) so
	// captured fuzz transactions still index cleanly instead of failing url.Parse.
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	u, err = url.Parse(b.String())
	if err != nil {
		return nil, err
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("empty hostname in capture URL")
	}
	return u, nil
}

func (t *Traffic) recordCapture(tx *capture.Transaction) {
	if tx == nil || t.stopping() {
		return
	}
	u, err := parseCaptureURL(tx.URL)
	if err != nil {
		return
	}
	request := &Request{URL: u, Method: tx.Method, Proto: tx.RequestProto, Header: tx.RequestHeaders.Clone()}
	if request.Proto == "" {
		request.Proto = "HTTP/1.1"
	}
	if request.Header == nil {
		request.Header = http.Header{}
		for k, v := range tx.ReqHdr {
			request.Header.Set(k, v)
		}
	}
	request.Body = tx.ReqRawBytes
	if request.Body == nil {
		_, request.Body, _ = bytes.Cut([]byte(tx.ReqRaw), []byte("\r\n\r\n"))
	}
	response := &Response{StatusCode: tx.Status, Header: tx.ResponseHeaders.Clone()}
	if response.Header == nil {
		response.Header = http.Header{}
		for k, v := range tx.RespHdr {
			response.Header.Set(k, v)
		}
	}
	response.Body = tx.RespRawBytes
	if response.Body == nil {
		_, response.Body, _ = bytes.Cut([]byte(tx.RespRaw), []byte("\r\n\r\n"))
	}
	if response.Header.Get("Content-Type") == "" {
		response.Header.Set("Content-Type", tx.MIME)
	}
	id := captureID(tx)
	if strings.TrimSpace(request.Method) == "" {
		request.Method = "GET"
	}
	t.record(&Exchange{Provenance: t.captureProvenance(tx), Truncated: tx.BodyTruncated, ID: id, Request: request, Response: response})
}

func captureID(tx *capture.Transaction) string {
	return fmt.Sprintf("capx-%d-%d", tx.TS.UnixNano(), tx.ID)
}
