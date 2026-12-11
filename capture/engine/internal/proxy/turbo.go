package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// turboMaxRequests caps a single Turbo run so a runaway config can't open an
// unbounded number of sockets.
const turboMaxRequests = 1000

// TurboConfig drives the Turbo engine: a high-concurrency / race-condition
// sender modelled on Burp's Turbo Intruder. It sends the same raw request many
// times (optionally substituting a single §...§ with a payload list),
// either as a fast worker pool or as a synchronized "gate" that withholds the
// final byte of every request and releases them together (last-byte sync) to
// squeeze many requests into the same race window.
type TurboConfig struct {
	Scheme      string   `json:"scheme"`
	Host        string   `json:"host"`
	Raw         string   `json:"raw"`         // raw request template (§...§ optional)
	Payloads    []string `json:"payloads"`    // optional: one request per payload (replaces first §...§)
	Count       int      `json:"count"`       // requests to send when Payloads is empty
	Concurrency int      `json:"concurrency"` // parallel workers (non-gate mode)
	Gate        bool     `json:"gate"`        // last-byte synchronization race mode
	DelayMs     int      `json:"delay_ms"`    // gate: settle time before release (default 60ms)
}

// TurboResult is one sent request's outcome.
type TurboResult struct {
	Index   int    `json:"index"`
	Payload string `json:"payload,omitempty"`
	Status  int    `json:"status"`
	Length  int    `json:"length"`
	Millis  int64  `json:"millis"`
	RespRaw string `json:"resp_raw,omitempty"`
	Error   string `json:"error,omitempty"`
}

// turboApplyMarker replaces the first §...§ span in base with payload. If no
// ker is present base is returned unchanged.
func turboApplyMarker(base, payload string) string {
	const m = "§"
	i := strings.Index(base, m)
	if i < 0 {
		return base
	}
	rest := base[i+len(m):]
	j := strings.Index(rest, m)
	if j < 0 {
		return base
	}
	return base[:i] + payload + rest[j+len(m):]
}

// turboNormalize converts line endings to CRLF and guarantees a header
// terminator so the request is byte-complete on the wire.
func turboNormalize(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\n", "\r\n")
	if !strings.Contains(s, "\r\n\r\n") {
		s += "\r\n\r\n"
	}
	return s
}

func turboDial(ctx context.Context, scheme, addr, host string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	if scheme == "https" {
		config, err := upstreamTLSConfig(host)
		if err != nil {
			return nil, err
		}
		return (&tls.Dialer{NetDialer: d, Config: config}).DialContext(ctx, "tcp", addr)
	}
	return d.DialContext(ctx, "tcp", addr)
}

type turboDialFn func(ctx context.Context, scheme, addr, host string) (net.Conn, error)

// RunTurbo executes a Turbo run and returns one result per request.
func RunTurbo(cfg TurboConfig) ([]TurboResult, error) {
	return RunTurboContext(context.Background(), cfg)
}

// RunTurboContext executes a Turbo run and honours ctx cancellation.
func RunTurboContext(ctx context.Context, cfg TurboConfig) ([]TurboResult, error) {
	return runTurboWithTransports(ctx, cfg, turboDial, func(_ context.Context, scheme, host, raw string, follow bool) RepeaterResult {
		return SendRawOpts(scheme, host, raw, follow)
	})
}

func runTurboWithTransports(ctx context.Context, cfg TurboConfig, dial turboDialFn, send intruderSendFn) ([]TurboResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	scheme := cfg.Scheme
	if scheme == "" {
		scheme = "https"
	}
	host := cfg.Host
	if host == "" {
		return nil, fmt.Errorf("缺少目标主机 host")
	}
	base := turboNormalize(cfg.Raw)
	if strings.TrimSpace(base) == "" {
		return nil, fmt.Errorf("缺少请求模板 raw")
	}

	// Build the per-request byte slices, recalculating Content-Length per payload.
	// In Gate mode requests are written directly onto the wire (bypassing
	// parseEditedRequest), so also reconcile Content-Encoding with the body.
	buildRaw := func(raw string) []byte {
		if cfg.Gate {
			return prepareTurboGateRaw(raw)
		}
		return []byte(fixRawHTTPFraming(raw))
	}
	type job struct {
		payload string
		raw     []byte
		method  string
	}
	var jobsList []job
	if len(cfg.Payloads) > 0 {
		for _, p := range cfg.Payloads {
			rawBytes := buildRaw(turboApplyMarker(base, p))
			jobsList = append(jobsList, job{payload: p, raw: rawBytes, method: rawRequestMethod(rawBytes)})
		}
	} else {
		n := cfg.Count
		if n < 1 {
			n = 1
		}
		fixed := buildRaw(base)
		method := rawRequestMethod(fixed)
		for i := 0; i < n; i++ {
			jobsList = append(jobsList, job{raw: fixed, method: method})
		}
	}
	if len(jobsList) > turboMaxRequests {
		return nil, fmt.Errorf("请求数 %d 超过上限 %d", len(jobsList), turboMaxRequests)
	}

	addr := ensurePort(host, defPort(scheme))
	results := make([]TurboResult, len(jobsList))

	if cfg.Gate {
		// Last-byte synchronization: every worker connects and writes its
		// request except the final byte, then blocks. Once all are staged we
		// close the release channel so the final bytes go out near-simultaneously.
		release := make(chan struct{})
		var ready, done sync.WaitGroup
		ready.Add(len(jobsList))
		for i := range jobsList {
			done.Add(1)
			go func(i int) {
				defer done.Done()
				r := TurboResult{Index: i, Payload: jobsList[i].payload}
				if ctx.Err() != nil {
					r.Error = "已取消"
					results[i] = r
					ready.Done()
					<-release
					return
				}
				conn, err := dial(ctx, scheme, addr, host)
				if err != nil {
					r.Error = "连接失败: " + err.Error()
					results[i] = r
					ready.Done()
					<-release
					return
				}
				defer conn.Close()
				stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stopConn()
				_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
				body := jobsList[i].raw
				if len(body) > 1 {
					if _, err := conn.Write(body[:len(body)-1]); err != nil {
						r.Error = "发送失败: " + err.Error()
						results[i] = r
						ready.Done()
						<-release
						return
					}
				}
				ready.Done()
				select {
				case <-release:
				case <-ctx.Done():
					r.Error = "已取消"
					results[i] = r
					return
				}
				st := time.Now()
				if _, err := conn.Write(body[len(body)-1:]); err != nil {
					r.Error = "发送失败: " + err.Error()
					results[i] = r
					return
				}
				resp, err := readRawResponse(conn, jobsList[i].method)
				if err != nil {
					r.Error = "读取响应失败: " + err.Error()
					results[i] = r
					return
				}
				respRaw, n := dumpResponseText(resp)
				_ = resp.Body.Close()
				r.Status, r.Length, r.Millis = resp.StatusCode, n, time.Since(st).Milliseconds()
				r.RespRaw = capStr(respRaw, 16<<10)
				results[i] = r
			}(i)
		}
		ready.Wait()
		settle := cfg.DelayMs
		if settle <= 0 {
			settle = 60
		}
		timer := time.NewTimer(time.Duration(settle) * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
		close(release)
		done.Wait()
		return results, nil
	}

	// High-throughput worker pool (non-gate).
	conc := cfg.Concurrency
	if conc < 1 {
		conc = 20
	}
	if conc > 200 {
		conc = 200
	}
	jobsCh := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobsCh {
				if ctx.Err() != nil {
					results[i] = TurboResult{Index: i, Payload: jobsList[i].payload, Error: "已取消"}
					continue
				}
				res := send(ctx, scheme, host, string(jobsList[i].raw), false)
				results[i] = TurboResult{
					Index: i, Payload: jobsList[i].payload,
					Status: res.Status, Length: res.RespLen, Millis: res.Millis,
					Error: res.Error, RespRaw: capStr(res.RespRaw, 16<<10),
				}
			}
		}()
	}
	for i := range jobsList {
		if ctx.Err() != nil {
			results[i] = TurboResult{Index: i, Payload: jobsList[i].payload, Error: "已取消"}
			continue
		}
		select {
		case jobsCh <- i:
		case <-ctx.Done():
			results[i] = TurboResult{Index: i, Payload: jobsList[i].payload, Error: "已取消"}
		}
	}
	close(jobsCh)
	wg.Wait()
	return results, nil
}

// readRawResponse reads a single HTTP response from a raw connection, passing
// the request method so HEAD responses do not block waiting for a body.
func readRawResponse(conn net.Conn, method string) (*http.Response, error) {
	var req *http.Request
	if method != "" {
		req = &http.Request{Method: method}
	}
	return http.ReadResponse(bufio.NewReader(conn), req)
}

func rawRequestMethod(raw []byte) string {
	line := string(raw)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// prepareTurboGateRaw normalizes framing for direct wire transmission in Gate
// mode and reconciles any Content-Encoding header (gzip/deflate/br/zstd) when
// the body was decoded to plaintext in history: supported encodings are
// recompressed with updated Content-Length; unsupported encodings (e.g. zstd)
// or empty bodies have their stale Content-Encoding header stripped.
func prepareTurboGateRaw(raw string) []byte {
	s := fixRawHTTPFraming(raw)
	sep := strings.Index(s, "\r\n\r\n")
	if sep < 0 {
		return []byte(s)
	}
	head, body := s[:sep], []byte(s[sep+4:])
	lines := strings.Split(head, "\r\n")
	if len(lines) == 0 {
		return []byte(s)
	}
	ceHeader := http.Header{}
	for _, ln := range lines[1:] {
		if k, v, ok := strings.Cut(ln, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Encoding") {
			ceHeader.Add("Content-Encoding", strings.TrimSpace(v))
		}
	}
	enc := decodableEncoding(ceHeader)
	if enc == "" {
		return []byte(s)
	}
	dropCE := false
	if len(body) > 0 {
		if _, already := decompress(enc, body); !already {
			if compressed, ok := compress(enc, body); ok {
				body = compressed
			} else {
				dropCE = true
			}
		}
	} else {
		dropCE = true
	}
	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[0])
	hadCL := false
	for _, ln := range lines[1:] {
		lower := strings.ToLower(ln)
		if dropCE && strings.HasPrefix(lower, "content-encoding:") {
			continue
		}
		if strings.HasPrefix(lower, "content-length:") {
			hadCL = true
			continue
		}
		out = append(out, ln)
	}
	if len(body) > 0 || hadCL {
		out = append(out, fmt.Sprintf("Content-Length: %d", len(body)))
	}
	var buf bytes.Buffer
	buf.WriteString(strings.Join(out, "\r\n"))
	buf.WriteString("\r\n\r\n")
	buf.Write(body)
	return buf.Bytes()
}
