package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Root struct {
	URI  string `json:"uri"`
	Name string `json:"name,omitempty"`
}

// WithRoots exposes only these host-assigned file roots. Servers cannot ask the
// client to discover other directories or sample a model.
func WithRoots(roots []Root) Option {
	return func(c *Client) {
		for _, r := range roots {
			u, e := url.Parse(r.URI)
			if e == nil && u.Scheme == "file" && u.RawQuery == "" && u.Fragment == "" {
				c.roots = append(c.roots, r)
			}
		}
	}
}
func WithServerEvents(enabled bool) Option { return func(c *Client) { c.serverEvents = enabled } }
func (c *Client) ToolsRevision() uint64 {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	r := c.progress
	c.mu.RUnlock()
	if r == nil {
		return 0
	}
	return r.toolsRevision.Load()
}

// GET stream resumption never replays the POST that invoked a tool. A broken
// POST result stays an error; the host decides whether to retry the operation.
func (t *streamableHTTPTransport) listenEvents() {
	lastID := ""
	for attempt := 0; attempt < 8 && !t.closed.Load(); attempt++ {
		ctx, cancel, session, err := t.requestContext(t.rootCtx)
		if err != nil {
			return
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, t.endpoint, nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("MCP-Protocol-Version", t.protocolVersion)
		applyHTTPHeaders(req.Header, t.headers)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		resp, e := t.httpClient.Do(req)
		if e == nil {
			if resp.StatusCode == http.StatusMethodNotAllowed {
				resp.Body.Close()
				cancel()
				return
			}
			if resp.StatusCode == 404 && session != "" {
				t.expireSession()
				resp.Body.Close()
				cancel()
				return
			}
			if resp.StatusCode == 401 || resp.StatusCode == 403 {
				resp.Body.Close()
				cancel()
				return
			}
			if resp.StatusCode == 200 && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
				header, _, he := responseMCPSessionID(resp.Header)
				if he == nil && (header == "" || header == session) {
					_ = readServerEventsFrom(ctx, resp.Body, lastID, func(id string, raw []byte) {
						if handled, reply := routePeerMessage(raw, t.progress.Load(), t.redactError); handled && reply != nil {
							t.peerReplies.send(t.rootCtx, reply, t.postPeerResponse, func() { _ = t.close() })
						}
						lastID = id
					})
				}
			}
			resp.Body.Close()
		}
		cancel()
		delay := time.Duration(1<<min(attempt, 4)) * 250 * time.Millisecond
		select {
		case <-t.rootCtx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func readServerEvents(ctx context.Context, reader interface{ Read([]byte) (int, error) }, dispatch func(string, []byte)) error {
	return readServerEventsFrom(ctx, reader, "", dispatch)
}
func readServerEventsFrom(ctx context.Context, reader interface{ Read([]byte) (int, error) }, initialID string, dispatch func(string, []byte)) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), maxStreamableResponseBytes)
	var data strings.Builder
	id := initialID
	for scanner.Scan() {
		if e := ctx.Err(); e != nil {
			return e
		}
		line := scanner.Text()
		switch {
		case line == "":
			if data.Len() > 0 {
				raw := []byte(strings.TrimSuffix(data.String(), "\n"))
				if !json.Valid(raw) {
					return fmt.Errorf("invalid MCP server event")
				}
				dispatch(id, raw)
				data.Reset()
			}
		case strings.HasPrefix(line, "id:"):
			v := strings.TrimPrefix(strings.TrimPrefix(line, "id:"), " ")
			if len(v) > 4096 || strings.ContainsAny(v, "\x00\r\n") {
				return fmt.Errorf("invalid MCP event id")
			}
			id = v
		case strings.HasPrefix(line, "data:"):
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			data.WriteByte('\n')
			if data.Len() > maxStreamableResponseBytes {
				return fmt.Errorf("MCP event too large")
			}
		}
	}
	// An unfinished SSE event is uncommitted and will be requested again.
	return scanner.Err()
}
