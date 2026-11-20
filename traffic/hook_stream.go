package traffic

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxHookStream = 16 << 20

type CaptureStreamResult struct {
	StreamID   string   `json:"stream_id"`
	Protocol   string   `json:"protocol"`
	TrafficIDs []string `json:"traffic_ids"`
	Pending    string   `json:"pending,omitempty"`
}
type capturedHTTP struct {
	request                   *http.Request
	response                  *http.Response
	requestBody, responseBody []byte
	key                       string
	responseEnd               int
}

func (t *Traffic) ReassembleCaptureStream(bindingID, streamID, scheme string) (CaptureStreamResult, error) {
	out := CaptureStreamResult{StreamID: streamID, TrafficIDs: []string{}}
	if streamID == "" || len(streamID) > 512 || (scheme != "http" && scheme != "https") {
		return out, errors.New("require native stream_id and explicit http/https scheme")
	}
	b, err := t.CaptureBinding(bindingID)
	if err != nil {
		return out, err
	}
	if b.State == "frozen" {
		return out, errors.New("capture binding is frozen for archive")
	}
	rows, err := t.db.Query("SELECT direction,stream_offset,raw,truncated,source_length,created FROM capture_hooks WHERE binding_id=? AND stream_id=? ORDER BY stream_offset,id", bindingID, streamID)
	if err != nil {
		return out, err
	}
	var send, recv []byte
	type observedChunk struct {
		end int
		at  int64
	}
	received := []observedChunk{}
	for rows.Next() {
		var dir string
		var offset int64
		var raw []byte
		var truncated bool
		var length int
		var created string
		if err = rows.Scan(&dir, &offset, &raw, &truncated, &length, &created); err != nil {
			rows.Close()
			return out, err
		}
		target := &send
		if dir == "recv" {
			target = &recv
		} else if dir != "send" {
			rows.Close()
			return out, errors.New("unknown Hook stream direction")
		}
		if truncated || length != len(raw) || offset != int64(len(*target)) || len(*target)+len(raw) > maxHookStream {
			rows.Close()
			return out, errors.New("Hook stream has a gap, overlap, truncation or exceeds 16 MiB; original records retained")
		}
		*target = append(*target, raw...)
		if dir == "recv" {
			stamp, err := time.Parse(time.RFC3339Nano, created)
			if err != nil {
				rows.Close()
				return out, err
			}
			received = append(received, observedChunk{len(*target), stamp.UnixNano()})
		}
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()
	if len(send) == 0 {
		out.Pending = "waiting for request bytes"
		return out, nil
	}
	var pairs []capturedHTTP
	if bytes.HasPrefix(send, []byte(http2.ClientPreface)) {
		out.Protocol = "HTTP/2"
		pairs, out.Pending, err = parseHookHTTP2(send[len(http2.ClientPreface):], recv)
	} else {
		out.Protocol = "HTTP/1"
		pairs, out.Pending, err = parseHookHTTP1(send, recv, scheme)
	}
	if err != nil {
		return out, err
	}
	for _, pair := range pairs {
		sum := sha256.Sum256([]byte(bindingID + "\n" + streamID + "\n" + pair.key))
		id := "capx-stream-" + hex.EncodeToString(sum[:16])
		var exists int
		if err = t.db.QueryRow("SELECT count(*) FROM exchanges e JOIN capture_lineage l ON e.id=l.traffic_id WHERE e.id=? AND l.binding_id=?", id, bindingID).Scan(&exists); err != nil {
			return out, err
		}
		if exists == 0 {
			observed := int64(0)
			for _, chunk := range received {
				if chunk.end >= pair.responseEnd {
					observed = chunk.at
					break
				}
			}
			t.record(&Exchange{ID: id, Request: &Request{URL: pair.request.URL, Method: pair.request.Method, Proto: pair.request.Proto, Header: pair.request.Header, Body: pair.requestBody, raw: pair.request}, Response: &Response{StatusCode: pair.response.StatusCode, Header: pair.response.Header, Body: pair.responseBody}, Provenance: &CaptureProvenance{ObservedAt: observed, BindingID: bindingID, TaskID: b.TaskID, Mode: "hook_stream", FlowID: streamID + ":" + pair.key, Relation: "stream_reassembled"}})
			if err = t.db.QueryRow("SELECT count(*) FROM exchanges e JOIN capture_lineage l ON e.id=l.traffic_id WHERE e.id=? AND l.binding_id=?", id, bindingID).Scan(&exists); err != nil || exists != 1 {
				return out, errors.New("reassembled HTTP could not be indexed")
			}
		}
		out.TrafficIDs = append(out.TrafficIDs, id)
	}
	return out, nil
}
func parseHookHTTP1(send, recv []byte, scheme string) ([]capturedHTTP, string, error) {
	requests := bufio.NewReader(bytes.NewReader(send))
	responseBytes := bytes.NewReader(recv)
	responses := bufio.NewReader(responseBytes)
	pairs := []capturedHTTP{}
	for n := 0; n < 4096; n++ {
		if _, err := requests.Peek(1); err == io.EOF {
			return pairs, "", nil
		}
		req, err := http.ReadRequest(requests)
		if err != nil {
			return pairs, "request incomplete or not HTTP/1", nil
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, maxHookStream+1))
		req.Body.Close()
		if err != nil || len(body) > maxHookStream {
			return pairs, "request body incomplete", nil
		}
		if req.ProtoMajor != 1 || req.Method == "CONNECT" {
			return nil, "", errors.New("unsupported Hook protocol transition")
		}
		if !req.URL.IsAbs() {
			req.URL = &url.URL{Scheme: scheme, Host: req.Host, Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
		}
		if req.URL.Hostname() == "" || req.URL.User != nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
			return nil, "", errors.New("invalid Hook request authority")
		}
		var resp *http.Response
		for interim := 0; interim < 16; interim++ {
			resp, err = http.ReadResponse(responses, req)
			if err != nil {
				return pairs, "waiting for complete response", nil
			}
			if resp.StatusCode >= 200 {
				break
			}
			resp.Body.Close()
			if resp.StatusCode == 101 {
				return pairs, "protocol upgraded; raw stream retained", nil
			}
			resp = nil
		}
		if resp == nil {
			return nil, "", errors.New("too many interim HTTP responses")
		}
		if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && req.Method != "HEAD" && resp.StatusCode != 204 && resp.StatusCode != 304 {
			resp.Body.Close()
			return pairs, "EOF-delimited response has no verified close event", nil
		}
		reply, err := io.ReadAll(io.LimitReader(resp.Body, maxHookStream+1))
		resp.Body.Close()
		if err != nil || len(reply) > maxHookStream {
			return pairs, "response body incomplete", nil
		}
		pairs = append(pairs, capturedHTTP{req, resp, body, reply, strconv.Itoa(n), len(recv) - responseBytes.Len() - responses.Buffered()})
	}
	return nil, "", errors.New("Hook stream exceeds 4096 HTTP messages")
}

type h2Message struct {
	header       http.Header
	pseudo       map[string]string
	body         []byte
	ended, reset bool
	endOffset    int
}

func readHookH2(data []byte, request bool) (map[uint32]*h2Message, bool, error) {
	messages := map[uint32]*h2Message{}
	reader := bytes.NewReader(data)
	framer := http2.NewFramer(io.Discard, reader)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	framer.ReadMetaHeaders.SetAllowedMaxDynamicTableSize(1 << 20)
	framer.MaxHeaderListSize = 1 << 20
	framer.SetMaxReadFrameSize(1<<24 - 1)
	pending := false
	decodedHeaders := 0
	for frames := 0; frames < 65536; frames++ {
		frame, err := framer.ReadFrame()
		if err == io.EOF {
			return messages, pending, nil
		}
		if err == io.ErrUnexpectedEOF {
			return messages, true, nil
		}
		if err != nil {
			return nil, false, fmt.Errorf("invalid Hook HTTP/2 frames: %w", err)
		}
		stream := frame.Header().StreamID
		if stream == 0 {
			continue
		}
		if stream%2 == 0 {
			continue
		}
		m := messages[stream]
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			for _, field := range f.Fields {
				decodedHeaders += len(field.Name) + len(field.Value)
			}
			if decodedHeaders > 4<<20 || len(messages) > 4096 {
				return nil, false, errors.New("HTTP/2 header budget exceeded")
			}
			if f.Truncated {
				return nil, false, errors.New("HTTP/2 header block truncated")
			}
			if m == nil {
				m = &h2Message{header: http.Header{}, pseudo: map[string]string{}}
				messages[stream] = m
			}
			status := ""
			for _, h := range f.Fields {
				if h.Name == ":status" {
					status = h.Value
				}
			}
			if !request && strings.HasPrefix(status, "1") {
				continue
			}
			if m.ended {
				return nil, false, errors.New("HTTP/2 headers after END_STREAM")
			}
			for _, h := range f.Fields {
				if h.IsPseudo() {
					if m.pseudo[h.Name] != "" {
						return nil, false, errors.New("duplicate HTTP/2 pseudo-header")
					}
					m.pseudo[h.Name] = h.Value
				} else {
					m.header.Add(h.Name, h.Value)
				}
			}
			if f.StreamEnded() {
				m.ended = true
				m.endOffset = len(data) - reader.Len()
			}
		case *http2.DataFrame:
			if m == nil || m.ended {
				return nil, false, errors.New("HTTP/2 DATA without active headers")
			}
			if len(m.body)+len(f.Data()) > maxHookStream {
				return nil, false, errors.New("HTTP/2 body too large")
			}
			m.body = append(m.body, f.Data()...)
			if f.StreamEnded() {
				m.ended = true
				m.endOffset = len(data) - reader.Len()
			}
		case *http2.RSTStreamFrame:
			if m != nil {
				m.reset = true
			}
		}
	}
	return nil, false, errors.New("too many HTTP/2 frames")
}
func parseHookHTTP2(send, recv []byte) ([]capturedHTTP, string, error) {
	requests, pending, err := readHookH2(send, true)
	if err != nil {
		return nil, "", err
	}
	responses, replyPending, err := readHookH2(recv, false)
	if err != nil {
		return nil, "", err
	}
	out := []capturedHTTP{}
	for stream, req := range requests {
		resp := responses[stream]
		if req.reset || resp != nil && resp.reset {
			continue
		}
		if resp == nil || !req.ended || !resp.ended {
			pending = true
			continue
		}
		method, scheme, authority, path := req.pseudo[":method"], req.pseudo[":scheme"], req.pseudo[":authority"], req.pseudo[":path"]
		if method == "" || method == "CONNECT" || authority == "" || path == "" || (scheme != "http" && scheme != "https") {
			return nil, "", errors.New("invalid HTTP/2 request pseudo-headers")
		}
		u, err := url.Parse(scheme + "://" + authority + path)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return nil, "", errors.New("invalid HTTP/2 request URL")
		}
		status, err := strconv.Atoi(resp.pseudo[":status"])
		if err != nil || status < 200 || status > 599 {
			return nil, "", errors.New("invalid HTTP/2 response status")
		}
		for index, message := range []*h2Message{req, resp} {
			if index == 1 && (method == "HEAD" || status == 204 || status == 304) {
				if len(message.body) > 0 {
					return nil, "", errors.New("HTTP/2 body forbidden for this response")
				}
				continue
			}
			if raw := message.header.Get("Content-Length"); raw != "" {
				length, err := strconv.Atoi(raw)
				if err != nil || length != len(message.body) {
					return nil, "", errors.New("HTTP/2 Content-Length mismatch")
				}
			}
		}
		request := &http.Request{Method: method, URL: u, Host: authority, Proto: "HTTP/2.0", ProtoMajor: 2, Header: req.header}
		out = append(out, capturedHTTP{request, &http.Response{StatusCode: status, Header: resp.header}, req.body, resp.body, strconv.FormatUint(uint64(stream), 10), resp.endOffset})
	}
	message := ""
	if pending || replyPending {
		message = "incomplete HTTP/2 streams retained as raw records"
	}
	return out, message, nil
}
