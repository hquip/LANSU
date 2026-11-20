package traffic

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
)

type hookBytes struct {
	ID, Binding, Session, Peer, Dir string
	Stream                          string
	PID                             uint32
	Raw                             []byte
	Truncated                       bool
}

func (t *Traffic) hookBytes(binding, id string) (hookBytes, error) {
	var h hookBytes
	h.ID = id
	err := t.db.QueryRow("SELECT binding_id,hook_session,pid,peer,direction,raw,truncated,stream_id FROM capture_hooks WHERE id=? AND binding_id=?", id, binding).Scan(&h.Binding, &h.Session, &h.PID, &h.Peer, &h.Dir, &h.Raw, &h.Truncated, &h.Stream)
	return h, err
}

// PromoteHookHTTP accepts only an operator-selected pair of complete HTTP/1
// messages. It never guesses a pair from time, host, PID or common endpoint.
func (t *Traffic) PromoteHookHTTP(binding, requestID, responseID, scheme string) (string, error) {
	b, err := t.CaptureBinding(binding)
	if err != nil {
		return "", err
	}
	if b.State == "frozen" {
		return "", errors.New("capture binding is frozen for archive")
	}
	request, err := t.hookBytes(binding, requestID)
	if err != nil {
		return "", err
	}
	response, err := t.hookBytes(binding, responseID)
	if err != nil {
		return "", err
	}
	if request.Truncated || response.Truncated || request.Dir != "send" || response.Dir != "recv" || request.Session == "" || request.Session != response.Session || request.PID != response.PID || request.Peer != response.Peer || request.Stream != "" && response.Stream != "" && request.Stream != response.Stream {
		return "", errors.New("Hook 记录不完整或来源不一致，不能配成 HTTP 证据")
	}
	requestReader := bufio.NewReader(bytes.NewReader(request.Raw))
	req, err := http.ReadRequest(requestReader)
	if err != nil {
		return "", errors.New("请求不是完整 HTTP/1 消息；保留为原始 Hook 记录")
	}
	defer req.Body.Close()
	requestBody, err := io.ReadAll(req.Body)
	if err != nil || hasHookRemainder(requestReader) {
		return "", errors.New("请求存在缺失或多条消息，拒绝自动截取")
	}
	if req.ProtoMajor != 1 || req.Host == "" || req.Method == "CONNECT" {
		return "", errors.New("需要明确的 HTTP/1 Host")
	}
	responseReader := bufio.NewReader(bytes.NewReader(response.Raw))
	resp, err := http.ReadResponse(responseReader, req)
	if err != nil {
		return "", errors.New("响应不是完整 HTTP/1 消息")
	}
	defer resp.Body.Close()
	if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && req.Method != "HEAD" && resp.StatusCode != 204 && resp.StatusCode != 304 {
		return "", errors.New("响应缺少可验证的长度或分块边界，不能证明已完整接收")
	}
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil || hasHookRemainder(responseReader) || resp.StatusCode == 101 {
		return "", errors.New("响应不完整、含多条消息或已升级协议")
	}
	u := req.URL
	if !u.IsAbs() {
		if scheme != "https" && scheme != "http" {
			return "", errors.New("请明确该 Hook 请求使用 http 或 https")
		}
		u = &url.URL{Scheme: scheme, Host: req.Host, Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
	}
	if u.Hostname() == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("invalid captured HTTP URL")
	}
	digest := sha256.Sum256([]byte(requestID + "\n" + responseID + "\n" + u.Scheme))
	id := "capx-hook-" + hex.EncodeToString(digest[:16])
	t.record(&Exchange{ID: id, Request: &Request{URL: u, Method: req.Method, Proto: req.Proto, Header: req.Header.Clone(), Body: requestBody, raw: req}, Response: &Response{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Body: responseBody}, Provenance: &CaptureProvenance{BindingID: binding, TaskID: b.TaskID, Mode: "hook_http_pair", Peer: request.Peer, FlowID: requestID + ":" + responseID, Relation: "operator_confirmed_pair"}})
	var count int
	if err = t.db.QueryRow("SELECT count(*) FROM exchanges e JOIN capture_lineage l ON e.id=l.traffic_id WHERE e.id=? AND l.binding_id=?", id, binding).Scan(&count); err != nil {
		return "", err
	}
	if count != 1 {
		return "", errors.New("HTTP evidence could not be durably indexed")
	}
	return id, nil
}
func (t *Traffic) ReadCaptureHook(binding, id string, offset, limit int) (map[string]any, error) {
	if offset < 0 || offset > 256<<10 {
		return nil, errors.New("invalid offset")
	}
	if limit <= 0 || limit > 8192 {
		limit = 8192
	}
	h, err := t.hookBytes(binding, id)
	if err != nil {
		return nil, err
	}
	if offset > len(h.Raw) {
		offset = len(h.Raw)
	}
	end := min(len(h.Raw), offset+limit)
	return map[string]any{"event_id": id, "hook_session": h.Session, "pid": h.PID, "peer": h.Peer, "direction": h.Dir, "truncated": h.Truncated, "content": h.Raw[offset:end], "encoding": "base64", "next_offset": end, "complete": end == len(h.Raw)}, nil
}

func hasHookRemainder(r *bufio.Reader) bool { _, err := r.Peek(1); return err != io.EOF }
