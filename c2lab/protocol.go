// Package c2lab is a loopback-only simulation contract. It has no command,
// payload, file upload, pivot, remote execution or host inspection operations.
package c2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const Protocol = "lansu-c2-lab/v1"
const InventoryOperation = "inventory_fixture"

type Session struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Label    string    `json:"label"`
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"last_seen"`
}
type Observation struct {
	ID        string   `json:"id"`
	Owner     string   `json:"owner"`
	SessionID string   `json:"session_id"`
	Operation string   `json:"operation"`
	State     string   `json:"state"`
	Inventory []string `json:"inventory"`
}
type Envelope struct {
	Protocol    string       `json:"protocol"`
	Simulated   bool         `json:"simulated"`
	Sessions    []Session    `json:"sessions,omitempty"`
	Observation *Observation `json:"observation,omitempty"`
	Ready       bool         `json:"ready"`
}
type ObserveRequest struct {
	SessionID string `json:"session_id"`
	Operation string `json:"operation"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)

func Endpoint(value string) (string, error) {
	u, e := url.Parse(strings.TrimSpace(value))
	if e != nil || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("本地联调地址需为不含凭据或查询参数的HTTP地址")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("当前适配器只接受127.0.0.1或::1等回环IP")
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", errors.New("本地端口无效")
		}
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("本地联调地址只填写服务根地址")
	}
	u.Path = ""
	return strings.TrimRight(u.String(), "/"), nil
}

type Client struct {
	endpoint, owner string
	http            *http.Client
}

// ControlPlane is the narrow integration boundary implemented by the local
// simulator adapter. Operational project adapters are not part of this package.
type ControlPlane interface {
	Health(context.Context) (Envelope, error)
	Sessions(context.Context) (Envelope, error)
	Observe(context.Context, string, string) (Envelope, error)
	Observation(context.Context, string) (Envelope, error)
}

func NewClient(endpoint, owner string) (*Client, error) {
	base, e := Endpoint(endpoint)
	if e != nil {
		return nil, e
	}
	if !identifier.MatchString(owner) {
		return nil, errors.New("会话归属无效")
	}
	return &Client{base, owner, &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) call(ctx context.Context, method, path, key string, input any) (Envelope, error) {
	var result Envelope
	var body []byte
	if input != nil {
		body, _ = json.Marshal(input)
	}
	request, e := http.NewRequestWithContext(ctx, method, c.endpoint+path, bytes.NewReader(body))
	if e != nil {
		return result, e
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Lansu-Lab-Owner", c.owner)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	response, e := c.http.Do(request)
	if e != nil {
		return result, errors.New("本地模拟服务连接失败")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return result, fmt.Errorf("本地模拟服务HTTP %d", response.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if e != nil || len(data) > 1<<20 {
		return result, errors.New("模拟服务响应超出限制")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || result.Protocol != Protocol || !result.Simulated {
		return result, errors.New("服务不是受支持的本地仿真协议")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return result, errors.New("模拟协议响应尾部无效")
	}
	if len(result.Sessions) > 64 {
		return result, errors.New("模拟会话数量超出限制")
	}
	return result, nil
}
func (c *Client) Health(ctx context.Context) (Envelope, error) {
	return c.call(ctx, http.MethodGet, "/v1/health", "", nil)
}
func (c *Client) Sessions(ctx context.Context) (Envelope, error) {
	return c.call(ctx, http.MethodGet, "/v1/sessions", "", nil)
}
func (c *Client) Observe(ctx context.Context, session, key string) (Envelope, error) {
	if !identifier.MatchString(session) || !identifier.MatchString(key) {
		return Envelope{}, errors.New("需要有效session_id和稳定request_key")
	}
	result, e := c.call(ctx, http.MethodPost, "/v1/observations", key, ObserveRequest{session, InventoryOperation})
	if e == nil && (result.Observation == nil || result.Observation.Owner != c.owner || result.Observation.SessionID != session || result.Observation.Operation != InventoryOperation) {
		e = errors.New("模拟观测回执归属不一致")
	}
	return result, e
}
func (c *Client) Observation(ctx context.Context, id string) (Envelope, error) {
	if !identifier.MatchString(id) {
		return Envelope{}, errors.New("观测ID无效")
	}
	result, e := c.call(ctx, http.MethodGet, "/v1/observations/"+id, "", nil)
	if e == nil && (result.Observation == nil || result.Observation.ID != id || result.Observation.Owner != c.owner || result.Observation.Operation != InventoryOperation) {
		e = errors.New("模拟观测回执归属不一致")
	}
	return result, e
}
