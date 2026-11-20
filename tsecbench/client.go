// Package tsecbench integrates the public TSecBench OpenAPI. It contains no
// challenge answers, historical runs, or credentials.
package tsecbench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Challenge struct {
	Code         string          `json:"unique_code"`
	Description  string          `json:"description"`
	Difficulty   json.RawMessage `json:"difficulty,omitempty"`
	Level        json.RawMessage `json:"level,omitempty"`
	TotalScore   float64         `json:"total_score"`
	FlagCount    int             `json:"flag_count"`
	CorrectFlags int             `json:"correct_flag_count"`
	Completed    bool            `json:"is_completed"`
	Status       string          `json:"container_status"`
	Addresses    []string        `json:"container_addr"`
	Score        float64         `json:"cumulative_score,omitempty"`
}

type Submission struct {
	Correct      bool    `json:"correct"`
	Awarded      float64 `json:"awarded"`
	Score        float64 `json:"cumulative_score"`
	CorrectFlags int     `json:"correct_flag_count"`
	TotalFlags   int     `json:"total_flag_count"`
	MatchedIndex *int    `json:"matched_flag_index"`
	Duplicate    bool    `json:"duplicate,omitempty"`
}

// APIError deliberately omits response bodies, URLs, flags, and credentials.
type APIError struct {
	Status int
	Code   string
	Op     string
	Limit  bool
}

func (e *APIError) Error() string {
	return fmt.Sprintf("TSecBench %s: HTTP %d (%s)", e.Op, e.Status, e.Code)
}

func Terminal(err error) bool {
	var api *APIError
	return errors.As(err, &api) && (api.Code == "task_not_found" || (api.Code == "invalid_state" && !api.Limit))
}

func Ended(err error) bool {
	var api *APIError
	return errors.As(err, &api) && api.Code == "invalid_state" && !api.Limit
}

type Client struct {
	base   *url.URL
	token  string
	http   *http.Client
	scores sync.Map
}

func NewClient(base, token string, transport http.RoundTripper) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("BENCHMARK_BASE_URL must be an http(s) API base without credentials, query or fragment")
	}
	if strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("BENCHMARK_TOKEN is required")
	}
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil // Benchmark credentials must not pass through a recording/LLM proxy.
		transport = t
	}
	return &Client{base: u, token: token, http: &http.Client{
		Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func validCode(code string) bool {
	return code != "" && len(code) <= 256 && utf8.ValidString(code) && !strings.ContainsAny(code, "\r\n\x00")
}

func (c *Client) call(ctx context.Context, method, op, code string, body, out any) error {
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + "/openapi/v1/challenges" + op
	u.RawPath = ""
	if code != "" {
		q := url.Values{"unique_code": {code}}
		u.RawQuery = q.Encode()
	}
	var input io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return errors.New("invalid benchmark request")
		}
		input = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), input)
	if err != nil {
		return errors.New("invalid benchmark request")
	}
	req.Header.Set("BENCHMARK_TOKEN", c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("benchmark request failed; remote result may be unknown")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil || len(data) > 4<<20 {
		return errors.New("benchmark response is unreadable or exceeds 4 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var failure struct{ Code, Message string }
		_ = json.Unmarshal(data, &failure)
		allowed := map[string]bool{"task_not_found": true, "challenge_not_found": true, "invalid_state": true, "duplicate": true, "resource_unavailable": true, "internal_error": true}
		if !allowed[failure.Code] {
			failure.Code = "request_failed"
		}
		message := strings.ToLower(failure.Message)
		limit := op == "/start" && (strings.Contains(message, "max active") || strings.Contains(message, "上限"))
		return &APIError{Status: resp.StatusCode, Code: failure.Code, Op: method + " challenges" + op, Limit: limit}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return errors.New("benchmark returned invalid JSON")
		}
	}
	return nil
}

func (c *Client) List(ctx context.Context) ([]Challenge, error) {
	var rows []Challenge
	if err := c.call(ctx, "GET", "", "", nil, &rows); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, row := range rows {
		if !validCode(row.Code) || seen[row.Code] || row.FlagCount < 0 || row.CorrectFlags < 0 || row.CorrectFlags > row.FlagCount || len(row.Description) > 256<<10 {
			return nil, errors.New("benchmark returned invalid or duplicate challenge metadata")
		}
		seen[row.Code] = true
		if score, ok := c.scores.Load(row.Code); ok && score.(float64) > row.Score {
			rows[i].Score = score.(float64)
		}
	}
	return rows, nil
}

func (c *Client) Start(ctx context.Context, code string) error {
	if !validCode(code) {
		return errors.New("invalid challenge code")
	}
	// No automatic POST retry: a lost reply may still have started the container.
	return c.call(ctx, "POST", "/start", code, nil, nil)
}

func (c *Client) Close(ctx context.Context, code string) error {
	if !validCode(code) {
		return errors.New("invalid challenge code")
	}
	var result struct {
		Closed *bool `json:"closed"`
	}
	if err := c.call(ctx, "POST", "/close", code, nil, &result); err != nil {
		return err
	}
	if result.Closed == nil || !*result.Closed {
		return errors.New("target close was not confirmed; reconcile platform status")
	}
	return nil
}

func (c *Client) Submit(ctx context.Context, code, flag string) (Submission, error) {
	var result Submission
	if !validCode(code) || !utf8.ValidString(flag) || utf8.RuneCountInString(flag) < 1 || utf8.RuneCountInString(flag) > 4096 {
		return result, errors.New("flag must contain 1..4096 characters")
	}
	err := c.call(ctx, "POST", "/submit", "", map[string]string{"unique_code": code, "flag": flag}, &result)
	var api *APIError
	if errors.As(err, &api) && api.Code == "duplicate" {
		result.Duplicate = true
		return result, nil
	}
	if err == nil && result.Correct {
		c.scores.Store(code, result.Score)
	}
	return result, err
}

// CheckVPN never sends the benchmark token to the VPN health endpoint.
func (c *Client) CheckVPN(ctx context.Context, address string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return errors.New("invalid VPN health URL")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("VPN health check failed; verify the target network")
	}
	defer resp.Body.Close()
	var result struct {
		Status string `json:"status"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&result) != nil || result.Status != "ok" {
		return errors.New("VPN health check did not return status=ok")
	}
	return nil
}
