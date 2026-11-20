package research

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

type FixtureRequest struct {
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
	Count          int               `json:"count"`
	TimeoutSeconds int               `json:"timeout_seconds"`
}
type FixtureResult struct {
	Index       int    `json:"index"`
	Status      int    `json:"status,omitempty"`
	Body        string `json:"body,omitempty"`
	Truncated   bool   `json:"truncated"`
	Error       string `json:"error,omitempty"`
	ResultKnown bool   `json:"result_known"`
}

func RunLocalFixture(ctx context.Context, input FixtureRequest) ([]FixtureResult, error) {
	target, err := url.Parse(input.URL)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(target.Hostname())
	if target.Scheme != "http" || ip == nil || !ip.IsLoopback() || target.User != nil {
		return nil, errors.New("only literal loopback HTTP fixtures are supported; this is not an online race tester")
	}
	if input.Count < 1 || input.Count > 16 || input.TimeoutSeconds < 1 || input.TimeoutSeconds > 30 || len(input.Body) > 1<<20 {
		return nil, errors.New("fixture count must be 1..16, timeout 1..30 seconds, body <=1 MiB")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(input.TimeoutSeconds)*time.Second)
	defer cancel()
	transport := &http.Transport{Proxy: nil, MaxConnsPerHost: input.Count}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	out := make([]FixtureResult, input.Count)
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range out {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			out[i].Index = i
			select {
			case <-ctx.Done():
				out[i].Error = ctx.Err().Error()
				return
			case <-start:
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, input.URL, bytes.NewBufferString(input.Body))
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			for key, value := range input.Headers {
				req.Header.Set(key, value)
			}
			response, err := client.Do(req)
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			defer response.Body.Close()
			body, err := io.ReadAll(io.LimitReader(response.Body, 65537))
			out[i].Status = response.StatusCode
			out[i].Truncated = len(body) > 65536
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			if len(body) > 65536 {
				body = body[:65536]
			}
			out[i].Body = string(body)
			out[i].ResultKnown = !out[i].Truncated
		}(i)
	}
	close(start)
	group.Wait()
	return out, nil
}
