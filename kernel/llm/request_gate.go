package llm

import (
	"context"
	"io"
	"net/http"
	"sync"
)

type httpGateKey struct{}
type costObserverKey struct{}
type HTTPGate func(context.Context, *http.Request) (func(), error)

func WithHTTPGate(ctx context.Context, gate HTTPGate) context.Context {
	return context.WithValue(ctx, httpGateKey{}, gate)
}
func WithCostObserver(ctx context.Context, observer func(float64, bool)) context.Context {
	return context.WithValue(ctx, costObserverKey{}, observer)
}
func observeCost(ctx context.Context, value float64, estimated bool) {
	if f, ok := ctx.Value(costObserverKey{}).(func(float64, bool)); ok {
		f(value, estimated)
	}
}

type gatedTransport struct{ base http.RoundTripper }
type gatedBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *gatedBody) Close() error { e := b.ReadCloser.Close(); b.once.Do(b.release); return e }
func (t gatedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	gate, _ := req.Context().Value(httpGateKey{}).(HTTPGate)
	if gate == nil {
		return t.base.RoundTrip(req)
	}
	release, e := gate(req.Context(), req)
	if e != nil {
		return nil, e
	}
	resp, e := t.base.RoundTrip(req)
	if e != nil {
		release()
		return nil, e
	}
	resp.Body = &gatedBody{ReadCloser: resp.Body, release: release}
	return resp, nil
}
func gatedClient(c *http.Client) *http.Client {
	if c != nil {
		if _, ok := c.Transport.(gatedTransport); ok {
			return c
		}
	}
	if c == nil {
		c = http.DefaultClient
	}
	copy := *c
	base := copy.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	copy.Transport = gatedTransport{base: base}
	return &copy
}

// GatedHTTPClient preserves caller transports while honoring the runtime request gate.
func GatedHTTPClient(client *http.Client) *http.Client { return gatedClient(client) }
