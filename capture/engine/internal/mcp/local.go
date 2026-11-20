package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
)

type LocalTool struct {
	Name, Description, Method, Path string
	Schema                          map[string]any
	Active                          bool
}

func LocalCatalog() []LocalTool {
	out := []LocalTool{}
	for _, r := range allRoutes() {
		out = append(out, LocalTool{r.Name, r.Description, r.Method, r.Path, r.schema(), r.Active})
	}
	for _, spec := range extraTools() {
		out = append(out, LocalTool{Name: spec.Name, Description: spec.Description, Method: "DYNAMIC", Schema: spec.InputSchema})
	}
	return out
}
func CallLocal(ctx context.Context, h http.Handler, token, name string, args json.RawMessage, active bool) (any, error) {
	client := &apiClient{base: "http://127.0.0.1", token: token, active: active, requestContext: ctx, http: &http.Client{Transport: handlerTransport{h}}}
	return (&Server{api: client}).callValue(name, args)
}

type handlerTransport struct{ handler http.Handler }
type responseBody struct {
	*io.PipeReader
	cancel context.CancelFunc
}

func (b *responseBody) Close() error { b.cancel(); return b.PipeReader.Close() }

type handlerWriter struct {
	header http.Header
	pipe   *io.PipeWriter
	ready  chan *http.Response
	body   io.ReadCloser
	once   sync.Once
}

func (w *handlerWriter) Header() http.Header { return w.header }
func (w *handlerWriter) WriteHeader(code int) {
	w.once.Do(func() { w.ready <- &http.Response{StatusCode: code, Header: w.header.Clone(), Body: w.body} })
}
func (w *handlerWriter) Write(data []byte) (int, error) {
	w.WriteHeader(200)
	return w.pipe.Write(data)
}
func (w *handlerWriter) Flush() { w.WriteHeader(200) }
func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(r.Context())
	reader, writer := io.Pipe()
	body := &responseBody{reader, cancel}
	ready := make(chan *http.Response, 1)
	w := &handlerWriter{header: make(http.Header), pipe: writer, ready: ready, body: body}
	go func() {
		defer writer.Close()
		defer func() {
			if recover() != nil {
				w.WriteHeader(500)
			}
		}()
		t.handler.ServeHTTP(w, r.Clone(ctx))
		w.WriteHeader(200)
	}()
	select {
	case response := <-ready:
		return response, nil
	case <-ctx.Done():
		body.Close()
		return nil, ctx.Err()
	}
}

func LocalResult(value any) map[string]any { return valueResult(value) }
