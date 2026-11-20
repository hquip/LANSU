package traffic

import (
	"net/http"
	"net/url"
)

type Request struct {
	URL           *url.URL
	Method, Proto string
	Header        http.Header
	Body          []byte
	raw           *http.Request
}

func (r *Request) Raw() *http.Request { return r.raw }

type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}
type Exchange struct {
	Provenance *CaptureProvenance
	Truncated  bool
	ID         string
	Request    *Request
	Response   *Response
}
