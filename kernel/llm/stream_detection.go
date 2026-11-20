package llm

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
)

type bufferedStreamBody struct {
	*bufio.Reader
	io.Closer
}

// Proxies occasionally omit the event-stream content type. Sniff only those
// ambiguous responses and keep the original closer/admission lease attached.
func responseIsEventStream(response *http.Response) bool {
	contentType := response.Header.Get("Content-Type")
	if isEventStream(contentType) {
		return true
	}
	if contentType != "" && !strings.Contains(contentType, "octet-stream") {
		return false
	}
	reader := bufio.NewReader(response.Body)
	head, _ := reader.Peek(8)
	response.Body = &bufferedStreamBody{reader, response.Body}
	head = bytes.TrimSpace(head)
	return bytes.HasPrefix(head, []byte("data:")) || bytes.HasPrefix(head, []byte("event:"))
}
