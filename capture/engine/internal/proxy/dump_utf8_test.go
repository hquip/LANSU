package proxy

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"
)

func TestToUTF8PreservesUTF8JSONWithoutCharset(t *testing.T) {
	h := http.Header{"Content-Type": {"application/json"}}
	in := []byte(`{"code":200,"msg":"成功","data":null}`)
	got := toUTF8(h, in)
	if string(got) != string(in) {
		t.Fatalf("toUTF8 corrupted UTF-8 JSON without charset: got %q, want %q", string(got), string(in))
	}
}

func TestResponseCaptureTextDecompressesGzipUTF8JSON(t *testing.T) {
	plain := []byte(`{"code":200,"msg":"成功","data":null}`)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(plain)
	_ = zw.Close()

	resp := &http.Response{
		Proto:      "HTTP/1.1",
		StatusCode: 200,
		Status:     "200 OK",
		Header: http.Header{
			"Content-Type":     {"application/json"},
			"Content-Encoding": {"gzip"},
		},
	}
	cap := captureBody(http.NoBody)
	cap.data = gz.Bytes()
	cap.total = int64(len(cap.data))

	raw := responseCaptureText(resp, cap)
	if !strings.Contains(raw, `"msg":"成功"`) {
		t.Fatalf("expected decompressed UTF-8 JSON in responseCaptureText, got:\n%s", raw)
	}
}
