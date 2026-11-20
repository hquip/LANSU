package store

import (
	"lansu/captureengine/internal/model"
	"net/http"
	"path/filepath"
	"testing"
)

func TestCaptureOriginalHeadersSurviveDiskReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wire.sqlite")
	disk, err := OpenHTTPDisk(path)
	if err != nil {
		t.Fatal(err)
	}
	tx := &model.HTTPTx{ID: 1, RequestProto: "HTTP/2.0", RequestHeaders: http.Header{"Authorization": []string{"first", "second"}}, ResponseHeaders: http.Header{"Set-Cookie": []string{"a=1; Path=/", "b=2; Path=/"}}, ReqRawBytes: []byte{0, 255}, RespRawBytes: []byte{128, 0}}
	if err = disk.Upsert(tx); err != nil {
		t.Fatal(err)
	}
	disk.Close()
	disk, err = OpenHTTPDisk(path)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	got, err := disk.Get(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ResponseHeaders.Values("Set-Cookie")) != 2 || got.RequestProto != "HTTP/2.0" || len(got.ReqRawBytes) != 2 || got.ReqRawBytes[1] != 255 {
		t.Fatal("wire provenance did not survive persistence")
	}
}
