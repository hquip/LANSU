package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSummaryKeepsPreviewBounded(t *testing.T) {
	const document = `openapi: 3.1.0
paths:
  /g: {get: {}}
  /c: {get: {}}
  /e: {get: {}}
  /f: {get: {}}
  /a: {post: {}}
  /d: {get: {}}
  /b: {get: {}}
`
	var output bytes.Buffer
	if err := run([]string{"-summary"}, strings.NewReader(document), &output); err != nil {
		t.Fatal(err)
	}
	want := `{"count":7,"preview":[{"method":"POST","path":"/a"},{"method":"GET","path":"/b"},{"method":"GET","path":"/c"},{"method":"GET","path":"/d"},{"method":"GET","path":"/e"}]}` + "\n"
	if output.String() != want {
		t.Fatalf("got %s, want %s", output.String(), want)
	}
}
