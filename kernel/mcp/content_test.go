package mcp

import (
	"encoding/json"
	"testing"
)

func TestCallToolResultPreservesInlineMultimediaAndStructuredContent(t *testing.T) {
	raw := []byte(`{"content":[{"type":"text","text":"hello"},{"type":"image","data":"cG5n","mimeType":"image/png"},{"type":"audio","data":"d2F2","mimeType":"audio/wav"},{"type":"resource","resource":{"uri":"file:///not-read","mimeType":"text/plain","text":"inline"}},{"type":"resource","resource":{"uri":"https://example.invalid/not-fetch","mimeType":"application/octet-stream","blob":"YmxvYg=="}},{"type":"resource_link","uri":"https://example.invalid/not-fetch","name":"report","title":"Evidence","description":"pointer only","mimeType":"application/pdf","size":123}],"structuredContent":{"nested":{"value":42}},"isError":true}`)
	var result CallToolResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Content) != 6 || result.Content[1].Data != "cG5n" || result.Content[1].MIMEType != "image/png" || result.Content[2].Data != "d2F2" || result.Content[3].Resource.Text != "inline" || result.Content[4].Resource.Blob != "YmxvYg==" || result.Content[5].URI != "https://example.invalid/not-fetch" || result.Content[5].Size != 123 || string(result.StructuredContent) != `{"nested":{"value":42}}` || !result.IsError {
		t.Fatalf("content lost: %+v", result)
	}
	if result.Text() != "hello" {
		t.Fatal("binary content polluted text projection")
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var decoded CallToolResult
	if json.Unmarshal(encoded, &decoded) != nil || decoded.Content[4].Resource.Blob != "YmxvYg==" {
		t.Fatal("wire roundtrip lost inline resource")
	}
}
