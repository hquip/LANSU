package agentcore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"xbai/llm"
)

func TestNativeImageSessionByteBoundCannotOverwritePreviousConversation(t *testing.T) {
	dir := t.TempDir()
	request := Request{SessionID: "native-image-size-fixture", SessionDir: dir, Goal: "original"}
	if err := saveSession(request, Result{Transcript: []llm.ChatMessage{{Role: "user", Content: "original"}}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, request.SessionID+".json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The writer is tested independently of model-input validation: base64
	// expansion must be checked against the real persisted JSON byte limit.
	image := llm.VisionImage{MIME: "image/png", Data: make([]byte, 25<<20)}
	if err := saveSession(request, Result{Transcript: []llm.ChatMessage{{Role: "user", Content: "new oversized fixture", Images: []llm.VisionImage{image}}}}); err == nil {
		t.Fatal("unloadable image session was written")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed oversized checkpoint overwrote previous conversation")
	}
}
