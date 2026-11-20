package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/png"
	"testing"

	"xbai/llm"
	models "xbai/scope"
)

func TestNativeUserImagesCloneAndCompactionNeverTrimBinaryAsUTF8(t *testing.T) {
	var data bytes.Buffer
	_ = png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 2, 2)))
	picture := llm.VisionImage{MIME: "image/png", Data: data.Bytes()}
	messages := []llm.ChatMessage{{Role: "system", Content: "scope"}, {Role: "user", Content: "goal 中文🌍", Images: []llm.VisionImage{picture}}}
	cloned := cloneChatMessages(messages)
	cloned[1].Images[0].Data[0] = 0
	if messages[1].Images[0].Data[0] == 0 {
		t.Fatal("checkpoint clone aliased original image bytes")
	}
	compacted, _ := CompactMessages(messages, 2, true)
	if len(compacted) < 2 || len(compacted[1].Images) != 1 || !bytes.Equal(compacted[1].Images[0].Data, picture.Data) {
		t.Fatal("context compaction trimmed pinned image bytes")
	}
	raw, err := json.Marshal(compacted)
	if err != nil || !json.Valid(raw) {
		t.Fatal("image binary corrupted UTF8 JSON")
	}
	if messageChars(messages) <= len("scopegoal 中文🌍") {
		t.Fatal("image context absent from context gauge")
	}
}

func TestNativeImageContextBudgetFailsBeforeProviderInsteadOfDroppingPixels(t *testing.T) {
	var data bytes.Buffer
	_ = png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 2, 2)))
	calls := 0
	runner := &Runner{MaxSteps: 1, MaxContextChars: 2, UserImages: []llm.VisionImage{{MIME: "image/png", Data: data.Bytes()}}, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		return &llm.Turn{Content: "must not succeed as text"}, nil
	})}
	if _, err := runner.Run(context.Background(), "scope", "goal", models.Scope{}); err == nil || calls != 0 {
		t.Fatal("native images silently discarded or sent over context budget", err, calls)
	}
}
