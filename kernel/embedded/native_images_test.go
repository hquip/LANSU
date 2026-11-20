package embedded

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func embeddedNativePNG(t *testing.T, shade uint8) VisionImage {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: shade, A: 255})
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, img); err != nil {
		t.Fatal(err)
	}
	return VisionImage{MIME: "image/png", Data: buffer.Bytes()}
}
func TestEmbeddedNativeImagesSurviveRealWireSessionAndFollowup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, entry := range os.Environ() {
		parts := strings.SplitN(entry, "=", 2)
		if strings.HasPrefix(parts[0], "AGENT_") {
			t.Setenv(parts[0], "")
		}
	}
	first, second := embeddedNativePNG(t, 40), embeddedNativePNG(t, 160)
	encodedFirst := base64.StdEncoding.EncodeToString(first.Data)
	encodedSecond := base64.StdEncoding.EncodeToString(second.Data)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		var payload map[string]any
		if json.NewDecoder(r.Body).Decode(&payload) != nil {
			t.Error("wire invalid")
		}
		raw, _ := json.Marshal(payload)
		if !bytes.Contains(raw, []byte(encodedFirst)) {
			t.Error("original image was lost from resumed context")
		}
		if call == 2 && !bytes.Contains(raw, []byte(encodedSecond)) {
			t.Error("new followup image was not attached to new user turn")
		}
		if bytes.Contains(raw, []byte("视觉描述")) {
			t.Error("native mode silently substituted a text-only preanalysis")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "native image seen"}, "finish_reason": "stop"}}})
	}))
	defer server.Close()
	workspace, data := t.TempDir(), t.TempDir()
	cfg := filepath.Join(workspace, "native.yaml")
	text := fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  model: fixture\n  wire_api: chat_completions\n  stream: false\n  base_url: %s\nruntime:\n  data_dir: %s\n  tool_profile: minimal\n  self_review: false\n", server.URL, filepath.ToSlash(data))
	if err := os.WriteFile(cfg, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	p := Params{Task: "Describe selected pixels", Workspace: workspace, Config: cfg, Approval: "readonly", Profile: "minimal", NoSkills: true, NoSubagents: true, DisableConfiguredMCP: true, MaxSteps: 1, UserImages: []VisionImage{first}}
	if err := Run(context.Background(), p, &out, &diagnostic); err != nil {
		t.Fatal("native first turn failed", err, diagnostic.String())
	}
	var session string
	for _, line := range strings.Split(out.String(), "\n") {
		var event struct {
			Type    string `json:"type"`
			Session string `json:"session_id"`
		}
		if json.Unmarshal([]byte(line), &event) == nil && event.Type == "result" {
			session = event.Session
		}
	}
	if session == "" {
		t.Fatal("native user message was not persisted")
	}
	out.Reset()
	diagnostic.Reset()
	p.Task = "Follow up using earlier picture and this newly selected picture"
	p.Session = session
	p.UserImages = []VisionImage{second}
	if err := Run(context.Background(), p, &out, &diagnostic); err != nil {
		t.Fatal("native followup failed", err, diagnostic.String())
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected image request/preanalysis count", calls.Load())
	}
	matched := 0
	_ = filepath.WalkDir(data, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.HasSuffix(path, ".json") {
			raw, e := os.ReadFile(path)
			if e == nil && bytes.Contains(raw, []byte(`"images"`)) && bytes.Contains(raw, []byte(encodedFirst)) && bytes.Contains(raw, []byte(encodedSecond)) {
				matched++
			}
		}
		return nil
	})
	if matched == 0 {
		t.Fatal("native image bytes missing from persisted session/checkpoint")
	}
}
