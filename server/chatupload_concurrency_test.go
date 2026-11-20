package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func uploadFixtureRequest(t *testing.T, target, name, content string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = part.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, target, &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	return request
}

func TestChatUploadConcurrentSameFilename(t *testing.T) {
	root := t.TempDir()
	s := &Server{m: &Manager{dir: root}}
	dir := filepath.Join(root, "drafts", "concurrent-upload", "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(dir, "attachment.txt")
	if err := os.WriteFile(original, []byte("original attachment"), 0o644); err != nil {
		t.Fatal(err)
	}
	const count = 24
	requests := make([]*http.Request, count)
	contents := make([]string, count)
	paths := make([]string, count)
	for i := range count {
		contents[i] = strings.Repeat(fmt.Sprintf("attachment %d\n", i), 512)
		requests[i] = uploadFixtureRequest(t, "/api/chat/upload?scope=staging&id=concurrent-upload", "attachment.txt", contents[i])
	}
	start := make(chan struct{})
	var workers sync.WaitGroup
	for i := range count {
		workers.Go(func() {
			<-start
			response := httptest.NewRecorder()
			s.chatUpload(response, requests[i])
			if requests[i].MultipartForm != nil {
				defer requests[i].MultipartForm.RemoveAll()
			}
			if response.Code != http.StatusOK {
				t.Errorf("upload %d returned %d: %s", i, response.Code, response.Body.String())
				return
			}
			var result struct {
				Attachments []chatAttachment `json:"attachments"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Attachments) != 1 {
				t.Errorf("upload %d returned invalid attachments: %s", i, response.Body.String())
				return
			}
			paths[i] = result.Attachments[0].Abs
		})
	}
	close(start)
	workers.Wait()
	seen := make(map[string]bool, count)
	for i, path := range paths {
		if path == "" {
			continue
		}
		if seen[path] {
			t.Errorf("uploads shared destination %s", path)
		}
		seen[path] = true
		data, err := os.ReadFile(path)
		if err != nil || string(data) != contents[i] {
			t.Errorf("upload %d was corrupted or overwritten: %v", i, err)
		}
	}
	data, err := os.ReadFile(original)
	if err != nil || string(data) != "original attachment" {
		t.Fatalf("existing attachment was overwritten: %v", err)
	}
}

func TestWorkspaceUploadStillOverwrites(t *testing.T) {
	root := t.TempDir()
	s := &Server{m: &Manager{dir: root}}
	path := filepath.Join(root, "attachment.txt")
	if err := os.WriteFile(path, []byte("previous content"), 0o644); err != nil {
		t.Fatal(err)
	}
	request := uploadFixtureRequest(t, "/api/workspace/upload", "attachment.txt", "replacement content")
	response := httptest.NewRecorder()
	s.wsUpload(response, request)
	if request.MultipartForm != nil {
		defer request.MultipartForm.RemoveAll()
	}
	if response.Code != http.StatusOK {
		t.Fatalf("workspace upload returned %d: %s", response.Code, response.Body.String())
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "replacement content" {
		t.Fatalf("explicit workspace overwrite failed: %v", err)
	}
}
