package agentcore

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	models "xbai/scope"
)

type lspTestWriteCloser struct {
	*bytes.Buffer
}

func (lspTestWriteCloser) Close() error { return nil }

func TestLSPSessionToolsEnforceTaskOwner(t *testing.T) {
	lspSessions.mu.Lock()
	lspSessions.items["lsp-owner-a"] = &lspSession{ID: "lsp-owner-a", Owner: "thread-a", Command: "a", StartedAt: time.Now().UTC()}
	lspSessions.items["lsp-owner-b"] = &lspSession{ID: "lsp-owner-b", Owner: "thread-b", Command: "b", StartedAt: time.Now().UTC()}
	lspSessions.mu.Unlock()
	defer func() {
		lspSessions.mu.Lock()
		delete(lspSessions.items, "lsp-owner-a")
		delete(lspSessions.items, "lsp-owner-b")
		lspSessions.mu.Unlock()
	}()
	if _, err := getLSPSession("lsp-owner-b", "thread-a"); err == nil {
		t.Fatal("cross-task LSP session lookup was accepted")
	}
	out, err := (&LSPSessionListTool{Owner: "thread-a"}).Call(context.Background(), `{}`, models.Scope{})
	if err != nil || !strings.Contains(out, "lsp-owner-a") || strings.Contains(out, "lsp-owner-b") {
		t.Fatalf("LSP session list crossed owner boundary: out=%s err=%v", out, err)
	}
}

func TestLSPSessionDidOpenRejectsSymlinkEscape(t *testing.T) {
	workspace := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.go"), []byte("package secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireXBaiTestDirectoryLink(t, outside, filepath.Join(workspace, "linked"))

	sent := &bytes.Buffer{}
	s := &lspSession{Root: workspace, stdin: lspTestWriteCloser{Buffer: sent}, opened: map[string]bool{}}
	if err := s.didOpen(filepath.Join("linked", "secret.go"), "go"); err == nil || !strings.Contains(err.Error(), "outside workspace") {
		t.Fatalf("persistent LSP didOpen accepted a symlink escape: %v", err)
	}
	if sent.Len() != 0 {
		t.Fatalf("persistent LSP sent didOpen for an escaping path: %q", sent.String())
	}
}

func TestReadLSPMessageRejectsOversizedContentLengthBeforeBodyRead(t *testing.T) {
	input := fmt.Sprintf("Content-Length: %d\r\n\r\n", maxLSPMessageBytes+1)
	_, err := readLSPMessage(bufio.NewReader(strings.NewReader(input)))
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("oversized LSP frame was not rejected safely: %v", err)
	}
}

func TestReadLSPMessageBoundsHeaders(t *testing.T) {
	t.Run("line bytes", func(t *testing.T) {
		input := strings.Repeat("X", maxLSPHeaderLineBytes+1) + "\n"
		_, err := readLSPMessage(bufio.NewReader(strings.NewReader(input)))
		if err == nil || !strings.Contains(err.Error(), "header line exceeds") {
			t.Fatalf("oversized LSP header line was accepted: %v", err)
		}
	})
	t.Run("line count", func(t *testing.T) {
		var input strings.Builder
		input.WriteString("Content-Length: 2\r\n")
		for i := 0; i < maxLSPHeaderLines; i++ {
			input.WriteString("X-Test: y\r\n")
		}
		input.WriteString("\r\n{}")
		_, err := readLSPMessage(bufio.NewReader(strings.NewReader(input.String())))
		if err == nil || !strings.Contains(err.Error(), "maximum 64 lines") {
			t.Fatalf("excessive LSP header count was accepted: %v", err)
		}
	})
	t.Run("total bytes", func(t *testing.T) {
		var input strings.Builder
		input.WriteString("Content-Length: 2\r\n")
		for i := 0; i < 5; i++ {
			input.WriteString("X-Test: " + strings.Repeat("y", 7000) + "\r\n")
		}
		input.WriteString("\r\n{}")
		_, err := readLSPMessage(bufio.NewReader(strings.NewReader(input.String())))
		if err == nil || !strings.Contains(err.Error(), "header exceeds maximum") || !strings.Contains(err.Error(), "bytes") {
			t.Fatalf("oversized aggregate LSP headers were accepted: %v", err)
		}
	})
}

func TestWriteLSPMessageRejectsOversizedOutboundFrame(t *testing.T) {
	var out bytes.Buffer
	err := writeLSPMessage(&out, map[string]any{"payload": strings.Repeat("x", maxLSPMessageBytes)})
	if err == nil || !strings.Contains(err.Error(), "outbound lsp message exceeds") {
		t.Fatalf("oversized outbound LSP frame was accepted: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("oversized outbound frame wrote %d bytes before rejection", out.Len())
	}
}

func TestLSPSessionDidOpenRejectsOversizedDocument(t *testing.T) {
	workspace := t.TempDir()
	path := filepath.Join(workspace, "huge.go")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxLSPDocumentBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	sent := &bytes.Buffer{}
	s := &lspSession{Root: workspace, stdin: lspTestWriteCloser{Buffer: sent}, opened: map[string]bool{}}
	if err := s.didOpen("huge.go", "go"); err == nil || !strings.Contains(err.Error(), "document exceeds") {
		t.Fatalf("oversized LSP document was accepted: %v", err)
	}
	if sent.Len() != 0 {
		t.Fatalf("oversized LSP document wrote %d bytes before rejection", sent.Len())
	}
}
