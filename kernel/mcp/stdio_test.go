package mcp

import (
	"bufio"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadBoundedStdioLineRejectsOversizeWithoutNewline(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 1025)), 64)
	if _, err := readBoundedStdioLine(reader, 1024); !errors.Is(err, errStdioMessageTooLarge) {
		t.Fatalf("oversized stdio line error=%v", err)
	}
	reader = bufio.NewReaderSize(strings.NewReader("{\"ok\":true}\n"), 4)
	line, err := readBoundedStdioLine(reader, 1024)
	if err != nil || string(line) != "{\"ok\":true}\n" {
		t.Fatalf("bounded stdio line=%q err=%v", line, err)
	}
}

func TestChildEnvironmentStripsInheritedSecretsButKeepsExplicitEntries(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "inherited-secret")
	t.Setenv("AGENT_TEST_TOKEN", "inherited-token")
	env := childEnvironment([]string{"EXPLICIT_TOKEN=deliberately-passed", "PATH=/explicit/path"})
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "inherited-secret") || strings.Contains(joined, "inherited-token") {
		t.Fatalf("inherited secret leaked into child environment: %q", joined)
	}
	if !strings.Contains(joined, "EXPLICIT_TOKEN=deliberately-passed") || !strings.Contains(joined, "PATH=/explicit/path") {
		t.Fatalf("explicit environment entries missing: %q", joined)
	}
}

func TestWithWorkingDirNormalizesStdioWorkspace(t *testing.T) {
	dir := t.TempDir()
	c := NewStdio("echo", nil, nil, WithWorkingDir(dir))
	want, _ := filepath.Abs(dir)
	if c.workingDir != filepath.Clean(want) {
		t.Fatalf("workingDir=%q want %q", c.workingDir, filepath.Clean(want))
	}
}

func TestSensitiveEnvironmentKeyClassification(t *testing.T) {
	for _, key := range []string{"OPENAI_API_KEY", "SESSION_TOKEN", "PRIVATE_CERT", "AUTH_HEADER"} {
		if !sensitiveEnvironmentKey(key) {
			t.Errorf("%q should be classified as sensitive", key)
		}
	}
	if sensitiveEnvironmentKey("LANG") {
		t.Fatal("LANG should not be classified as sensitive")
	}
}
