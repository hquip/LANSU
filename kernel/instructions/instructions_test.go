package instructions

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadOrdersUserAndHierarchy(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	cwd := filepath.Join(root, "services", "api")
	mustMkdirAll(t, cwd)
	writeInstructions(t, filepath.Join(home, ".agent", "AGENTS.md"), "user rules\n")
	writeInstructions(t, filepath.Join(root, "AGENTS.md"), "root rules\n")
	writeInstructions(t, filepath.Join(root, "services", "AGENTS.md"), "service rules\n")
	writeInstructions(t, filepath.Join(cwd, "AGENTS.md"), "api rules\n")

	bundle, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: cwd})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Files) != 4 {
		t.Fatalf("expected four files, got %#v", bundle.Files)
	}
	want := []string{"user rules\n", "root rules\n", "service rules\n", "api rules\n"}
	for i, content := range want {
		if bundle.Files[i].Content != content {
			t.Fatalf("file %d out of order: %#v", i, bundle.Files)
		}
	}
	if bundle.Files[0].Scope != "user" || bundle.Files[1].Scope != "project" {
		t.Fatalf("unexpected scopes: %#v", bundle.Files)
	}
	last := -1
	for _, text := range []string{"user rules", "root rules", "service rules", "api rules"} {
		at := strings.Index(bundle.Content, text)
		if at <= last {
			t.Fatalf("rendered instructions out of order: %s", bundle.Content)
		}
		last = at
	}
	if bundle.TotalBytes != len("user rules\nroot rules\nservice rules\napi rules\n") {
		t.Fatalf("unexpected byte count: %d", bundle.TotalBytes)
	}
}

func TestLoadDeduplicatesContent(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	cwd := filepath.Join(root, "nested")
	mustMkdirAll(t, cwd)
	writeInstructions(t, filepath.Join(home, ".agent", "AGENTS.md"), "same\n")
	writeInstructions(t, filepath.Join(root, "AGENTS.md"), "same\n")
	writeInstructions(t, filepath.Join(cwd, "AGENTS.md"), "different\n")

	bundle, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: cwd})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Files) != 2 {
		t.Fatalf("expected duplicate content to be removed: %#v", bundle.Files)
	}
	if bundle.Files[0].Scope != "user" || bundle.Files[1].Content != "different\n" {
		t.Fatalf("unexpected deduplicated bundle: %#v", bundle.Files)
	}
}

func TestLoadEnforcesAggregateLimit(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	mustMkdirAll(t, root)
	writeInstructions(t, filepath.Join(home, ".agent", "AGENTS.md"), "12345")
	writeInstructions(t, filepath.Join(root, "AGENTS.md"), "67890")

	_, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: root, MaxBytes: 9})
	if err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("expected size-limit error, got %v", err)
	}
}

func TestLoadRejectsCWDOutsideRoot(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	outside := filepath.Join(base, "other")
	mustMkdirAll(t, home)
	mustMkdirAll(t, root)
	mustMkdirAll(t, outside)

	_, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: outside})
	if err == nil || !strings.Contains(err.Error(), "outside project root") {
		t.Fatalf("expected hierarchy error, got %v", err)
	}
}

func TestLoadStripsUTF8BOM(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	mustMkdirAll(t, root)
	path := filepath.Join(root, "AGENTS.md")
	if err := os.WriteFile(path, append([]byte{0xef, 0xbb, 0xbf}, []byte("rules")...), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Files) != 1 || bundle.Files[0].Content != "rules" {
		t.Fatalf("BOM was not removed: %#v", bundle.Files)
	}
}

func TestLoadRejectsProjectInstructionDirectoryLinkOutsideRoot(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	outside := filepath.Join(base, "outside")
	linked := filepath.Join(root, "linked")
	mustMkdirAll(t, root)
	writeInstructions(t, filepath.Join(outside, "AGENTS.md"), "external project injection\n")
	requireDirectoryLink(t, outside, linked)

	bundle, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: linked})
	if err == nil || !strings.Contains(err.Error(), "outside project root") {
		t.Fatalf("expected project directory-link escape error, got bundle=%#v err=%v", bundle, err)
	}
	if strings.Contains(bundle.Content, "external project injection") {
		t.Fatalf("external project instructions reached the prompt: %#v", bundle)
	}
}

func TestLoadAllowsUserInstructionSymlinkOutsideHome(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	outside := filepath.Join(base, "centrally-managed")
	mustMkdirAll(t, root)
	writeInstructions(t, filepath.Join(outside, "AGENTS.md"), "managed user rules\n")
	mustMkdirAll(t, home)
	requireDirectoryLink(t, outside, filepath.Join(home, ".agent"))
	writeInstructions(t, filepath.Join(root, "AGENTS.md"), "project rules\n")

	bundle, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Files) != 2 || bundle.Files[0].Scope != "user" || bundle.Files[0].Content != "managed user rules\n" {
		t.Fatalf("user-level symlink semantics changed: %#v", bundle.Files)
	}
}

func TestLoadRejectsProjectInstructionDirectoryLinkWithinRoot(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	target := filepath.Join(root, ".instructions")
	linked := filepath.Join(root, "linked")
	mustMkdirAll(t, root)
	writeInstructions(t, filepath.Join(target, "AGENTS.md"), "in-root project rules\n")
	requireDirectoryLink(t, target, linked)

	bundle, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: linked})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("in-root project directory link was accepted: bundle=%#v err=%v", bundle, err)
	}
	if strings.Contains(bundle.Content, "in-root project rules") {
		t.Fatalf("linked project instructions reached the prompt: %#v", bundle)
	}
}

func TestLoadRejectsProjectInstructionFileSymlinkWithinRoot(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	home := filepath.Join(base, "home")
	root := filepath.Join(base, "repo")
	mustMkdirAll(t, root)
	secret := filepath.Join(root, ".env")
	if err := os.WriteFile(secret, []byte("API_TOKEN=project-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "AGENTS.md")); err != nil {
		t.Skipf("file symlink unavailable: %v", err)
	}

	bundle, err := Load(Options{HomeDir: home, ProjectRoot: root, CWD: root})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("project AGENTS.md file symlink was accepted: bundle=%#v err=%v", bundle, err)
	}
	if strings.Contains(bundle.Content, "project-secret") {
		t.Fatalf("symlinked secret reached the prompt: %#v", bundle)
	}
}

func writeInstructions(t *testing.T, path, content string) {
	t.Helper()
	mustMkdirAll(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustMkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func requireDirectoryLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return
	} else if runtime.GOOS != "windows" {
		t.Skipf("symbolic links are unavailable on this platform: %v", err)
	}
	out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("create Windows directory junction: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}
