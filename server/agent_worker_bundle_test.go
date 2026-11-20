package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSideBySideWorkerDoesNotRewriteCustomPaths(t *testing.T) {
	root := t.TempDir()
	bundleDir := filepath.Join(root, "closed-loop")
	if err := os.Mkdir(bundleDir, 0755); err != nil {
		t.Fatal(err)
	}
	bundled := filepath.Join(bundleDir, "xbai-worker-linux")
	legacy := filepath.Join(root, "xbai-worker-linux")
	custom := filepath.Join(root, "custom", "xbai-worker-linux")
	if got := preferBundledWorker(legacy, bundled); got != legacy {
		t.Fatal("missing bundled worker changed runtime path")
	}
	if err := os.WriteFile(bundled, []byte("synthetic worker identity"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := preferBundledWorker(legacy, bundled); got != bundled {
		t.Fatal("side-by-side bundle did not select its own worker")
	}
	if got := preferBundledWorker(custom, bundled); got != custom {
		t.Fatal("explicit custom worker path was rewritten")
	}
}
