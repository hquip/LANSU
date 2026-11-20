package embedded

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	protected "lansu/mobileengine/internal/output"
)

func TestClassOutputPreservesInput(t *testing.T) {
	original, err := os.ReadFile(filepath.Join("..", "testdata", "Test.dex"))
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"same", "hardlink"} {
		t.Run(alias, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "input.dex")
			if err := os.WriteFile(input, original, 0600); err != nil {
				t.Fatal(err)
			}
			out := input
			if alias == "hardlink" {
				out = filepath.Join(dir, "alias.java")
				if err := os.Link(input, out); err != nil {
					t.Skipf("hard links unavailable: %v", err)
				}
			}
			_, err := Execute(context.Background(), Request{Action: "class", Path: input, Class: "Test", Output: out}, nil)
			if !errors.Is(err, protected.ErrInputOverwrite) {
				t.Fatalf("input output was not rejected: %v", err)
			}
			got, err := os.ReadFile(input)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatalf("input changed: %v", err)
			}
		})
	}
}
