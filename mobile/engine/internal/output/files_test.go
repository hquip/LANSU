package output

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestInputIdentityProtection(t *testing.T) {
	for _, alias := range []string{"same", "relative", "hardlink", "symlink"} {
		t.Run(alias, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "input.dex")
			original := []byte("dex input must be preserved")
			if err := os.WriteFile(input, original, 0600); err != nil {
				t.Fatal(err)
			}
			out := input
			switch alias {
			case "relative":
				t.Chdir(dir)
				out = "input.dex"
			case "hardlink", "symlink":
				out = filepath.Join(dir, "alias.java")
				var err error
				if alias == "hardlink" {
					err = os.Link(input, out)
				} else {
					err = os.Symlink(input, out)
				}
				if err != nil {
					t.Skipf("%s unavailable: %v", alias, err)
				}
			}
			if err := WriteFile(input, out, []byte("output"), 0600); !errors.Is(err, ErrInputOverwrite) {
				t.Fatalf("same input was not rejected: %v", err)
			}
			got, err := os.ReadFile(input)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatalf("input changed: %q, %v", got, err)
			}
		})
	}
}

func TestProtectedInputConcurrentExports(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.dex")
	if err := os.WriteFile(input, []byte("input"), 0600); err != nil {
		t.Fatal(err)
	}
	guard, err := Protect(input)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := filepath.Join(dir, string(rune('a'+i))+".java")
			errs <- guard.WriteFile(path, []byte("source"), 0600)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestUnrelatedOutputIsTruncated(t *testing.T) {
	dir := t.TempDir()
	input, out := filepath.Join(dir, "input.dex"), filepath.Join(dir, "result.java")
	if err := os.WriteFile(input, []byte("input"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, []byte("a much longer old result"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(input, out, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "new" {
		t.Fatalf("output = %q, %v", got, err)
	}
}
