package research

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

//go:embed sources
var helperSources embed.FS

// ExtractSources exports maintenance sources only. It never executes them.
func ExtractSources(dataDir string) (string, error) {
	hash := sha256.New()
	err := fs.WalkDir(helperSources, "sources", func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		body, err := helperSources.ReadFile(path)
		if err != nil {
			return err
		}
		hash.Write([]byte(path))
		hash.Write(body)
		return nil
	})
	if err != nil {
		return "", err
	}
	root := filepath.Join(dataDir, "runtime", "research", "sources", hex.EncodeToString(hash.Sum(nil))[:16])
	err = fs.WalkDir(helperSources, "sources", func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		rel, err := filepath.Rel("sources", path)
		if err != nil {
			return err
		}
		target := filepath.Join(root, rel)
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		body, err := helperSources.ReadFile(path)
		if err != nil {
			return err
		}
		if old, e := os.ReadFile(target); e == nil && bytes.Equal(old, body) {
			return nil
		}
		file, err := os.CreateTemp(filepath.Dir(target), ".research-*")
		if err != nil {
			return err
		}
		defer os.Remove(file.Name())
		if _, err = file.Write(body); err != nil {
			file.Close()
			return err
		}
		if err = file.Close(); err != nil {
			return err
		}
		for i := 0; i < 20; i++ {
			if err = os.Rename(file.Name(), target); err == nil {
				return nil
			}
			if old, e := os.ReadFile(target); e == nil && bytes.Equal(old, body) {
				return nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		return err
	})
	return root, err
}
