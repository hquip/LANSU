package filesystem

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// PrivateDir rejects redirects in the controlled directory chain and creates
// owner-only directories. Call again immediately before persistent I/O.
func PrivateDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	var chain []string
	for p := abs; ; p = filepath.Dir(p) {
		chain = append(chain, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		info, e := os.Lstat(p)
		if errors.Is(e, os.ErrNotExist) {
			if e = os.Mkdir(p, 0700); e != nil && !errors.Is(e, os.ErrExist) {
				return "", e
			}
			info, e = os.Lstat(p)
		}
		if e != nil {
			return "", e
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("private directory is not a non-symlink directory: %s", p)
		}
		canonical, e := Canonical(p)
		if e != nil {
			return "", e
		}
		rel, e := filepath.Rel(p, canonical)
		if e != nil || rel != "." {
			return "", fmt.Errorf("private directory redirects: %s", p)
		}
	}
	if err := os.Chmod(abs, 0700); err != nil {
		return "", err
	}
	return abs, nil
}
