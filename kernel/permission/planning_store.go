package permission

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"xbai/internal/filesystem"
)

func PersistentPlanning(root string, start bool, approve PlanApprover) (*Planning, error) {
	root, err := filesystem.PrivateDir(root)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(root, "planning.json")
	p := NewPlanning(start, approve)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 4096 {
			return nil, fmt.Errorf("invalid planning checkpoint")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var v struct {
			Planning bool `json:"planning"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, err
		}
		p.readonly = p.readonly || v.Planning
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	p.persist = func(plan bool) error {
		if _, err := filesystem.PrivateDir(root); err != nil {
			return err
		}
		b, _ := json.Marshal(map[string]bool{"planning": plan})
		f, err := os.CreateTemp(root, ".planning-*.tmp")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		if err = f.Chmod(0600); err == nil {
			_, err = f.Write(b)
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		return os.Rename(f.Name(), path)
	}
	return p, nil
}
