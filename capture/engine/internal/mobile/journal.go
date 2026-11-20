package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type savedCapture struct {
	Port                     int
	PreviousProxy            string
	ProxyOwned, ReverseOwned bool
}
type captureJournal struct {
	Version  int
	Sessions map[string]savedCapture
}

// SetCaptureJournal loads recovery intent but does not modify a device.
func (c *Controller) SetCaptureJournal(path string) error {
	root := c.shared()
	root.captureMu.Lock()
	defer root.captureMu.Unlock()
	if len(root.captures) > 0 {
		return errors.New("capture sessions already initialized")
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	root.journalPath = path
	if os.IsNotExist(err) {
		return nil
	}
	if len(data) > 1<<20 {
		return errors.New("capture recovery journal is oversized")
	}
	var journal captureJournal
	if err = json.Unmarshal(data, &journal); err != nil {
		return err
	}
	if journal.Version != 1 || len(journal.Sessions) > 32 {
		return errors.New("invalid capture recovery journal")
	}
	root.captures = map[string]*captureSession{}
	for serial, s := range journal.Sessions {
		if serial == "" || len(serial) > 256 || s.Port < 1 || s.Port > 65535 || len(s.PreviousProxy) > 8192 {
			return errors.New("invalid saved device route")
		}
		root.captures[serial] = &captureSession{port: s.Port, previousProxy: s.PreviousProxy, proxyOwned: s.ProxyOwned, reverseOwned: s.ReverseOwned}
	}
	return nil
}
func (c *Controller) persistCaptureLocked() error {
	root := c.shared()
	if root.journalPath == "" {
		return nil
	}
	journal := captureJournal{Version: 1, Sessions: map[string]savedCapture{}}
	for serial, s := range root.captures {
		journal.Sessions[serial] = savedCapture{s.port, s.previousProxy, s.proxyOwned, s.reverseOwned}
	}
	dir := filepath.Dir(root.journalPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".capture-recovery-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if err = json.NewEncoder(f).Encode(journal); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return replaceJournal(f.Name(), root.journalPath)
}
func (c *Controller) RecoveryStatus() []map[string]any {
	root := c.shared()
	root.captureMu.Lock()
	defer root.captureMu.Unlock()
	out := []map[string]any{}
	for serial, s := range root.captures {
		out = append(out, map[string]any{"serial": serial, "port": s.port, "proxy_owned": s.proxyOwned, "reverse_owned": s.reverseOwned})
	}
	return out
}
func (c *Controller) RecoverCaptures() error { return c.Close() }

func (c *Controller) OwnsCapture(serial string, port int) bool {
	root := c.shared()
	root.captureMu.Lock()
	defer root.captureMu.Unlock()
	session := root.captures[serial]
	return session != nil && session.port == port
}
