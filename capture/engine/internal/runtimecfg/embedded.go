package runtimecfg

import (
	"fmt"
	"path/filepath"
	"sync"
)

var embeddedState struct {
	sync.RWMutex
	root string
}

func EmbeddedRoot() string {
	embeddedState.RLock()
	defer embeddedState.RUnlock()
	return embeddedState.root
}
func BindEmbeddedRoot(dir string) (func(), error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	embeddedState.Lock()
	defer embeddedState.Unlock()
	if embeddedState.root != "" {
		return nil, fmt.Errorf("an embedded capture instance already owns this process")
	}
	embeddedState.root = absolute
	var once sync.Once
	return func() { once.Do(func() { embeddedState.Lock(); embeddedState.root = ""; embeddedState.Unlock() }) }, nil
}
