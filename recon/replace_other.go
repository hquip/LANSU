//go:build !windows

package recon

import "os"

func replaceFile(from, to string) error { return os.Rename(from, to) }
