//go:build !windows

package mobile

import "os"

func replaceJournal(from, to string) error { return os.Rename(from, to) }
