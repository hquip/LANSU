//go:build linux

package backgroundprocess

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func WatchMemory(pid int, limit int64, kill func()) *MemoryWatch {
	if limit <= 0 {
		return nil
	}
	w := &MemoryWatch{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-w.stop:
				return
			case <-ticker.C:
				var rss, pss int64
				var pids []string
				entries, _ := os.ReadDir("/proc")
				for _, e := range entries {
					if _, err := strconv.Atoi(e.Name()); err != nil {
						continue
					}
					b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
					if err != nil {
						continue
					}
					text := string(b)
					end := strings.LastIndex(text, ")")
					if end < 0 {
						continue
					}
					fields := strings.Fields(text[end+1:])
					if len(fields) <= 21 {
						continue
					}
					group, _ := strconv.Atoi(fields[2])
					if group != pid {
						continue
					}
					pages, _ := strconv.ParseInt(fields[21], 10, 64)
					rss += pages * int64(os.Getpagesize())
					pids = append(pids, e.Name())
				}
				if rss <= limit {
					continue
				}
				complete := true
				for _, p := range pids {
					b, err := os.ReadFile(filepath.Join("/proc", p, "smaps_rollup"))
					if err != nil {
						complete = false
						break
					}
					found := false
					for _, line := range strings.Split(string(b), "\n") {
						if strings.HasPrefix(line, "Pss:") {
							f := strings.Fields(line)
							if len(f) > 1 {
								n, _ := strconv.ParseInt(f[1], 10, 64)
								pss += n * 1024
								found = true
							}
						}
					}
					if !found {
						complete = false
					}
				}
				if !complete {
					pss = rss
				}
				if pss > limit {
					w.exceeded.Store(true)
					kill()
					return
				}
			}
		}
	}()
	return w
}
