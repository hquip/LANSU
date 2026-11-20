//go:build !windows

package mobile

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func constrainMemory(command *exec.Cmd) (func(), error) {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				body, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", command.Process.Pid))
				if err != nil {
					continue
				}
				for _, line := range strings.Split(string(body), "\n") {
					if strings.HasPrefix(line, "VmRSS:") {
						fields := strings.Fields(line)
						if len(fields) > 1 {
							kb, _ := strconv.ParseUint(fields[1], 10, 64)
							if kb > 1<<20 {
								command.Process.Kill()
								return
							}
						}
					}
				}
			}
		}
	}()
	return func() { close(done) }, nil
}
