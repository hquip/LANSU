package wxapp

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func appExPIDs(group int, binary string) []int {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-axw", "-o", "pid=,pgid=,comm=").Output()
	if err != nil {
		return nil
	}
	return parseAppExPIDs(string(out), group, binary)
}

func parseAppExPIDs(output string, group int, binary string) []int {
	var pids []int
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}
		pid, err := strconv.Atoi(parts[0])
		if err != nil || pid <= 1 || parts[1] != strconv.Itoa(group) {
			continue
		}
		_, proc, _ := strings.Cut(line, parts[0])
		_, proc, _ = strings.Cut(strings.TrimSpace(proc), parts[1])
		if filepath.Clean(strings.TrimSpace(proc)) == binary {
			pids = append(pids, pid)
		}
	}
	return pids
}

func darwinOwnsCDP(pids []int, port int) bool {
	if len(pids) == 0 || port <= 0 {
		return false
	}
	ids := make([]string, 0, len(pids))
	for _, pid := range pids {
		ids = append(ids, strconv.Itoa(pid))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-a", "-p", strings.Join(ids, ","), fmt.Sprintf("-iTCP:%d", port), "-sTCP:LISTEN", "-Fn").Output()
	if err != nil {
		return false
	}
	var listeners []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "n") {
			listeners = append(listeners, line[1:])
		}
	}
	return len(listeners) == 1 && listeners[0] == fmt.Sprintf("127.0.0.1:%d", port)
}
