package wxshim

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Args carries everything a shim run may need to hand its child process. The shim
// entry points take raw pointers, so every knob is a string the caller supplies;
// the child parses them into its own argv.
type Args struct {
	RuntimeDir string
	Mode       string
	Config     string
	Arg3       string
	Arg4       string
	This       string
	AppID      string
	Slots      string
	ProductID  int
	LoginUin   string
	LoginUser  string
	Remote     bool
	ThenLaunch bool
	Timeout    time.Duration
}

// flags renders the child's argv, skipping empty knobs so the child keeps its own
// defaults instead of parsing blank strings.
func (a Args) flags() []string {
	out := []string{"-runtime-dir", a.RuntimeDir, "-mode", a.Mode, "-json"}
	for _, pair := range [][2]string{
		{"-config", a.Config},
		{"-arg3", a.Arg3},
		{"-arg4", a.Arg4},
		{"-this", a.This},
		{"-app-id", a.AppID},
		{"-slots", a.Slots},
		{"-login-uin", a.LoginUin},
		{"-login-user", a.LoginUser},
	} {
		if strings.TrimSpace(pair[1]) != "" {
			out = append(out, pair[0], pair[1])
		}
	}
	if a.ProductID > 0 {
		out = append(out, "-product-id", strconvItoa(a.ProductID))
	}
	if a.Remote {
		out = append(out, "-remote")
	}
	if a.ThenLaunch {
		out = append(out, "-then-launch")
	}
	return out
}

func strconvItoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// RunResult is what one shim attempt reported.
type RunResult struct {
	Binary  string `json:"binary"`
	Mode    string `json:"mode"`
	Ran     bool   `json:"ran"`
	ExitOK  bool   `json:"exit_ok"`
	Code    int    `json:"exit_code"`
	Stdout  string `json:"stdout,omitempty"`
	Stderr  string `json:"stderr,omitempty"`
	Report  any    `json:"report,omitempty"`
	Elapsed string `json:"elapsed"`
	Note    string `json:"note"`
}

// runCommand executes cmd and gives up after timeout, returning whatever the
// process wrote before it was killed.
func runCommand(cmd *exec.Cmd, timeout time.Duration) (stdout, stderr string, err error) {
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err = cmd.Start(); err != nil {
		return "", "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(timeout):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
		err = errors.New("timed out")
	}
	return outBuf.String(), errBuf.String(), err
}

// exitCode digs the process exit status out of an exec error.
func exitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// firstJSONLine returns the last non-empty line, which is where the child puts
// its single result object.
func firstJSONLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			var probe map[string]any
			if json.Unmarshal([]byte(line), &probe) == nil {
				return line
			}
		}
	}
	return ""
}

// execCommand and unmarshalJSON keep the Windows-only file free of extra
// imports; both are thin wrappers over the standard library.
func execCommand(name string, args ...string) *exec.Cmd {
	return exec.Command(name, args...)
}

// AgentBinary is the name of the crash-isolated shim runner this package drives.
const AgentBinary = "capx-wxshim.exe"

// FindBinary locates the shim runner: an explicit path wins, then
// CAPX_WXSHIM_BIN, then a copy next to the current executable. A shim slot call
// faults the calling process, so the call has to happen out of process.
func FindBinary(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		if fileExists(trimmed) {
			return trimmed
		}
		return ""
	}
	if fromEnv := strings.TrimSpace(os.Getenv("CAPX_WXSHIM_BIN")); fromEnv != "" {
		if fileExists(fromEnv) {
			return fromEnv
		}
		return ""
	}
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	sibling := filepath.Join(filepath.Dir(self), AgentBinary)
	if fileExists(sibling) {
		return sibling
	}
	return ""
}

// fileExists reports whether path names a regular file.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func unmarshalJSON(s string, dst any) error {
	return json.Unmarshal([]byte(s), dst)
}
