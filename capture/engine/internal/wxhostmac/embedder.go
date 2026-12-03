//go:build darwin

package wxhostmac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type EmbedderEvent struct {
	Callback  string  `json:"callback"`
	ElapsedMS int64   `json:"elapsed_ms"`
	Connected *bool   `json:"connected,omitempty"`
	ErrorCode *int    `json:"error_code,omitempty"`
	RequestID *uint32 `json:"request_id,omitempty"`
	Method    *int    `json:"method,omitempty"`
	Size      uint32  `json:"size,omitempty"`
	HexHead   string  `json:"hex_head,omitempty"`
}

type EmbedderAttempt struct {
	ModulePath      string          `json:"module_path"`
	Callbacks       []EmbedderEvent `json:"callbacks"`
	ChildPIDs       []int           `json:"child_pids"`
	ProcessLaunched bool            `json:"process_launched"`
	Connected       bool            `json:"connected"`
	Established     bool            `json:"established"`
	TimedOut        bool            `json:"timed_out"`
	WorkerError     string          `json:"worker_error,omitempty"`
	NativeStderr    string          `json:"native_stderr,omitempty"`
}

type EmbedderObs struct {
	Attempts []EmbedderAttempt `json:"attempts"`
}

const EmbedderWorkerMode = "embed-worker"

const embedTimeoutEnv = "CAPX_WMPF_MAC_EMBED_TIMEOUT"

func embedderModule(rt Runtime) string {
	return filepath.Join(rt.AppExPath, "Contents", "MacOS", "WeChatAppEx")
}

// StartEmbedder runs the executable in a fresh capx-wxshim worker so a native
// crash or hang cannot prevent the parent from reporting its observations.
func StartEmbedder(ctx context.Context, rt Runtime, timeout time.Duration) (EmbedderObs, error) {
	obs := EmbedderObs{Attempts: []EmbedderAttempt{}}
	self, err := os.Executable()
	if err != nil {
		return obs, err
	}
	attempt := runEmbedderWorker(ctx, self, rt, timeout)
	obs.Attempts = append(obs.Attempts, attempt)
	if err := ctx.Err(); err != nil {
		return obs, err
	}
	if attempt.Established && attempt.WorkerError == "" {
		return obs, nil
	}
	return obs, errors.New("no mmmojo worker established a connection to WeChatAppEx")
}

func runEmbedderWorker(parent context.Context, self string, rt Runtime, timeout time.Duration) EmbedderAttempt {
	attempt := EmbedderAttempt{ModulePath: embedderModule(rt), Callbacks: []EmbedderEvent{}, ChildPIDs: []int{}}
	ctx, cancel := context.WithTimeout(parent, timeout+20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-mode", EmbedderWorkerMode, "-runtime-dir", rt.AppPath)
	cmd.Env = append(os.Environ(), embedTimeoutEnv+"="+timeout.String())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, runErr := cmd.Output()
	if err := json.Unmarshal(stdout, &attempt); err != nil {
		attempt.WorkerError = fmt.Sprintf("worker did not return an observation: %v", err)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		attempt.TimedOut = true
		attempt.WorkerError = fmt.Sprintf("worker timed out: %v", runErr)
	} else if ctx.Err() != nil {
		attempt.WorkerError = ctx.Err().Error()
	} else if runErr != nil && attempt.WorkerError == "" {
		attempt.WorkerError = runErr.Error()
	} else if runErr != nil {
		attempt.WorkerError = fmt.Sprintf("%v: %s", runErr, attempt.WorkerError)
	}
	attempt.NativeStderr = strings.TrimSpace(stderr.String())
	return attempt
}

// WriteEmbedderWorker runs the requested attempt and writes its result on stdout.
func WriteEmbedderWorker(rt Runtime) error {
	timeout, parseErr := time.ParseDuration(os.Getenv(embedTimeoutEnv))
	if parseErr != nil || timeout <= 0 {
		return errors.New("invalid embedder worker timeout")
	}
	attempt, err := runEmbedderAttempt(rt, timeout)
	if err != nil {
		attempt.WorkerError = err.Error()
	}
	return json.NewEncoder(os.Stdout).Encode(attempt)
}

func sampleChildPIDs(obs *EmbedderAttempt) {
	output, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,ppid=,comm=").Output()
	if err != nil {
		return
	}
	for _, pid := range directAppExChildren(string(output), os.Getpid()) {
		if !containsPID(obs.ChildPIDs, pid) {
			obs.ChildPIDs = append(obs.ChildPIDs, pid)
		}
	}
}

func containsPID(pids []int, pid int) bool {
	for _, p := range pids {
		if p == pid {
			return true
		}
	}
	return false
}

func directAppExChildren(output string, parentPID int) []int {
	var pids []int
	for _, line := range strings.Split(output, "\n") {
		pidText, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		ppidText, command, _ := strings.Cut(strings.TrimSpace(rest), " ")
		pid, pidErr := strconv.Atoi(pidText)
		ppid, ppidErr := strconv.Atoi(ppidText)
		if pidErr == nil && ppidErr == nil && ppid == parentPID && filepath.Base(strings.TrimSpace(command)) == "WeChatAppEx" {
			pids = append(pids, pid)
		}
	}
	return pids
}
