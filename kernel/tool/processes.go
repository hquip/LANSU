package tool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	process "xbai/internal/process"
	"xbai/internal/processtree"
)

type ProcessManager struct {
	mu      sync.Mutex
	owner   string
	jobs    map[string]*commandJob
	closed  bool
	notices []string
}
type commandJob struct {
	mu          sync.Mutex
	inputMu     sync.Mutex
	id, command string
	data        []byte
	emit        func(ProgressInfo)
	emitBuf     []byte
	lastEmit    time.Time
	cmd         *exec.Cmd
	tree        processtree.Handle
	stdin       io.WriteCloser
	done        chan struct{}
	err         error
	started     time.Time
}
type jobWriter struct{ job *commandJob }

const (
	streamEmitInterval = 350 * time.Millisecond
	streamEmitBytes    = 1024
	streamEmitMaxChunk = 2048
)

func trimUTF8Chunk(b []byte, maxBytes int) string {
	if len(b) > maxBytes {
		b = b[len(b)-maxBytes:]
		for len(b) > 0 && !utf8.RuneStart(b[0]) {
			b = b[1:]
		}
	}
	return strings.TrimSpace(string(b))
}

func (w jobWriter) Write(data []byte) (int, error) {
	w.job.mu.Lock()
	n := len(data)
	chunk := data
	if len(chunk) > 8<<20 {
		chunk = chunk[len(chunk)-(8<<20):]
	}
	w.job.data = append(w.job.data, chunk...)
	if len(w.job.data) > 8<<20 {
		w.job.data = append([]byte(nil), w.job.data[len(w.job.data)-(8<<20):]...)
	}
	var emitFn func(ProgressInfo)
	var emitMsg string
	if w.job.emit != nil && len(data) > 0 {
		w.job.emitBuf = append(w.job.emitBuf, data...)
		if len(w.job.emitBuf) > streamEmitMaxChunk*2 {
			w.job.emitBuf = append([]byte(nil), w.job.emitBuf[len(w.job.emitBuf)-streamEmitMaxChunk:]...)
		}
		now := time.Now()
		if len(w.job.emitBuf) >= streamEmitBytes || w.job.lastEmit.IsZero() || now.Sub(w.job.lastEmit) >= streamEmitInterval {
			emitMsg = trimUTF8Chunk(w.job.emitBuf, streamEmitMaxChunk)
			w.job.emitBuf = nil
			w.job.lastEmit = now
			emitFn = w.job.emit
		}
	}
	w.job.mu.Unlock()
	if emitFn != nil && emitMsg != "" {
		emitFn(ProgressInfo{Message: emitMsg})
	}
	return n, nil
}

func (j *commandJob) flushEmit() {
	j.mu.Lock()
	emitFn := j.emit
	var emitMsg string
	if emitFn != nil && len(j.emitBuf) > 0 {
		emitMsg = trimUTF8Chunk(j.emitBuf, streamEmitMaxChunk)
		j.emitBuf = nil
		j.lastEmit = time.Now()
	}
	j.mu.Unlock()
	if emitFn != nil && emitMsg != "" {
		emitFn(ProgressInfo{Message: emitMsg})
	}
}
func NewProcessManager(owner string) *ProcessManager {
	return &ProcessManager{owner: owner, jobs: map[string]*commandJob{}}
}
func (m *ProcessManager) Start(ctx context.Context, command, dir string, env []string, interactive bool) (string, error) {
	return m.StartWithEmit(ctx, command, dir, env, interactive, nil)
}
func (m *ProcessManager) StartWithEmit(ctx context.Context, command, dir string, env []string, interactive bool, emit func(ProgressInfo)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", fmt.Errorf("session process manager closed")
	}
	active := 0
	var finished []*commandJob
	for _, job := range m.jobs {
		select {
		case <-job.done:
			finished = append(finished, job)
		default:
			active++
		}
	}
	// Evict oldest finished jobs once the finished cache exceeds 32 entries so
	// long sessions executing hundreds of foreground Bash commands never hit
	// the 128-entry cap or retain gigabytes of completed output buffers.
	const maxFinishedJobsRetained = 32
	if len(finished) > maxFinishedJobsRetained {
		sort.Slice(finished, func(i, j int) bool {
			return finished[i].started.Before(finished[j].started)
		})
		for _, old := range finished[:len(finished)-maxFinishedJobsRetained] {
			delete(m.jobs, old.id)
		}
	}
	if active >= 16 || len(m.jobs) >= 128 {
		return "", fmt.Errorf("session process limit reached")
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(nonce[:])
	cmd, initial, cleanup, err := commandForShell(command, dir, interactive)
	if err != nil {
		return "", err
	}
	cmd.Dir = dir
	cmd.Env = commandEnvironment(env)
	job := &commandJob{id: id, command: command, emit: emit, cmd: cmd, done: make(chan struct{}), started: time.Now()}
	writer := jobWriter{job}
	var ptyMaster *os.File
	var closeSlave func()
	usingPTY := false
	if interactive {
		if master, slaveClose, ok := attachInteractivePTY(cmd); ok {
			ptyMaster = master
			closeSlave = slaveClose
			job.stdin = master
			usingPTY = true
		}
	}
	if !usingPTY {
		cmd.Stdout = writer
		cmd.Stderr = writer
		if interactive {
			input, err := cmd.StdinPipe()
			if err != nil {
				cleanup()
				return "", err
			}
			job.stdin = input
		}
	}
	tree, err := processtree.Start(cmd, process.MemoryLimit(ctx))
	if err != nil {
		if closeSlave != nil {
			closeSlave()
		}
		if ptyMaster != nil {
			_ = ptyMaster.Close()
		}
		cleanup()
		return "", err
	}
	if closeSlave != nil {
		closeSlave()
	}
	var ptyReadDone chan struct{}
	if ptyMaster != nil {
		ptyReadDone = make(chan struct{})
		go func() {
			defer close(ptyReadDone)
			_, _ = io.Copy(writer, ptyMaster)
		}()
	}
	job.tree = tree
	m.jobs[id] = job
	go func() {
		err := cmd.Wait()
		if ptyMaster != nil {
			// Allow the PTY reader goroutine to drain any final buffered bytes
			// before closing the master descriptor (guards against grandchildren
			// holding the slave FD open indefinitely).
			select {
			case <-ptyReadDone:
			case <-time.After(250 * time.Millisecond):
			}
			_ = ptyMaster.Close()
			<-ptyReadDone
		}
		cleanup()
		job.flushEmit()
		job.mu.Lock()
		job.err = err
		job.mu.Unlock()
		tree.Close()
		close(job.done)
		m.mu.Lock()
		m.notices = append(m.notices, "Process "+id+" finished")
		m.mu.Unlock()
	}()
	if interactive && initial != "" {
		_, _ = io.WriteString(job.stdin, initial)
	}
	return id, nil
}
func (m *ProcessManager) find(id string) (*commandJob, error) {
	if m == nil {
		return nil, fmt.Errorf("background execution unavailable")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	job := m.jobs[id]
	if job == nil {
		return nil, fmt.Errorf("process does not belong to this session")
	}
	return job, nil
}
func (m *ProcessManager) Read(id string) (map[string]any, error) {
	job, err := m.find(id)
	if err != nil {
		return nil, err
	}
	job.mu.Lock()
	defer job.mu.Unlock()
	done := false
	select {
	case <-job.done:
		done = true
	default:
	}
	exit := ""
	if job.err != nil {
		exit = job.err.Error()
	}
	return map[string]any{"id": id, "command": job.command, "output": string(job.data), "done": done, "error": exit, "started_at": job.started}, nil
}
func (m *ProcessManager) Wait(ctx context.Context, id string, timeout time.Duration) (map[string]any, error) {
	job, err := m.find(id)
	if err != nil {
		return nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		m.Stop(id)
		return nil, ctx.Err()
	case <-job.done:
	case <-timer.C:
	}
	return m.Read(id)
}
func (m *ProcessManager) Send(id, text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return m.SendContext(ctx, id, text)
}
func (m *ProcessManager) SendContext(ctx context.Context, id, text string) error {
	job, err := m.find(id)
	if err != nil {
		return err
	}
	if job.stdin == nil {
		return fmt.Errorf("process input is not interactive")
	}
	if len(text) > 1<<20 {
		return fmt.Errorf("interactive input exceeds limit")
	}
	done := make(chan error, 1)
	go func() {
		job.inputMu.Lock()
		defer job.inputMu.Unlock()
		_, err := io.WriteString(job.stdin, text)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = m.Stop(id)
		<-done
		return ctx.Err()
	}
}
func (m *ProcessManager) Stop(id string) error {
	job, err := m.find(id)
	if err != nil {
		return err
	}
	select {
	case <-job.done:
		return nil
	default:
	}
	job.tree.Terminate(job.cmd)
	<-job.done
	return nil
}
func (m *ProcessManager) List() []map[string]any {
	m.mu.Lock()
	ids := []string{}
	for id := range m.jobs {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	sort.Strings(ids)
	out := []map[string]any{}
	for _, id := range ids {
		if value, err := m.Read(id); err == nil {
			out = append(out, value)
		}
	}
	return out
}
func (m *ProcessManager) DrainNotifications() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]string(nil), m.notices...)
	m.notices = nil
	return out
}
func (m *ProcessManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.closed = true
	ids := []string{}
	for id := range m.jobs {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.Stop(id)
	}
	return nil
}
