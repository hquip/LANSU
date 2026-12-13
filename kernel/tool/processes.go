package tool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"sync"
	"time"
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
	cmd         *exec.Cmd
	tree        processtree.Handle
	stdin       io.WriteCloser
	done        chan struct{}
	err         error
	started     time.Time
}
type jobWriter struct{ job *commandJob }

func (w jobWriter) Write(data []byte) (int, error) {
	w.job.mu.Lock()
	defer w.job.mu.Unlock()
	n := len(data)
	if len(data) > 8<<20 {
		data = data[len(data)-(8<<20):]
	}
	w.job.data = append(w.job.data, data...)
	if len(w.job.data) > 8<<20 {
		w.job.data = append([]byte(nil), w.job.data[len(w.job.data)-(8<<20):]...)
	}
	return n, nil
}
func NewProcessManager(owner string) *ProcessManager {
	return &ProcessManager{owner: owner, jobs: map[string]*commandJob{}}
}
func (m *ProcessManager) Start(ctx context.Context, command, dir string, env []string, interactive bool) (string, error) {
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
	job := &commandJob{id: id, command: command, cmd: cmd, done: make(chan struct{}), started: time.Now()}
	writer := jobWriter{job}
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
	tree, err := processtree.Start(cmd, process.MemoryLimit(ctx))
	if err != nil {
		cleanup()
		return "", err
	}
	job.tree = tree
	m.jobs[id] = job
	go func() {
		err := cmd.Wait()
		cleanup()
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
