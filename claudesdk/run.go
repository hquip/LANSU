package claudesdk

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"xbai/llm"
	"xbai/process"
)

type Tool struct {
	Name        string         `json:"name"`
	Alias       string         `json:"alias"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
	ReadOnly    bool           `json:"read_only"`
}
type Event struct {
	Type      string          `json:"type"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Args      json.RawMessage `json:"args"`
	Text      string          `json:"text"`
	SessionID string          `json:"session_id"`
	Success   bool            `json:"success"`
	Subtype   string          `json:"subtype"`
	Usage     map[string]any  `json:"usage"`
	Turns     int             `json:"turns"`
	Errors    []string        `json:"errors"`
	Error     string          `json:"error"`
}
type Options struct {
	DataDir, SessionID, Model, System, Message, RelayURL, RelayToken string
	MaxTurns, MaxTokens                                              int
	MaxDuration                                                      time.Duration
	Tools                                                            []Tool
	Call                                                             func(context.Context, string, json.RawMessage, string) (any, error)
	Emit                                                             func(Event)
	Stop                                                             func(context.Context) (bool, string, error)
}

func Alias(name string) string {
	if len(name) <= 48 && regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(name) {
		return name
	}
	h := sha256.Sum256([]byte(name))
	return "t_" + hex.EncodeToString(h[:])[:20]
}

func Run(ctx context.Context, opts Options) (Event, error) {
	cfg, err := LoadConfig(opts.DataDir)
	if err != nil {
		return Event{}, err
	}
	entry, err := Extract(opts.DataDir)
	if err != nil {
		return Event{}, err
	}
	if opts.MaxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.MaxDuration)
		defer cancel()
	}
	hash := sha256.Sum256([]byte(opts.SessionID))
	state := filepath.Join(opts.DataDir, "runtime", "claude-sdk", "sessions", hex.EncodeToString(hash[:])[:32])
	for _, dir := range []string{state, filepath.Join(state, "home"), filepath.Join(state, "work"), filepath.Join(state, "config"), filepath.Join(state, "tmp")} {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return Event{}, err
		}
	}
	resumePath := filepath.Join(state, "session.json")
	var resumed struct {
		ID string `json:"id"`
	}
	if raw, e := os.ReadFile(resumePath); e == nil {
		_ = json.Unmarshal(raw, &resumed)
	}
	if resumed.ID != "" && !regexp.MustCompile(`^[a-fA-F0-9-]{36}$`).MatchString(resumed.ID) {
		return Event{}, fmt.Errorf("invalid SDK session reference")
	}
	env := map[string]string{}
	for _, key := range []string{"PATH", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT"} {
		if value := os.Getenv(key); value != "" {
			env[key] = value
		}
	}
	env["HOME"], env["USERPROFILE"] = filepath.Join(state, "home"), filepath.Join(state, "home")
	env["APPDATA"], env["LOCALAPPDATA"] = filepath.Join(state, "home", "AppData", "Roaming"), filepath.Join(state, "home", "AppData", "Local")
	env["TEMP"], env["TMP"], env["TMPDIR"] = filepath.Join(state, "tmp"), filepath.Join(state, "tmp"), filepath.Join(state, "tmp")
	env["CLAUDE_CONFIG_DIR"] = filepath.Join(state, "config")
	for _, key := range []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING"} {
		env[key] = "1"
	}
	env["ANTHROPIC_BASE_URL"], env["ANTHROPIC_API_KEY"] = opts.RelayURL, opts.RelayToken
	env["ANTHROPIC_DEFAULT_SONNET_MODEL"], env["ANTHROPIC_DEFAULT_OPUS_MODEL"], env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = opts.Model, opts.Model, opts.Model
	if opts.MaxTokens > 0 {
		env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = fmt.Sprint(opts.MaxTokens)
	}
	cmd := exec.Command(cfg.Node, entry)
	hideWindow(cmd)
	cmd.Dir = filepath.Join(state, "work")
	// Even the Node host starts without inherited model/OAuth credentials.
	for key, value := range env {
		if key != "ANTHROPIC_API_KEY" && key != "ANTHROPIC_BASE_URL" {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return Event{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Event{}, err
	}
	stderrTail := newBoundedTail(4096, opts.RelayToken)
	cmd.Stderr = stderrTail
	handle, err := process.Start(cmd, 0)
	if err != nil {
		return Event{}, fmt.Errorf("cannot start Claude SDK runtime: %w", err)
	}
	defer handle.Close()
	defer stdin.Close()
	var writeMu sync.Mutex
	write := func(value any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return json.NewEncoder(stdin).Encode(value)
	}
	start := map[string]any{"type": "start", "sdk_entry": cfg.SDKEntry, "cwd": filepath.Join(state, "work"), "env": env, "model": opts.Model, "system": opts.System, "message": opts.Message, "resume": resumed.ID, "max_turns": opts.MaxTurns, "tools": opts.Tools}
	if err = write(start); err != nil {
		handle.Terminate(cmd)
		_ = cmd.Wait()
		return Event{}, err
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			_ = write(map[string]any{"type": "cancel"})
			select {
			case <-finished:
				return
			case <-time.After(2 * time.Second):
				handle.Terminate(cmd)
			}
		case <-finished:
		}
	}()
	var calls sync.WaitGroup
	callCtx, cancelCalls := context.WithCancel(ctx)
	defer cancelCalls()
	semaphore := make(chan struct{}, 4)
	var result Event
	var runErr error
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	for scanner.Scan() {
		var event Event
		if json.Unmarshal(scanner.Bytes(), &event) != nil {
			runErr = fmt.Errorf("invalid SDK runtime frame")
			handle.Terminate(cmd)
			break
		}
		if event.Type == "session" || event.Type == "result" {
			if regexp.MustCompile(`^[a-fA-F0-9-]{36}$`).MatchString(event.SessionID) {
				raw, _ := json.Marshal(map[string]string{"id": event.SessionID})
				if e := os.WriteFile(resumePath, raw, 0600); e != nil {
					runErr = e
					handle.Terminate(cmd)
					break
				}
			}
		}
		if event.Type == "stop_check" {
			calls.Add(1)
			go func(event Event) {
				defer calls.Done()
				var block bool
				var reason string
				var e error
				if opts.Stop != nil {
					block, reason, e = opts.Stop(callCtx)
				}
				if e != nil {
					block = true
					reason = e.Error()
				}
				_ = write(map[string]any{"type": "stop_result", "id": event.ID, "block": block, "reason": reason})
			}(event)
			continue
		}
		if event.Type == "tool_call" {
			calls.Add(1)
			go func(event Event) {
				defer calls.Done()
				select {
				case semaphore <- struct{}{}:
					defer func() { <-semaphore }()
				case <-callCtx.Done():
					return
				}
				var output any
				var e error
				if opts.Call == nil {
					e = fmt.Errorf("tool dispatcher unavailable")
				} else {
					output, e = opts.Call(callCtx, event.Name, event.Args, event.ID)
				}
				if e != nil {
					output = map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": e.Error()}}}
				}
				_ = write(map[string]any{"type": "tool_result", "id": event.ID, "result": output})
			}(event)
			continue
		}
		if opts.Emit != nil {
			opts.Emit(event)
		}
		if event.Type == "result" {
			result = event
			if !event.Success {
				runErr = fmt.Errorf("Claude SDK %s: %s", event.Subtype, strings.Join(event.Errors, "; "))
			}
		}
		if event.Type == "failure" {
			runErr = fmt.Errorf("Claude SDK: %s", event.Error)
		}
	}
	if scanner.Err() != nil {
		runErr = fmt.Errorf("SDK event stream failed: %w", scanner.Err())
		handle.Terminate(cmd)
	}
	stdin.Close()
	waitErr := cmd.Wait()
	cancelCalls()
	calls.Wait()
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	diag := stderrTail.String()
	if runErr != nil {
		if diag != "" && !strings.Contains(runErr.Error(), diag) {
			return result, fmt.Errorf("%w (%s)", runErr, diag)
		}
		return result, runErr
	}
	if result.Type != "result" {
		if diag != "" {
			return result, fmt.Errorf("Claude SDK exited without a final result: %s", diag)
		}
		return result, fmt.Errorf("Claude SDK exited without a final result")
	}
	if waitErr != nil {
		if diag != "" {
			return result, fmt.Errorf("Claude SDK process failed: %w (%s)", waitErr, diag)
		}
		return result, fmt.Errorf("Claude SDK process failed: %w", waitErr)
	}
	return result, nil
}

type boundedTail struct {
	mu     sync.Mutex
	max    int
	secret string
	buf    []byte
}

func newBoundedTail(max int, secret string) *boundedTail {
	return &boundedTail{max: max, secret: secret}
}

func (b *boundedTail) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *boundedTail) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	text := strings.TrimSpace(string(b.buf))
	if text == "" {
		return ""
	}
	if b.secret != "" {
		text = strings.ReplaceAll(text, b.secret, "[relay credential]")
	}
	if len(text) > 1200 {
		text = text[len(text)-1200:]
	}
	return text
}

func Usage(event Event) llm.TokenUsage { return llm.NormalizeUsage(event.Usage) }
