package orchestrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxScriptSteps   = 32
	defaultMaxScriptBytes   = 256 << 10 // 256 KiB per step output
	defaultScriptStepTimout = 30 * time.Second
)

// ToolInvoker executes a single allowlisted tool call with JSON arguments.
type ToolInvoker func(ctx context.Context, toolName string, args json.RawMessage) (string, error)

// ExtractSpec filters and shrinks a step's raw tool output before passing it
// to downstream steps or returning it to the model.
type ExtractSpec struct {
	JSONPath string `json:"json_path,omitempty"` // dot/index path into JSON output, e.g. "data.items.0.id"
	Regex    string `json:"regex,omitempty"`     // RE2 regex; returns capture group 1 (if present) or full match per hit
	Grep     string `json:"grep,omitempty"`      // case-insensitive substring line filter
	MaxLines int    `json:"max_lines,omitempty"`
	MaxChars int    `json:"max_chars,omitempty"`
}

// StepSpec describes one declarative step inside a codemode Script.
type StepSpec struct {
	ID              string          `json:"id"`
	Tool            string          `json:"tool"`
	Args            json.RawMessage `json:"args,omitempty"`
	When            string          `json:"when,omitempty"` // "", "always", "on_success", "on_error", "if_not_empty:<step>", "if_contains:<step>:<substr>"
	ContinueOnError bool            `json:"continue_on_error,omitempty"`
	TimeoutSeconds  int             `json:"timeout_seconds,omitempty"`
	Extract         *ExtractSpec    `json:"extract,omitempty"`
}

// Script is an allowlisted multi-step tool orchestration plan.
type Script struct {
	Name  string            `json:"name,omitempty"`
	Vars  map[string]string `json:"vars,omitempty"`
	Steps []StepSpec        `json:"steps"`
}

// StepTrace records exact inputs, outputs, timing, and status of one step.
type StepTrace struct {
	ID         string        `json:"id"`
	Tool       string        `json:"tool"`
	Args       string        `json:"args,omitempty"`
	Output     string        `json:"output,omitempty"`
	Error      string        `json:"error,omitempty"`
	Skipped    bool          `json:"skipped,omitempty"`
	SkipReason string        `json:"skip_reason,omitempty"`
	Duration   time.Duration `json:"duration"`
	DurationMS int64         `json:"duration_ms"`
}

// RunResult summarizes a codemode script execution.
type RunResult struct {
	ScriptName  string      `json:"script_name,omitempty"`
	Succeeded   bool        `json:"succeeded"`
	FinalOutput string      `json:"final_output,omitempty"`
	Error       string      `json:"error,omitempty"`
	DurationMS  int64       `json:"duration_ms"`
	Traces      []StepTrace `json:"traces"`
}

// ScriptRunnerConfig bounds and constrains codemode script execution.
// Execution fails closed unless AllowedTools explicitly lists every tool used.
type ScriptRunnerConfig struct {
	AllowedTools   []string
	MaxSteps       int
	MaxOutputBytes int
	DefaultTimeout time.Duration
	Invoker        ToolInvoker
}

// ScriptRunner executes allowlisted multi-step tool pipelines with single-pass
// template interpolation between step outputs and bounded resources.
type ScriptRunner struct {
	allowed        map[string]struct{}
	maxSteps       int
	maxOutputBytes int
	defaultTimeout time.Duration
	invoker        ToolInvoker
}

// NewScriptRunner constructs a fail-closed codemode ScriptRunner.
func NewScriptRunner(cfg ScriptRunnerConfig) (*ScriptRunner, error) {
	if cfg.Invoker == nil {
		return nil, errors.New("script runner requires a non-nil ToolInvoker")
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedTools))
	for _, name := range cfg.AllowedTools {
		name = strings.TrimSpace(name)
		if name != "" {
			allowed[name] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("script runner requires at least one allowlisted tool")
	}
	maxSteps := cfg.MaxSteps
	if maxSteps <= 0 {
		maxSteps = defaultMaxScriptSteps
	}
	maxOut := cfg.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultMaxScriptBytes
	}
	timeout := cfg.DefaultTimeout
	if timeout <= 0 {
		timeout = defaultScriptStepTimout
	}
	return &ScriptRunner{
		allowed:        allowed,
		maxSteps:       maxSteps,
		maxOutputBytes: maxOut,
		defaultTimeout: timeout,
		invoker:        cfg.Invoker,
	}, nil
}

// Validate checks script structure and allowlist policy before executing any step.
func (r *ScriptRunner) Validate(script Script) error {
	if r == nil {
		return errors.New("script runner is nil")
	}
	if len(script.Steps) == 0 {
		return errors.New("script has no steps")
	}
	if len(script.Steps) > r.maxSteps {
		return fmt.Errorf("script has %d steps, exceeding max_steps=%d", len(script.Steps), r.maxSteps)
	}
	seenIDs := make(map[string]struct{}, len(script.Steps))
	for i, step := range script.Steps {
		id := strings.TrimSpace(step.ID)
		if id == "" {
			return fmt.Errorf("step %d missing id", i)
		}
		if _, dup := seenIDs[id]; dup {
			return fmt.Errorf("duplicate step id %q", id)
		}
		seenIDs[id] = struct{}{}
		toolName := strings.TrimSpace(step.Tool)
		if toolName == "" {
			return fmt.Errorf("step %q missing tool name", id)
		}
		if _, ok := r.allowed[toolName]; !ok {
			return fmt.Errorf("step %q references non-allowlisted tool %q", id, toolName)
		}
		if len(step.Args) > 0 && !json.Valid(step.Args) {
			return fmt.Errorf("step %q args is not valid JSON", id)
		}
	}
	return nil
}

// Run validates and executes script sequentially, wiring outputs from prior
// steps into subsequent steps via `{{steps.<id>.output}}` and `{{vars.<key>}}`.
func (r *ScriptRunner) Run(ctx context.Context, script Script) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	res := RunResult{ScriptName: script.Name}
	if err := r.Validate(script); err != nil {
		res.Error = err.Error()
		return res, err
	}
	startAll := time.Now()
	outputs := make(map[string]string, len(script.Steps))
	stepFailed := make(map[string]bool, len(script.Steps))
	hadError := false

	for _, step := range script.Steps {
		if err := ctx.Err(); err != nil {
			res.Error = err.Error()
			res.DurationMS = time.Since(startAll).Milliseconds()
			return res, err
		}
		runStep, skipReason := shouldRunStep(step.When, hadError, outputs, stepFailed)
		if !runStep {
			res.Traces = append(res.Traces, StepTrace{
				ID:         step.ID,
				Tool:       step.Tool,
				Skipped:    true,
				SkipReason: skipReason,
			})
			continue
		}
		renderedArgs, renderErr := renderJSONArgs(step.Args, script.Vars, outputs)
		if renderErr != nil {
			res.Error = fmt.Sprintf("step %q render args: %v", step.ID, renderErr)
			res.Traces = append(res.Traces, StepTrace{
				ID:    step.ID,
				Tool:  step.Tool,
				Error: res.Error,
			})
			res.DurationMS = time.Since(startAll).Milliseconds()
			return res, errors.New(res.Error)
		}
		timeout := r.defaultTimeout
		if step.TimeoutSeconds > 0 {
			timeout = time.Duration(step.TimeoutSeconds) * time.Second
		}
		stepCtx, cancel := context.WithTimeout(ctx, timeout)
		stepStart := time.Now()
		out, callErr := r.invoker(stepCtx, step.Tool, renderedArgs)
		stepDur := time.Since(stepStart)
		cancel()

		if callErr == nil && step.Extract != nil {
			filtered, extractErr := applyStepExtract(out, step.Extract)
			if extractErr != nil {
				callErr = fmt.Errorf("extract: %w", extractErr)
			} else {
				out = filtered
			}
		}
		if len(out) > r.maxOutputBytes {
			out = out[:r.maxOutputBytes] + "\n...[truncated]"
		}
		trace := StepTrace{
			ID:         step.ID,
			Tool:       step.Tool,
			Args:       string(renderedArgs),
			Output:     out,
			Duration:   stepDur,
			DurationMS: stepDur.Milliseconds(),
		}
		if callErr != nil {
			trace.Error = callErr.Error()
			stepFailed[step.ID] = true
			hadError = true
			res.Traces = append(res.Traces, trace)
			if !step.ContinueOnError {
				res.Error = fmt.Sprintf("step %q (%s) failed: %v", step.ID, step.Tool, callErr)
				res.DurationMS = time.Since(startAll).Milliseconds()
				return res, callErr
			}
			continue
		}
		outputs[step.ID] = out
		res.FinalOutput = out
		res.Traces = append(res.Traces, trace)
	}

	res.Succeeded = true
	res.DurationMS = time.Since(startAll).Milliseconds()
	return res, nil
}

func shouldRunStep(when string, hadError bool, outputs map[string]string, stepFailed map[string]bool) (bool, string) {
	when = strings.TrimSpace(when)
	switch {
	case when == "" || when == "on_success":
		if hadError {
			return false, "previous step failed"
		}
		return true, ""
	case when == "always":
		return true, ""
	case when == "on_error":
		if !hadError {
			return false, "no prior error"
		}
		return true, ""
	case strings.HasPrefix(when, "if_not_empty:"):
		ref := strings.TrimSpace(strings.TrimPrefix(when, "if_not_empty:"))
		if strings.TrimSpace(outputs[ref]) == "" || stepFailed[ref] {
			return false, fmt.Sprintf("step %q output is empty", ref)
		}
		return true, ""
	case strings.HasPrefix(when, "if_contains:"):
		body := strings.TrimPrefix(when, "if_contains:")
		colon := strings.IndexByte(body, ':')
		if colon <= 0 {
			return false, "invalid if_contains condition"
		}
		ref := strings.TrimSpace(body[:colon])
		substr := body[colon+1:]
		if stepFailed[ref] || !strings.Contains(outputs[ref], substr) {
			return false, fmt.Sprintf("step %q output did not contain %q", ref, substr)
		}
		return true, ""
	default:
		return false, fmt.Sprintf("unsupported when condition %q", when)
	}
}

func renderJSONArgs(raw json.RawMessage, vars, outputs map[string]string) (json.RawMessage, error) {
	if len(raw) == 0 {
		return json.RawMessage(`{}`), nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	resolved := interpolateValue(parsed, vars, outputs)
	encoded, err := json.Marshal(resolved)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

func interpolateValue(v any, vars, outputs map[string]string) any {
	switch val := v.(type) {
	case string:
		return interpolateStringSinglePass(val, vars, outputs)
	case []any:
		out := make([]any, len(val))
		for i := range val {
			out[i] = interpolateValue(val[i], vars, outputs)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[k] = interpolateValue(item, vars, outputs)
		}
		return out
	default:
		return v
	}
}

func interpolateStringSinglePass(s string, vars, outputs map[string]string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '{' && i+1 < len(s) && s[i+1] == '{' {
			if closeIdx := strings.Index(s[i+2:], "}}"); closeIdx >= 0 {
				expr := strings.TrimSpace(s[i+2 : i+2+closeIdx])
				if repl, ok := resolveScriptRef(expr, vars, outputs); ok {
					out.WriteString(repl)
					i += 2 + closeIdx + 2
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func resolveScriptRef(expr string, vars, outputs map[string]string) (string, bool) {
	if strings.HasPrefix(expr, "vars.") {
		key := strings.TrimPrefix(expr, "vars.")
		return vars[key], true
	}
	if strings.HasPrefix(expr, "steps.") && strings.HasSuffix(expr, ".output") {
		id := strings.TrimSuffix(strings.TrimPrefix(expr, "steps."), ".output")
		return outputs[id], true
	}
	return "", false
}

func applyStepExtract(raw string, spec *ExtractSpec) (string, error) {
	if spec == nil {
		return raw, nil
	}
	out := raw
	if path := strings.TrimSpace(spec.JSONPath); path != "" {
		extracted, err := extractJSONPath(out, path)
		if err != nil {
			return "", err
		}
		out = extracted
	}
	if grep := strings.TrimSpace(spec.Grep); grep != "" {
		needle := strings.ToLower(grep)
		lines := strings.Split(out, "\n")
		var kept []string
		for _, line := range lines {
			if strings.Contains(strings.ToLower(line), needle) {
				kept = append(kept, line)
			}
		}
		out = strings.Join(kept, "\n")
	}
	if pattern := strings.TrimSpace(spec.Regex); pattern != "" {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return "", fmt.Errorf("invalid regex %q: %w", pattern, err)
		}
		matches := re.FindAllStringSubmatch(out, 256)
		var kept []string
		for _, m := range matches {
			if len(m) > 1 && m[1] != "" {
				kept = append(kept, m[1])
			} else if len(m) > 0 {
				kept = append(kept, m[0])
			}
		}
		out = strings.Join(kept, "\n")
	}
	if spec.MaxLines > 0 {
		lines := strings.Split(out, "\n")
		if len(lines) > spec.MaxLines {
			out = strings.Join(lines[:spec.MaxLines], "\n")
		}
	}
	if spec.MaxChars > 0 && len(out) > spec.MaxChars {
		out = out[:spec.MaxChars] + "\n...[filtered]"
	}
	return out, nil
}

func extractJSONPath(raw, path string) (string, error) {
	var cur any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &cur); err != nil {
		return "", fmt.Errorf("json_path %q requires valid JSON output: %w", path, err)
	}
	path = strings.TrimPrefix(strings.TrimSpace(path), "$.")
	path = strings.TrimPrefix(path, "$")
	if path == "" {
		b, _ := json.Marshal(cur)
		return string(b), nil
	}
	for _, seg := range strings.Split(path, ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		switch node := cur.(type) {
		case map[string]any:
			val, ok := node[seg]
			if !ok {
				return "", fmt.Errorf("json_path segment %q not found", seg)
			}
			cur = val
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return "", fmt.Errorf("json_path array index %q out of bounds", seg)
			}
			cur = node[idx]
		default:
			return "", fmt.Errorf("json_path cannot descend into %T at %q", cur, seg)
		}
	}
	switch v := cur.(type) {
	case string:
		return v, nil
	case nil:
		return "", nil
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
}
