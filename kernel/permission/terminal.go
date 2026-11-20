package permission

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

var sensitiveTextPattern = regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|jwt|session[_-]?id|client[_-]?secret|csrf|xsrf|signature|token|secret|password|passwd|passphrase|authorization|private[_-]?key)\s*[:=]\s*(?:bearer\s+)?["']?)[^\s,"']+`)
var sensitiveHeaderLinePattern = regexp.MustCompile(`(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)[^\r\n]*`)
var standaloneSecretPattern = regexp.MustCompile(`(?i)\b(?:sk-(?:proj-|ant-)?[a-z0-9_-]{8,}|gh[pousr]_[a-z0-9]{8,}|akia[0-9a-z]{16}|aiza[0-9a-z_-]{20,}|eyj[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,})\b`)
var sensitiveFlagPattern = regexp.MustCompile(`(?i)((?:--?|/)(?:api[-_]?key|access[-_]?key|access[-_]?token|refresh[-_]?token|auth[-_]?token|client[-_]?secret|token|secret|password|passwd|passphrase|authorization|cookie|private[-_]?key)[ \t]+)(?:"[^"]*"|'[^']*'|[^\s]+)`)

// TerminalApprover implements ask, auto, and readonly modes. Auto refuses
// unknown effects; ask is the only mode that can explicitly approve an
// unclassified extension. A zero-value/invalid mode denies every request.
type TerminalApprover struct {
	mode Mode
	in   *bufio.Reader
	out  io.Writer
	mu   sync.Mutex
}

func NewTerminalApprover(mode Mode, in io.Reader, out io.Writer) *TerminalApprover {
	if in == nil {
		in = strings.NewReader("")
	}
	if out == nil {
		out = io.Discard
	}
	reader, ok := in.(*bufio.Reader)
	if !ok {
		reader = bufio.NewReader(in)
	}
	return &TerminalApprover{mode: mode, in: reader, out: out}
}

// DefaultApprover is fail-closed for every effect except a classified local
// read. It is used when a Runner has no explicitly configured Approver.
func DefaultApprover() Approver {
	return NewTerminalApprover(ModeReadonly, nil, nil)
}

func (a *TerminalApprover) Approve(ctx context.Context, req ApprovalRequest) (Decision, error) {
	if a == nil {
		return Decision{Allowed: false, Reason: "approval handler is nil"}, nil
	}
	req = req.Normalize()
	if err := ctx.Err(); err != nil {
		return Decision{Allowed: false, Reason: err.Error()}, err
	}
	switch a.mode {
	case ModeReadonly:
		if IsReadOnly(req.Effects) {
			return Decision{Allowed: true, Reason: "readonly local operation"}, nil
		}
		return Decision{Allowed: false, Reason: "readonly mode blocks non-read effects: " + req.Effects.String()}, nil
	case ModeAuto:
		if req.Effects.Contains(EffectUnknown) {
			return Decision{Allowed: false, Reason: "auto mode refuses unknown effects"}, nil
		}
		return Decision{Allowed: true, Reason: "auto mode"}, nil
	case ModeAsk:
		if IsReadOnly(req.Effects) {
			return Decision{Allowed: true, Reason: "local read does not require a prompt"}, nil
		}
		return a.ask(ctx, req)
	default:
		return Decision{Allowed: false, Reason: "approval mode is not configured"}, nil
	}
}

func (a *TerminalApprover) ask(ctx context.Context, req ApprovalRequest) (Decision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Decision{Allowed: false, Reason: err.Error()}, err
	}
	_, _ = fmt.Fprintf(a.out, "Allow tool %s? effects=%s risk=%s args=%s [y/N]: ", req.Tool, req.Effects.String(), req.Risk, compactArgs(req.Args))
	line, err := a.in.ReadString('\n')
	if err != nil && len(line) == 0 {
		return Decision{Allowed: false, Reason: "approval input unavailable"}, nil
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return Decision{Allowed: true, Reason: "approved interactively"}, nil
	default:
		return Decision{Allowed: false, Reason: "denied interactively"}, nil
	}
}

func compactArgs(args string) string {
	args = RedactArgs(args)
	args = strings.Join(strings.Fields(args), " ")
	const max = 240
	if len(args) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(args[cut]) {
			cut--
		}
		return args[:cut] + "..."
	}
	return args
}

func redactArgs(raw string) string {
	var value any
	if json.Unmarshal([]byte(raw), &value) != nil {
		return raw
	}
	redactJSONValue(value)
	b, err := json.Marshal(value)
	if err != nil {
		return raw
	}
	return string(b)
}

// RedactArgs returns a JSON-safe representation suitable for CLI events and
// audit logs. Sensitive argument keys are replaced without changing the
// original tool payload used for execution.
func RedactArgs(raw string) string {
	return RedactText(redactArgs(raw))
}

// RedactArgumentList returns a defensive copy suitable for configuration and
// status displays, including both --secret=value and --secret value forms.
func RedactArgumentList(args []string) []string {
	items := make([]any, len(args))
	for i, arg := range args {
		items[i] = arg
	}
	_ = redactArgumentArray(items)
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = RedactText(fmt.Sprint(item))
	}
	return out
}

// RedactText removes common credential literals from output intended for
// JSONL logs or approval/audit surfaces.
func RedactText(value string) string {
	value = sensitiveTextPattern.ReplaceAllString(value, "$1[REDACTED]")
	value = standaloneSecretPattern.ReplaceAllString(value, "[REDACTED]")
	value = sensitiveFlagPattern.ReplaceAllString(value, "$1[REDACTED]")
	return sensitiveHeaderLinePattern.ReplaceAllString(value, `${1}[REDACTED]`)
}

func redactJSONValue(value any) {
	switch current := value.(type) {
	case map[string]any:
		for key, item := range current {
			if sensitiveArgKey(key) {
				current[key] = "[REDACTED]"
				continue
			}
			if (strings.EqualFold(strings.TrimSpace(key), "argv") || strings.EqualFold(strings.TrimSpace(key), "args")) && redactArgumentArray(item) {
				continue
			}
			if text, ok := item.(string); ok {
				current[key] = RedactText(text)
				continue
			}
			redactJSONValue(item)
		}
	case []any:
		for index, item := range current {
			if text, ok := item.(string); ok {
				current[index] = RedactText(text)
				continue
			}
			redactJSONValue(item)
		}
	}
}

func redactArgumentArray(value any) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	redactNext := false
	for index, item := range items {
		text, ok := item.(string)
		if !ok {
			continue
		}
		if redactNext {
			items[index] = "[REDACTED]"
			redactNext = false
			continue
		}
		lower := strings.ToLower(text)
		sensitive := false
		for _, marker := range []string{"token", "secret", "password", "passwd", "passphrase", "authorization", "cookie", "api-key", "apikey", "access-key", "private-key", "credential"} {
			if strings.Contains(lower, marker) {
				sensitive = true
				break
			}
		}
		if !sensitive {
			continue
		}
		if key, _, found := strings.Cut(text, "="); found {
			items[index] = key + "=[REDACTED]"
		} else {
			redactNext = true
		}
	}
	return true
}

func sensitiveArgKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, marker := range []string{"api_key", "api-key", "apikey", "token", "secret", "password", "passwd", "passphrase", "authorization", "cookie", "credential", "private_key", "private-key", "raw_request", "stdin", "jwt", "session", "csrf", "xsrf", "signature", "otp"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	compact := strings.NewReplacer("_", "", "-", "", ".", "").Replace(key)
	return compact == "sid" || compact == "sig" || compact == "key"
}
