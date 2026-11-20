package localtool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	agentloop "xbai/harness"
	"xbai/internal/process"
	"xbai/internal/processtree"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

var _ agentloop.Tool = (*Tool)(nil)
var _ agentloop.EffectsTool = (*Tool)(nil)

type Tool struct {
	manifest      Manifest
	workspace     string
	command       string
	commandInfo   os.FileInfo
	commandDigest [sha256.Size]byte
	effects       policy.Effects
	timeout       time.Duration
}

type inputEnvelope struct {
	Version   int             `json:"version"`
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
	Scope     models.Scope    `json:"scope"`
}

type outputEnvelope struct {
	Content string          `json:"content,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   string          `json:"error,omitempty"`
}

func (t *Tool) Spec() llm.ToolSpec {
	if t == nil {
		return llm.ToolSpec{}
	}
	return llm.ToolSpec{Name: t.manifest.Name, Description: t.manifest.Description, Parameters: cloneSchema(t.manifest.Parameters)}
}

func (t *Tool) Active() bool {
	return t != nil && (t.manifest.Active || t.effects.Contains(policy.EffectNetwork))
}

func (t *Tool) Effects() policy.Effects {
	if t == nil {
		return policy.Effects{policy.EffectExec, policy.EffectUnknown}
	}
	return append(policy.Effects(nil), t.effects...)
}

func (t *Tool) Call(ctx context.Context, rawArguments string, scope models.Scope) (string, error) {
	if t == nil {
		return "", fmt.Errorf("local tool is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	arguments, secrets, err := parseArguments(rawArguments)
	if err != nil {
		return "", fmt.Errorf("local tool %s arguments: %w", t.manifest.Name, err)
	}
	command, commandInfo, err := resolveCommand(t.workspace, t.manifest.Command)
	if err != nil {
		return "", fmt.Errorf("local tool %s command: %w", t.manifest.Name, err)
	}
	if command != t.command || t.commandInfo == nil || !os.SameFile(t.commandInfo, commandInfo) {
		return "", fmt.Errorf("local tool %s command path changed", t.manifest.Name)
	}
	_, digest, err := commandIdentity(command)
	if err != nil || digest != t.commandDigest {
		return "", fmt.Errorf("local tool %s command content changed; reload after review", t.manifest.Name)
	}
	secrets = append(secrets, secretsFromCommandArgs(t.manifest.Args)...)
	envelope, err := json.Marshal(inputEnvelope{Version: ProtocolVersion, Tool: t.manifest.Name, Arguments: arguments, Scope: scope})
	if err != nil {
		return "", fmt.Errorf("local tool %s input: %w", t.manifest.Name, err)
	}
	if len(envelope) > MaxArgumentBytes {
		return "", fmt.Errorf("local tool %s input exceeds %d bytes", t.manifest.Name, MaxArgumentBytes)
	}

	callCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	cmd := backgroundprocess.Command(command, t.manifest.Args...)
	cmd.Dir = t.workspace
	cmd.Env = safeEnvironment()
	cmd.Stdin = bytes.NewReader(envelope)
	stdout := &limitedBuffer{max: MaxStdoutBytes}
	stderr := &limitedBuffer{max: MaxStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := processtree.Run(callCtx, cmd)

	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("local tool %s canceled: %w", t.manifest.Name, err)
	}
	if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		return "", fmt.Errorf("local tool %s timed out after %s", t.manifest.Name, t.timeout)
	}
	if stdout.exceededLimit() {
		return "", fmt.Errorf("local tool %s stdout exceeds %d bytes", t.manifest.Name, MaxStdoutBytes)
	}
	if stderr.exceededLimit() {
		return "", fmt.Errorf("local tool %s stderr exceeds %d bytes", t.manifest.Name, MaxStderrBytes)
	}
	stderrText := redactText(stderr.String(), secrets)
	if runErr != nil {
		if stderrText != "" {
			return "", fmt.Errorf("local tool %s failed: %v: %s", t.manifest.Name, runErr, stderrText)
		}
		return "", fmt.Errorf("local tool %s failed: %v", t.manifest.Name, runErr)
	}
	var response outputEnvelope
	if err := decodeStrict(stdout.Bytes(), &response); err != nil {
		return "", fmt.Errorf("local tool %s returned invalid JSON: %w", t.manifest.Name, err)
	}
	if response.Error != "" {
		return "", fmt.Errorf("local tool %s: %s", t.manifest.Name, redactText(response.Error, secrets))
	}
	return formatResponse(response, secrets)
}

func parseArguments(raw string) (json.RawMessage, []string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = "{}"
	}
	if len(raw) > MaxArgumentBytes {
		return nil, nil, fmt.Errorf("JSON exceeds %d bytes", MaxArgumentBytes)
	}
	var arguments map[string]any
	if err := decodeStrict([]byte(raw), &arguments); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON object: %w", err)
	}
	if arguments == nil {
		return nil, nil, fmt.Errorf("arguments must be a JSON object")
	}
	secrets := collectSensitiveValues(arguments)
	canonical, err := json.Marshal(arguments)
	if err != nil {
		return nil, nil, err
	}
	return canonical, secrets, nil
}

func formatResponse(response outputEnvelope, secrets []string) (string, error) {
	content := redactText(response.Content, secrets)
	hasData := len(bytes.TrimSpace(response.Data)) > 0 && !bytes.Equal(bytes.TrimSpace(response.Data), []byte("null"))
	if !hasData {
		if content == "" {
			return "", fmt.Errorf("local tool returned no content or data")
		}
		return content, nil
	}
	var data any
	if err := json.Unmarshal(response.Data, &data); err != nil {
		return "", fmt.Errorf("local tool returned invalid data: %w", err)
	}
	redactedData := redactJSONValue(data, secrets)
	dataBody, err := json.Marshal(redactedData)
	if err != nil {
		return "", fmt.Errorf("encode local tool data: %w", err)
	}
	if content == "" {
		return string(dataBody), nil
	}
	combined, err := json.Marshal(struct {
		Content string          `json:"content"`
		Data    json.RawMessage `json:"data"`
	}{Content: content, Data: dataBody})
	if err != nil {
		return "", err
	}
	return string(combined), nil
}

type limitedBuffer struct {
	mu       sync.Mutex
	buffer   bytes.Buffer
	max      int
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max < 0 {
		b.max = 0
	}
	remaining := b.max - b.buffer.Len()
	if remaining > 0 {
		if remaining > len(p) {
			remaining = len(p)
		}
		_, _ = b.buffer.Write(p[:remaining])
	}
	if len(p) > remaining {
		b.exceeded = true
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buffer.Bytes()...)
}

func (b *limitedBuffer) String() string { return string(b.Bytes()) }

func (b *limitedBuffer) exceededLimit() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
}

func safeEnvironment() []string {
	out := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(key) == "" || sensitiveKey(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func sensitiveKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	for _, marker := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL", "COOKIE", "PRIVATE", "JWT", "SESSION", "CSRF", "XSRF", "SIGNATURE", "PASSPHRASE", "OTP"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func collectSensitiveValues(value any) []string {
	var out []string
	var walk func(any, bool)
	walk = func(current any, sensitive bool) {
		switch item := current.(type) {
		case map[string]any:
			for key, child := range item {
				walk(child, sensitiveKey(key))
			}
		case []any:
			for _, child := range item {
				walk(child, sensitive)
			}
		case string:
			if sensitive && len(item) >= 4 {
				out = append(out, item)
			}
		}
	}
	walk(value, false)
	return uniqueSecrets(out)
}

func secretsFromCommandArgs(args []string) []string {
	var out []string
	for i, arg := range args {
		key, value, hasValue := strings.Cut(arg, "=")
		if hasValue && sensitiveKey(strings.TrimLeft(key, "-/")) && len(value) >= 4 {
			out = append(out, value)
			continue
		}
		if sensitiveKey(strings.TrimLeft(arg, "-/")) && i+1 < len(args) && len(args[i+1]) >= 4 {
			out = append(out, args[i+1])
		}
	}
	return uniqueSecrets(out)
}

func uniqueSecrets(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if len(value) < 4 {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

var (
	sensitiveQuotedAssignment = regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|jwt|session[_-]?id|client[_-]?secret|csrf|xsrf|signature|token|secret|password|passwd|passphrase|authorization|private[_-]?key|cookie|credential)["']?\s*[:=]\s*(?:bearer\s+)?)(["'])[^"'\r\n]*["']`)
	sensitiveAssignment       = regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|jwt|session[_-]?id|client[_-]?secret|csrf|xsrf|signature|token|secret|password|passwd|passphrase|authorization|private[_-]?key|cookie|credential)["']?\s*[:=]\s*(?:bearer\s+)?["']?)[^\s,"'}]+`)
)

func redactText(value string, secrets []string) string {
	for _, secret := range uniqueSecrets(secrets) {
		value = strings.ReplaceAll(value, secret, "[REDACTED]")
	}
	value = sensitiveQuotedAssignment.ReplaceAllString(value, "$1$2[REDACTED]$2")
	return sensitiveAssignment.ReplaceAllString(value, "$1[REDACTED]")
}

func redactJSONValue(value any, secrets []string) any {
	switch item := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(item))
		for key, child := range item {
			if sensitiveKey(key) {
				out[key] = "[REDACTED]"
			} else {
				out[key] = redactJSONValue(child, secrets)
			}
		}
		return out
	case []any:
		out := make([]any, len(item))
		for i := range item {
			out[i] = redactJSONValue(item[i], secrets)
		}
		return out
	case string:
		return redactText(item, secrets)
	default:
		return value
	}
}
