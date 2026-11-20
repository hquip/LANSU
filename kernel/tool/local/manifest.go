// Package localtool loads and executes workspace-local tools through a small,
// bounded JSON protocol without invoking a command shell.
package localtool

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	agentloop "xbai/harness"
	policy "xbai/permission"
)

const (
	ProtocolVersion = 1

	MaxManifests        = 128
	MaxManifestBytes    = 1 << 20
	MaxManifestArgs     = 64
	MaxManifestEffects  = 16
	MaxArgumentBytes    = 1 << 20
	MaxStdoutBytes      = 1 << 20
	MaxStderrBytes      = 64 << 10
	DefaultTimeout      = 30 * time.Second
	MaximumTimeout      = 300 * time.Second
	maxNameBytes        = 64
	maxDescriptionBytes = 16 << 10
	maxCommandBytes     = 4096
	maxCommandArgBytes  = 16 << 10
)

// Manifest is the on-disk contract under .agent/tools/*.json. Timeout is in
// seconds; zero selects DefaultTimeout.
type Manifest struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Command     string         `json:"command"`
	Args        []string       `json:"args,omitempty"`
	Parameters  map[string]any `json:"parameters"`
	Effects     []string       `json:"effects,omitempty"`
	Active      bool           `json:"active,omitempty"`
	Timeout     int            `json:"timeout,omitempty"`
}

// ValidateManifest validates and normalizes a manifest without resolving its
// command. It is used by CLI scaffolding before any files are written.
func ValidateManifest(manifest Manifest) (Manifest, error) {
	copy := cloneManifest(manifest)
	if err := validateManifest(&copy); err != nil {
		return Manifest{}, err
	}
	return copy, nil
}

// LoadManifests safely loads workspace-local manifests in stable tool-name
// order. A missing .agent/tools directory is an empty configuration.
func LoadManifests(root string) ([]agentloop.Tool, error) {
	workspace, err := validateWorkspace(root)
	if err != nil {
		return nil, err
	}
	toolsDir, _, err := resolveWorkspacePath(workspace, filepath.Join(".agent", "tools"), true)
	if errors.Is(err, os.ErrNotExist) {
		return []agentloop.Tool{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("local tools directory: %w", err)
	}
	dirInfo, err := os.Lstat(toolsDir)
	if err != nil {
		return nil, err
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("local tools path is not a directory")
	}
	entries, err := os.ReadDir(toolsDir)
	if err != nil {
		return nil, err
	}
	manifestNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			manifestNames = append(manifestNames, entry.Name())
		}
	}
	if len(manifestNames) > MaxManifests {
		return nil, fmt.Errorf("local tool manifests exceed limit %d", MaxManifests)
	}
	sort.Strings(manifestNames)
	tools := make([]*Tool, 0, len(manifestNames))
	seen := make(map[string]string, len(manifestNames))
	for _, filename := range manifestNames {
		path := filepath.Join(toolsDir, filename)
		manifest, err := readManifest(path)
		if err != nil {
			return nil, fmt.Errorf("local tool manifest %s: %w", filename, err)
		}
		if previous, exists := seen[manifest.Name]; exists {
			return nil, fmt.Errorf("duplicate local tool name %q in %s and %s", manifest.Name, previous, filename)
		}
		seen[manifest.Name] = filename
		commandPath, _, err := resolveCommand(workspace, manifest.Command)
		if err != nil {
			return nil, fmt.Errorf("local tool %q command: %w", manifest.Name, err)
		}
		commandInfo, commandDigest, err := commandIdentity(commandPath)
		if err != nil {
			return nil, fmt.Errorf("local tool %q command identity: %w", manifest.Name, err)
		}
		effects, err := manifestEffects(manifest.Effects)
		if err != nil {
			return nil, fmt.Errorf("local tool %q: %w", manifest.Name, err)
		}
		if effects.Contains(policy.EffectNetwork) {
			effects = append(effects, policy.EffectUnknown).Normalize()
		}
		timeout := DefaultTimeout
		if manifest.Timeout > 0 {
			timeout = time.Duration(manifest.Timeout) * time.Second
		}
		tools = append(tools, &Tool{
			manifest:      manifest,
			workspace:     workspace,
			command:       commandPath,
			commandInfo:   commandInfo,
			commandDigest: commandDigest,
			effects:       effects,
			timeout:       timeout,
		})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].manifest.Name < tools[j].manifest.Name })
	out := make([]agentloop.Tool, len(tools))
	for i := range tools {
		out[i] = tools[i]
	}
	return out, nil
}

func commandIdentity(path string) (os.FileInfo, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	before, err := os.Lstat(path)
	if err != nil {
		return nil, zero, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, zero, errors.New("command must be a regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, zero, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, zero, errors.New("command changed while hashing")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return nil, zero, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return before, digest, nil
}

func readManifest(path string) (Manifest, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return Manifest{}, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return Manifest{}, fmt.Errorf("manifest must not be a symlink")
	}
	if !before.Mode().IsRegular() {
		return Manifest{}, fmt.Errorf("manifest is not a regular file")
	}
	if before.Size() > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("manifest exceeds %d bytes", MaxManifestBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return Manifest{}, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return Manifest{}, err
	}
	if !os.SameFile(before, after) {
		return Manifest{}, fmt.Errorf("manifest changed while opening")
	}
	body, err := io.ReadAll(io.LimitReader(file, MaxManifestBytes+1))
	if err != nil {
		return Manifest{}, err
	}
	if len(body) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("manifest exceeds %d bytes", MaxManifestBytes)
	}
	var manifest Manifest
	if err := decodeStrict(body, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("decode: %w", err)
	}
	if err := validateManifest(&manifest); err != nil {
		return Manifest{}, err
	}
	return cloneManifest(manifest), nil
}

func validateManifest(manifest *Manifest) error {
	if manifest == nil {
		return errors.New("manifest is nil")
	}
	manifest.Name = strings.TrimSpace(manifest.Name)
	manifest.Description = strings.TrimSpace(manifest.Description)
	manifest.Command = strings.TrimSpace(manifest.Command)
	if !validToolName(manifest.Name) {
		return fmt.Errorf("name must contain only ASCII letters, digits, '_' or '-' and be at most %d bytes", maxNameBytes)
	}
	if err := validPlainText("description", manifest.Description, maxDescriptionBytes, false); err != nil {
		return err
	}
	if err := validPlainText("command", manifest.Command, maxCommandBytes, false); err != nil {
		return err
	}
	if filepath.IsAbs(manifest.Command) || filepath.VolumeName(manifest.Command) != "" {
		return fmt.Errorf("command must be relative to the workspace")
	}
	if len(manifest.Args) > MaxManifestArgs {
		return fmt.Errorf("args exceed limit %d", MaxManifestArgs)
	}
	for i := range manifest.Args {
		if err := validPlainText(fmt.Sprintf("args[%d]", i), manifest.Args[i], maxCommandArgBytes, true); err != nil {
			return err
		}
	}
	if manifest.Parameters == nil {
		return fmt.Errorf("parameters must be a JSON schema object")
	}
	if rawType, exists := manifest.Parameters["type"]; exists {
		typeName, ok := rawType.(string)
		if !ok || typeName != "object" {
			return fmt.Errorf("parameters schema type must be object")
		}
	} else {
		manifest.Parameters["type"] = "object"
	}
	if _, err := json.Marshal(manifest.Parameters); err != nil {
		return fmt.Errorf("parameters schema: %w", err)
	}
	if len(manifest.Effects) > MaxManifestEffects {
		return fmt.Errorf("effects exceed limit %d", MaxManifestEffects)
	}
	if _, err := manifestEffects(manifest.Effects); err != nil {
		return err
	}
	if manifest.Timeout < 0 || manifest.Timeout > int(MaximumTimeout/time.Second) {
		return fmt.Errorf("timeout must be between 0 and %d seconds", int(MaximumTimeout/time.Second))
	}
	return nil
}

func manifestEffects(values []string) (policy.Effects, error) {
	effects := policy.Effects{policy.EffectExec}
	for _, raw := range values {
		value := policy.Effect(strings.ToLower(strings.TrimSpace(raw)))
		switch value {
		case policy.EffectRead, policy.EffectWrite, policy.EffectExec, policy.EffectNetwork,
			policy.EffectGitRemote, policy.EffectDestructive, policy.EffectUnknown:
			effects = append(effects, value)
		case "":
			return nil, fmt.Errorf("effects must not contain an empty value")
		default:
			return nil, fmt.Errorf("invalid effect %q", raw)
		}
	}
	return effects.Normalize(), nil
}

func validateWorkspace(root string) (string, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return "", fmt.Errorf("workspace root is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}
	abs = filepath.Clean(abs)
	info, err := os.Lstat(abs)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("workspace root must not be a symlink")
	}
	if !info.IsDir() {
		return "", fmt.Errorf("workspace root is not a directory")
	}
	return abs, nil
}

func resolveCommand(workspace, command string) (string, os.FileInfo, error) {
	path, info, err := resolveWorkspacePath(workspace, command, false)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("command is not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		return "", nil, fmt.Errorf("command is not executable")
	}
	return path, info, nil
}

// resolveWorkspacePath rejects absolute/traversing paths and every symlink in
// the relative path. allowDirectory controls only the final component type.
func resolveWorkspacePath(workspace, relative string, allowDirectory bool) (string, os.FileInfo, error) {
	relative = strings.TrimSpace(relative)
	if relative == "" || filepath.IsAbs(relative) || filepath.VolumeName(relative) != "" {
		return "", nil, fmt.Errorf("path must be relative to the workspace")
	}
	clean := filepath.Clean(relative)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", nil, fmt.Errorf("path escapes the workspace")
	}
	absolute := filepath.Join(workspace, clean)
	rel, err := filepath.Rel(workspace, absolute)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", nil, fmt.Errorf("path escapes the workspace")
	}
	current := workspace
	parts := strings.FieldsFunc(rel, func(r rune) bool { return r == '/' || r == '\\' })
	var info os.FileInfo
	for _, part := range parts {
		current = filepath.Join(current, part)
		info, err = os.Lstat(current)
		if err != nil {
			return "", nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", nil, fmt.Errorf("path component %q must not be a symlink", part)
		}
	}
	if info == nil {
		return "", nil, fmt.Errorf("path is empty")
	}
	if allowDirectory && !info.IsDir() {
		return "", nil, fmt.Errorf("path is not a directory")
	}
	return absolute, info, nil
}

func validToolName(value string) bool {
	if value == "" || len(value) > maxNameBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validPlainText(label, value string, limit int, emptyOK bool) error {
	if !emptyOK && value == "" {
		return fmt.Errorf("%s is required", label)
	}
	if !utf8.ValidString(value) || len(value) > limit {
		return fmt.Errorf("%s is invalid or exceeds %d bytes", label, limit)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains control characters", label)
		}
	}
	return nil
}

func cloneManifest(manifest Manifest) Manifest {
	manifest.Args = append([]string(nil), manifest.Args...)
	manifest.Effects = append([]string(nil), manifest.Effects...)
	manifest.Parameters = cloneSchema(manifest.Parameters)
	return manifest
}

func cloneSchema(schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	body, _ := json.Marshal(schema)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return out
}

func decodeStrict(body []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}
