package localtool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	agentloop "xbai/harness"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestLocalToolHelperProcess(t *testing.T) {
	if marker := os.Getenv("LOCALTOOL_CHILD_MARKER"); marker != "" {
		time.Sleep(2 * time.Second)
		_ = os.WriteFile(marker, []byte("survived"), 0o600)
		return
	}
	separator := -1
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 || separator+1 >= len(os.Args) {
		return
	}
	mode := os.Args[separator+1]
	var input inputEnvelope
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		writeHelperOutput(outputEnvelope{Error: "decode input: " + err.Error()})
		os.Exit(0)
	}
	var arguments map[string]any
	_ = json.Unmarshal(input.Arguments, &arguments)

	switch mode {
	case "success":
		if input.Version != ProtocolVersion || input.Tool != "helper_tool" || len(input.Scope.AllowedDomains) != 1 || input.Scope.AllowedDomains[0] != "example.test" || !input.Scope.ActiveAllowed {
			writeHelperOutput(outputEnvelope{Error: "invalid envelope"})
			os.Exit(0)
		}
		writeHelperOutput(outputEnvelope{Content: "ok:" + fmt.Sprint(arguments["value"])})
	case "data":
		data, _ := json.Marshal(map[string]any{"answer": 42})
		writeHelperOutput(outputEnvelope{Content: "structured", Data: data})
	case "environment":
		_, inheritedSecret := os.LookupEnv("LOCALTOOL_API_TOKEN")
		data, _ := json.Marshal(map[string]any{
			"filtered": !inheritedSecret,
			"ordinary": os.Getenv("LOCALTOOL_VISIBLE"),
		})
		writeHelperOutput(outputEnvelope{Data: data})
	case "exit-error":
		_, _ = fmt.Fprint(os.Stderr, "authorization=argument-secret")
		os.Exit(7)
	case "logical-error":
		writeHelperOutput(outputEnvelope{Error: `password="argument secret with spaces"`})
	case "timeout":
		time.Sleep(5 * time.Second)
		writeHelperOutput(outputEnvelope{Content: "too late"})
	case "spawn-child":
		marker, _ := arguments["marker"].(string)
		child := exec.Command(os.Args[0], "-test.run=^TestLocalToolHelperProcess$", "--", "spawn-child")
		child.Env = append(os.Environ(), "LOCALTOOL_CHILD_MARKER="+marker)
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			writeHelperOutput(outputEnvelope{Error: "spawn failed"})
			return
		}
		time.Sleep(5 * time.Second)
		writeHelperOutput(outputEnvelope{Content: "parent survived"})
	case "stdout-limit":
		_, _ = fmt.Fprint(os.Stdout, strings.Repeat("x", MaxStdoutBytes+1024))
	case "stderr-limit":
		_, _ = fmt.Fprint(os.Stderr, strings.Repeat("x", MaxStderrBytes+1024))
		writeHelperOutput(outputEnvelope{Content: "ignored"})
	case "unknown-output":
		_, _ = fmt.Fprint(os.Stdout, `{"content":"ok","unexpected":true}`)
	case "multiple-output":
		_, _ = fmt.Fprint(os.Stdout, `{"content":"one"}{"content":"two"}`)
	case "empty-output":
		_, _ = fmt.Fprint(os.Stdout, `{}`)
	case "redact":
		data, _ := json.Marshal(map[string]any{"api_key": "data-secret", "echo": fmt.Sprint(arguments["token"])})
		writeHelperOutput(outputEnvelope{Content: "token=" + fmt.Sprint(arguments["token"]), Data: data})
	default:
		writeHelperOutput(outputEnvelope{Error: "unknown helper mode"})
	}
	os.Exit(0)
}

func writeHelperOutput(output outputEnvelope) {
	_ = json.NewEncoder(os.Stdout).Encode(output)
}

func installHelper(t *testing.T, workspace string) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	extension := filepath.Ext(executable)
	relative := filepath.Join(".agent", "bin", "localtool-helper"+extension)
	destination := filepath.Join(workspace, relative)
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	target, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(target, source); err != nil {
		_ = target.Close()
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	return relative
}

func helperManifest(command, mode string) Manifest {
	return Manifest{
		Name:        "helper_tool",
		Description: "Execute the local helper protocol",
		Command:     command,
		Args:        []string{"-test.run=^TestLocalToolHelperProcess$", "--", mode},
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"value": map[string]any{"type": "string"},
			},
		},
		Effects: []string{"read"},
		Active:  true,
		Timeout: 2,
	}
}

func writeManifest(t *testing.T, workspace, filename string, manifest any) string {
	t.Helper()
	dir := filepath.Join(workspace, ".agent", "tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadOneHelper(t *testing.T, mode string, mutate ...func(*Manifest)) (*Tool, string) {
	t.Helper()
	workspace := t.TempDir()
	command := installHelper(t, workspace)
	manifest := helperManifest(command, mode)
	for _, fn := range mutate {
		fn(&manifest)
	}
	writeManifest(t, workspace, "helper.json", manifest)
	tools, err := LoadManifests(workspace)
	if err != nil {
		t.Fatalf("LoadManifests: %v", err)
	}
	if len(tools) != 1 {
		t.Fatalf("tools=%d want 1", len(tools))
	}
	tool, ok := tools[0].(*Tool)
	if !ok {
		t.Fatalf("tool type=%T", tools[0])
	}
	return tool, workspace
}

func TestLoadAndCallLocalToolProtocol(t *testing.T) {
	tool, _ := loadOneHelper(t, "success")
	spec := tool.Spec()
	if spec.Name != "helper_tool" || spec.Description == "" || spec.Parameters["type"] != "object" || !tool.Active() {
		t.Fatalf("unexpected tool metadata: spec=%+v active=%v", spec, tool.Active())
	}
	effects := agentloop.ToolEffects(tool, `{}`)
	if !effects.Contains(policy.EffectExec) || !effects.Contains(policy.EffectRead) || effects.Contains(policy.EffectUnknown) {
		t.Fatalf("effects=%v, want exec+read", effects)
	}
	result, err := tool.Call(context.Background(), `{"value":"works"}`, models.Scope{
		AllowedDomains: []string{"example.test"}, ActiveAllowed: true,
	})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if result != "ok:works" {
		t.Fatalf("result=%q", result)
	}

	// Spec returns a copy: callers cannot mutate the executable tool schema.
	spec.Parameters["type"] = "array"
	if tool.Spec().Parameters["type"] != "object" {
		t.Fatal("Spec exposed mutable manifest schema")
	}
}

func TestStructuredDataIsPreserved(t *testing.T) {
	tool, _ := loadOneHelper(t, "data")
	result, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var combined struct {
		Content string         `json:"content"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(result), &combined); err != nil {
		t.Fatalf("result is not structured JSON: %q: %v", result, err)
	}
	if combined.Content != "structured" || combined.Data["answer"] != float64(42) {
		t.Fatalf("combined result=%+v", combined)
	}
}

func TestChildEnvironmentFiltersCredentialsAndKeepsOrdinaryVariables(t *testing.T) {
	t.Setenv("LOCALTOOL_API_TOKEN", "inherited-secret")
	t.Setenv("LOCALTOOL_VISIBLE", "ordinary-value")
	tool, _ := loadOneHelper(t, "environment")
	result, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(result), &data); err != nil {
		t.Fatal(err)
	}
	if data["filtered"] != true || data["ordinary"] != "ordinary-value" || strings.Contains(result, "inherited-secret") {
		t.Fatalf("unsafe child environment result=%s", result)
	}
}

func TestProcessAndProtocolErrorsAreBoundedAndRedacted(t *testing.T) {
	t.Run("process failure", func(t *testing.T) {
		tool, _ := loadOneHelper(t, "exit-error")
		_, err := tool.Call(context.Background(), `{"token":"argument-secret"}`, models.Scope{})
		if err == nil || strings.Contains(err.Error(), "argument-secret") || !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("process error was not redacted: %v", err)
		}
	})
	t.Run("logical error", func(t *testing.T) {
		tool, _ := loadOneHelper(t, "logical-error")
		_, err := tool.Call(context.Background(), `{}`, models.Scope{})
		if err == nil || strings.Contains(err.Error(), "argument secret with spaces") || !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("logical error was not redacted: %v", err)
		}
	})
	t.Run("stdout limit", func(t *testing.T) {
		tool, _ := loadOneHelper(t, "stdout-limit")
		_, err := tool.Call(context.Background(), `{}`, models.Scope{})
		if err == nil || !strings.Contains(err.Error(), "stdout exceeds") {
			t.Fatalf("stdout limit error=%v", err)
		}
	})
	t.Run("stderr limit", func(t *testing.T) {
		tool, _ := loadOneHelper(t, "stderr-limit")
		_, err := tool.Call(context.Background(), `{}`, models.Scope{})
		if err == nil || !strings.Contains(err.Error(), "stderr exceeds") {
			t.Fatalf("stderr limit error=%v", err)
		}
	})
}

func TestTimeoutAndCancellation(t *testing.T) {
	t.Run("manifest timeout", func(t *testing.T) {
		tool, _ := loadOneHelper(t, "timeout", func(m *Manifest) { m.Timeout = 1 })
		started := time.Now()
		_, err := tool.Call(context.Background(), `{}`, models.Scope{})
		if err == nil || !strings.Contains(err.Error(), "timed out") || time.Since(started) > 3*time.Second {
			t.Fatalf("timeout not enforced promptly: elapsed=%s err=%v", time.Since(started), err)
		}
	})
	t.Run("parent cancellation", func(t *testing.T) {
		tool, _ := loadOneHelper(t, "timeout")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := tool.Call(ctx, `{}`, models.Scope{})
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("cancellation error=%v", err)
		}
	})
}

func TestTimeoutTerminatesLocalToolDescendants(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "child.marker")
	tool, _ := loadOneHelper(t, "spawn-child", func(manifest *Manifest) { manifest.Timeout = 1 })
	arguments, _ := json.Marshal(map[string]any{"marker": marker})
	if _, err := tool.Call(context.Background(), string(arguments), models.Scope{}); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("spawn-child tool did not time out: %v", err)
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("local tool descendant survived timeout: %v", err)
	}
}

func TestOutputMustBeOneStrictJSONEnvelope(t *testing.T) {
	for _, mode := range []string{"unknown-output", "multiple-output", "empty-output"} {
		t.Run(mode, func(t *testing.T) {
			tool, _ := loadOneHelper(t, mode)
			if _, err := tool.Call(context.Background(), `{}`, models.Scope{}); err == nil {
				t.Fatalf("mode %s returned success", mode)
			}
		})
	}
}

func TestOutputContentAndDataAreRedacted(t *testing.T) {
	tool, _ := loadOneHelper(t, "redact")
	result, err := tool.Call(context.Background(), `{"token":"argument-secret"}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result, "argument-secret") || strings.Contains(result, "data-secret") || !strings.Contains(result, "[REDACTED]") {
		t.Fatalf("result leaked secrets: %s", result)
	}
}

func TestArgumentsMustBeSingleBoundedJSONObject(t *testing.T) {
	tool, _ := loadOneHelper(t, "success")
	for _, raw := range []string{`[]`, `null`, `{} {}`, `{not-json}`} {
		if _, err := tool.Call(context.Background(), raw, models.Scope{}); err == nil {
			t.Errorf("invalid arguments accepted: %q", raw)
		}
	}
	tooLarge := `{"value":"` + strings.Repeat("x", MaxArgumentBytes) + `"}`
	if _, err := tool.Call(context.Background(), tooLarge, models.Scope{}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized arguments error=%v", err)
	}
}

func TestLoadManifestsStableOrderAndDuplicateName(t *testing.T) {
	workspace := t.TempDir()
	command := installHelper(t, workspace)
	first := helperManifest(command, "success")
	first.Name = "z_tool"
	second := helperManifest(command, "success")
	second.Name = "a_tool"
	writeManifest(t, workspace, "z.json", first)
	writeManifest(t, workspace, "a.json", second)
	tools, err := LoadManifests(workspace)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{tools[0].Spec().Name, tools[1].Spec().Name}
	if !sort.StringsAreSorted(names) || strings.Join(names, ",") != "a_tool,z_tool" {
		t.Fatalf("tools are not sorted by name: %v", names)
	}

	second.Name = "z_tool"
	writeManifest(t, workspace, "a.json", second)
	if _, err := LoadManifests(workspace); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate name was accepted: %v", err)
	}
}

func TestLoadManifestsMissingDirectoryIsEmpty(t *testing.T) {
	tools, err := LoadManifests(t.TempDir())
	if err != nil || len(tools) != 0 {
		t.Fatalf("missing tools directory: tools=%v err=%v", tools, err)
	}
}

func TestManifestValidationRejectsUnsafeShapes(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"bad name", func(m *Manifest) { m.Name = "bad name" }},
		{"description control", func(m *Manifest) { m.Description = "bad\ntext" }},
		{"absolute command", func(m *Manifest) { m.Command = filepath.Join(string(filepath.Separator), "outside") }},
		{"traversing command", func(m *Manifest) { m.Command = filepath.Join("..", "outside") }},
		{"invalid schema type", func(m *Manifest) { m.Parameters["type"] = "array" }},
		{"invalid effect", func(m *Manifest) { m.Effects = []string{"read", "magic"} }},
		{"negative timeout", func(m *Manifest) { m.Timeout = -1 }},
		{"excessive timeout", func(m *Manifest) { m.Timeout = int(MaximumTimeout/time.Second) + 1 }},
		{"too many args", func(m *Manifest) { m.Args = make([]string, MaxManifestArgs+1) }},
		{"arg control", func(m *Manifest) { m.Args = []string{"bad\x00arg"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			command := installHelper(t, workspace)
			manifest := helperManifest(command, "success")
			tc.mutate(&manifest)
			writeManifest(t, workspace, "bad.json", manifest)
			if _, err := LoadManifests(workspace); err == nil {
				t.Fatalf("unsafe manifest %q was accepted", tc.name)
			}
		})
	}

	t.Run("unknown manifest field", func(t *testing.T) {
		workspace := t.TempDir()
		command := installHelper(t, workspace)
		manifest := helperManifest(command, "success")
		body, _ := json.Marshal(manifest)
		body = bytes.TrimSuffix(body, []byte("}"))
		body = append(body, []byte(`,"unexpected":true}`)...)
		dir := filepath.Join(workspace, ".agent", "tools")
		_ = os.MkdirAll(dir, 0o700)
		_ = os.WriteFile(filepath.Join(dir, "bad.json"), body, 0o600)
		if _, err := LoadManifests(workspace); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("unknown field error=%v", err)
		}
	})

	t.Run("schema is array", func(t *testing.T) {
		workspace := t.TempDir()
		command := installHelper(t, workspace)
		body := fmt.Sprintf(`{"name":"helper_tool","description":"x","command":%q,"parameters":[]}`, command)
		dir := filepath.Join(workspace, ".agent", "tools")
		_ = os.MkdirAll(dir, 0o700)
		_ = os.WriteFile(filepath.Join(dir, "bad.json"), []byte(body), 0o600)
		if _, err := LoadManifests(workspace); err == nil {
			t.Fatal("array schema was accepted")
		}
	})
}

func TestManifestAndCommandSymlinksAreRejected(t *testing.T) {
	t.Run("manifest", func(t *testing.T) {
		workspace := t.TempDir()
		command := installHelper(t, workspace)
		target := writeManifest(t, workspace, "target.txt", helperManifest(command, "success"))
		link := filepath.Join(workspace, ".agent", "tools", "linked.json")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := LoadManifests(workspace); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("manifest symlink was accepted: %v", err)
		}
	})
	t.Run("command", func(t *testing.T) {
		workspace := t.TempDir()
		realCommand := installHelper(t, workspace)
		linkRel := filepath.Join(".agent", "bin", "linked"+filepath.Ext(realCommand))
		if err := os.Symlink(filepath.Join(workspace, realCommand), filepath.Join(workspace, linkRel)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		writeManifest(t, workspace, "helper.json", helperManifest(linkRel, "success"))
		if _, err := LoadManifests(workspace); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("command symlink was accepted: %v", err)
		}
	})
}

func TestManifestFileSizeLimit(t *testing.T) {
	workspace := t.TempDir()
	dir := filepath.Join(workspace, ".agent", "tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "huge.json"), bytes.Repeat([]byte{' '}, MaxManifestBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifests(workspace); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized manifest error=%v", err)
	}
}

func TestCommandIsRevalidatedAtCallTime(t *testing.T) {
	tool, workspace := loadOneHelper(t, "success")
	command := filepath.Join(workspace, tool.manifest.Command)
	backup := command + ".real"
	if err := os.Rename(command, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(backup, command); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := tool.Call(context.Background(), `{}`, models.Scope{}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("replaced command symlink was executed: %v", err)
	}
}

func TestCommandContentIsPinnedAtLoadTime(t *testing.T) {
	tool, workspace := loadOneHelper(t, "success")
	command := filepath.Join(workspace, tool.manifest.Command)
	if err := os.WriteFile(command, []byte("replaced executable content"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := tool.Call(context.Background(), `{}`, models.Scope{}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "content changed") {
		t.Fatalf("replaced command content was executed: %v", err)
	}
}

func TestNetworkManifestIsActiveAndUnknown(t *testing.T) {
	tool, _ := loadOneHelper(t, "success", func(manifest *Manifest) {
		manifest.Active = false
		manifest.Effects = []string{"read", "network"}
	})
	if !tool.Active() || !tool.Effects().Contains(policy.EffectNetwork) || !tool.Effects().Contains(policy.EffectUnknown) {
		t.Fatalf("network local tool was not forced active/unknown: active=%v effects=%v", tool.Active(), tool.Effects())
	}
}
