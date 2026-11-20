package cliapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	xbai "xbai/agentcore"
	agentloop "xbai/harness"
	"xbai/internal/process"
	policy "xbai/permission"
	models "xbai/scope"
	"xbai/tool/local"
)

func (a *App) localToolCommand(f *flags) *cobra.Command {
	root := &cobra.Command{Use: "tool", Short: "create, build, inspect, and test workspace-local executable tools"}

	listCmd := &cobra.Command{
		Use: "list", Short: "list validated local executable tools", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			tools, err := localtool.LoadManifests(st.root)
			if err != nil {
				return err
			}
			if f.json {
				rows := make([]map[string]any, 0, len(tools))
				for _, tool := range tools {
					rows = append(rows, map[string]any{"name": tool.Spec().Name, "description": tool.Spec().Description, "effects": agentloop.ToolEffects(tool, "{}"), "active": tool.Active()})
				}
				return a.encodeJSON(rows)
			}
			for _, tool := range tools {
				fmt.Fprintf(a.Out, "%s\t%s\tactive=%v\t%s\n", tool.Spec().Name, agentloop.ToolEffects(tool, "{}").String(), tool.Active(), tool.Spec().Description)
			}
			return nil
		},
	}

	var description string
	var effects []string
	var active bool
	var timeout int
	initCmd := &cobra.Command{
		Use: "init NAME", Short: "scaffold a standalone Go JSON tool and its manifest", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			reserved := agentloop.NewRegistry()
			if err := xbai.RegisterCLITools(reserved, xbai.CLIRegistrationOptions{
				Profile: st.cfg.Runtime.ToolProfile, WorkspaceRoot: st.root, DataDir: st.dataDir, SessionDir: st.sessionDir,
			}); err != nil {
				return err
			}
			if _, exists := reserved.Get(strings.TrimSpace(args[0])); exists {
				return fmt.Errorf("tool name %q is reserved by the selected profile", args[0])
			}
			created, err := scaffoldLocalGoTool(st.root, args[0], description, effects, active, timeout)
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(created)
			}
			fmt.Fprintf(a.Out, "created local tool %s\nsource: %s\nmanifest: %s\nbuild: x-bai tool build %s\n", created.Name, created.Source, created.Manifest, created.Name)
			return nil
		},
	}
	initCmd.Flags().StringVar(&description, "description", "", "tool description shown to the model")
	initCmd.Flags().StringSliceVar(&effects, "effects", []string{"read"}, "declared effects in addition to mandatory exec")
	initCmd.Flags().BoolVar(&active, "active", false, "require --active before the model can invoke the tool")
	initCmd.Flags().IntVar(&timeout, "timeout", int(localtool.DefaultTimeout/time.Second), "execution timeout in seconds")

	buildCmd := &cobra.Command{
		Use: "build NAME", Short: "build a scaffolded Go tool without invoking a shell", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			output, err := buildLocalGoTool(cmd.Context(), st.root, args[0])
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(output)
			}
			fmt.Fprintf(a.Out, "built %s\n", output.Command)
			if output.Output != "" {
				fmt.Fprintln(a.Out, output.Output)
			}
			return nil
		},
	}

	var testArgs string
	testCmd := &cobra.Command{
		Use: "test NAME", Short: "invoke one local tool through the production JSON protocol", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			tools, err := localtool.LoadManifests(st.root)
			if err != nil {
				return err
			}
			var selected agentloop.Tool
			for _, tool := range tools {
				if strings.EqualFold(tool.Spec().Name, strings.TrimSpace(args[0])) {
					selected = tool
					break
				}
			}
			if selected == nil {
				return fmt.Errorf("local tool %q not found", args[0])
			}
			if selected.Active() && !f.active {
				return fmt.Errorf("local tool %q requires --active", selected.Spec().Name)
			}
			mode, err := policy.ParseMode(st.cfg.Runtime.Approval)
			if err != nil {
				return err
			}
			effectsResolved := agentloop.ToolEffects(selected, testArgs)
			decision, err := policy.NewTerminalApprover(mode, a.In, a.Err).Approve(cmd.Context(), policy.ApprovalRequest{
				Tool: selected.Spec().Name, Args: testArgs, Effects: effectsResolved, Risk: agentloop.ToolRisk(selected, testArgs, effectsResolved),
			})
			if err != nil {
				return err
			}
			if !decision.Allowed {
				reason := strings.TrimSpace(decision.Reason)
				if reason == "" {
					reason = "denied"
				}
				return fmt.Errorf("local tool approval denied: %s", reason)
			}
			scope := models.Scope{ActiveAllowed: f.active, AllowedDomains: f.domains, AllowedURLs: f.urls, ExcludedTargets: f.excludedTargets}
			output, err := selected.Call(cmd.Context(), testArgs, scope)
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{"name": selected.Spec().Name, "output": output})
			}
			fmt.Fprintln(a.Out, output)
			return nil
		},
	}
	testCmd.Flags().StringVar(&testArgs, "args", `{}`, "JSON object passed to the tool")

	root.AddCommand(initCmd, buildCmd, listCmd, testCmd)
	return root
}

type localToolScaffold struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Manifest string `json:"manifest"`
}

type localToolBuildResult struct {
	Name    string `json:"name"`
	Command string `json:"command"`
	Output  string `json:"output,omitempty"`
}

func scaffoldLocalGoTool(root, rawName, description string, effects []string, active bool, timeout int) (localToolScaffold, error) {
	name := strings.TrimSpace(rawName)
	if !validLocalToolName(name) {
		return localToolScaffold{}, errors.New("tool name must contain only ASCII letters, digits, '_' or '-' and be at most 64 bytes")
	}
	if strings.TrimSpace(description) == "" {
		description = "Workspace-local tool " + name
	}
	if timeout <= 0 || timeout > int(localtool.MaximumTimeout/time.Second) {
		return localToolScaffold{}, fmt.Errorf("timeout must be between 1 and %d seconds", int(localtool.MaximumTimeout/time.Second))
	}
	toolDir := filepath.Join(root, "tools", name)
	manifestDir := filepath.Join(root, ".agent", "tools")
	if err := ensureWorkspaceDirectory(root, filepath.Join("tools", name), true); err != nil {
		return localToolScaffold{}, err
	}
	if err := ensureWorkspaceDirectory(root, filepath.Join(".agent", "tools"), true); err != nil {
		return localToolScaffold{}, err
	}
	executableName := name
	if runtime.GOOS == "windows" {
		executableName += ".exe"
	}
	sourcePath := filepath.Join(toolDir, "main.go")
	modulePath := filepath.Join(toolDir, "go.mod")
	manifestPath := filepath.Join(manifestDir, name+".json")
	for _, path := range []string{sourcePath, modulePath, manifestPath} {
		if _, err := os.Lstat(path); err == nil {
			return localToolScaffold{}, fmt.Errorf("refusing to overwrite existing file %s", path)
		} else if !os.IsNotExist(err) {
			return localToolScaffold{}, err
		}
	}
	source := fmt.Sprintf(localGoToolTemplate, name, name)
	manifest := localtool.Manifest{
		Name: name, Description: description, Command: filepath.ToSlash(filepath.Join("tools", name, executableName)),
		Parameters: map[string]any{"type": "object", "additionalProperties": true}, Effects: append([]string(nil), effects...), Active: active, Timeout: timeout,
	}
	manifest, err := localtool.ValidateManifest(manifest)
	if err != nil {
		return localToolScaffold{}, fmt.Errorf("validate local tool manifest: %w", err)
	}
	manifestBody, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return localToolScaffold{}, err
	}
	if err := writeExclusiveFile(sourcePath, []byte(source), 0o600); err != nil {
		return localToolScaffold{}, err
	}
	if err := writeExclusiveFile(modulePath, []byte("module localtool/"+name+"\n\ngo 1.22\n"), 0o600); err != nil {
		return localToolScaffold{}, err
	}
	if err := writeExclusiveFile(manifestPath, append(manifestBody, '\n'), 0o600); err != nil {
		return localToolScaffold{}, err
	}
	return localToolScaffold{Name: name, Source: filepath.ToSlash(sourcePath), Manifest: filepath.ToSlash(manifestPath)}, nil
}

func buildLocalGoTool(ctx context.Context, root, rawName string) (localToolBuildResult, error) {
	name := strings.TrimSpace(rawName)
	if !validLocalToolName(name) {
		return localToolBuildResult{}, errors.New("invalid local tool name")
	}
	toolDir := filepath.Join(root, "tools", name)
	if err := ensureWorkspaceDirectory(root, filepath.Join("tools", name), false); err != nil {
		return localToolBuildResult{}, err
	}
	executableName := name
	if runtime.GOOS == "windows" {
		executableName += ".exe"
	}
	outputPath := filepath.Join(toolDir, executableName)
	if info, err := os.Lstat(outputPath); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return localToolBuildResult{}, errors.New("local tool output must be a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return localToolBuildResult{}, err
	}
	temporaryPattern := ".local-tool-build-*"
	if runtime.GOOS == "windows" {
		temporaryPattern += ".exe"
	}
	temporary, err := os.CreateTemp(toolDir, temporaryPattern)
	if err != nil {
		return localToolBuildResult{}, err
	}
	temporaryPath := temporary.Name()
	_ = temporary.Close()
	_ = os.Remove(temporaryPath)
	defer os.Remove(temporaryPath)
	goBinary, err := osexec.LookPath("go")
	if err != nil {
		return localToolBuildResult{}, errors.New("go executable not found in PATH")
	}
	buildCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	command := backgroundprocess.CommandContext(buildCtx, goBinary, "build", "-trimpath", "-o", temporaryPath, ".")
	command.Dir = toolDir
	output := &boundedCLIOutput{max: 64 << 10}
	command.Stdout = output
	command.Stderr = output
	if err := command.Run(); err != nil {
		if errors.Is(buildCtx.Err(), context.DeadlineExceeded) {
			return localToolBuildResult{}, errors.New("local tool build timed out")
		}
		return localToolBuildResult{}, fmt.Errorf("build local tool: %w: %s", err, output.String())
	}
	if info, err := os.Lstat(temporaryPath); err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return localToolBuildResult{}, errors.New("local tool build did not produce a regular executable")
	}
	if runtime.GOOS == "windows" {
		if info, err := os.Lstat(outputPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			if err := os.Remove(outputPath); err != nil {
				return localToolBuildResult{}, err
			}
		}
	}
	if err := os.Rename(temporaryPath, outputPath); err != nil {
		return localToolBuildResult{}, fmt.Errorf("install local tool executable: %w", err)
	}
	if _, err := localtool.LoadManifests(root); err != nil {
		return localToolBuildResult{}, fmt.Errorf("validate built local tool: %w", err)
	}
	return localToolBuildResult{Name: name, Command: filepath.ToSlash(outputPath), Output: output.String()}, nil
}

func validLocalToolName(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func ensureWorkspaceDirectory(root, relative string, create bool) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return errors.New("workspace root must be a real directory")
	}
	relative = filepath.Clean(relative)
	if relative == "." || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return errors.New("workspace directory path is invalid")
	}
	current := root
	for _, part := range strings.Split(relative, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) && create {
			if err := os.Mkdir(current, 0o700); err != nil {
				return err
			}
			info, err = os.Lstat(current)
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("workspace path component must be a real directory: %s", current)
		}
	}
	return nil
}

func writeExclusiveFile(path string, body []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(body); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

type boundedCLIOutput struct {
	b         strings.Builder
	max       int
	truncated bool
}

func (b *boundedCLIOutput) Write(p []byte) (int, error) {
	length := len(p)
	remaining := b.max - b.b.Len()
	if remaining > 0 {
		if remaining > length {
			remaining = length
		}
		_, _ = b.b.Write(p[:remaining])
	}
	if remaining < length {
		b.truncated = true
	}
	return length, nil
}

func (b *boundedCLIOutput) String() string {
	value := strings.TrimSpace(b.b.String())
	if b.truncated {
		value += "\n...[output truncated]"
	}
	return value
}

const localGoToolTemplate = `package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type inputEnvelope struct {
	Version   int             ` + "`json:\"version\"`" + `
	Tool      string          ` + "`json:\"tool\"`" + `
	Arguments json.RawMessage ` + "`json:\"arguments\"`" + `
	Scope     json.RawMessage ` + "`json:\"scope\"`" + `
}

type outputEnvelope struct {
	Content string ` + "`json:\"content,omitempty\"`" + `
	Data    any    ` + "`json:\"data,omitempty\"`" + `
	Error   string ` + "`json:\"error,omitempty\"`" + `
}

func main() {
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	decoder.DisallowUnknownFields()
	var input inputEnvelope
	if err := decoder.Decode(&input); err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(outputEnvelope{Error: "invalid input"})
		return
	}
	if input.Version != 1 || input.Tool != %q {
		_ = json.NewEncoder(os.Stdout).Encode(outputEnvelope{Error: "protocol mismatch"})
		return
	}
	var arguments map[string]any
	if err := json.Unmarshal(input.Arguments, &arguments); err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(outputEnvelope{Error: "arguments must be an object"})
		return
	}
	result := map[string]any{"received": arguments}
	_ = json.NewEncoder(os.Stdout).Encode(outputEnvelope{Content: fmt.Sprintf("%%s completed", %q), Data: result})
}
`
