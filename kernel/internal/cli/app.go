package cliapp

import (
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"xbai/acceptance"
	"xbai/config"
	agentloop "xbai/harness"
	"xbai/instructions"
	"xbai/llm"
	"xbai/mcpbridge"
	"xbai/memory"
	"xbai/operation"
	policy "xbai/permission"
	"xbai/prompttpl"
	skills "xbai/skill"
)

const ProductName = "x-bai"

// Version can be replaced at build time for release artifacts when desired.
var Version = "0.1.0"

type App struct {
	lastVerification acceptance.Result
	HostApprover     policy.Approver
	HostTools        []agentloop.Tool
	HostRuntime      HostRuntimeOptions
	In               io.Reader
	Out              io.Writer
	Err              io.Writer
	// approvalIn is set by chat to the same buffered input stream used by its
	// line editor/pipe reader. Separate bufio readers over stdin can consume
	// each other's buffered bytes and make an approval prompt appear to hang.
	approvalIn io.Reader

	// sessionUsage accumulates token usage across every main-agent run within an
	// interactive chat session; lastMetrics keeps the most recent run's full
	// telemetry. Both back the /cost command. The chat REPL is single-threaded,
	// so no synchronization is required.
	sessionUsage llm.TokenUsage
	lastMetrics  agentloop.RunMetrics
	runCount     int
	// lastFinal is the final answer of the most recent a.run; /loop reads it to
	// detect the done marker without re-parsing the output stream.
	lastFinal string
	// verboseSteps controls how much of the tool call/result/usage stream the
	// interactive emitter prints: false shows a compact summary (tool name +
	// effects + answer), true shows the full stream. It is toggled with Ctrl+O
	// and persisted globally in ~/.agent/prefs.json. verboseLoaded guards the
	// one-time load so a Ctrl+O toggle is never clobbered by a later reload.
	verboseSteps  bool
	verboseLoaded bool

	// lastContextChars is the transcript size after the most recent run and
	// contextLimitChars is the compaction budget (MaxContextChars). Together they
	// drive the "上下文 X%" gauge in the interactive status line, which serves the
	// anti-amnesia priority: the user can see how close a long session is to an
	// automatic compaction.
	lastContextChars  int
	contextLimitChars int

	// interactiveTTY records whether the chat REPL is driving a real terminal,
	// so a run shows the live "working…" spinner only when it will actually
	// render (never in JSON or piped output).
	interactiveTTY bool
	// spinner is the running-status line for the current turn (nil off-terminal)
	// and spinnerMu serializes its frames with the step emitter's output so a
	// frame never interleaves with a permanent line.
	spinner *chatSpinner
	// footer is the full-height running-status region (working line + input
	// frame + status bar) pinned to the bottom via a DECSTBM scroll region; on a
	// real terminal it replaces the single-line spinner and degrades to it when
	// it cannot install (small window / no console).
	footer    *chatFooter
	spinnerMu sync.Mutex
	// interactiveReader is the live chat line editor, reused by the running-turn
	// footer to paint the pinned input frame and status bar so they match the
	// idle prompt exactly. Nil off-terminal.
	interactiveReader *interactiveChatReader
}

// chatOperationContextKey carries the current interactive operation into
// a.run. It lets an approval prompt cancel the same operation without taking
// over stdin from the line editor or relying on a second signal listener.
type chatOperationContextKey struct{}

type chatOperationController struct {
	input     *interactiveChatReader
	interrupt context.CancelFunc
	// watch is the running-turn Esc watcher for this operation, if any. The
	// approval prompt suspends it while it owns stdin so their stdin reads never
	// race for the same keystrokes.
	watch *runKeyWatcher
}

type flags struct {
	taskAcceptance        *acceptance.Spec
	claudeConfig          string
	operationJournal      *operation.Store
	cwd                   string
	config                string
	approval              string
	profile               string
	provider              string
	wireAPI               string
	reviewProvider        string
	reviewWireAPI         string
	reviewModel           string
	reviewBaseURL         string
	reviewAPIKey          string
	model                 string
	baseURL               string
	apiKey                string
	stream                bool
	noStream              bool
	maxSteps              int
	requestTimeoutSeconds int
	timeout               time.Duration
	json                  bool
	sessionID             string
	requireResume         bool
	active                bool
	domains               []string
	urls                  []string
	excludedTargets       []string
	authorizationRef      string
	mcp                   bool
	noMCP                 bool
	localTools            bool
	noLocalTools          bool
	noSkills              bool
	selfReview            bool
	noSelfReview          bool
	reviewIterations      int
	reviewSteps           int
	reviewVerify          bool
	noReviewVerify        bool
	reviewCommands        []string
	strictSelfReview      bool
	streamTurnOpen        bool
	streamedFinal         bool
	// verbose 展开工具调用的原始参数与完整结果。默认关闭，交互式会话里用
	// Ctrl+O 或 /verbose 随时切换：默认输出只保留"这一步在做什么"。
	verbose          bool
	pentestMode      bool
	codeAuditMode    bool
	subagents        bool
	noSubagents      bool
	subagentDepth    int
	subagentDepthSet bool
	telemetry        bool
	noTelemetry      bool
	trustProject     bool
}

type state struct {
	mcpToolNames   []string
	cfg            *config.Config
	root           string
	cwd            string
	dataDir        string
	sessionDir     string
	ins            instructions.Bundle
	skills         *skills.Registry
	memory         *memory.Store
	mcp            *mcpbridge.Manager
	prompts        *prompttpl.Registry
	projectTrusted bool
}

// NewCommand builds a Cobra command tree. Supplying streams makes the CLI
// straightforward to test and keeps approval prompts separate from JSON data.
func NewCommand(in io.Reader, out, errOut io.Writer) *cobra.Command {
	return NewCommandWithTools(in, out, errOut, nil)
}

// NewCommandWithTools attaches per-invocation host tools without global state.
func NewCommandWithTools(in io.Reader, out, errOut io.Writer, hostTools []agentloop.Tool) *cobra.Command {
	return NewCommandWithHost(in, out, errOut, hostTools, nil)
}

// NewCommandWithHost attaches per-invocation tools and approval without global state.
func NewCommandWithHost(in io.Reader, out, errOut io.Writer, hostTools []agentloop.Tool, hostApprover policy.Approver) *cobra.Command {
	return NewCommandWithHostOptions(in, out, errOut, hostTools, hostApprover, HostRuntimeOptions{})
}

func NewCommandWithHostOptions(in io.Reader, out, errOut io.Writer, hostTools []agentloop.Tool, hostApprover policy.Approver, options HostRuntimeOptions) *cobra.Command {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	a := &App{In: in, Out: out, Err: errOut, HostTools: hostTools, HostApprover: hostApprover, HostRuntime: options}
	f := &flags{}

	root := &cobra.Command{
		Use:           "x-bai [prompt]",
		Short:         "x-bai — authorized penetration-testing and code-audit CLI",
		Version:       Version,
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.chat(cmd.Context(), f, strings.TrimSpace(strings.Join(args, " ")))
		},
	}
	root.SetIn(in)
	root.SetOut(out)
	root.SetErr(errOut)
	root.SetVersionTemplate(ProductName + " {{.Version}}\n")
	root.PersistentFlags().StringVar(&f.cwd, "cwd", "", "workspace directory (defaults to the current directory)")
	root.PersistentFlags().StringVar(&f.config, "config", "", "explicit YAML config path")
	root.PersistentFlags().StringVar(&f.claudeConfig, "claude-config", "", "read model connection settings from Claude Code JSON; tools/hooks/permissions are not imported")
	root.PersistentFlags().StringVar(&f.approval, "approval", "", "approval mode: ask, auto, or readonly")
	root.PersistentFlags().StringVar(&f.profile, "profile", "", "tool profile: minimal, review, code, pentest, or full")
	root.PersistentFlags().StringVar(&f.provider, "provider", "", "model provider (use `x-bai providers` to list built-ins)")
	root.PersistentFlags().StringVar(&f.wireAPI, "wire-api", "", "OpenAI wire API: chat_completions or responses")
	root.PersistentFlags().StringVar(&f.reviewProvider, "review-provider", "", "self-review model provider override")
	root.PersistentFlags().StringVar(&f.reviewWireAPI, "review-wire-api", "", "self-review model wire API override")
	root.PersistentFlags().StringVar(&f.reviewModel, "review-model", "", "self-review model override")
	root.PersistentFlags().StringVar(&f.reviewBaseURL, "review-base-url", "", "self-review model base URL override")
	root.PersistentFlags().StringVar(&f.reviewAPIKey, "review-api-key", "", "self-review model API key override")
	root.PersistentFlags().StringVar(&f.model, "model", "", "override the configured model")
	root.PersistentFlags().StringVar(&f.baseURL, "base-url", "", "override the model API base URL")
	root.PersistentFlags().StringVar(&f.apiKey, "api-key", "", "override the model API key")
	root.PersistentFlags().BoolVar(&f.stream, "stream", false, "stream assistant text as it is generated")
	root.PersistentFlags().BoolVar(&f.noStream, "no-stream", false, "disable assistant text streaming")
	root.PersistentFlags().IntVar(&f.maxSteps, "max-steps", 0, "maximum model/tool rounds")
	root.PersistentFlags().IntVar(&f.requestTimeoutSeconds, "request-timeout-seconds", 0, "per-model-request timeout in seconds (0 keeps configuration)")
	root.PersistentFlags().DurationVar(&f.timeout, "timeout", 0, "overall run timeout, e.g. 30m")
	root.PersistentFlags().BoolVar(&f.json, "json", false, "emit JSONL events instead of human-readable output")
	root.PersistentFlags().BoolVar(&f.verbose, "verbose", false, "show raw tool arguments and full tool results (Ctrl+O toggles this in chat)")
	root.PersistentFlags().StringVar(&f.sessionID, "session", "", "use an explicit session/thread id")
	root.PersistentFlags().BoolVar(&f.requireResume, "require-resume", false, "require --session to restore an existing saved conversation")
	root.PersistentFlags().BoolVar(&f.active, "active", false, "allow tools marked as active (still subject to approval)")
	root.PersistentFlags().StringSliceVar(&f.domains, "allow-domain", nil, "authorized network domain (repeatable)")
	root.PersistentFlags().StringSliceVar(&f.urls, "allow-url", nil, "authorized network URL (repeatable)")
	root.PersistentFlags().StringSliceVar(&f.excludedTargets, "exclude-target", nil, "excluded domain, host, or URL prefix (repeatable; overrides allow rules)")
	root.PersistentFlags().StringVar(&f.authorizationRef, "authorization-ref", "", "non-secret authorization or engagement reference recorded with pentest scope")
	root.PersistentFlags().BoolVar(&f.mcp, "mcp", false, "enable configured MCP servers for this run")
	root.PersistentFlags().BoolVar(&f.noMCP, "no-mcp", false, "disable MCP servers for this run")
	root.PersistentFlags().BoolVar(&f.localTools, "local-tools", false, "load workspace .agent/tools manifests for this run")
	root.PersistentFlags().BoolVar(&f.noSkills, "no-skills", false, "skip loading the skill library for this run")
	root.PersistentFlags().BoolVar(&f.noSubagents, "no-subagents", false, "disable nested in-process subagents for this run")
	root.PersistentFlags().BoolVar(&f.noLocalTools, "no-local-tools", false, "disable workspace-local executable tools for this run")
	root.PersistentFlags().BoolVar(&f.selfReview, "self-review", false, "run a read-only review after the main task")
	root.PersistentFlags().BoolVar(&f.noSelfReview, "no-self-review", false, "disable the configured self-review pass")
	root.PersistentFlags().IntVar(&f.reviewIterations, "review-iterations", 0, "maximum self-review/fix iterations")
	root.PersistentFlags().IntVar(&f.reviewSteps, "review-steps", 0, "maximum model rounds per review")
	root.PersistentFlags().BoolVar(&f.reviewVerify, "review-verify", false, "run deterministic project checks during self-review")
	root.PersistentFlags().BoolVar(&f.noReviewVerify, "no-review-verify", false, "disable deterministic project checks during self-review")
	root.PersistentFlags().StringSliceVar(&f.reviewCommands, "review-command", nil, "explicit allowlisted review check (repeatable)")
	root.PersistentFlags().BoolVar(&f.strictSelfReview, "strict-self-review", false, "return non-zero when self-review fails or has unresolved findings")
	root.PersistentFlags().BoolVar(&f.trustProject, "trust-project", false, "explicitly trust project-local config and prompt templates for this run")

	root.AddCommand(a.runCommand(f), a.pentestCommand(f), a.codeAuditCommand(f), a.attestCommand(f), a.waiveCommand(f), a.resumeCommand(f), a.chatCommand(f), a.rpcCommand(f), a.trustCommand(f), a.selfReviewCommand(f), a.sessionsCommand(f), a.inspectCommand(f), a.toolsCommand(f), a.providersCommand(f), a.localToolCommand(f), a.doctorCommand(f), a.configCommand(f), a.mcpCommand(f), a.tasksCommand(f), a.auditCommand(f), a.storageCommand(f), a.workspacesCommand(f), a.agentsCommand(f))
	return root
}
