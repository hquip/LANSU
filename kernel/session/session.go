package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os"
	"strings"
	"sync"
	"time"
	"xbai/dap"
	"xbai/harness"
	"xbai/llm"
	"xbai/orchestrate"
	"xbai/tool"
	"xbai/transcript"
)

// BranchOptions configures intra-session branch switching on Session.SwitchBranch.
type BranchOptions struct {
	Summarize  bool
	Summary    string
	Summarizer func(context.Context, []llm.ChatMessage) (string, error)
	Label      string
}

// BranchSwitchResult reports the outcome of switching the active session leaf.
type BranchSwitchResult struct {
	PreviousLeafID string `json:"previous_leaf_id,omitempty"`
	TargetEntryID  string `json:"target_entry_id,omitempty"`
	LeafID         string `json:"leaf_id,omitempty"`
	Summary        string `json:"summary,omitempty"`
	AbandonedCount int    `json:"abandoned_count"`
	MessageCount   int    `json:"message_count"`
}

type Session struct {
	mu         sync.Mutex
	metaMu     sync.Mutex
	options    Options
	id         string
	messages   []llm.ChatMessage
	usage      llm.TokenUsage
	tools      *tool.Registry
	unlock     *tool.UnlockSet
	jobs       *tool.ProcessManager
	writer     *transcript.Writer
	control    *harness.ControlQueue
	turnModel  llm.TurnOverride
	leafID     string
	memCount   int
	memRecords []transcript.Record
}

func NewSession(options Options) *Session {
	id := options.SessionID
	if id == "" {
		id = transcript.NewID()
	}
	ctrl := options.Control
	if ctrl == nil {
		ctrl = harness.NewControlQueue()
	}
	options.Control = ctrl
	s := &Session{options: options, id: id, tools: tool.NewRegistry(options.Tools...), unlock: options.UnlockSet, control: ctrl}
	if s.unlock == nil && len(options.DeferredTools) > 0 {
		s.unlock = tool.NewUnlockSet(options.DeferredTools...)
	}
	if !options.DisableBackgroundTasks {
		s.jobs = tool.NewProcessManager(id)
		for _, t := range tool.BackgroundTools() {
			s.tools.Register(t)
		}
	}
	if options.Todos != nil {
		s.tools.Register(options.Todos.Tool())
	}
	if options.AskUser != nil {
		s.tools.Register(&tool.AskUserTool{Ask: options.AskUser})
	}
	if options.Transcript != nil {
		s.writer = options.Transcript.Writer(id, "", "")
	}
	s.addResearchTools()
	beforePipelineStep := func(stepCtx context.Context, toolName string, args json.RawMessage) (json.RawMessage, error) {
		if options.Hooks != nil {
			blocked, reason, updated := options.Hooks.PreToolUse(stepCtx, toolName, args)
			if blocked {
				if strings.TrimSpace(reason) == "" {
					reason = "blocked by PreToolUse hook"
				}
				return nil, fmt.Errorf("%s", reason)
			}
			if len(updated) > 0 {
				args = updated
			}
		}
		return args, nil
	}
	if len(options.PipelineAllowedTools) > 0 {
		disallowed := make(map[string]bool, len(options.DisallowedTools))
		for _, d := range options.DisallowedTools {
			disallowed[d] = true
		}
		var present []string
		for _, name := range options.PipelineAllowedTools {
			if disallowed[name] {
				continue
			}
			if _, ok := s.tools.Get(name); ok {
				present = append(present, name)
			}
		}
		if len(present) > 0 {
			s.tools.Register(orchestrate.NewToolPipelineTool(orchestrate.PipelineToolConfig{
				Registry:     s.tools,
				AllowedTools: present,
				BeforeStep:   beforePipelineStep,
			}))
		}
	}
	type registryBinder interface {
		BindToolRegistry(reg *tool.Registry, beforeStep func(context.Context, string, json.RawMessage) (json.RawMessage, error))
	}
	type toolUnwrapper interface {
		Unwrap() tool.Tool
	}
	bindToolRegistry := func(t tool.Tool) {
		for depth, cur := 0, t; cur != nil && depth < 16; depth++ {
			if rb, ok := cur.(registryBinder); ok {
				rb.BindToolRegistry(s.tools, beforePipelineStep)
			}
			u, ok := cur.(toolUnwrapper)
			if !ok {
				break
			}
			cur = u.Unwrap()
		}
	}
	for _, t := range options.Tools {
		bindToolRegistry(t)
	}
	return s
}
func (s *Session) SessionID() string {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return s.id
}
func (s *Session) Messages() []llm.ChatMessage {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return llm.CloneMessages(s.messages)
}
func (s *Session) Usage() llm.TokenUsage {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return s.usage
}
func (s *Session) UnlockSet() *tool.UnlockSet     { return s.unlock }
func (s *Session) Control() *harness.ControlQueue { return s.control }
func (s *Session) Steer(text string) int          { return s.control.Steer(text) }
func (s *Session) FollowUp(text string) int       { return s.control.FollowUp(text) }
func (s *Session) ClearQueues()                   { s.control.Clear() }
func (s *Session) Abort(reason ...string) bool {
	r := ""
	if len(reason) > 0 {
		r = reason[0]
	}
	return s.control.Abort(r)
}
func (s *Session) ControlState() harness.ControlSnapshot { return s.control.Snapshot() }
func (s *Session) LeafID() string {
	if s.writer != nil {
		if id := s.writer.LeafID(); id != "" {
			return id
		}
	}
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return s.leafID
}

// Tree returns the intra-session entry tree (backed by disk transcript when
// configured, or the in-memory entry tree otherwise).
func (s *Session) Tree() (*transcript.Tree, error) {
	if s.writer != nil && s.writer.Store != nil {
		records, err := s.writer.Store.Load(s.SessionID(), "")
		if err != nil {
			if os.IsNotExist(err) {
				return transcript.BuildTree(nil), nil
			}
			return nil, err
		}
		return transcript.BuildTree(records), nil
	}
	s.metaMu.Lock()
	cp := append([]transcript.Record(nil), s.memRecords...)
	s.metaMu.Unlock()
	return transcript.BuildTree(cp), nil
}

// SwitchBranch moves the active leaf pointer inside this single session without
// duplicating transcript files. Optionally summarizes the abandoned branch tip
// (explicit Summary > Summarizer callback > deterministic DefaultBranchSummary).
func (s *Session) SwitchBranch(ctx context.Context, targetEntryID string, opts BranchOptions) (BranchSwitchResult, error) {
	if !s.mu.TryLock() {
		return BranchSwitchResult{}, errors.New("cannot switch branch while a session turn is running")
	}
	defer s.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	tree, err := s.Tree()
	if err != nil {
		return BranchSwitchResult{}, err
	}
	targetEntryID = strings.TrimSpace(targetEntryID)
	if targetEntryID != "" {
		if _, ok := tree.Node(targetEntryID); !ok {
			return BranchSwitchResult{}, fmt.Errorf("branch entry %q not found", targetEntryID)
		}
	}
	prevLeaf := s.LeafID()
	if prevLeaf == "" {
		prevLeaf = tree.LeafID()
	}
	abandoned := tree.AbandonedPath(prevLeaf, targetEntryID)
	summary := strings.TrimSpace(opts.Summary)
	if summary == "" && opts.Summarize && len(abandoned) > 0 {
		if opts.Summarizer != nil {
			msgs := make([]llm.ChatMessage, 0, len(abandoned))
			for _, n := range abandoned {
				if n.Message != nil {
					msgs = append(msgs, *n.Message)
				}
			}
			gen, serr := opts.Summarizer(ctx, msgs)
			if serr != nil {
				return BranchSwitchResult{}, serr
			}
			summary = strings.TrimSpace(gen)
		}
		if summary == "" {
			summary = transcript.DefaultBranchSummary(abandoned, 1600)
		}
	}
	if s.writer != nil && s.writer.Store != nil {
		newLeaf, active, err := s.writer.SwitchBranch(targetEntryID, summary, opts.Label)
		if err != nil {
			return BranchSwitchResult{}, err
		}
		s.metaMu.Lock()
		s.messages = llm.ExpandMessages(active)
		s.leafID = newLeaf
		s.metaMu.Unlock()
		return BranchSwitchResult{
			PreviousLeafID: prevLeaf,
			TargetEntryID:  targetEntryID,
			LeafID:         newLeaf,
			Summary:        summary,
			AbandonedCount: len(abandoned),
			MessageCount:   len(active),
		}, nil
	}
	newLeaf := targetEntryID
	var active []llm.ChatMessage
	if targetEntryID != "" {
		active = tree.MessagesAt(targetEntryID)
	}
	repaired := llm.RepairPendingToolTail(active)
	s.metaMu.Lock()
	for _, synth := range repaired[len(active):] {
		synthCopy := llm.CloneMessages([]llm.ChatMessage{synth})[0]
		synthID := transcript.NewID()
		s.memRecords = append(s.memRecords, transcript.Record{
			Kind:          "message",
			SessionID:     s.id,
			EntryID:       synthID,
			ParentEntryID: newLeaf,
			RootParent:    newLeaf == "",
			Message:       &synthCopy,
			Time:          time.Now().UTC(),
		})
		newLeaf = synthID
		active = append(active, synthCopy)
	}
	if summary != "" {
		summaryID := transcript.NewID()
		msg := llm.UserText("[branch summary]\n" + summary)
		s.memRecords = append(s.memRecords, transcript.Record{
			Kind:          "branch_summary",
			SessionID:     s.id,
			EntryID:       summaryID,
			ParentEntryID: newLeaf,
			RootParent:    newLeaf == "",
			FromEntryID:   prevLeaf,
			BranchLabel:   strings.TrimSpace(opts.Label),
			Text:          summary,
			Message:       &msg,
			Time:          time.Now().UTC(),
		})
		newLeaf = summaryID
		active = append(active, msg)
	}
	s.memRecords = append(s.memRecords, transcript.Record{
		Kind:          "leaf",
		SessionID:     s.id,
		TargetEntryID: newLeaf,
		FromEntryID:   prevLeaf,
		BranchLabel:   strings.TrimSpace(opts.Label),
		Time:          time.Now().UTC(),
	})
	s.messages = llm.ExpandMessages(active)
	s.leafID = newLeaf
	s.memCount = len(s.messages)
	s.metaMu.Unlock()
	return BranchSwitchResult{
		PreviousLeafID: prevLeaf,
		TargetEntryID:  targetEntryID,
		LeafID:         newLeaf,
		Summary:        summary,
		AbandonedCount: len(abandoned),
		MessageCount:   len(active),
	}, nil
}

func (s *Session) syncMemoryTreeLocked(messages []llm.ChatMessage) {
	if s.writer != nil {
		s.leafID = s.writer.LeafID()
		return
	}
	if len(messages) < s.memCount {
		s.memCount = len(messages)
	}
	for _, m := range messages[s.memCount:] {
		cloned := llm.CloneMessages([]llm.ChatMessage{m})[0]
		entryID := transcript.NewID()
		s.memRecords = append(s.memRecords, transcript.Record{
			Kind:          "message",
			SessionID:     s.id,
			EntryID:       entryID,
			ParentEntryID: s.leafID,
			RootParent:    s.leafID == "" && s.memCount == 0,
			Message:       &cloned,
			Time:          time.Now().UTC(),
		})
		s.leafID = entryID
		s.memCount++
	}
}

func (s *Session) Reset() {
	s.metaMu.Lock()
	s.messages = nil
	s.usage = llm.TokenUsage{}
	s.leafID = ""
	s.memCount = 0
	s.memRecords = nil
	s.metaMu.Unlock()
	if s.writer != nil {
		s.writer.SetLeaf("", 0)
	}
	s.control.Clear()
}
func (s *Session) Close() error {
	dap.DefaultManager.CloseOwner(s.id)
	tool.CloseOwnedLSPSessions(s.id)
	if s.jobs != nil {
		return s.jobs.Close()
	}
	return nil
}
func (s *Session) Resume(id string) error {
	if s.options.Transcript == nil {
		return fmt.Errorf("resume requires persistent session storage")
	}
	records, err := s.options.Transcript.Load(id, "")
	legacy := false
	if os.IsNotExist(err) {
		records, err = s.options.Transcript.ReadLegacy(id)
		legacy = true
	}
	if err != nil {
		return err
	}
	messages, usage := transcript.Conversation(records)
	repaired := llm.RepairPendingToolTail(messages)
	writer := s.options.Transcript.Writer(id, "", "")
	if legacy {
		if err := s.options.Transcript.MigrateLegacy(id, repaired, usage); err != nil {
			return fmt.Errorf("segment %q, line unavailable: migrate historical transcript: %w", "session-"+id+".jsonl", err)
		}
		if migrated, merr := s.options.Transcript.Load(id, ""); merr == nil {
			writer.SetLeaf(transcript.BuildTree(migrated).LeafID(), len(repaired))
		} else {
			writer.ResumeCount(len(repaired))
		}
	} else {
		writer.SetLeaf(transcript.BuildTree(records).LeafID(), len(messages))
	}
	s.metaMu.Lock()
	s.messages, s.usage, s.id, s.writer, s.leafID = repaired, usage, id, writer, writer.LeafID()
	s.metaMu.Unlock()
	return nil
}

func (s *Session) ResumeIfPresent(id string) error {
	err := s.Resume(id)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	return fmt.Errorf("resume session %q: %w; transcript not repaired or archived automatically. With the session stopped, use storage repair for an active torn tail or storage archive to preserve the transcript", id, err)
}
func (s *Session) AppendMessages(messages ...llm.ChatMessage) {
	s.metaMu.Lock()
	s.messages = append(s.messages, llm.CloneMessages(messages)...)
	s.syncMemoryTreeLocked(s.messages)
	s.metaMu.Unlock()
}

// SetTurnModel configures a dynamic per-turn model and/or thinking override
// that takes effect on the next model turn (even mid-session) without breaking
// cross-model transcript history. Safe to call concurrently with Prompt.
func (s *Session) SetTurnModel(ov llm.TurnOverride) {
	s.metaMu.Lock()
	s.turnModel = ov
	s.metaMu.Unlock()
}

// TurnModel returns the currently configured per-turn model/thinking override.
func (s *Session) TurnModel() llm.TurnOverride {
	s.metaMu.Lock()
	defer s.metaMu.Unlock()
	return s.turnModel
}

func (s *Session) Prompt(ctx context.Context, prompt string) iter.Seq2[Event, error] {
	return s.PromptWithControlItem(ctx, prompt, s.options.InputControlItemID)
}

// PromptWithControlItem runs one user turn and tags the checkpointed user
// message with controlItemID so durable control-queue reconciliation can
// acknowledge it after the transcript checkpoint commits.
func (s *Session) PromptWithControlItem(ctx context.Context, prompt, controlItemID string) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx == nil {
			ctx = context.Background()
		}
		ctx = transcript.WithSessionID(ctx, s.id)
		var releaseControl func()
		ctx, releaseControl = s.control.BindContext(ctx)
		defer releaseControl()
		if err := ctx.Err(); err != nil {
			cause := context.Cause(ctx)
			if cause == nil {
				cause = err
			}
			yield(Event{Kind: KindResult, Terminal: &Terminal{Reason: ReasonAbortedStreaming, Err: cause, Messages: s.Messages()}}, nil)
			return
		}
		user := llm.UserText(prompt)
		user.ControlItemID = strings.TrimSpace(controlItemID)
		s.metaMu.Lock()
		s.messages = append(s.messages, user)
		snapshot := llm.CloneMessages(s.messages)
		s.syncMemoryTreeLocked(snapshot)
		s.metaMu.Unlock()
		if s.writer != nil {
			if err := s.writer.Checkpoint(snapshot); err != nil {
				yield(Event{Kind: KindResult, Terminal: &Terminal{Reason: ReasonModelError, Err: err, Messages: s.Messages()}}, nil)
				return
			}
			s.metaMu.Lock()
			s.leafID = s.writer.LeafID()
			s.metaMu.Unlock()
		}
		in := QueryInput{Options: s.options, Messages: snapshot, AgentID: s.id}
		in.Control = s.control
		// Read dynamic turnModel lazily per step so mid-run SetTurnModel takes effect on the very next model turn!
		baseSelector := s.options.SelectTurnModel
		in.SelectTurnModel = func(callCtx context.Context, req harness.TurnModelRequest) harness.TurnModelDecision {
			var dec harness.TurnModelDecision
			if baseSelector != nil {
				dec = baseSelector(callCtx, req)
			}
			ov := s.TurnModel()
			if dec.Model == "" {
				dec.Model = ov.Model
			}
			if dec.ThinkingType == "" {
				dec.ThinkingType = ov.ThinkingType
			}
			if dec.ReasoningEffort == "" {
				dec.ReasoningEffort = ov.ReasoningEffort
			}
			return dec
		}
		in.Tools = s.tools.List()
		in.UnlockSet = s.unlock
		in.jobs = s.jobs
		in.writer = s.writer
		for event, err := range Query(ctx, in, s.options.Deps) {
			if event.Terminal != nil {
				s.metaMu.Lock()
				s.messages = llm.CloneMessages(event.Terminal.Messages)
				s.usage = s.usage.Add(event.Terminal.Usage)
				s.syncMemoryTreeLocked(s.messages)
				s.metaMu.Unlock()
			}
			if !yield(event, err) {
				return
			}
		}
	}
}
func Run(ctx context.Context, options Options, prompt string) (string, error) {
	s := NewSession(options)
	defer s.Close()
	var result string
	var failure error
	for event, err := range s.Prompt(ctx, prompt) {
		if err != nil {
			failure = err
		}
		if event.Terminal != nil {
			result = event.Terminal.Text
			failure = event.Terminal.Err
		}
	}
	return result, failure
}

var (
	errDuration  = errors.New("session duration reached")
	errPrevented = errors.New("stop callback prevented continuation")
)

func staticReminder(options Options, isolated bool, startedAt time.Time) string {
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	extra := ""
	if options.RequireShellSandbox && !isolated {
		extra = "\nHost shell execution is unavailable: no OS sandbox is configured. Do not search platform files or use another interpreter to repair it; report the missing runtime."
	}
	return strings.TrimSpace("Current date: " + startedAt.Format("2006-01-02") + "\n" + tool.ExecutionEnvironment(options.WorkingDir, isolated) + extra)
}

func dynamicReminder(options Options) string {
	if options.SystemReminderFunc == nil {
		return ""
	}
	return strings.TrimSpace(options.SystemReminderFunc())
}

func reminder(options Options, isolated bool) string {
	base := staticReminder(options, isolated, time.Now())
	if dyn := dynamicReminder(options); dyn != "" {
		return strings.TrimSpace(base + "\n" + dyn)
	}
	return base
}

var _ = json.Valid
