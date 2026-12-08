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
	"xbai/llm"
	"xbai/tool"
	"xbai/transcript"
)

type Session struct {
	mu       sync.Mutex
	options  Options
	id       string
	messages []llm.ChatMessage
	usage    llm.TokenUsage
	tools    *tool.Registry
	unlock   *tool.UnlockSet
	jobs     *tool.ProcessManager
	writer   *transcript.Writer
}

func NewSession(options Options) *Session {
	id := options.SessionID
	if id == "" {
		id = transcript.NewID()
	}
	s := &Session{options: options, id: id, tools: tool.NewRegistry(options.Tools...), unlock: options.UnlockSet}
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
	return s
}
func (s *Session) SessionID() string           { return s.id }
func (s *Session) Messages() []llm.ChatMessage { return llm.CloneMessages(s.messages) }
func (s *Session) Usage() llm.TokenUsage       { return s.usage }
func (s *Session) UnlockSet() *tool.UnlockSet  { return s.unlock }
func (s *Session) Reset()                      { s.messages = nil; s.usage = llm.TokenUsage{} }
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
		writer.ResumeCount(len(repaired))
	} else {
		writer.ResumeCount(len(messages))
	}
	s.messages, s.usage, s.id, s.writer = repaired, usage, id, writer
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
	s.messages = append(s.messages, llm.CloneMessages(messages)...)
}
func (s *Session) Prompt(ctx context.Context, prompt string) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ctx == nil {
			ctx = context.Background()
		}
		ctx = transcript.WithSessionID(ctx, s.id)
		user := llm.UserText(prompt)
		s.messages = append(s.messages, user)
		if s.writer != nil {
			if err := s.writer.Checkpoint(s.messages); err != nil {
				yield(Event{Kind: KindResult, Terminal: &Terminal{Reason: ReasonModelError, Err: err, Messages: s.Messages()}}, nil)
				return
			}
		}
		in := QueryInput{Options: s.options, Messages: s.Messages(), AgentID: s.id}
		in.Tools = s.tools.List()
		in.UnlockSet = s.unlock
		in.jobs = s.jobs
		in.writer = s.writer
		for event, err := range Query(ctx, in, s.options.Deps) {
			if event.Terminal != nil {
				s.messages = llm.CloneMessages(event.Terminal.Messages)
				s.usage = s.usage.Add(event.Terminal.Usage)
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

func reminder(options Options, isolated bool) string {
	extra := ""
	if options.SystemReminderFunc != nil {
		extra = options.SystemReminderFunc()
	}
	if options.RequireShellSandbox && !isolated {
		extra += "\nHost shell execution is unavailable: no OS sandbox is configured. Do not search platform files or use another interpreter to repair it; report the missing runtime."
	}
	return strings.TrimSpace("Current date: " + time.Now().Format("2006-01-02") + "\n" + tool.ExecutionEnvironment(options.WorkingDir, isolated) + "\n" + extra)
}

var _ = json.Valid
