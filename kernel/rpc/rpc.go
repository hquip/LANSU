// Package rpc implements a bidirectional newline-delimited JSON (JSONL)
// control protocol over stdio/streams on top of xbai/session and transcript
// branching trees. External clients and automation scripts send commands
// (prompt, steer, follow_up, abort, get_state, get_tree, switch_branch,
// get_messages, clear_queues, reset, approval_response, shutdown) while
// receiving ordered async event frames and correlated responses.
package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"xbai/harness"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/transcript"
)

const (
	ProtocolVersion    = "xbai-rpc/1"
	maxRPCRequestBytes = 8 << 20
)

// Request is one inbound JSONL command frame sent by a client.
type Request struct {
	ID                string `json:"id,omitempty"`
	Type              string `json:"type"`
	Message           string `json:"message,omitempty"`
	Reason            string `json:"reason,omitempty"`
	StreamingBehavior string `json:"streaming_behavior,omitempty"` // steer | follow_up | reject
	TargetEntryID     string `json:"target_entry_id,omitempty"`
	Summarize         bool   `json:"summarize,omitempty"`
	Summary           string `json:"summary,omitempty"`
	Label             string `json:"label,omitempty"`
	SteerMode         string `json:"steer_mode,omitempty"`
	FollowUpMode      string `json:"follow_up_mode,omitempty"`
	// Fields for dynamic per-turn model and thinking depth switching (set_model):
	Model           string `json:"model,omitempty"`
	ThinkingType    string `json:"thinking_type,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	// Fields for client replies to server-initiated approval_request frames:
	RequestID string  `json:"request_id,omitempty"`
	Allowed   bool    `json:"allowed,omitempty"`
	Arguments *string `json:"arguments,omitempty"`
}

// Response is the correlated reply frame emitted for each inbound command.
type Response struct {
	Type    string `json:"type"` // always "response"
	ID      string `json:"id,omitempty"`
	Command string `json:"command"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
	Data    any    `json:"data,omitempty"`
}

// EventFrame is an asynchronous server-pushed JSONL event frame.
type EventFrame struct {
	Type           string                 `json:"type"` // always "event"
	Event          string                 `json:"event"`
	SessionID      string                 `json:"session_id,omitempty"`
	Text           string                 `json:"text,omitempty"`
	ToolUse        *llm.Part              `json:"tool_use,omitempty"`
	ToolResult     *llm.Part              `json:"tool_result,omitempty"`
	Usage          *llm.TokenUsage        `json:"usage,omitempty"`
	TerminalReason session.TerminalReason `json:"terminal_reason,omitempty"`
	Turns          int                    `json:"turns,omitempty"`
	LeafID         string                 `json:"leaf_id,omitempty"`
	Metrics        *harness.RunMetrics    `json:"metrics,omitempty"`
	Error          string                 `json:"error,omitempty"`
	// For server-initiated approval requests:
	RequestID string                      `json:"request_id,omitempty"`
	Approval  *permission.ApprovalRequest `json:"approval,omitempty"`
}

// StateSnapshot is returned by get_state.
type StateSnapshot struct {
	Protocol        string         `json:"protocol"`
	SessionID       string         `json:"session_id"`
	Running         bool           `json:"running"`
	LeafID          string         `json:"leaf_id,omitempty"`
	MessageCount    int            `json:"message_count"`
	Usage           llm.TokenUsage `json:"usage"`
	PendingSteer    []string       `json:"pending_steer,omitempty"`
	PendingFollowUp []string       `json:"pending_follow_up,omitempty"`
}

// TreeSnapshot is returned by get_tree.
type TreeSnapshot struct {
	SessionID string                  `json:"session_id"`
	LeafID    string                  `json:"leaf_id,omitempty"`
	Nodes     []*transcript.TreeNode  `json:"nodes,omitempty"`
	Branches  []transcript.BranchInfo `json:"branches,omitempty"`
}

// Server serves bidirectional JSONL RPC commands against a single session.
type Server struct {
	session *session.Session
	in      io.Reader
	out     io.Writer
	writeMu sync.Mutex

	runMu      sync.Mutex
	running    bool
	runCancel  context.CancelCauseFunc
	runAborted bool
	runWG      sync.WaitGroup

	approvalSeq atomic.Int64
	approvalMu  sync.Mutex
	approvals   map[string]chan permission.Decision
}

// NewServer constructs an RPC server wrapping sess over in/out.
func NewServer(sess *session.Session, in io.Reader, out io.Writer) *Server {
	return &Server{
		session:   sess,
		in:        in,
		out:       out,
		approvals: map[string]chan permission.Decision{},
	}
}

// Approve implements interactive bidirectional tool approval over the JSONL
// stream: emits an approval_request event and blocks until the client responds
// with approval_response matching request_id or ctx cancels.
func (s *Server) Approve(ctx context.Context, req permission.ApprovalRequest) (permission.Decision, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	reqID := fmt.Sprintf("apr-%d", s.approvalSeq.Add(1))
	ch := make(chan permission.Decision, 1)
	s.approvalMu.Lock()
	s.approvals[reqID] = ch
	s.approvalMu.Unlock()
	defer func() {
		s.approvalMu.Lock()
		delete(s.approvals, reqID)
		s.approvalMu.Unlock()
	}()
	rc := req
	if err := s.writeFrame(EventFrame{
		Type:      "event",
		Event:     "approval_request",
		SessionID: s.session.SessionID(),
		RequestID: reqID,
		Approval:  &rc,
	}); err != nil {
		return permission.Decision{}, err
	}
	select {
	case <-ctx.Done():
		return permission.Decision{Allowed: false, Reason: ctx.Err().Error()}, ctx.Err()
	case dec := <-ch:
		return dec, nil
	}
}

// Serve reads JSONL commands until EOF, shutdown, or ctx cancellation. Active
// turns are aborted and awaited before returning.
func (s *Server) Serve(ctx context.Context) error {
	if s == nil || s.session == nil {
		return errors.New("rpc server requires a non-nil session")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	serveCtx, cancelServe := context.WithCancel(ctx)
	defer func() {
		cancelServe()
		s.session.Abort("rpc server shutting down")
		s.runWG.Wait()
	}()

	reader := bufio.NewReaderSize(s.in, 64*1024)
	for {
		if err := serveCtx.Err(); err != nil {
			return nil
		}
		line, err := readBoundedLine(reader, maxRPCRequestBytes)
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				var req Request
				if uerr := json.Unmarshal([]byte(trimmed), &req); uerr != nil {
					_ = s.writeResponse(Response{Type: "response", Command: "parse", Success: false, Error: "invalid json: " + uerr.Error()})
				} else if s.handle(serveCtx, req) {
					return nil
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				// Wait for an in-flight turn on scripted stdin streams before exiting
				// only if ctx is still live — let batch scripts pipe prompt + wait!
				s.runWG.Wait()
				return nil
			}
			_ = s.writeResponse(Response{Type: "response", Command: "read", Success: false, Error: err.Error()})
			return err
		}
	}
}

func (s *Server) handle(ctx context.Context, req Request) (shutdown bool) {
	cmd := strings.ToLower(strings.TrimSpace(req.Type))
	replyOK := func(data any) {
		_ = s.writeResponse(Response{Type: "response", ID: req.ID, Command: cmd, Success: true, Data: data})
	}
	replyErr := func(msg string) {
		_ = s.writeResponse(Response{Type: "response", ID: req.ID, Command: cmd, Success: false, Error: msg})
	}
	switch cmd {
	case "ping":
		replyOK(map[string]any{"protocol": ProtocolVersion, "session_id": s.session.SessionID()})
	case "get_state":
		cs := s.session.ControlState()
		s.runMu.Lock()
		running := s.running || cs.Running
		s.runMu.Unlock()
		replyOK(StateSnapshot{
			Protocol:        ProtocolVersion,
			SessionID:       s.session.SessionID(),
			Running:         running,
			LeafID:          s.session.LeafID(),
			MessageCount:    len(s.session.Messages()),
			Usage:           s.session.Usage(),
			PendingSteer:    cs.PendingSteer,
			PendingFollowUp: cs.PendingFollowUp,
		})
	case "set_modes":
		s.session.Control().SetModes(harness.DeliveryMode(req.SteerMode), harness.DeliveryMode(req.FollowUpMode))
		replyOK(map[string]any{"ok": true})
	case "set_model":
		ov := llm.TurnOverride{
			Model:           strings.TrimSpace(req.Model),
			ThinkingType:    strings.TrimSpace(req.ThinkingType),
			ReasoningEffort: strings.TrimSpace(req.ReasoningEffort),
		}
		s.session.SetTurnModel(ov)
		replyOK(map[string]any{
			"session_id":       s.session.SessionID(),
			"model":            ov.Model,
			"thinking_type":    ov.ThinkingType,
			"reasoning_effort": ov.ReasoningEffort,
		})
	case "prompt":
		msg := strings.TrimSpace(req.Message)
		if msg == "" {
			replyErr("message cannot be empty")
			return false
		}
		// Atomically inspect running state + enqueue (when busy) or allocate a
		// cancellable turn context (when idle) under s.runMu so:
		//  1. immediate abort right after "accepted" cancels turnCtx before Prompt starts;
		//  2. busy-state follow_up/steer cannot race with turn completion marking idle.
		s.runMu.Lock()
		if s.running {
			behavior := strings.ToLower(strings.TrimSpace(req.StreamingBehavior))
			if behavior == "" {
				behavior = "follow_up"
			}
			switch behavior {
			case "steer":
				n, err := s.session.Control().SteerCtx(ctx, msg)
				s.runMu.Unlock()
				if err != nil {
					replyErr(err.Error())
					return false
				}
				replyOK(map[string]any{"accepted": true, "mode": "steer", "pending_steer": n})
			case "follow_up":
				n, err := s.session.Control().FollowUpCtx(ctx, msg)
				s.runMu.Unlock()
				if err != nil {
					replyErr(err.Error())
					return false
				}
				replyOK(map[string]any{"accepted": true, "mode": "follow_up", "pending_follow_up": n})
			case "reject":
				s.runMu.Unlock()
				replyErr("session is currently running")
			default:
				s.runMu.Unlock()
				replyErr(fmt.Sprintf("unsupported streaming_behavior %q", req.StreamingBehavior))
			}
			return false
		}
		turnCtx, turnCancel := context.WithCancelCause(ctx)
		s.running = true
		s.runCancel = turnCancel
		s.runAborted = false
		s.runWG.Add(1)
		s.runMu.Unlock()
		replyOK(map[string]any{"accepted": true, "mode": "prompt", "session_id": s.session.SessionID()})
		go s.runTurn(ctx, turnCtx, msg)
	case "steer":
		msg := strings.TrimSpace(req.Message)
		if msg == "" {
			replyErr("message cannot be empty")
			return false
		}
		n, err := s.session.Control().SteerCtx(ctx, msg)
		if err != nil {
			replyErr(err.Error())
			return false
		}
		replyOK(map[string]any{"pending_steer": n})
	case "follow_up":
		msg := strings.TrimSpace(req.Message)
		if msg == "" {
			replyErr("message cannot be empty")
			return false
		}
		n, err := s.session.Control().FollowUpCtx(ctx, msg)
		if err != nil {
			replyErr(err.Error())
			return false
		}
		replyOK(map[string]any{"pending_follow_up": n})
	case "clear_queues":
		if err := s.session.Control().ClearCtx(ctx); err != nil {
			replyErr(err.Error())
			return false
		}
		replyOK(map[string]any{"cleared": true})
	case "abort":
		s.runMu.Lock()
		cancel := s.runCancel
		wasRunning := s.running
		if wasRunning {
			s.runAborted = true
		}
		s.runMu.Unlock()
		if cancel != nil {
			cancel(harness.ErrAborted)
		}
		signaled := s.session.Abort(req.Reason)
		replyOK(map[string]any{"aborted": wasRunning || signaled})
	case "get_tree":
		tree, err := s.session.Tree()
		if err != nil {
			replyErr(err.Error())
			return false
		}
		replyOK(TreeSnapshot{
			SessionID: s.session.SessionID(),
			LeafID:    s.session.LeafID(),
			Nodes:     tree.Nodes(),
			Branches:  tree.Branches(),
		})
	case "switch_branch":
		res, err := s.session.SwitchBranch(ctx, req.TargetEntryID, session.BranchOptions{
			Summarize: req.Summarize,
			Summary:   req.Summary,
			Label:     req.Label,
		})
		if err != nil {
			replyErr(err.Error())
			return false
		}
		replyOK(res)
	case "get_messages":
		replyOK(map[string]any{
			"session_id": s.session.SessionID(),
			"leaf_id":    s.session.LeafID(),
			"messages":   s.session.Messages(),
		})
	case "reset", "new_session":
		s.runMu.Lock()
		busy := s.running
		s.runMu.Unlock()
		if busy {
			replyErr("cannot reset while a turn is running")
			return false
		}
		s.session.Reset()
		replyOK(map[string]any{"session_id": s.session.SessionID(), "leaf_id": s.session.LeafID()})
	case "approval_response":
		reqID := strings.TrimSpace(req.RequestID)
		s.approvalMu.Lock()
		ch, ok := s.approvals[reqID]
		s.approvalMu.Unlock()
		if !ok {
			replyErr(fmt.Sprintf("unknown approval request_id %q", reqID))
			return false
		}
		dec := permission.Decision{Allowed: req.Allowed, Reason: req.Reason, Arguments: req.Arguments}
		select {
		case ch <- dec:
		default:
		}
		replyOK(map[string]any{"request_id": reqID, "delivered": true})
	case "shutdown":
		s.runMu.Lock()
		cancel := s.runCancel
		if s.running {
			s.runAborted = true
		}
		s.runMu.Unlock()
		if cancel != nil {
			cancel(harness.ErrAborted)
		}
		s.session.Abort("shutdown")
		replyOK(map[string]any{"shutdown": true})
		return true
	default:
		replyErr(fmt.Sprintf("unknown command %q", req.Type))
	}
	return false
}

func (s *Server) runTurn(parentCtx, turnCtx context.Context, msg string) {
	markIdleLocked := func() {
		if s.runCancel != nil {
			s.runCancel(nil)
		}
		s.running = false
		s.runCancel = nil
		s.runAborted = false
	}
	defer func() {
		s.runMu.Lock()
		markIdleLocked()
		s.runMu.Unlock()
		s.runWG.Done()
	}()
	for {
		_ = s.writeFrame(EventFrame{Type: "event", Event: "turn_start", SessionID: s.session.SessionID(), Text: msg, LeafID: s.session.LeafID()})
		var aborted bool
		var failed bool
		var endFrame *EventFrame
		if turnCtx.Err() != nil {
			aborted = true
			cause := context.Cause(turnCtx)
			if cause == nil {
				cause = turnCtx.Err()
			}
			frame := EventFrame{
				Type:           "event",
				Event:          "turn_end",
				SessionID:      s.session.SessionID(),
				LeafID:         s.session.LeafID(),
				TerminalReason: session.ReasonAbortedStreaming,
				Error:          cause.Error(),
			}
			endFrame = &frame
		} else {
			for ev, err := range s.session.Prompt(turnCtx, msg) {
				if err != nil {
					failed = true
					aborted = errors.Is(err, context.Canceled) || errors.Is(err, harness.ErrAborted)
					_ = s.writeFrame(EventFrame{Type: "event", Event: "error", SessionID: s.session.SessionID(), Error: err.Error()})
					break
				}
				switch ev.Kind {
				case session.KindText:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "text_delta", SessionID: s.session.SessionID(), Text: ev.Text})
				case session.KindThinking:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "thinking_delta", SessionID: s.session.SessionID(), Text: ev.Text})
				case session.KindToolUse:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "tool_use", SessionID: s.session.SessionID(), ToolUse: ev.ToolUse})
				case session.KindToolResult:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "tool_result", SessionID: s.session.SessionID(), ToolResult: ev.ToolResult})
				case session.KindProgress:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "progress", SessionID: s.session.SessionID(), Text: ev.Text})
				case session.KindSteer:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "steer", SessionID: s.session.SessionID(), Text: ev.Text})
				case session.KindFollowUp:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "follow_up", SessionID: s.session.SessionID(), Text: ev.Text})
				case session.KindRollback:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "rollback", SessionID: s.session.SessionID(), Text: ev.Text})
				case session.KindUsage:
					_ = s.writeFrame(EventFrame{Type: "event", Event: "usage", SessionID: s.session.SessionID(), Usage: ev.Usage})
				case session.KindResult:
					frame := EventFrame{Type: "event", Event: "turn_end", SessionID: s.session.SessionID(), LeafID: s.session.LeafID()}
					if ev.Terminal != nil {
						frame.TerminalReason = ev.Terminal.Reason
						frame.Text = ev.Terminal.Text
						u := ev.Terminal.Usage
						frame.Usage = &u
						frame.Turns = ev.Terminal.Turns
						frame.Metrics = ev.Terminal.Metrics
						if ev.Terminal.Err != nil {
							frame.Error = ev.Terminal.Err.Error()
							failed = true
							aborted = errors.Is(ev.Terminal.Err, context.Canceled) || errors.Is(ev.Terminal.Err, harness.ErrAborted)
						}
						if ev.Terminal.Reason == session.ReasonAbortedStreaming || ev.Terminal.Reason == session.ReasonAbortedTools {
							aborted = true
						}
					}
					endFrame = &frame
				}
			}
		}
		// Steer is strictly scoped to the current turn — clear any unconsumed
		// steer inputs instead of promoting them into an independent follow-up.
		s.session.Control().ClearSteer()

		// Atomically inspect follow-up queue and either hand off to the next
		// cancellable turn or mark idle under s.runMu so busy-state prompts can
		// never strand between drain and idle.
		var nextMsg string
		var nextTurnCtx context.Context
		s.runMu.Lock()
		if !aborted && !failed && !s.runAborted && parentCtx.Err() == nil {
			if next := s.session.Control().DrainFollowUp(harness.DeliveryOneAtATime); len(next) > 0 {
				nextMsg = next[0]
				if s.runCancel != nil {
					s.runCancel(nil)
				}
				var nextCancel context.CancelCauseFunc
				nextTurnCtx, nextCancel = context.WithCancelCause(parentCtx)
				s.runCancel = nextCancel
				s.runAborted = false
			}
		}
		if nextMsg == "" {
			markIdleLocked()
		}
		s.runMu.Unlock()

		if endFrame != nil {
			endFrame.LeafID = s.session.LeafID()
			_ = s.writeFrame(*endFrame)
		}
		if nextMsg == "" {
			return
		}
		turnCtx = nextTurnCtx
		msg = nextMsg
	}
}

func (s *Server) writeResponse(r Response) error { return s.writeFrame(r) }

func (s *Server) writeFrame(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = s.out.Write(raw)
	return err
}

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	buf := make([]byte, 0, min(limit, 4096))
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > limit-len(buf) {
			return nil, fmt.Errorf("rpc request exceeds %d bytes", limit)
		}
		buf = append(buf, frag...)
		switch {
		case err == nil:
			return buf, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) > 0:
			return buf, io.EOF
		default:
			return buf, err
		}
	}
}
