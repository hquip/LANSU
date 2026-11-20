package cliapp

import (
	"context"
	"fmt"
	"io"
	"strings"

	policy "xbai/permission"
)

// interactiveChatApprover keeps ask-mode prompts interruptible while chat is
// running. The regular policy approver uses ReadString, which is appropriate
// for one-shot commands but cannot observe Ctrl+C once a terminal is waiting
// for an approval line. This reader temporarily enters raw mode, consumes the
// complete approval line, and maps Ctrl+C/Esc to the operation controller.
type interactiveChatApprover struct {
	mode     policy.Mode
	reader   *interactiveChatReader
	stop     context.CancelFunc
	watch    *runKeyWatcher
	out      io.Writer
	fallback *policy.TerminalApprover
}

func newInteractiveChatApprover(mode policy.Mode, reader *interactiveChatReader, stop context.CancelFunc, watch *runKeyWatcher, out io.Writer) policy.Approver {
	return &interactiveChatApprover{
		mode: mode, reader: reader, stop: stop, watch: watch, out: out,
		fallback: policy.NewTerminalApprover(mode, reader.in, out),
	}
}

func (a *interactiveChatApprover) Approve(ctx context.Context, req policy.ApprovalRequest) (policy.Decision, error) {
	if a == nil || a.reader == nil || !a.reader.available() || a.mode != policy.ModeAsk || policy.IsReadOnly(req.Effects) {
		if a == nil || a.fallback == nil {
			return policy.Decision{Allowed: false, Reason: "approval handler is unavailable"}, nil
		}
		return a.fallback.Approve(ctx, req)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return policy.Decision{Allowed: false, Reason: err.Error()}, err
	}

	args := compactInteractiveApprovalArgs(req.Args)
	_, _ = fmt.Fprintf(a.out, "Allow tool %s? effects=%s risk=%s args=%s [y/N]: ", req.Tool, req.Effects.String(), req.Risk, args)
	// Suspend the running-turn Esc watcher while this prompt owns stdin so it does
	// not swallow the y/n keystrokes we are about to read. Esc during the prompt is
	// still honored: the raw read below maps 0x1b to an interrupt itself.
	if a.watch != nil {
		resume := a.watch.suspend()
		defer resume()
	}
	state, err := a.reader.ops.makeRaw(int(a.reader.inFile.Fd()))
	if err != nil {
		return policy.Decision{Allowed: false, Reason: "enable raw approval input failed: " + err.Error()}, err
	}
	defer func() {
		_ = a.reader.ops.restore(int(a.reader.inFile.Fd()), state)
	}()

	answer := make([]byte, 0, 8)
	for {
		// Ctrl+C is delivered as a byte in raw mode. The operation controller
		// marks it as an interactive interruption before canceling the context.
		value, readErr := a.reader.in.ReadByte()
		if readErr != nil {
			return policy.Decision{Allowed: false, Reason: "approval input unavailable"}, readErr
		}
		switch value {
		case 0x03, 0x1b:
			if a.stop != nil {
				a.stop()
			}
			_, _ = io.WriteString(a.out, "^C\r\n")
			return policy.Decision{Allowed: false, Reason: "approval interrupted"}, context.Canceled
		case '\r', '\n':
			if value == '\r' && a.reader.in.Buffered() > 0 {
				if next, _ := a.reader.in.Peek(1); len(next) == 1 && next[0] == '\n' {
					_, _ = a.reader.in.Discard(1)
				}
			}
			answerText := strings.ToLower(strings.TrimSpace(string(answer)))
			if answerText == "y" || answerText == "yes" {
				_, _ = io.WriteString(a.out, "y\r\n")
				return policy.Decision{Allowed: true, Reason: "approved interactively"}, nil
			}
			_, _ = io.WriteString(a.out, "n\r\n")
			return policy.Decision{Allowed: false, Reason: "denied interactively"}, nil
		case 0x08, 0x7f:
			if len(answer) > 0 {
				answer = answer[:len(answer)-1]
			}
		default:
			if len(answer) < 32 && value >= 0x20 && value <= 0x7e {
				answer = append(answer, value)
			}
		}
		if err := ctx.Err(); err != nil {
			return policy.Decision{Allowed: false, Reason: err.Error()}, err
		}
	}
}

func compactInteractiveApprovalArgs(raw string) string {
	value := policy.RedactArgs(raw)
	value = strings.Join(strings.Fields(value), " ")
	return compact(value, 240)
}

var _ policy.Approver = (*interactiveChatApprover)(nil)
