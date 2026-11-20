package cliapp

import (
	"fmt"
	"io"

	agentloop "xbai/harness"
	policy "xbai/permission"
)

func (a *App) stepEmitter(f *flags) func(agentloop.Step) {
	return func(step agentloop.Step) {
		if ft := a.footer; ft != nil {
			// Serialize against the footer repaint, then erase the footer so this
			// output prints above it. For a streamed answer the footer stays
			// retracted (it cannot sit under a growing answer line without a
			// scroll region); for every other step it is repainted below the new
			// output, keeping the input frame on screen for most of the turn.
			a.spinnerMu.Lock()
			ft.clearForOutputLocked()
			if step.Kind == agentloop.StepDelta {
				ft.setStreamingLocked(true)
				defer a.spinnerMu.Unlock()
			} else {
				ft.setStreamingLocked(false)
				defer func() {
					ft.paintLocked()
					a.spinnerMu.Unlock()
				}()
			}
		} else if sp := a.spinner; sp != nil {
			// Every running-turn output goes through this callback, so it is the
			// one place to keep the spinner from colliding with a permanent
			// line: take the shared lock, wipe the current frame, and once the
			// model starts streaming an answer stop the spinner entirely so it
			// does not fight the streamed text for the line.
			a.spinnerMu.Lock()
			sp.clearLocked()
			if step.Kind == agentloop.StepDelta {
				sp.pauseLocked()
			}
			defer a.spinnerMu.Unlock()
		}
		if f != nil && f.json {
			safeStep := step
			safeStep.Args = policy.RedactArgs(step.Args)
			safeStep.Text = policy.RedactText(step.Text)
			if step.Kind == agentloop.StepDelta {
				_ = a.encodeJSON(map[string]any{"type": "model_delta", "delta": step.Text, "step_no": step.StepNo})
				return
			}
			_ = a.encodeJSON(map[string]any{"type": "step", "step": safeStep})
			return
		}
		switch step.Kind {
		case agentloop.StepDelta:
			if f != nil && !f.streamTurnOpen {
				// Mark the start of a streamed answer so it reads apart from the
				// dimmed process lines (·, ⎿), matching the reference CLI.
				fmt.Fprint(a.Out, "\n● ")
			}
			fmt.Fprint(a.Out, step.Text)
			if f != nil {
				f.streamTurnOpen = true
			}
		case agentloop.StepThought:
			if f != nil && f.streamTurnOpen {
				fmt.Fprintln(a.Out)
				f.streamTurnOpen = false
			} else {
				fmt.Fprintf(a.Out, "\n%s\n", step.Text)
			}
		case agentloop.StepToolCall:
			closeStreamLine(a.Out, f)
			fmt.Fprintf(a.Out, "\n%s\n", formatToolCallLine(step.Tool, step.Args, step.Effects, a.verboseSteps))
		case agentloop.StepToolResult:
			fmt.Fprintf(a.Out, "%s\n", formatToolResultLine(step.Tool, step.Text, a.verboseSteps))
		case agentloop.StepBlocked:
			closeStreamLine(a.Out, f)
			fmt.Fprintf(a.Err, "! blocked %s: %s\n", step.Tool, step.Text)
		case agentloop.StepError:
			closeStreamLine(a.Out, f)
			fmt.Fprintf(a.Err, "! %s\n", step.Text)
		case agentloop.StepUsage:
			if notice, ok := parseCompactionNotice(step.Text); ok {
				// Automatic compaction is the moment a long task is most likely
				// to lose track of details, so it is shown at every verbosity.
				// Say so in the user's language with the fill level before and
				// after, and refresh the gauge right away so the status line
				// reflects the transcript that is live even if the run is
				// interrupted before it finishes.
				closeStreamLine(a.Out, f)
				a.lastContextChars = notice.afterChars
				fmt.Fprintf(a.Err, "· %s\n", formatCompactionNotice(notice, a.contextLimitChars))
				return
			}
			if !a.verboseSteps {
				// Token and cost telemetry is noise on the default stream: the
				// user's priority is not spend, /cost shows it on demand, and
				// Ctrl+O or --verbose expands the per-tool breakdown. Keeping it
				// out of every turn's tail matches the tool-call denoising.
				return
			}
			closeStreamLine(a.Out, f)
			fmt.Fprintf(a.Err, "· %s\n", step.Text)
		case agentloop.StepFinal:
			if f != nil {
				f.streamedFinal = f.streamTurnOpen
			}
			closeStreamLine(a.Out, f)
		}
	}
}

func closeStreamLine(out io.Writer, f *flags) {
	if f != nil && f.streamTurnOpen {
		fmt.Fprintln(out)
		f.streamTurnOpen = false
	}
}
