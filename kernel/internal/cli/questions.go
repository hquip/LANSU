package cliapp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
	"xbai/harness"
	"xbai/tool"
)

func (a *App) questionHandler(f *flags) tool.AskUserFunc {
	if a.HostRuntime.AskUser != nil {
		return a.HostRuntime.AskUser
	}
	if f == nil || f.json || (!a.interactiveTTY && a.approvalIn == nil) {
		return nil
	}
	return func(ctx context.Context, q tool.Question) (tool.Answer, error) {
		if err := ctx.Err(); err != nil {
			return tool.Answer{}, err
		}
		resumeEvents := harness.PauseEvents(ctx)
		defer resumeEvents()
		a.spinnerMu.Lock()
		if a.footer != nil {
			a.footer.clearForOutputLocked()
			a.footer.setStreamingLocked(true)
		}
		if a.spinner != nil {
			a.spinner.pauseLocked()
		}
		a.spinnerMu.Unlock()
		defer func() {
			a.spinnerMu.Lock()
			defer a.spinnerMu.Unlock()
			if a.footer != nil {
				a.footer.setStreamingLocked(false)
				a.footer.paintLocked()
			}
		}()
		fmt.Fprintf(a.Err, "\n%s\n", safeBannerValue(q.Text))
		for i, o := range q.Options {
			fmt.Fprintf(a.Err, "  %d. %s — %s\n", i+1, safeBannerValue(o.Label), safeBannerValue(o.Description))
		}
		fmt.Fprint(a.Err, "Answer (option number or text): ")
		line, err := a.readQuestionLine(ctx)
		if err != nil {
			return tool.Answer{}, err
		}
		answer := tool.Answer{}
		parts := strings.FieldsFunc(strings.TrimSpace(line), func(r rune) bool { return r == ',' || r == ';' })
		if len(q.Options) > 0 && len(parts) > 0 {
			valid := true
			for _, part := range parts {
				n, e := strconv.Atoi(strings.TrimSpace(part))
				if e != nil || n < 1 || n > len(q.Options) {
					valid = false
					break
				}
				answer.Selected = append(answer.Selected, q.Options[n-1].Label)
			}
			if valid {
				return answer, nil
			}
		}
		return tool.Answer{Text: strings.TrimSpace(line)}, nil
	}
}
func (a *App) readQuestionLine(ctx context.Context) (string, error) {
	if ctrl, ok := ctx.Value(chatOperationContextKey{}).(*chatOperationController); ok && ctrl.input != nil && ctrl.input.available() {
		if ctrl.watch != nil {
			resume := ctrl.watch.suspend()
			defer resume()
		}
		state, err := ctrl.input.ops.makeRaw(int(ctrl.input.inFile.Fd()))
		if err != nil {
			return "", err
		}
		defer ctrl.input.ops.restore(int(ctrl.input.inFile.Fd()), state)
		var data []byte
		for {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			value, err := ctrl.input.in.ReadByte()
			if err != nil {
				return "", err
			}
			switch value {
			case 3, 27:
				if ctrl.interrupt != nil {
					ctrl.interrupt()
				}
				fmt.Fprint(a.Err, "^C\r\n")
				return "", context.Canceled
			case '\r', '\n':
				fmt.Fprint(a.Err, "\r\n")
				return string(data), nil
			case 8, 127:
				if len(data) > 0 {
					_, size := utf8.DecodeLastRune(data)
					data = data[:len(data)-size]
					fmt.Fprint(a.Err, "\b \b")
				}
			default:
				if value >= 32 && len(data) < 8000 {
					data = append(data, value)
					_, _ = a.Err.Write([]byte{value})
				}
			}
		}
	}
	input := a.approvalIn
	if input == nil {
		input = a.In
	}
	if input == nil {
		return "", fmt.Errorf("user input unavailable")
	}
	reader, ok := input.(*bufio.Reader)
	if !ok {
		reader = bufio.NewReader(input)
	}
	line, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	if line == "" && err != nil {
		return "", err
	}
	return line, ctx.Err()
}
