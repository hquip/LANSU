package cliapp

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	xbai "xbai/agentcore"
)

func (a *App) resumeCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "resume SESSION_ID [prompt]",
		Short: "continue a previous session",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) < 1 {
				return errors.New("session id is required")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			prompt, err := a.promptFromArgs(args[1:])
			if err != nil {
				return err
			}
			return a.run(cmd.Context(), f, prompt, strings.TrimSpace(args[0]))
		},
	}
	return cmd
}

func (a *App) chatCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "chat [prompt]",
		Short: "start an interactive terminal session",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			initial := strings.TrimSpace(strings.Join(args, " "))
			return a.chat(cmd.Context(), f, initial)
		},
	}
	return cmd
}

func (a *App) sessionsCommand(f *flags) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "sessions",
		Short: "list saved sessions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			rows, err := chatSessionRows(st, limit)
			if err != nil {
				return err
			}
			if rows == nil {
				rows = []xbai.ThreadRecord{}
			}
			return a.writeJSONOrText(f.json, rows, func() {
				for _, row := range rows {
					fmt.Fprintf(a.Out, "%s\t%s\t%s\n", row.ID, row.Status, row.Title)
				}
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum sessions to list")
	return cmd
}

// chatSessionRows is the shared session view used by both the top-level
// `sessions` command and the interactive `/resume` picker. Keeping the merge
// in one place prevents the two entry points from disagreeing about legacy
// sessions or ordering.
func chatSessionRows(st *state, limit int) ([]xbai.ThreadRecord, error) {
	if st == nil {
		return nil, errors.New("session state is unavailable")
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := xbai.NewThreadStore(st.dataDir).ListThreads(500)
	if err != nil {
		return nil, err
	}
	legacy, err := xbai.ListSessions(st.sessionDir, 500)
	if err != nil {
		return nil, err
	}
	return mergeLegacySessionThreads(rows, legacy, limit), nil
}

func (a *App) inspectCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inspect SESSION_ID",
		Short: "inspect a saved session and its debug context",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			id := strings.TrimSpace(args[0])
			if err := xbai.ValidateSessionID(id); err != nil {
				return err
			}
			thread, err := xbai.NewThreadStore(st.dataDir).ReadThread(id)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("read session %s: %w", id, err)
				}
				legacy, legacyErr := xbai.LoadSession(st.sessionDir, id)
				if legacyErr != nil {
					return fmt.Errorf("read session %s: thread: %v; legacy session: %w", id, err, legacyErr)
				}
				thread = legacySessionThread(*legacy)
			}
			reviews := readReviews(st.dataDir, id)
			pentestPlan, pentestGate := readPentestState(st.dataDir, id)
			securityReports := listSecurityReports(st.dataDir, id)
			if f.json {
				return a.encodeJSON(map[string]any{"thread": thread, "debug": readDebug(st.dataDir, id), "reviews": reviews, "pentest_plan": pentestPlan, "pentest_gate": pentestGate, "security_reports": securityReports})
			}
			fmt.Fprintf(a.Out, "id: %s\nstatus: %s\ntitle: %s\ngoal: %s\nmessages: %d\n", thread.ID, thread.Status, thread.Title, thread.Goal, len(thread.Messages))
			if debug := readDebug(st.dataDir, id); debug != nil {
				fmt.Fprintf(a.Out, "debug model calls: %d\ntool events: %d\n", len(debug.ModelCalls), len(debug.ToolTrace))
			}
			for _, report := range reviews {
				fmt.Fprintf(a.Out, "self-review[%d]: pass=%v %s\n", report.Iteration, report.Pass, report.Summary)
				if strings.TrimSpace(report.ReflectionPath) != "" {
					fmt.Fprintf(a.Out, "  reflection: %s\n", report.ReflectionPath)
				}
			}
			if pentestGate != nil {
				fmt.Fprintf(a.Out, "pentest gate: complete=%v issues=%d coverage=%d/%d\n", pentestGate.Complete, len(pentestGate.Issues), pentestGate.Coverage.Overall.Handled(), pentestGate.Coverage.Overall.Total)
			}
			for _, path := range securityReports {
				fmt.Fprintf(a.Out, "security report: %s\n", path)
			}
			return nil
		},
	}
	return cmd
}

func mergeLegacySessionThreads(rows []xbai.ThreadRecord, sessions []xbai.SessionRecord, limit int) []xbai.ThreadRecord {
	visible := make([]xbai.ThreadRecord, 0, len(rows)+len(sessions))
	seen := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if isReviewSession(row.ID) {
			continue
		}
		visible = append(visible, row)
		seen[row.ID] = struct{}{}
	}
	for _, session := range sessions {
		if isReviewSession(session.ID) {
			continue
		}
		if _, exists := seen[session.ID]; exists {
			continue
		}
		visible = append(visible, *legacySessionThread(session))
		seen[session.ID] = struct{}{}
	}
	sort.SliceStable(visible, func(i, j int) bool { return visible[i].UpdatedAt.After(visible[j].UpdatedAt) })
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if len(visible) > limit {
		visible = visible[:limit]
	}
	return visible
}

func legacySessionThread(session xbai.SessionRecord) *xbai.ThreadRecord {
	status := "finished"
	if strings.TrimSpace(session.Error) != "" {
		status = "failed"
	}
	title := compact(session.Goal, 80)
	if title == "" {
		title = "x-bai session"
	}
	updatedAt := session.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = session.CreatedAt
	}
	record := &xbai.ThreadRecord{
		ID:          session.ID,
		TaskID:      session.TaskID,
		Title:       title,
		Goal:        session.Goal,
		Status:      status,
		LastFailure: session.Error,
		CreatedAt:   session.CreatedAt,
		UpdatedAt:   updatedAt,
	}
	for _, message := range session.Messages {
		record.Messages = append(record.Messages, xbai.Message{Role: message.Role, Content: message.Content, CreatedAt: updatedAt})
	}
	if len(record.Messages) == 0 {
		if strings.TrimSpace(session.Goal) != "" {
			record.Messages = append(record.Messages, xbai.Message{Role: "user", Content: session.Goal, CreatedAt: session.CreatedAt})
		}
		if strings.TrimSpace(session.Final) != "" {
			record.Messages = append(record.Messages, xbai.Message{Role: "assistant", Content: session.Final, CreatedAt: updatedAt})
		}
	}
	return record
}
