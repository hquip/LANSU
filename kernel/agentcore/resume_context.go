package agentcore

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

func runtimeResumeContext(root, threadID string) string {
	root = normalizeRuntimeRoot(root)
	threadID = safeID(threadID)
	if root == "" || threadID == "" {
		return ""
	}
	var b strings.Builder
	if ctxRec, err := NewContextStore(root).Read(threadID); err == nil {
		b.WriteString("Persistent compressed context:\n")
		if ctxRec.Summary != "" {
			fmt.Fprintf(&b, "Summary: %s\n", ctxRec.Summary)
		}
		if ctxRec.State != nil {
			b.WriteString("Task continuation state:\n")
			fmt.Fprintf(&b, "- compacted_events=%d last_step=%d last_event=%s\n", ctxRec.State.CompactedEvents, ctxRec.State.LastStepNo, ctxRec.State.LastEventID)
			if ctxRec.State.LastError != "" {
				fmt.Fprintf(&b, "- last_error: %s\n", ctxRec.State.LastError)
			}
			if ctxRec.State.LastFinal != "" {
				fmt.Fprintf(&b, "- last_final: %s\n", ctxRec.State.LastFinal)
			}
			if ctxRec.State.LastModelNote != "" {
				fmt.Fprintf(&b, "- last_model_note: %s\n", ctxRec.State.LastModelNote)
			}
			for _, item := range ctxRec.State.CurrentPlan {
				fmt.Fprintf(&b, "- plan [%s] %s", item.Status, item.Step)
				if item.ID != "" {
					fmt.Fprintf(&b, " (id=%s)", item.ID)
				}
				if item.Note != "" {
					fmt.Fprintf(&b, ": %s", item.Note)
				}
				b.WriteByte('\n')
			}
			if len(ctxRec.State.ToolCounts) > 0 {
				fmt.Fprintf(&b, "- tool_counts: %s\n", formatContextCounts(ctxRec.State.ToolCounts))
			}
			if len(ctxRec.State.EventCounts) > 0 {
				fmt.Fprintf(&b, "- event_counts: %s\n", formatContextCounts(ctxRec.State.EventCounts))
			}
			if len(ctxRec.State.ReadFiles) > 0 {
				fmt.Fprintf(&b, "- read_files: %s\n", strings.Join(ctxRec.State.ReadFiles, ", "))
			}
			if len(ctxRec.State.EditedFiles) > 0 {
				fmt.Fprintf(&b, "- edited_files: %s\n", strings.Join(ctxRec.State.EditedFiles, ", "))
			}
			if ctxRec.State.NeedsVerify {
				fmt.Fprintf(&b, "- needs_verification: latest edit step %d is newer than latest verification step %d\n", ctxRec.State.LastEditStep, ctxRec.State.LastVerifyStep)
			}
			for _, cmd := range ctxRec.State.RecentCommands {
				fmt.Fprintf(&b, "- command step=%d %s", cmd.StepNo, cmd.Command)
				if cmd.Tool != "" {
					fmt.Fprintf(&b, " tool=%s", cmd.Tool)
				}
				if cmd.Dir != "" {
					fmt.Fprintf(&b, " dir=%s", cmd.Dir)
				}
				b.WriteByte('\n')
			}
			for _, v := range ctxRec.State.Verifications {
				fmt.Fprintf(&b, "- verification step=%d [%s] %s", v.StepNo, v.Status, v.Command)
				if v.Tool != "" {
					fmt.Fprintf(&b, " tool=%s", v.Tool)
				}
				if v.Dir != "" {
					fmt.Fprintf(&b, " dir=%s", v.Dir)
				}
				if v.Summary != "" {
					fmt.Fprintf(&b, ": %s", v.Summary)
				}
				b.WriteByte('\n')
			}
			for _, probe := range ctxRec.State.ServiceProbes {
				fmt.Fprintf(&b, "- service_probe step=%d", probe.StepNo)
				if probe.SessionID != "" {
					fmt.Fprintf(&b, " session=%s", probe.SessionID)
				}
				if probe.Command != "" {
					fmt.Fprintf(&b, " command=%s", probe.Command)
				}
				fmt.Fprintf(&b, " done=%v ports_ready=%v", probe.Done, probe.PortsReady)
				if len(probe.Ports) > 0 {
					fmt.Fprintf(&b, " ports=%s", strings.Join(probe.Ports, ","))
				}
				if probe.Output != "" {
					fmt.Fprintf(&b, ": %s", probe.Output)
				}
				b.WriteByte('\n')
			}
			for _, issue := range ctxRec.State.ToolIssues {
				fmt.Fprintf(&b, "- issue step=%d", issue.StepNo)
				if issue.Tool != "" {
					fmt.Fprintf(&b, " tool=%s", issue.Tool)
				}
				if issue.EventID != "" {
					fmt.Fprintf(&b, " event=%s", issue.EventID)
				}
				fmt.Fprintf(&b, ": %s\n", issue.Summary)
			}
			for _, ext := range ctxRec.State.ExternalAgents {
				fmt.Fprintf(&b, "- external_agent step=%d", ext.StepNo)
				if ext.ID != "" {
					fmt.Fprintf(&b, " id=%s", ext.ID)
				}
				if ext.Action != "" {
					fmt.Fprintf(&b, " action=%s", ext.Action)
				}
				if ext.Status != "" {
					fmt.Fprintf(&b, " status=%s", ext.Status)
				}
				if ext.ArtifactCount > 0 {
					fmt.Fprintf(&b, " artifacts=%d", ext.ArtifactCount)
				}
				if ext.FindingCount > 0 {
					fmt.Fprintf(&b, " findings=%d", ext.FindingCount)
				}
				if ext.EventCount > 0 {
					fmt.Fprintf(&b, " events=%d", ext.EventCount)
				}
				if ext.Summary != "" {
					fmt.Fprintf(&b, ": %s", ext.Summary)
				}
				b.WriteByte('\n')
			}
			for _, action := range ctxRec.State.NextActions {
				fmt.Fprintf(&b, "- next: %s\n", action)
			}
		}
		for _, fact := range ctxRec.Facts {
			fmt.Fprintf(&b, "- fact: %s\n", fact)
		}
		printedFiles := map[string]bool{}
		if len(ctxRec.FileCache) > 0 {
			for _, file := range sortedContextFileSummaries(ctxRec.FileCache, 80) {
				printedFiles[file.Path] = true
				meta := ""
				if file.Source != "" || file.LastSeenStep > 0 {
					meta = fmt.Sprintf(" source=%s step=%d", firstNonEmpty(file.Source, "unknown"), file.LastSeenStep)
				}
				fmt.Fprintf(&b, "- file %s%s: %s\n", file.Path, meta, file.Summary)
			}
		}
		for _, file := range sortedMapKeys(ctxRec.Files) {
			if printedFiles[file] {
				continue
			}
			fmt.Fprintf(&b, "- file %s: %s\n", file, ctxRec.Files[file])
		}
		b.WriteByte('\n')
	}
	if fragments, err := NewContextFragmentStore(root).ActiveForThread(threadID, 20); err == nil && len(fragments) > 0 {
		b.WriteString("Reusable context fragments:\n")
		for _, frag := range fragments {
			label := firstNonEmpty(frag.Title, frag.ID)
			fmt.Fprintf(&b, "- %s", label)
			if frag.Kind != "" || frag.Scope != "" {
				fmt.Fprintf(&b, " (%s/%s)", firstNonEmpty(frag.Kind, "context"), firstNonEmpty(frag.Scope, "global"))
			}
			if len(frag.Tags) > 0 {
				fmt.Fprintf(&b, " tags=%s", strings.Join(frag.Tags, ","))
			}
			fmt.Fprintf(&b, ": %s\n", clampString(strings.Join(strings.Fields(frag.Content), " "), 900))
		}
		b.WriteByte('\n')
	}
	if plan, err := NewPlanStore(root).Read(threadID); err == nil && len(plan.Items) > 0 {
		b.WriteString("Current persistent plan:\n")
		for _, item := range plan.Items {
			fmt.Fprintf(&b, "- [%s] %s", item.Status, item.Step)
			if item.ID != "" {
				fmt.Fprintf(&b, " (id=%s)", item.ID)
			}
			if item.Note != "" {
				fmt.Fprintf(&b, ": %s", item.Note)
			}
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	if events, err := NewEventStore(root).List(threadID, 25); err == nil && len(events) > 0 {
		b.WriteString("Recent thread events:\n")
		for _, ev := range events {
			fmt.Fprintf(&b, "- %s", ev.Type)
			if ev.Tool != "" {
				fmt.Fprintf(&b, " %s", ev.Tool)
			}
			if ev.Text != "" {
				fmt.Fprintf(&b, ": %s", clampString(strings.Join(strings.Fields(ev.Text), " "), 500))
			}
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	if rollout, err := NewRolloutStore(root).Read(threadID); err == nil && len(rollout.Events) > 0 {
		b.WriteString("Last rollout tail:\n")
		start := 0
		if len(rollout.Events) > 20 {
			start = len(rollout.Events) - 20
		}
		for _, ev := range rollout.Events[start:] {
			fmt.Fprintf(&b, "- step=%d %s", ev.StepNo, ev.Type)
			if ev.Tool != "" {
				fmt.Fprintf(&b, " %s", ev.Tool)
			}
			if ev.Text != "" {
				fmt.Fprintf(&b, ": %s", clampString(strings.Join(strings.Fields(ev.Text), " "), 300))
			}
			b.WriteByte('\n')
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return ""
	}
	return clampString(out, 24000)
}

func formatContextCounts(rows []ContextCount) string {
	var parts []string
	for _, row := range rows {
		if row.Key != "" && row.Value > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", row.Key, row.Value))
		}
	}
	return strings.Join(parts, ", ")
}

func sortedContextFileSummaries(files map[string]ContextFileSummary, limit int) []ContextFileSummary {
	var rows []ContextFileSummary
	for _, file := range files {
		if strings.TrimSpace(file.Path) != "" {
			rows = append(rows, file)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func sortedMapKeys(m map[string]string) []string {
	var keys []string
	for k := range m {
		if strings.TrimSpace(k) != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func ignoreMissing(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
