package agentcore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ContextStore struct {
	Root string
}

type ContextRecord struct {
	ThreadID  string                        `json:"thread_id"`
	Summary   string                        `json:"summary,omitempty"`
	Facts     []string                      `json:"facts,omitempty"`
	Files     map[string]string             `json:"files,omitempty"`
	FileCache map[string]ContextFileSummary `json:"file_cache,omitempty"`
	State     *ContextState                 `json:"state,omitempty"`
	UpdatedAt time.Time                     `json:"updated_at"`
}

type ContextFileSummary struct {
	Path         string    `json:"path"`
	Summary      string    `json:"summary"`
	Source       string    `json:"source,omitempty"`
	LastSeenStep int       `json:"last_seen_step,omitempty"`
	LastEventID  string    `json:"last_event_id,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type ContextState struct {
	LastEventID     string                 `json:"last_event_id,omitempty"`
	LastStepNo      int                    `json:"last_step_no,omitempty"`
	CompactedEvents int                    `json:"compacted_events,omitempty"`
	CompactedAt     time.Time              `json:"compacted_at"`
	EventCounts     []ContextCount         `json:"event_counts,omitempty"`
	ToolCounts      []ContextCount         `json:"tool_counts,omitempty"`
	CurrentPlan     []ContextPlanState     `json:"current_plan,omitempty"`
	RecentFiles     []string               `json:"recent_files,omitempty"`
	ReadFiles       []string               `json:"read_files,omitempty"`
	EditedFiles     []string               `json:"edited_files,omitempty"`
	RecentCommands  []ContextCommand       `json:"recent_commands,omitempty"`
	Verifications   []ContextVerification  `json:"verifications,omitempty"`
	ServiceProbes   []ContextServiceProbe  `json:"service_probes,omitempty"`
	ToolIssues      []ContextToolIssue     `json:"tool_issues,omitempty"`
	ExternalAgents  []ContextExternalAgent `json:"external_agents,omitempty"`
	NextActions     []string               `json:"next_actions,omitempty"`
	LastEditStep    int                    `json:"last_edit_step,omitempty"`
	LastVerifyStep  int                    `json:"last_verify_step,omitempty"`
	NeedsVerify     bool                   `json:"needs_verify,omitempty"`
	LastModelNote   string                 `json:"last_model_note,omitempty"`
	LastFinal       string                 `json:"last_final,omitempty"`
	LastError       string                 `json:"last_error,omitempty"`
}

type ContextCount struct {
	Key   string `json:"key"`
	Value int    `json:"value"`
}

type ContextPlanState struct {
	ID     string `json:"id,omitempty"`
	Step   string `json:"step"`
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

type ContextCommand struct {
	StepNo  int    `json:"step_no,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Command string `json:"command"`
	Dir     string `json:"dir,omitempty"`
}

type ContextToolIssue struct {
	StepNo  int    `json:"step_no,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Summary string `json:"summary"`
	EventID string `json:"event_id,omitempty"`
}

type ContextVerification struct {
	StepNo  int    `json:"step_no,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Command string `json:"command"`
	Dir     string `json:"dir,omitempty"`
	Status  string `json:"status"`
	Summary string `json:"summary,omitempty"`
	EventID string `json:"event_id,omitempty"`
}

type ContextServiceProbe struct {
	StepNo     int      `json:"step_no,omitempty"`
	SessionID  string   `json:"session_id,omitempty"`
	Command    string   `json:"command,omitempty"`
	Done       bool     `json:"done,omitempty"`
	Exit       string   `json:"exit,omitempty"`
	PortsReady bool     `json:"ports_ready,omitempty"`
	Ports      []string `json:"ports,omitempty"`
	Output     string   `json:"output,omitempty"`
	EventID    string   `json:"event_id,omitempty"`
}

type ContextExternalAgent struct {
	StepNo         int    `json:"step_no,omitempty"`
	Tool           string `json:"tool,omitempty"`
	ID             string `json:"id,omitempty"`
	Action         string `json:"action,omitempty"`
	Status         string `json:"status,omitempty"`
	Summary        string `json:"summary,omitempty"`
	Endpoint       string `json:"endpoint,omitempty"`
	ArtifactCount  int    `json:"artifact_count,omitempty"`
	FindingCount   int    `json:"finding_count,omitempty"`
	EventCount     int    `json:"event_count,omitempty"`
	ArchivedResult bool   `json:"archived_result,omitempty"`
	EventID        string `json:"event_id,omitempty"`
}

func NewContextStore(root string) ContextStore { return ContextStore{Root: filepath.Clean(root)} }

func (s ContextStore) Read(threadID string) (*ContextRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	var rec ContextRecord
	if err := readJSONFile(filepath.Join(s.Root, "context", threadID+".json"), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s ContextStore) Update(threadID, summary string, facts []string, files map[string]string, replace bool) (*ContextRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	rec, readErr := s.Read(threadID)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, fmt.Errorf("read existing context: %w", readErr)
	}
	if rec == nil || replace {
		rec = &ContextRecord{ThreadID: threadID, Files: map[string]string{}, FileCache: map[string]ContextFileSummary{}}
	}
	if strings.TrimSpace(summary) != "" {
		rec.Summary = strings.TrimSpace(summary)
	}
	for _, f := range facts {
		f = strings.TrimSpace(f)
		if f != "" && !hasString(rec.Facts, f) {
			rec.Facts = append(rec.Facts, f)
		}
	}
	if rec.Files == nil {
		rec.Files = map[string]string{}
	}
	if rec.FileCache == nil {
		rec.FileCache = map[string]ContextFileSummary{}
	}
	for k, v := range files {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			rec.Files[k] = v
			rec.upsertFileSummary(k, v, "manual", 0, "")
		}
	}
	rec.UpdatedAt = time.Now().UTC()
	return rec, s.write(rec)
}

func (s ContextStore) AutoCompact(threadID string, maxEvents int) (*ContextRecord, error) {
	threadID = safeID(threadID)
	if threadID == "" {
		return nil, errors.New("thread id required")
	}
	if maxEvents <= 0 || maxEvents > 2000 {
		maxEvents = 300
	}
	events, err := NewEventStore(s.Root).List(threadID, maxEvents)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return s.Update(threadID, "No recorded events yet.", nil, nil, false)
	}
	toolCounts := map[string]int{}
	statusCounts := map[string]int{}
	files := map[string]string{}
	var commands []ContextCommand
	var verifications []ContextVerification
	var serviceProbes []ContextServiceProbe
	var pendingCommand *ContextCommand
	var issues []ContextToolIssue
	var externalAgents []ContextExternalAgent
	var lastModel, lastFinal, lastError string
	readFiles := map[string]string{}
	editedFiles := map[string]string{}
	lastEventID := ""
	lastStepNo := 0
	lastEditStep := 0
	lastVerifyStep := 0
	for _, ev := range events {
		lastEventID = ev.ID
		if ev.StepNo > lastStepNo {
			lastStepNo = ev.StepNo
		}
		statusCounts[string(ev.Type)]++
		if ev.Tool != "" {
			toolCounts[ev.Tool]++
		}
		if cmd := commandFromEvent(ev); cmd.Command != "" {
			commands = appendBoundedCommand(commands, cmd, 20)
			if verificationCommand(cmd.Command) {
				copy := cmd
				pendingCommand = &copy
			}
		}
		if ev.Type == EventToolResult && pendingCommand != nil {
			if v := verificationFromEvent(*pendingCommand, ev); v.Command != "" {
				verifications = appendBoundedVerification(verifications, v, 20)
				if ev.StepNo > lastVerifyStep {
					lastVerifyStep = ev.StepNo
				}
				pendingCommand = nil
			}
		}
		if issue := issueFromEvent(ev); issue.Summary != "" {
			issues = appendBoundedIssue(issues, issue, 20)
		}
		if probe := serviceProbeFromEvent(ev); probe.SessionID != "" || len(probe.Ports) > 0 || probe.Output != "" {
			serviceProbes = appendBoundedServiceProbe(serviceProbes, probe, 20)
		}
		if ext := externalAgentFromEvent(ev); ext.ID != "" || ext.Action != "" || ext.Summary != "" {
			externalAgents = appendBoundedExternalAgent(externalAgents, ext, 20)
		}
		for _, f := range ev.Files {
			f = strings.TrimSpace(f)
			if f != "" {
				files[f] = fmt.Sprintf("Touched by %s at step %d", firstNonEmpty(ev.Tool, string(ev.Type)), ev.StepNo)
			}
		}
		classifyContextFiles(ev, readFiles, editedFiles)
		if isEditTool(ev.Tool) {
			if ev.StepNo > lastEditStep {
				lastEditStep = ev.StepNo
			}
		}
		if ev.Type == EventToolResult && ev.Tool == "workspace_code_index" {
			for file, summary := range codeIndexSummariesFromResult(ev.Text, 80) {
				files[file] = summary
			}
		}
		if ev.Type == EventToolResult && ev.Tool == "workspace_read_file" {
			for _, file := range contextReadResultFiles(ev) {
				if summary := readFileSummaryFromResult(file, ev.Text); summary != "" {
					files[file] = summary
				}
			}
		}
		switch ev.Type {
		case EventModelThought:
			if strings.TrimSpace(ev.Text) != "" {
				lastModel = clampString(strings.TrimSpace(ev.Text), 500)
			}
		case EventTaskFinal:
			lastFinal = clampString(strings.TrimSpace(ev.Text), 800)
		case EventTaskError:
			lastError = clampString(strings.TrimSpace(ev.Text), 800)
		}
	}
	var topTools []string
	for _, kv := range sortedCounts(toolCounts, 12) {
		topTools = append(topTools, fmt.Sprintf("%s=%d", kv.Key, kv.Value))
	}
	var statuses []string
	for _, kv := range sortedCounts(statusCounts, 12) {
		statuses = append(statuses, fmt.Sprintf("%s=%d", kv.Key, kv.Value))
	}
	summaryParts := []string{
		fmt.Sprintf("Compacted %d recent events for thread %s.", len(events), threadID),
		"Event counts: " + strings.Join(statuses, ", "),
	}
	if len(topTools) > 0 {
		summaryParts = append(summaryParts, "Tools used: "+strings.Join(topTools, ", "))
	}
	if lastFinal != "" {
		summaryParts = append(summaryParts, "Last final: "+lastFinal)
	}
	if lastError != "" {
		summaryParts = append(summaryParts, "Last error: "+lastError)
	}
	if len(issues) > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("Recent tool issues: %d; latest %s: %s", len(issues), firstNonEmpty(issues[len(issues)-1].Tool, "event"), issues[len(issues)-1].Summary))
	}
	if len(commands) > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("Recent commands: %d; latest: %s", len(commands), commands[len(commands)-1].Command))
	}
	if len(verifications) > 0 {
		latest := verifications[len(verifications)-1]
		summaryParts = append(summaryParts, fmt.Sprintf("Latest verification: %s (%s)", latest.Command, latest.Status))
	}
	if len(serviceProbes) > 0 {
		latest := serviceProbes[len(serviceProbes)-1]
		summaryParts = append(summaryParts, fmt.Sprintf("Latest service probe: session=%s done=%v ports_ready=%v ports=%s output=%s", firstNonEmpty(latest.SessionID, "unknown"), latest.Done, latest.PortsReady, strings.Join(latest.Ports, ", "), clampString(latest.Output, 220)))
	}
	if len(externalAgents) > 0 {
		latest := externalAgents[len(externalAgents)-1]
		label := firstNonEmpty(latest.ID, latest.Tool, "external agent")
		summaryParts = append(summaryParts, fmt.Sprintf("External Agent updates: %d; latest %s/%s status=%s artifacts=%d findings=%d summary=%s", len(externalAgents), label, firstNonEmpty(latest.Action, "event"), firstNonEmpty(latest.Status, "unknown"), latest.ArtifactCount, latest.FindingCount, clampString(latest.Summary, 220)))
	}
	needsVerify := lastEditStep > 0 && lastVerifyStep < lastEditStep
	if len(editedFiles) > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("Edited files: %s", strings.Join(sortedStringKeys(editedFiles, 12), ", ")))
	}
	if needsVerify {
		summaryParts = append(summaryParts, fmt.Sprintf("Verification needed: latest edit step %d is newer than latest verification step %d.", lastEditStep, lastVerifyStep))
	}
	if lastModel != "" {
		summaryParts = append(summaryParts, "Last model note: "+lastModel)
	}
	facts := []string{
		fmt.Sprintf("Last compacted at %s from %d events.", time.Now().UTC().Format(time.RFC3339), len(events)),
	}
	if lastError != "" {
		facts = append(facts, "There is a recent task error that should be checked before continuing.")
	}
	rec, err := s.Update(threadID, strings.Join(summaryParts, "\n"), facts, files, false)
	if err != nil {
		return nil, err
	}
	if rec.FileCache == nil {
		rec.FileCache = map[string]ContextFileSummary{}
	}
	for _, ev := range events {
		for _, f := range ev.Files {
			f = strings.TrimSpace(f)
			if f != "" {
				rec.upsertFileSummary(f, fmt.Sprintf("Touched by %s at step %d", firstNonEmpty(ev.Tool, string(ev.Type)), ev.StepNo), "event", ev.StepNo, ev.ID)
			}
		}
		if ev.Type == EventToolResult && ev.Tool == "workspace_code_index" {
			for file, summary := range codeIndexSummariesFromResult(ev.Text, 80) {
				rec.upsertFileSummary(file, summary, "code_index", ev.StepNo, ev.ID)
			}
		}
		if ev.Type == EventToolResult && ev.Tool == "workspace_read_file" {
			for _, file := range contextReadResultFiles(ev) {
				if summary := readFileSummaryFromResult(file, ev.Text); summary != "" {
					rec.upsertFileSummary(file, summary, "read_file", ev.StepNo, ev.ID)
				}
			}
		}
	}
	compactedAt := time.Now().UTC()
	rec.State = &ContextState{
		LastEventID:     lastEventID,
		LastStepNo:      lastStepNo,
		CompactedEvents: len(events),
		CompactedAt:     compactedAt,
		EventCounts:     contextCountRows(statusCounts, 20),
		ToolCounts:      contextCountRows(toolCounts, 20),
		CurrentPlan:     currentContextPlan(s.Root, threadID),
		RecentFiles:     sortedStringKeys(files, 40),
		ReadFiles:       sortedStringKeys(readFiles, 40),
		EditedFiles:     sortedStringKeys(editedFiles, 40),
		RecentCommands:  commands,
		Verifications:   verifications,
		ServiceProbes:   serviceProbes,
		ToolIssues:      issues,
		ExternalAgents:  externalAgents,
		NextActions:     continuationActions(currentContextPlan(s.Root, threadID), lastError, issues, files, needsVerify, lastEditStep, lastVerifyStep, sortedStringKeys(editedFiles, 12), externalAgents, serviceProbes),
		LastEditStep:    lastEditStep,
		LastVerifyStep:  lastVerifyStep,
		NeedsVerify:     needsVerify,
		LastModelNote:   lastModel,
		LastFinal:       lastFinal,
		LastError:       lastError,
	}
	rec.UpdatedAt = compactedAt
	return rec, s.write(rec)
}

func (s ContextStore) write(rec *ContextRecord) error {
	if rec == nil {
		return errors.New("nil context")
	}
	return writeJSONAtomic(filepath.Join(s.Root, "context", safeID(rec.ThreadID)+".json"), rec)
}

func (rec *ContextRecord) upsertFileSummary(path, summary, source string, step int, eventID string) {
	if rec == nil {
		return
	}
	path = strings.TrimSpace(path)
	summary = strings.TrimSpace(summary)
	if path == "" || summary == "" {
		return
	}
	if rec.Files == nil {
		rec.Files = map[string]string{}
	}
	if rec.FileCache == nil {
		rec.FileCache = map[string]ContextFileSummary{}
	}
	rec.Files[path] = summary
	prev := rec.FileCache[path]
	if source == "" {
		source = firstNonEmpty(prev.Source, "manual")
	}
	rec.FileCache[path] = ContextFileSummary{
		Path:         path,
		Summary:      summary,
		Source:       source,
		LastSeenStep: maxInt(step, prev.LastSeenStep),
		LastEventID:  firstNonEmpty(eventID, prev.LastEventID),
		UpdatedAt:    time.Now().UTC(),
	}
}

func contextCountRows(m map[string]int, limit int) []ContextCount {
	rows := sortedCounts(m, limit)
	out := make([]ContextCount, 0, len(rows))
	for _, row := range rows {
		out = append(out, ContextCount{Key: row.Key, Value: row.Value})
	}
	return out
}

func currentContextPlan(root, threadID string) []ContextPlanState {
	plan, err := NewPlanStore(root).Read(threadID)
	if err != nil || plan == nil {
		return nil
	}
	out := make([]ContextPlanState, 0, len(plan.Items))
	for _, item := range plan.Items {
		out = append(out, ContextPlanState{ID: item.ID, Step: item.Step, Status: item.Status, Note: item.Note})
	}
	return out
}

func commandFromEvent(ev Event) ContextCommand {
	if ev.Type != EventToolCall || ev.Args == nil {
		return ContextCommand{}
	}
	switch ev.Tool {
	case "workspace_run_command", "shell_session_start":
	default:
		return ContextCommand{}
	}
	cmd := firstStringArg(ev.Args, "command", "cmd")
	if strings.TrimSpace(cmd) == "" {
		return ContextCommand{}
	}
	return ContextCommand{
		StepNo:  ev.StepNo,
		Tool:    ev.Tool,
		Command: clampString(strings.Join(strings.Fields(cmd), " "), 500),
		Dir:     firstStringArg(ev.Args, "working_dir", "cwd", "dir"),
	}
}

func issueFromEvent(ev Event) ContextToolIssue {
	switch ev.Type {
	case EventTaskError, EventToolBlocked:
		if strings.TrimSpace(ev.Text) == "" {
			return ContextToolIssue{}
		}
		return ContextToolIssue{StepNo: ev.StepNo, Tool: ev.Tool, Summary: clampString(strings.Join(strings.Fields(ev.Text), " "), 600), EventID: ev.ID}
	case EventToolResult:
		summary := toolResultIssueSummary(ev.Text)
		if summary == "" {
			return ContextToolIssue{}
		}
		return ContextToolIssue{StepNo: ev.StepNo, Tool: ev.Tool, Summary: summary, EventID: ev.ID}
	default:
		return ContextToolIssue{}
	}
}

func toolResultIssueSummary(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal([]byte(text), &obj) == nil {
		for _, key := range []string{"error", "stderr", "failure", "message"} {
			if v, ok := obj[key]; ok {
				s := strings.TrimSpace(fmt.Sprint(v))
				if s == "" || strings.EqualFold(s, "null") {
					continue
				}
				if key == "stderr" && looksLikeSuccessfulStderr(obj, s) {
					continue
				}
				return clampString(strings.Join(strings.Fields(s), " "), 600)
			}
		}
		if code, ok := obj["exit_code"]; ok && fmt.Sprint(code) != "0" {
			return clampString("non-zero exit_code="+fmt.Sprint(code), 200)
		}
		if exit, ok := obj["exit"]; ok && fmt.Sprint(exit) != "0" {
			return clampString("non-zero exit="+fmt.Sprint(exit), 200)
		}
		return ""
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "panic:") {
		return clampString(strings.Join(strings.Fields(text), " "), 600)
	}
	return ""
}

func looksLikeSuccessfulStderr(obj map[string]any, stderr string) bool {
	if strings.TrimSpace(stderr) == "" {
		return true
	}
	for _, key := range []string{"exit_code", "exit", "status"} {
		if v, ok := obj[key]; ok && fmt.Sprint(v) == "0" {
			return true
		}
	}
	return false
}

func appendBoundedCommand(rows []ContextCommand, row ContextCommand, limit int) []ContextCommand {
	rows = append(rows, row)
	if limit > 0 && len(rows) > limit {
		return rows[len(rows)-limit:]
	}
	return rows
}

func appendBoundedIssue(rows []ContextToolIssue, row ContextToolIssue, limit int) []ContextToolIssue {
	rows = append(rows, row)
	if limit > 0 && len(rows) > limit {
		return rows[len(rows)-limit:]
	}
	return rows
}

func appendBoundedVerification(rows []ContextVerification, row ContextVerification, limit int) []ContextVerification {
	rows = append(rows, row)
	if limit > 0 && len(rows) > limit {
		return rows[len(rows)-limit:]
	}
	return rows
}

func appendBoundedServiceProbe(rows []ContextServiceProbe, row ContextServiceProbe, limit int) []ContextServiceProbe {
	rows = append(rows, row)
	if limit > 0 && len(rows) > limit {
		return rows[len(rows)-limit:]
	}
	return rows
}

func appendBoundedExternalAgent(rows []ContextExternalAgent, row ContextExternalAgent, limit int) []ContextExternalAgent {
	rows = append(rows, row)
	if limit > 0 && len(rows) > limit {
		return rows[len(rows)-limit:]
	}
	return rows
}

func externalAgentFromEvent(ev Event) ContextExternalAgent {
	if ev.Type != EventToolResult {
		return ContextExternalAgent{}
	}
	switch ev.Tool {
	case "external_agent_call", "external_agent_protocol", "external_agent_ingest", "xbai_thread_handoff":
	default:
		return ContextExternalAgent{}
	}
	row := ContextExternalAgent{
		StepNo:  ev.StepNo,
		Tool:    ev.Tool,
		EventID: ev.ID,
	}
	if ev.Args != nil {
		row.ID = firstStringArg(ev.Args, "id", "external_id", "session_id")
		row.Action = firstStringArg(ev.Args, "action", "type")
	}
	data := externalEvidenceData(ev.Text)
	row.Status = firstNonEmpty(fmtAny(data["result_status"]), fmtAny(data["status"]))
	row.Endpoint = fmtAny(data["endpoint"])
	row.EventCount = contextIntFromAny(data["archived_events"])
	row.ArtifactCount = contextIntFromAny(data["archived_artifacts"])
	if row.ArtifactCount == 0 {
		row.ArtifactCount = contextIntFromAny(data["artifact_count"])
	}
	row.FindingCount = contextIntFromAny(data["finding_count"])
	row.ArchivedResult = truthyAny(data["archived_result"])
	row.Summary = firstNonEmpty(fmtAny(data["result_summary"]), fmtAny(data["message"]), fmtAny(data["body"]))
	if row.Summary == "" {
		if res := externalResultFromToolJSON(ev.Text); res != nil {
			row.Status = firstNonEmpty(row.Status, res.Status)
			row.Summary = res.Summary
			row.FindingCount = len(res.Findings)
			if row.ArtifactCount == 0 {
				row.ArtifactCount = len(res.Artifacts)
			}
		}
	}
	if row.ArtifactCount == 0 {
		row.ArtifactCount = len(externalArtifactsFromToolJSON(ev.Text))
	}
	row.Summary = clampString(strings.Join(strings.Fields(row.Summary), " "), 500)
	return row
}

func serviceProbeFromEvent(ev Event) ContextServiceProbe {
	if ev.Type != EventToolResult || ev.Tool != "shell_session_probe" {
		return ContextServiceProbe{}
	}
	var obj map[string]any
	if json.Unmarshal([]byte(ev.Text), &obj) != nil {
		return ContextServiceProbe{}
	}
	row := ContextServiceProbe{StepNo: ev.StepNo, EventID: ev.ID}
	row.SessionID = firstNonEmpty(fmtAny(obj["id"]), firstStringArg(ev.Args, "id"))
	if status, ok := obj["status"].(map[string]any); ok {
		row.SessionID = firstNonEmpty(row.SessionID, fmtAny(status["id"]))
		row.Command = clampString(strings.Join(strings.Fields(fmtAny(status["command"])), " "), 500)
		row.Done = truthyAny(status["done"])
		row.Exit = fmtAny(status["exit"])
	}
	row.PortsReady = truthyAny(obj["ports_ready"])
	if ports, ok := obj["ports"].([]any); ok {
		for _, raw := range ports {
			port, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			label := fmt.Sprintf("%s:%s", firstNonEmpty(fmtAny(port["host"]), "127.0.0.1"), fmtAny(port["port"]))
			if name := strings.TrimSpace(fmtAny(port["name"])); name != "" {
				label = name + "=" + label
			}
			if truthyAny(port["open"]) {
				label += " open"
			} else {
				label += " closed"
			}
			row.Ports = append(row.Ports, label)
		}
	}
	if output, ok := obj["output"].(map[string]any); ok {
		row.Output = clampString(strings.Join(strings.Fields(fmtAny(output["text"])), " "), 500)
	}
	if row.Output == "" {
		row.Output = clampString(strings.Join(strings.Fields(fmtAny(obj["output"])), " "), 500)
	}
	return row
}

func contextIntFromAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	case string:
		n = strings.TrimSpace(n)
		if n == "" {
			return 0
		}
		var i int
		if _, err := fmt.Sscanf(n, "%d", &i); err == nil {
			return i
		}
	}
	return 0
}

func truthyAny(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		t = strings.ToLower(strings.TrimSpace(t))
		return t == "true" || t == "yes" || t == "1"
	case int:
		return t != 0
	case float64:
		return t != 0
	default:
		return false
	}
}

func verificationCommand(command string) bool {
	cmd := strings.ToLower(strings.Join(strings.Fields(command), " "))
	if cmd == "" {
		return false
	}
	keywords := []string{
		"go test", "go build", "go vet", "go run",
		"npm test", "npm run test", "npm run build", "pnpm test", "pnpm build", "yarn test", "yarn build",
		"pytest", "python -m pytest", "cargo test", "cargo build", "mvn test", "gradle test",
		"make test", "ctest", "dotnet test",
	}
	for _, kw := range keywords {
		if strings.Contains(cmd, kw) {
			return true
		}
	}
	return strings.Contains(cmd, " test ") || strings.HasSuffix(cmd, " test")
}

func verificationFromEvent(cmd ContextCommand, ev Event) ContextVerification {
	if cmd.Command == "" || ev.Type != EventToolResult {
		return ContextVerification{}
	}
	status, summary := verificationStatusFromText(ev.Text)
	return ContextVerification{
		StepNo:  ev.StepNo,
		Tool:    ev.Tool,
		Command: cmd.Command,
		Dir:     cmd.Dir,
		Status:  status,
		Summary: summary,
		EventID: ev.ID,
	}
}

func verificationStatusFromText(text string) (string, string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "unknown", ""
	}
	var obj map[string]any
	if json.Unmarshal([]byte(text), &obj) == nil {
		if code, ok := numericExitCode(obj); ok {
			if code == 0 {
				return "passed", firstVerificationSummary(obj, "stdout", "message", "summary")
			}
			return "failed", firstVerificationSummary(obj, "stderr", "error", "message", "stdout")
		}
		if ok, exists := obj["ok"].(bool); exists {
			if ok {
				return "passed", firstVerificationSummary(obj, "summary", "message", "stdout")
			}
			return "failed", firstVerificationSummary(obj, "error", "stderr", "message")
		}
	}
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "exit_code\":0") || strings.Contains(lower, "exit code 0") || strings.Contains(lower, "\nok "):
		return "passed", clampString(strings.Join(strings.Fields(text), " "), 500)
	case strings.Contains(lower, "exit_code\":1") || strings.Contains(lower, "failed") || strings.Contains(lower, "error") || strings.Contains(lower, "panic:"):
		return "failed", clampString(strings.Join(strings.Fields(text), " "), 500)
	default:
		return "unknown", clampString(strings.Join(strings.Fields(text), " "), 500)
	}
}

func numericExitCode(obj map[string]any) (int, bool) {
	for _, key := range []string{"exit_code", "exit", "code"} {
		if v, ok := obj[key]; ok {
			switch n := v.(type) {
			case int:
				return n, true
			case int64:
				return int(n), true
			case float64:
				return int(n), true
			case string:
				s := strings.TrimSpace(n)
				if s == "0" {
					return 0, true
				}
				if s != "" && s != "0" {
					return 1, true
				}
			}
		}
	}
	return 0, false
}

func firstVerificationSummary(obj map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := obj[key]; ok {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && !strings.EqualFold(s, "null") {
				return clampString(strings.Join(strings.Fields(s), " "), 500)
			}
		}
	}
	return ""
}

func continuationActions(plan []ContextPlanState, lastError string, issues []ContextToolIssue, files map[string]string, needsVerify bool, lastEditStep, lastVerifyStep int, editedFiles []string, externalAgents []ContextExternalAgent, serviceProbes []ContextServiceProbe) []string {
	var actions []string
	if strings.TrimSpace(lastError) != "" {
		actions = append(actions, "Check and resolve the latest task error before continuing: "+clampString(strings.Join(strings.Fields(lastError), " "), 300))
	}
	if needsVerify {
		targets := strings.Join(editedFiles, ", ")
		if targets == "" {
			targets = "recent edited files"
		}
		actions = append(actions, fmt.Sprintf("Run verification before finalizing; latest edit step %d is newer than latest verification step %d (%s).", lastEditStep, lastVerifyStep, targets))
	}
	if len(issues) > 0 {
		latest := issues[len(issues)-1]
		actions = append(actions, fmt.Sprintf("Review latest tool issue at step %d (%s): %s", latest.StepNo, firstNonEmpty(latest.Tool, "event"), latest.Summary))
	}
	if len(externalAgents) > 0 {
		latest := externalAgents[len(externalAgents)-1]
		if latest.Status == "completed" || latest.ArchivedResult || latest.FindingCount > 0 || latest.ArtifactCount > 0 {
			actions = append(actions, fmt.Sprintf("Review latest external Agent result from %s/%s: status=%s findings=%d artifacts=%d.", firstNonEmpty(latest.ID, latest.Tool), firstNonEmpty(latest.Action, "event"), firstNonEmpty(latest.Status, "unknown"), latest.FindingCount, latest.ArtifactCount))
		}
	}
	if len(serviceProbes) > 0 {
		latest := serviceProbes[len(serviceProbes)-1]
		label := firstNonEmpty(latest.SessionID, latest.Command, "service")
		if latest.PortsReady && !latest.Done {
			actions = append(actions, fmt.Sprintf("Reuse running service session %s; latest probe shows ports ready (%s).", label, strings.Join(latest.Ports, ", ")))
		} else if !latest.PortsReady && len(latest.Ports) > 0 {
			actions = append(actions, fmt.Sprintf("Check service session %s before depending on it; latest probe ports not ready (%s).", label, strings.Join(latest.Ports, ", ")))
		}
	}
	for _, item := range plan {
		if item.Status == "in_progress" || item.Status == "pending" || item.Status == "blocked" {
			action := fmt.Sprintf("Continue plan item [%s] %s", item.Status, item.Step)
			if item.Note != "" {
				action += ": " + item.Note
			}
			actions = append(actions, clampString(action, 400))
			if len(actions) >= 6 {
				break
			}
		}
	}
	if len(actions) == 0 && len(files) > 0 {
		actions = append(actions, "Re-read recent touched files before editing so user changes are not overwritten.")
	}
	return uniqueStrings(actions, 8)
}

func classifyContextFiles(ev Event, readFiles, editedFiles map[string]string) {
	if readFiles == nil || editedFiles == nil {
		return
	}
	paths := eventContextPaths(ev)
	if len(paths) == 0 {
		return
	}
	switch {
	case isEditTool(ev.Tool):
		for _, p := range paths {
			editedFiles[p] = fmt.Sprintf("Edited by %s at step %d", ev.Tool, ev.StepNo)
		}
	case isReadTool(ev.Tool):
		for _, p := range paths {
			readFiles[p] = fmt.Sprintf("Read by %s at step %d", ev.Tool, ev.StepNo)
		}
	}
}

func eventContextPaths(ev Event) []string {
	seen := map[string]bool{}
	var paths []string
	add := func(path string) {
		path = strings.Trim(filepath.ToSlash(strings.TrimSpace(path)), "/")
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		paths = append(paths, path)
	}
	for _, f := range ev.Files {
		add(f)
	}
	if ev.Args != nil {
		for _, key := range []string{"path", "file", "target", "move_to"} {
			add(firstStringArg(ev.Args, key))
		}
		if raw, ok := ev.Args["paths"]; ok {
			switch xs := raw.(type) {
			case []string:
				for _, p := range xs {
					add(p)
				}
			case []any:
				for _, p := range xs {
					add(fmt.Sprint(p))
				}
			}
		}
		if ev.Tool == "workspace_apply_patch" {
			for _, p := range structuredPatchAffectedPaths(firstStringArg(ev.Args, "patch")) {
				add(p)
			}
		}
	}
	sort.Strings(paths)
	return paths
}

func isReadTool(tool string) bool {
	switch tool {
	case "workspace_read_file", "workspace_search_text", "workspace_list_files", "workspace_symbols", "workspace_definition", "workspace_references", "workspace_code_index", "workspace_go_outline", "workspace_go_definition", "workspace_go_call_graph_ast", "workspace_diagnostics", "workspace_go_diagnostics":
		return true
	default:
		return false
	}
}

func isEditTool(tool string) bool {
	switch tool {
	case "workspace_write_file", "workspace_apply_patch", "workspace_go_rename_symbol", "workspace_patch_backup":
		return true
	default:
		return false
	}
}

func firstStringArg(args map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := args[key]; ok {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && !strings.EqualFold(s, "<nil>") {
				return s
			}
		}
	}
	return ""
}

func uniqueStrings(rows []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, row := range rows {
		row = strings.TrimSpace(row)
		if row == "" || seen[row] {
			continue
		}
		seen[row] = true
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func sortedStringKeys(m map[string]string, limit int) []string {
	var keys []string
	for k := range m {
		if strings.TrimSpace(k) != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if limit > 0 && len(keys) > limit {
		keys = keys[:limit]
	}
	return keys
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func codeIndexSummariesFromResult(text string, limit int) map[string]string {
	out := map[string]string{}
	if limit <= 0 {
		limit = 80
	}
	var rec CodeIndexRecord
	if json.Unmarshal([]byte(text), &rec) == nil && len(rec.Files) > 0 {
		for _, f := range rec.Files {
			if len(out) >= limit {
				break
			}
			if strings.TrimSpace(f.Path) != "" && strings.TrimSpace(f.Summary) != "" {
				out[f.Path] = f.Summary
			}
		}
		return out
	}
	var generic struct {
		Files []CodeIndexFile `json:"files"`
	}
	if json.Unmarshal([]byte(text), &generic) == nil {
		for _, f := range generic.Files {
			if len(out) >= limit {
				break
			}
			if strings.TrimSpace(f.Path) != "" && strings.TrimSpace(f.Summary) != "" {
				out[f.Path] = f.Summary
			}
		}
	}
	return out
}

func contextReadResultFiles(ev Event) []string {
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		path = strings.Trim(filepath.ToSlash(strings.TrimSpace(path)), "/")
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	for _, file := range ev.Files {
		add(file)
	}
	if ev.Args != nil {
		add(firstStringArg(ev.Args, "path", "file"))
	}
	sort.Strings(out)
	return out
}

func readFileSummaryFromResult(path, text string) string {
	path = strings.TrimSpace(path)
	text = strings.TrimSpace(text)
	if path == "" || text == "" {
		return ""
	}
	if readFileResultLooksLikeStatus(text) {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	truncated := false
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > 0 && strings.Contains(strings.ToLower(lines[len(lines)-1]), "truncated") {
		truncated = true
	}
	first := ""
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		first = clampString(line, 120)
		break
	}
	var decls []string
	for _, line := range lines {
		if len(decls) >= 8 {
			break
		}
		if decl := readFileDeclaration(line); decl != "" && !hasString(decls, decl) {
			decls = append(decls, decl)
		}
	}
	parts := []string{fmt.Sprintf("Read %s (%d line(s)", path, len(lines))}
	if truncated {
		parts[0] += ", truncated"
	}
	parts[0] += ")"
	if first != "" {
		parts = append(parts, "first: "+first)
	}
	if len(decls) > 0 {
		parts = append(parts, "decls: "+strings.Join(decls, ", "))
	}
	return clampString(strings.Join(parts, "; "), 600)
}

func readFileResultLooksLikeStatus(text string) bool {
	s := strings.ToLower(strings.TrimSpace(text))
	switch s {
	case "ok", "read ok", "success", "file read ok":
		return true
	default:
		return false
	}
}

func readFileDeclaration(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") {
		return ""
	}
	clean := strings.TrimSpace(strings.TrimSuffix(line, "{"))
	clean = strings.TrimSpace(strings.TrimSuffix(clean, ":"))
	fields := strings.Fields(clean)
	if len(fields) == 0 {
		return ""
	}
	switch fields[0] {
	case "func":
		if len(fields) >= 2 {
			return "func " + declarationName(fields[1])
		}
	case "type":
		if len(fields) >= 2 {
			return "type " + declarationName(fields[1])
		}
	case "const", "var":
		if len(fields) >= 2 {
			return fields[0] + " " + declarationName(fields[1])
		}
	case "class", "interface":
		if len(fields) >= 2 {
			return fields[0] + " " + declarationName(fields[1])
		}
	case "def":
		if len(fields) >= 2 {
			return "def " + declarationName(fields[1])
		}
	case "async":
		if len(fields) >= 3 && fields[1] == "def" {
			return "async def " + declarationName(fields[2])
		}
	case "export":
		if len(fields) >= 3 {
			switch fields[1] {
			case "function", "class", "interface", "const", "let", "var", "type":
				return fields[1] + " " + declarationName(fields[2])
			}
		}
	case "function":
		if len(fields) >= 2 {
			return "function " + declarationName(fields[1])
		}
	}
	if len(fields) >= 3 && (fields[0] == "const" || fields[0] == "let" || fields[0] == "var") && strings.Contains(clean, "=>") {
		return fields[0] + " " + declarationName(fields[1])
	}
	return ""
}

func declarationName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	cut := len(s)
	for i, r := range s {
		if !(r == '_' || r == '-' || r == '$' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			cut = i
			break
		}
	}
	s = strings.Trim(s[:cut], " \t(){}[];:,")
	return clampString(s, 80)
}

type countKV struct {
	Key   string
	Value int
}

func sortedCounts(m map[string]int, limit int) []countKV {
	var rows []countKV
	for k, v := range m {
		if strings.TrimSpace(k) != "" && v > 0 {
			rows = append(rows, countKV{Key: k, Value: v})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Value == rows[j].Value {
			return rows[i].Key < rows[j].Key
		}
		return rows[i].Value > rows[j].Value
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func hasString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
