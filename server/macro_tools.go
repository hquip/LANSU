package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"xbai/llm"
	"xbai/orchestrate"
	acperm "xbai/permission"
	acscope "xbai/scope"
	actool "xbai/tool"
)

const (
	macroPlaybookToolName = "run_macro_playbook"
	macroMaxSteps         = 6
	macroMinSteps         = 2
	macroMaxCatalogSize   = 64
)

// macroAllowedTools is the strict fail-closed whitelist of read/probe tools
// permitted inside Layer-2.5 synthesized macro playbooks.
var macroAllowedTools = map[string]bool{
	"traffic_search":       true,
	"traffic_get":          true,
	"traffic_list":         true,
	"list_api_inventory":   true,
	"list_assets":          true,
	"list_untested_assets": true,
	"fingerprint_assets":   true,
	"fingerprint_target":   true,
	"world_model_summary":  true,
	"kb_search":            true,
	"search_vulns":         true,
	"batch_probe":          true,
	"auth_diff_readonly":   true,
	"Read":                 true,
	"Grep":                 true,
	"Glob":                 true,
	"LS":                   true,
	"IndexAttackSurface":   true,
	"http_get":             true,
}

// MacroStep defines one declarative allowlisted step inside a synthesized macro.
type MacroStep struct {
	ID              string                   `json:"id"`
	Tool            string                   `json:"tool"`
	ArgsTemplate    map[string]any           `json:"args_template,omitempty"`
	When            string                   `json:"when,omitempty"`
	ContinueOnError bool                     `json:"continue_on_error,omitempty"`
	TimeoutSeconds  int                      `json:"timeout_seconds,omitempty"`
	Extract         *orchestrate.ExtractSpec `json:"extract,omitempty"`
}

// SynthesizedMacro is a Layer-2.5 reusable multi-step macro playbook mined from
// recurring successful tool chains or proposed by the offline Evolver.
type SynthesizedMacro struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	DomainTag     string         `json:"domain_tag,omitempty"` // "*" or tech tag
	Status        string         `json:"status"`               // draft | active | reverted
	ParamsSchema  map[string]any `json:"params_schema,omitempty"`
	Steps         []MacroStep    `json:"steps"`
	Signature     string         `json:"signature"`
	WinCount      int            `json:"win_count"`
	AppliedRuns   int64          `json:"applied_runs"`
	UtilityScore  float64        `json:"utility_score"`
	SourceTaskIDs []int64        `json:"source_task_ids,omitempty"`
	ReviewedBy    string         `json:"reviewed_by,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

func macroAllowedToolList() []string {
	out := make([]string, 0, len(macroAllowedTools))
	for name := range macroAllowedTools {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func computeMacroSignature(steps []MacroStep) string {
	parts := make([]string, 0, len(steps))
	for _, st := range steps {
		parts = append(parts, strings.TrimSpace(st.Tool))
	}
	return strings.Join(parts, "->")
}

func validateSynthesizedMacro(m *SynthesizedMacro) error {
	if m == nil {
		return errors.New("macro is nil")
	}
	m.Name = strings.TrimSpace(m.Name)
	m.Description = strings.TrimSpace(m.Description)
	if m.Name == "" {
		return errors.New("macro name is required")
	}
	if len([]rune(m.Name)) > 80 {
		return errors.New("macro name exceeds 80 runes")
	}
	if m.Description == "" {
		m.Description = m.Name
	}
	if strings.TrimSpace(m.DomainTag) == "" {
		m.DomainTag = "*"
	}
	if len(m.Steps) < macroMinSteps || len(m.Steps) > macroMaxSteps {
		return fmt.Errorf("macro steps count must be between %d and %d", macroMinSteps, macroMaxSteps)
	}
	seenIDs := map[string]bool{}
	for i := range m.Steps {
		st := &m.Steps[i]
		st.Tool = strings.TrimSpace(st.Tool)
		if !macroAllowedTools[st.Tool] {
			return fmt.Errorf("tool %q is not permitted in synthesized macro playbooks", st.Tool)
		}
		if st.Tool == "batch_probe" && st.ArgsTemplate != nil {
			if mode, ok := st.ArgsTemplate["mode"].(string); ok && strings.EqualFold(strings.TrimSpace(mode), "timing_test") {
				return errors.New("batch_probe timing_test is not permitted in synthesized macro playbooks")
			}
			if method, ok := st.ArgsTemplate["method"].(string); ok {
				upper := strings.ToUpper(strings.TrimSpace(method))
				if upper != "" && upper != "GET" && upper != "HEAD" {
					return fmt.Errorf("batch_probe method %q is not permitted in synthesized macro playbooks (GET/HEAD only)", method)
				}
			}
		}
		st.ID = strings.TrimSpace(st.ID)
		if st.ID == "" {
			st.ID = fmt.Sprintf("step_%d", i+1)
		}
		if seenIDs[st.ID] {
			return fmt.Errorf("duplicate step id %q", st.ID)
		}
		seenIDs[st.ID] = true
		if st.TimeoutSeconds < 0 || st.TimeoutSeconds > 60 {
			st.TimeoutSeconds = 20
		}
	}
	rawSteps, _ := json.Marshal(m.Steps)
	combined := m.Name + "\n" + m.Description + "\n" + string(rawSteps)
	if containsSensitiveSecret(combined) {
		return errors.New("macro rejected: suspected unredacted secret or credential")
	}
	if bad, reason := containsShortcutContamination(combined); bad {
		return fmt.Errorf("macro rejected by anti-shortcut firewall: %s", reason)
	}
	m.Signature = computeMacroSignature(m.Steps)
	return nil
}

func (st *evolutionState) macrosPath() string {
	return filepath.Join(st.root, "macros.json")
}

func (st *evolutionState) readMacrosLocked() ([]SynthesizedMacro, error) {
	raw, err := os.ReadFile(st.macrosPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var out []SynthesizedMacro
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (st *evolutionState) writeMacrosLocked(items []SynthesizedMacro) error {
	if err := os.MkdirAll(filepath.Dir(st.macrosPath()), 0o700); err != nil {
		return err
	}
	if len(items) > macroMaxCatalogSize {
		items = items[:macroMaxCatalogSize]
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(st.macrosPath(), append(b, '\n'), 0o600)
}

func (s *Server) listSynthesizedMacros(statusFilter string) ([]SynthesizedMacro, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, nil
	}
	st.macrosMu.Lock()
	defer st.macrosMu.Unlock()
	all, err := st.readMacrosLocked()
	if err != nil {
		return nil, err
	}
	statusFilter = strings.ToLower(strings.TrimSpace(statusFilter))
	if statusFilter == "" || statusFilter == "all" {
		return all, nil
	}
	out := make([]SynthesizedMacro, 0, len(all))
	for _, m := range all {
		if m.Status == statusFilter {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *Server) saveMacroProposal(m SynthesizedMacro) (*SynthesizedMacro, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	if err := validateSynthesizedMacro(&m); err != nil {
		return nil, err
	}
	now := time.Now().UTC()

	st.macrosMu.Lock()
	defer st.macrosMu.Unlock()
	all, err := st.readMacrosLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Signature == m.Signature && strings.EqualFold(all[i].DomainTag, m.DomainTag) {
			if m.WinCount > 0 {
				all[i].WinCount += m.WinCount
			} else {
				all[i].WinCount++
			}
			all[i].SourceTaskIDs = mergeInt64Unique(all[i].SourceTaskIDs, m.SourceTaskIDs, 12)
			all[i].UpdatedAt = now
			if err := st.writeMacrosLocked(all); err != nil {
				return nil, err
			}
			cp := all[i]
			return &cp, nil
		}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", m.Signature, m.Name, now.UnixNano())))
	m.ID = "mac-" + hex.EncodeToString(sum[:8])
	m.Status = "draft"
	if m.WinCount <= 0 {
		m.WinCount = 1
	}
	m.SourceTaskIDs = mergeInt64Unique(nil, m.SourceTaskIDs, 12)
	m.CreatedAt = now
	m.UpdatedAt = now
	all = append([]SynthesizedMacro{m}, all...)
	if err := st.writeMacrosLocked(all); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Server) approveSynthesizedMacro(id, reviewedBy string) (*SynthesizedMacro, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.macrosMu.Lock()
	defer st.macrosMu.Unlock()
	all, err := st.readMacrosLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			if err := validateSynthesizedMacro(&all[i]); err != nil {
				return nil, err
			}
			all[i].Status = "active"
			all[i].ReviewedBy = strings.TrimSpace(reviewedBy)
			all[i].UpdatedAt = time.Now().UTC()
			if err := st.writeMacrosLocked(all); err != nil {
				return nil, err
			}
			cp := all[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("macro %q not found", id)
}

func (s *Server) revertSynthesizedMacro(id, reviewedBy string) (*SynthesizedMacro, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.macrosMu.Lock()
	defer st.macrosMu.Unlock()
	all, err := st.readMacrosLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			all[i].Status = "reverted"
			all[i].ReviewedBy = strings.TrimSpace(reviewedBy)
			all[i].UpdatedAt = time.Now().UTC()
			if err := st.writeMacrosLocked(all); err != nil {
				return nil, err
			}
			cp := all[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("macro %q not found", id)
}

func (s *Server) recordMacroTelemetry(id string, succeeded bool) {
	st := s.evolutionState()
	if st == nil || id == "" {
		return
	}
	st.macrosMu.Lock()
	defer st.macrosMu.Unlock()
	all, err := st.readMacrosLocked()
	if err != nil {
		return
	}
	for i := range all {
		if all[i].ID == id {
			all[i].AppliedRuns++
			obs := -0.25
			if succeeded {
				obs = 1.0
			}
			if all[i].AppliedRuns == 1 {
				all[i].UtilityScore = obs
			} else {
				all[i].UtilityScore = 0.8*all[i].UtilityScore + 0.2*obs
			}
			all[i].UpdatedAt = time.Now().UTC()
			_ = st.writeMacrosLocked(all)
			return
		}
	}
}

// mineMacroDraftsFromRuns scans recent productive execution runs for recurring
// 2–3 step whitelisted tool chains and registers deduplicated Layer-2.5 drafts.
func (s *Server) mineMacroDraftsFromRuns(taskID int64, minOccurrences int) ([]SynthesizedMacro, error) {
	if minOccurrences <= 0 {
		minOccurrences = 2
	}
	runs, err := s.readEvolutionRuns(taskID, 200)
	if err != nil {
		return nil, err
	}
	type seqAgg struct {
		tools   []string
		wins    int
		taskIDs []int64
	}
	counts := map[string]*seqAgg{}

	for _, r := range runs {
		if r.NoYield || r.Summary.TotalToolFailures > 2 {
			continue
		}
		productive := r.FindingsYielded > 0 || r.FactsYielded > 0 || r.AssetsYielded > 0 || (r.IntentState == "done" && r.Summary.TotalToolCalls >= 2)
		if !productive {
			continue
		}
		seq := extractMacroCandidateSequence(r)
		if len(seq) < macroMinSteps {
			continue
		}
		seenInRun := map[string]bool{}
		for win := 2; win <= 3; win++ {
			if len(seq) < win {
				continue
			}
			for i := 0; i+win <= len(seq); i++ {
				sub := seq[i : i+win]
				sig := strings.Join(sub, "->")
				if seenInRun[sig] {
					continue
				}
				seenInRun[sig] = true
				agg := counts[sig]
				if agg == nil {
					agg = &seqAgg{tools: append([]string(nil), sub...)}
					counts[sig] = agg
				}
				agg.wins++
				if r.TaskID > 0 {
					agg.taskIDs = append(agg.taskIDs, r.TaskID)
				}
			}
		}
	}

	// Prefer longer high-frequency chains first.
	keys := make([]string, 0, len(counts))
	for k, v := range counts {
		if v.wins >= minOccurrences {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := counts[keys[i]], counts[keys[j]]
		if a.wins != b.wins {
			return a.wins > b.wins
		}
		if len(a.tools) != len(b.tools) {
			return len(a.tools) > len(b.tools)
		}
		return keys[i] < keys[j]
	})

	existing, _ := s.listSynthesizedMacros("all")
	existingBySig := make(map[string]SynthesizedMacro, len(existing))
	for _, em := range existing {
		existingBySig[em.Signature+"|"+strings.ToLower(strings.TrimSpace(em.DomainTag))] = em
	}

	var mined []SynthesizedMacro
	for _, k := range keys {
		agg := counts[k]
		steps := make([]MacroStep, 0, len(agg.tools))
		for idx, toolName := range agg.tools {
			steps = append(steps, MacroStep{
				ID:           fmt.Sprintf("s%d_%s", idx+1, strings.ToLower(toolName)),
				Tool:         toolName,
				ArgsTemplate: defaultMacroArgsTemplate(toolName),
				Extract:      &orchestrate.ExtractSpec{MaxChars: 4000},
			})
		}
		draft := SynthesizedMacro{
			Name:        "mined_" + strings.ReplaceAll(strings.ToLower(k), "->", "_"),
			Description: fmt.Sprintf("从 %d 次高产出运行轨迹挖掘的只读复用链：%s", agg.wins, k),
			DomainTag:   "*",
			ParamsSchema: map[string]any{
				"target": map[string]any{"type": "string", "description": "目标 URL/主机或关键词"},
				"query":  map[string]any{"type": "string", "description": "检索关键词（可选）"},
			},
			Steps:         steps,
			WinCount:      agg.wins,
			SourceTaskIDs: mergeInt64Unique(nil, agg.taskIDs, 12),
		}
		if err := validateSynthesizedMacro(&draft); err != nil {
			continue
		}
		if prev, exists := existingBySig[draft.Signature+"|*"]; exists {
			// Idempotent update for already-known macro signatures so repeated
			// periodic mining never inflates WinCount unboundedly.
			if agg.wins > prev.WinCount || len(mergeInt64Unique(prev.SourceTaskIDs, agg.taskIDs, 12)) > len(prev.SourceTaskIDs) {
				s.updateMinedMacroStats(prev.ID, agg.wins, agg.taskIDs)
			}
			continue
		}
		saved, err := s.saveMacroProposal(draft)
		if err == nil && saved != nil {
			existingBySig[saved.Signature+"|*"] = *saved
			mined = append(mined, *saved)
		}
		if len(mined) >= 8 {
			break
		}
	}
	return mined, nil
}

func (s *Server) updateMinedMacroStats(id string, observedWins int, taskIDs []int64) {
	st := s.evolutionState()
	if st == nil {
		return
	}
	st.macrosMu.Lock()
	defer st.macrosMu.Unlock()
	all, err := st.readMacrosLocked()
	if err != nil {
		return
	}
	for i := range all {
		if all[i].ID == id {
			if observedWins > all[i].WinCount {
				all[i].WinCount = observedWins
			}
			all[i].SourceTaskIDs = mergeInt64Unique(all[i].SourceTaskIDs, taskIDs, 12)
			all[i].UpdatedAt = time.Now().UTC()
			_ = st.writeMacrosLocked(all)
			return
		}
	}
}

func extractMacroCandidateSequence(r EvolutionRunRecord) []string {
	raw := r.Summary.ToolSequence
	if len(raw) == 0 && len(r.Summary.Tools) > 0 {
		for _, ts := range r.Summary.Tools {
			raw = append(raw, ts.Name)
		}
	}
	var seq []string
	prev := ""
	for _, name := range raw {
		name = strings.TrimSpace(name)
		if !macroAllowedTools[name] {
			continue
		}
		if name == prev {
			continue
		}
		seq = append(seq, name)
		prev = name
	}
	return seq
}

func defaultMacroArgsTemplate(toolName string) map[string]any {
	switch toolName {
	case "traffic_search":
		return map[string]any{"q": "{{vars.query}}", "limit": 10}
	case "kb_search", "search_vulns":
		return map[string]any{"query": "{{vars.query}}", "limit": 6}
	case "world_model_summary":
		return map[string]any{"target_filter": "{{vars.target}}", "limit": 16}
	case "list_api_inventory", "list_assets":
		return map[string]any{"q": "{{vars.target}}", "limit": 20}
	case "Grep":
		return map[string]any{"pattern": "{{vars.query}}"}
	default:
		return map[string]any{}
	}
}

func mergeInt64Unique(dst, src []int64, maxLen int) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(dst)+len(src))
	for _, id := range dst {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range src {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if maxLen > 0 && len(out) > maxLen {
		out = out[len(out)-maxLen:]
	}
	return out
}

// executeSynthesizedMacro compiles a validated active SynthesizedMacro into an
// orchestrate.Script and runs it fail-closed against reg + beforeStep.
func (s *Server) executeSynthesizedMacro(
	ctx context.Context,
	macro SynthesizedMacro,
	params map[string]string,
	reg *actool.Registry,
	beforeStep func(context.Context, string, json.RawMessage) (json.RawMessage, error),
	sc acscope.Scope,
) (*orchestrate.RunResult, error) {
	if reg == nil {
		return nil, errors.New("session tool registry is unavailable")
	}
	if macro.Status != "active" {
		return nil, fmt.Errorf("macro %q is in status %q (must be active)", macro.ID, macro.Status)
	}
	if err := validateSynthesizedMacro(&macro); err != nil {
		return nil, err
	}
	steps := make([]orchestrate.StepSpec, 0, len(macro.Steps))
	for _, st := range macro.Steps {
		var rawArgs json.RawMessage
		if len(st.ArgsTemplate) > 0 {
			b, err := json.Marshal(st.ArgsTemplate)
			if err != nil {
				return nil, fmt.Errorf("marshal step %s args: %w", st.ID, err)
			}
			rawArgs = b
		} else {
			rawArgs = json.RawMessage(`{}`)
		}
		steps = append(steps, orchestrate.StepSpec{
			ID:              st.ID,
			Tool:            st.Tool,
			Args:            rawArgs,
			When:            st.When,
			ContinueOnError: st.ContinueOnError,
			TimeoutSeconds:  st.TimeoutSeconds,
			Extract:         st.Extract,
		})
	}
	runner, err := orchestrate.NewScriptRunner(orchestrate.ScriptRunnerConfig{
		AllowedTools:   macroAllowedToolList(),
		MaxSteps:       macroMaxSteps,
		MaxOutputBytes: 32 << 10,
		DefaultTimeout: 25 * time.Second,
		Invoker: func(stepCtx context.Context, toolName string, args json.RawMessage) (string, error) {
			t, ok := reg.Get(toolName)
			if !ok {
				return "", fmt.Errorf("tool %q not registered in current session", toolName)
			}
			if beforeStep != nil {
				rewritten, gErr := beforeStep(stepCtx, toolName, args)
				if gErr != nil {
					return "", fmt.Errorf("blocked: %v", gErr)
				}
				if len(rewritten) > 0 {
					args = rewritten
				}
			}
			// Isolate inner step from any parent ResultSink so child tool outputs
			// never overwrite run_macro_playbook's aggregated RunResult.
			isolatedCtx := actool.WithResultSink(stepCtx, nil)
			out, callErr := actool.Invoke(isolatedCtx, t, string(args), sc)
			if callErr != nil {
				return "", callErr
			}
			trimmed := strings.TrimSpace(out)
			if strings.HasPrefix(trimmed, "error:") || strings.HasPrefix(trimmed, "blocked:") {
				return out, fmt.Errorf("%s", trimmed)
			}
			return out, nil
		},
	})
	if err != nil {
		return nil, err
	}
	res, runErr := runner.Run(ctx, orchestrate.Script{
		Name:  macro.Name,
		Vars:  params,
		Steps: steps,
	})
	s.recordMacroTelemetry(macro.ID, runErr == nil && res.Succeeded)
	return &res, runErr
}

// macroPlaybookTool exposes active Layer-2.5 synthesized macro playbooks to live
// workers and implements session's registryBinder interface so every inner step
// executes through the live tool registry + PreToolUse security hooks.
type macroPlaybookTool struct {
	server     *Server
	mu         sync.RWMutex
	reg        *actool.Registry
	beforeStep func(context.Context, string, json.RawMessage) (json.RawMessage, error)
}

func (s *Server) runMacroPlaybookTool() actool.Tool {
	return &macroPlaybookTool{server: s}
}

func (m *macroPlaybookTool) BindToolRegistry(reg *actool.Registry, beforeStep func(context.Context, string, json.RawMessage) (json.RawMessage, error)) {
	m.mu.Lock()
	m.reg = reg
	m.beforeStep = beforeStep
	m.mu.Unlock()
}

func (m *macroPlaybookTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        macroPlaybookToolName,
		Description: "列出或单轮执行已审批激活的 Layer-2.5 只读宏管道（Synthesized Macro Playbook），把高频多步只读侦察/关联检索压缩为一次调用。action=list 查看可用宏列表；action=run 传入 macro_id 与 params 执行。",
		Parameters: objSchema(map[string]any{
			"action":   strParam("操作类型：list（查看激活宏列表）或 run（执行指定宏，提供 macro_id 时默认为 run）"),
			"macro_id": strParam("要执行的宏 ID 或名称（action=run 时必填）"),
			"params": map[string]any{
				"type":                 "object",
				"additionalProperties": map[string]any{"type": "string"},
				"description":          "传递给宏步骤模板 {{vars.<key>}} 的字符串参数",
			},
		}),
	}
}

func (m *macroPlaybookTool) Active() bool { return true }
func (m *macroPlaybookTool) EffectsFor(string) acperm.Effects {
	return acperm.Effects{acperm.EffectRead}
}
func (m *macroPlaybookTool) RiskFor(string) acperm.Risk           { return acperm.RiskLow }
func (m *macroPlaybookTool) IsConcurrencySafe(string) bool        { return true }
func (m *macroPlaybookTool) Inspect(context.Context, string, acperm.PolicyContext) acperm.CheckResult {
	return acperm.Permit()
}

func (m *macroPlaybookTool) Call(ctx context.Context, args string, sc acscope.Scope) (string, error) {
	var in struct {
		Action  string            `json:"action"`
		MacroID string            `json:"macro_id"`
		Params  map[string]string `json:"params"`
	}
	if len(strings.TrimSpace(args)) > 0 {
		if err := json.Unmarshal([]byte(args), &in); err != nil {
			return "error: bad args: " + err.Error(), nil
		}
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		if strings.TrimSpace(in.MacroID) != "" {
			action = "run"
		} else {
			action = "list"
		}
	}
	active, err := m.server.listSynthesizedMacros("active")
	if err != nil {
		return "error: " + err.Error(), nil
	}
	if action == "list" {
		b, _ := json.Marshal(map[string]any{"count": len(active), "macros": active})
		return string(b), nil
	}
	target := strings.TrimSpace(in.MacroID)
	var chosen *SynthesizedMacro
	for i := range active {
		if active[i].ID == target || strings.EqualFold(active[i].Name, target) {
			chosen = &active[i]
			break
		}
	}
	if chosen == nil {
		return fmt.Sprintf("error: active macro %q not found (call action=list to see available macros)", target), nil
	}
	m.mu.RLock()
	reg := m.reg
	beforeStep := m.beforeStep
	m.mu.RUnlock()
	res, runErr := m.server.executeSynthesizedMacro(ctx, *chosen, in.Params, reg, beforeStep, sc)
	if runErr != nil && res == nil {
		return "error: " + runErr.Error(), nil
	}
	b, _ := json.Marshal(res)
	return string(b), nil
}

func (s *Server) buildMacroGuidance(domainFingerprint string) string {
	active, err := s.listSynthesizedMacros("active")
	if err != nil || len(active) == 0 {
		return ""
	}
	tagSet := map[string]bool{}
	for _, t := range strings.FieldsFunc(strings.ToLower(domainFingerprint), func(r rune) bool {
		return r == ',' || r == ' ' || r == '|' || r == ';'
	}) {
		if t != "" {
			tagSet[t] = true
		}
	}
	var lines []string
	for _, m := range active {
		dt := strings.ToLower(strings.TrimSpace(m.DomainTag))
		if dt != "" && dt != "*" && len(tagSet) > 0 && !tagSet[dt] {
			continue
		}
		lines = append(lines, fmt.Sprintf("- %s (%s): %s [%s]", m.ID, m.Name, m.Description, m.Signature))
		if len(lines) >= 6 {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n【可用宏管道（run_macro_playbook · 单轮复用已验证只读链路）】\n" + strings.Join(lines, "\n")
}

// proposeMacroPlaybookTool exposes Layer-2.5 macro drafting to the Evolver agent.
func (s *Server) proposeMacroPlaybookTool() actool.Tool {
	return wrTool("propose_macro_playbook",
		"提交一条 Layer-2.5 只读宏管道草稿（Synthesized Macro Playbook，仅限只读/探测白名单工具，需人工审批激活后供 Worker 单轮调用）。",
		objSchema(map[string]any{
			"name":        strParam("宏名称（简短标识，如 api_surface_fingerprint）"),
			"description": strParam("宏用途与适用场景（脱敏）"),
			"domain_tag":  strParam("适用技术栈标签，通用填 *"),
			"steps": map[string]any{
				"type":        "array",
				"description": "2-6 个白名单只读工具步骤，每步含 id/tool/args_template",
				"items": map[string]any{
					"type":     "object",
					"required": []string{"id", "tool"},
					"properties": map[string]any{
						"id":            strParam("步骤 ID"),
						"tool":          strParam("白名单工具名（如 list_api_inventory/fingerprint_assets/kb_search/world_model_summary/batch_probe）"),
						"args_template": map[string]any{"type": "object", "description": "参数模板，支持 {{vars.target}} 或 {{steps.<id>.output}}"},
					},
				},
			},
			"source_task_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
		}, "name", "description", "steps"),
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var in SynthesizedMacro
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("bad args: " + err.Error()), nil
			}
			saved, err := s.saveMacroProposal(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"proposed": true, "macro": saved})
		})
}

// ---------- HTTP APIs for Layer-2.5 Macros ----------

func (s *Server) evolutionMacrosListAPI(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	items, err := s.listSynthesizedMacros(status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []SynthesizedMacro{}
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "macros": items, "allowed_tools": macroAllowedToolList()})
}

func (s *Server) evolutionMacroCreateAPI(w http.ResponseWriter, r *http.Request) {
	var body SynthesizedMacro
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	saved, err := s.saveMacroProposal(body)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"macro": saved})
}

func (s *Server) evolutionMacrosMineAPI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TaskID         int64 `json:"task_id"`
		MinOccurrences int   `json:"min_occurrences"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.TaskID == 0 {
		if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
			body.TaskID, _ = strconv.ParseInt(raw, 10, 64)
		}
	}
	mined, err := s.mineMacroDraftsFromRuns(body.TaskID, body.MinOccurrences)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if mined == nil {
		mined = []SynthesizedMacro{}
	}
	writeJSON(w, 200, map[string]any{"count": len(mined), "mined": mined})
}

func (s *Server) evolutionMacroApproveAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Actor string `json:"actor"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	updated, err := s.approveSynthesizedMacro(id, defaultString(body.Actor, "operator"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"macro": updated})
}

func (s *Server) evolutionMacroRevertAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Actor string `json:"actor"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	updated, err := s.revertSynthesizedMacro(id, defaultString(body.Actor, "operator"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"macro": updated})
}
