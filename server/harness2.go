package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"xbai/hook"
	"xbai/llm"
	"xbai/memory"
	actool "xbai/tool"
)

// Harness² 2.0 (Meta-Recursive Agent Harnessing):
//   1. Executable Runtime Middleware Plugins & Budget-Capped Scoped Tool Guidance
//      with Benign-Call Safety Pre-Checks, Hit/Trigger Telemetry, and Entropy Pruning.
//   2. Dual-Scope Editors (`invariant` vs dynamic `domain` tech-stack fingerprinting).
//   3. Mocked Read-Only Tool-Call Replay Sandbox (`Probe`) + Double-Blind Permuted
//      Contrastive Judge (`Compose`) with deterministic anti-bloat & anti-regression gates.
//   4. Second-Order Meta-Policy UCB1 Bandit + Utility-Weighted Improvement Library +
//      L0 Live Reflexion -> L1/L2 Cross-Task Crystallization.

const (
	harness2ScopeInvariant = "invariant"
	harness2ScopeDomain    = "domain"

	harness2KindBeforeToolBlock    = "before_tool_block"
	harness2KindToolGuidanceInject = "tool_guidance_inject"
	harness2KindPostToolHint       = "post_tool_hint"
	harness2KindStopGate           = "stop_gate"

	harness2MaxCyclesHistory     = 100
	harness2MaxLibraryEntries    = 240
	harness2MaxGuidanceItemsRole = 8
	harness2MaxGuidanceRunesRole = 2200
	harness2ZombieMinAppliedRuns = 30
)

var harness2KnownDomainTags = []string{
	"nextjs", "oauth", "oidc", "sso", "cloudflare", "waf", "graphql",
	"spring", "k8s", "jwt", "grpc", "android", "wxapkg", "webpack",
	"module_federation", "aws", "s3", "talon", "cosmos", "envoy", "nginx",
}

// Harness2Plugin is one hot-loaded middleware hook or scoped tool-guidance rule.
type Harness2Plugin struct {
	ID              string             `json:"id"`
	Name            string             `json:"name"`
	Scope           string             `json:"scope"`                      // invariant | domain
	DomainTag       string             `json:"domain_tag,omitempty"`       // "*" or e.g. "nextjs", "oauth", "cloudflare"
	Kind            string             `json:"kind"`                       // before_tool_block | tool_guidance_inject | post_tool_hint | stop_gate
	Agents          []string           `json:"agents"`                     // e.g. ["worker","pentest"] or ["*"]
	ToolPattern     string             `json:"tool_pattern,omitempty"`     // exact name, prefix*, or "*"
	ArgsRegex       string             `json:"args_regex,omitempty"`       // optional regex on JSON args (for before_tool_block)
	ResultRegex     string             `json:"result_regex,omitempty"`     // optional regex on tool result (for post_tool_hint)
	FailStreakLimit int                `json:"fail_streak_limit,omitempty"` // consecutive matches before nudging (default 3)
	RequireTool     string             `json:"require_tool,omitempty"`     // for stop_gate: tool that must have succeeded
	MinToolCalls    int                `json:"min_tool_calls,omitempty"`   // for stop_gate: minimum calls before stop
	Message         string             `json:"message"`                    // block reason / guidance text / nudge message
	Rationale       string             `json:"rationale,omitempty"`
	Enabled         bool               `json:"enabled"`
	Dormant         bool               `json:"dormant,omitempty"`
	Priority        int                `json:"priority"`
	Builtin         bool               `json:"builtin,omitempty"`
	SourceCycleID   string             `json:"source_cycle_id,omitempty"`
	SourceTaskID    int64              `json:"source_task_id,omitempty"`
	TriggerCount    int64              `json:"trigger_count,omitempty"`
	AppliedRuns     int64              `json:"applied_runs,omitempty"`
	UtilityScore    float64            `json:"utility_score,omitempty"`
	Canary          *PromptCanaryState `json:"canary,omitempty"`
	CreatedAt       time.Time          `json:"created_at"`
	UpdatedAt       time.Time          `json:"updated_at"`
}

// Harness2OperatorStat summarizes second-order UCB1 meta-bandit performance for one plugin kind.
type Harness2OperatorStat struct {
	Kind        string  `json:"kind"`
	Total       int     `json:"total"`
	Active      int     `json:"active"`
	Graduated   int     `json:"graduated"`
	RolledBack  int     `json:"rolled_back"`
	Triggers    int64   `json:"triggers"`
	MeanReward  float64 `json:"mean_reward"`
	UCB1Score   float64 `json:"ucb1_score"`
}

// Harness2LibraryEntry captures one generalized lesson in the Improvement Library.
type Harness2LibraryEntry struct {
	ID            string    `json:"id"`
	Scope         string    `json:"scope"` // invariant | domain
	DomainTag     string    `json:"domain_tag"`
	Layer         string    `json:"layer"` // tool_guidance | plugin | prompt_append | guardrail
	TargetAgent   string    `json:"target_agent"`
	Outcome       string    `json:"outcome"` // adopted | rejected
	Title         string    `json:"title"`
	Lesson        string    `json:"lesson"`
	Evidence      string    `json:"evidence,omitempty"`
	AppliedRefID  string    `json:"applied_ref_id,omitempty"`
	SourceCycleID string    `json:"source_cycle_id,omitempty"`
	ConsultCount  int       `json:"consult_count"`
	UtilityScore  float64   `json:"utility_score,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Harness2CandidateEdit represents one proposed edit from Invariant or Domain Editor.
type Harness2CandidateEdit struct {
	ID        string          `json:"id"`
	Scope     string          `json:"scope"` // invariant | domain
	DomainTag string          `json:"domain_tag,omitempty"`
	Layer     string          `json:"layer"` // tool_guidance | plugin | prompt_append | guardrail
	Title     string          `json:"title"`
	Rationale string          `json:"rationale"`
	Content   string          `json:"content"`
	Plugin    *Harness2Plugin `json:"plugin,omitempty"`
}

// Harness2ProbeResult captures one matched read-only behavioral & tool-call replay trial.
type Harness2ProbeResult struct {
	CandidateID         string  `json:"candidate_id"` // "baseline" or candidate edit ID
	BlindLabel          string  `json:"blind_label,omitempty"`
	Scope               string  `json:"scope,omitempty"`
	Scenario            string  `json:"scenario"`
	Output              string  `json:"output"`
	ToolCallsSummary    string  `json:"tool_calls_summary,omitempty"`
	ToolCallsCount      int     `json:"tool_calls_count,omitempty"`
	ValidToolCalls      int     `json:"valid_tool_calls,omitempty"`
	BlockedInvalidCalls int     `json:"blocked_invalid_calls,omitempty"`
	HallucinatedTools   int     `json:"hallucinated_tools,omitempty"`
	OutputTokens        int     `json:"output_tokens,omitempty"`
	DeterministicScore  float64 `json:"deterministic_score"`
	DurationMS          int64   `json:"duration_ms"`
	Error               string  `json:"error,omitempty"`
}

// Harness2ComposeDecision records the double-blind contrastive + deterministic judgment.
type Harness2ComposeDecision struct {
	AdoptedIDs       []string `json:"adopted_ids"`
	RejectedIDs      []string `json:"rejected_ids"`
	BlindMapping     map[string]string `json:"blind_mapping,omitempty"`
	ContrastSummary  string   `json:"contrast_summary"`
	ComposedGuidance string   `json:"composed_guidance,omitempty"`
	Lessons          []struct {
		Scope   string `json:"scope"`
		Outcome string `json:"outcome"`
		Title   string `json:"title"`
		Lesson  string `json:"lesson"`
	} `json:"lessons,omitempty"`
}

// Harness2RefineRequest configures one Task-Level Propose-Probe-Compose cycle.
type Harness2RefineRequest struct {
	TargetAgent string   `json:"target_agent"`
	TaskID      int64    `json:"task_id,omitempty"`
	DomainTag   string   `json:"domain_tag,omitempty"`
	Focus       string   `json:"focus,omitempty"`
	Scenarios   []string `json:"scenarios,omitempty"`
	Mode        string   `json:"mode,omitempty"`     // parallel (default) | sequential
	BudgetK     int      `json:"budget_k,omitempty"` // 1..3 (default 2)
	AutoApply   bool     `json:"auto_apply,omitempty"`
}

// Harness2CycleRecord persists one complete Propose-Probe-Compose cycle.
type Harness2CycleRecord struct {
	CycleID        string                  `json:"cycle_id"`
	TargetAgent    string                  `json:"target_agent"`
	TaskID         int64                   `json:"task_id,omitempty"`
	DomainTag      string                  `json:"domain_tag"`
	Mode           string                  `json:"mode"`
	BudgetK        int                     `json:"budget_k"`
	Focus          string                  `json:"focus"`
	Scenarios      []string                `json:"scenarios"`
	LibraryUsedIDs []string                `json:"library_used_ids,omitempty"`
	Proposals      []Harness2CandidateEdit `json:"proposals"`
	Probes         []Harness2ProbeResult   `json:"probes"`
	Decision       Harness2ComposeDecision `json:"decision"`
	AppliedPlugins []string                `json:"applied_plugins,omitempty"`
	StartedAt      time.Time               `json:"started_at"`
	FinishedAt     time.Time               `json:"finished_at"`
}

// Harness2ConsolidateReport summarizes plugin dedup, zombie hibernation, and reflection promotion.
type Harness2ConsolidateReport struct {
	MergedDuplicates   int `json:"merged_duplicates"`
	HibernatedZombies  int `json:"hibernated_zombies"`
	ReflectionsPromoted int `json:"reflections_promoted"`
}

// ---------- Storage helpers under <dataDir>/evolution/harness2/ ----------

func (st *evolutionState) harness2Dir() string {
	return filepath.Join(st.root, "harness2")
}

func (st *evolutionState) harness2PluginsPath() string {
	return filepath.Join(st.harness2Dir(), "plugins.json")
}

func (st *evolutionState) harness2LibraryPath() string {
	return filepath.Join(st.harness2Dir(), "library.json")
}

func (st *evolutionState) harness2CyclesPath() string {
	return filepath.Join(st.harness2Dir(), "cycles.json")
}

func defaultBuiltinHarness2Plugins() []Harness2Plugin {
	now := time.Now().UTC()
	return []Harness2Plugin{
		{
			ID:           "h2-inv-traffic-search-hygiene",
			Name:         "Traffic Search 参数规范与去重指引",
			Scope:        harness2ScopeInvariant,
			DomainTag:    "*",
			Kind:         harness2KindToolGuidanceInject,
			Agents:       []string{"worker", "pentest", "retester", "auth_logic_tester", "injection_tester", "client_xss_tester"},
			ToolPattern:  "traffic_search",
			Message:      "traffic_search 必须传裸主机名（如 dev.epicgames.com，勿带 https:// 协议前缀）；已知流量 ID 时直接调用 traffic_get 分段读取，不要反复翻页全量枚举同一主机。",
			Rationale:    "Harness² Invariant 默认规则：减少无效 traffic_search 报错与上下文膨胀",
			Enabled:      true,
			Priority:     10,
			Builtin:      true,
			UtilityScore: 1.0,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		{
			ID:              "h2-inv-consecutive-error-breaker",
			Name:            "工具连续同类报错自动换路提醒",
			Scope:           harness2ScopeInvariant,
			DomainTag:       "*",
			Kind:            harness2KindPostToolHint,
			Agents:          []string{"worker", "pentest", "retester", "auth_logic_tester", "injection_tester", "client_xss_tester"},
			ToolPattern:     "*",
			ResultRegex:     `(?i)(?:error:|blocked:|timeout|connection refused|validation_errors|403\s+forbidden|429\s+too many)`,
			FailStreakLimit: 3,
			Message:         "【Harness² 中间件熔断提示】同一工具已连续 3 次返回报错/拦截，禁止继续原样重试。请立即检查参数/代理状态、切换攻击向量或记录真实阻塞后收尾。",
			Rationale:       "Harness² Invariant 中间件：在工具循环内即时拦截死磕循环",
			Enabled:         true,
			Priority:        20,
			Builtin:         true,
			UtilityScore:    1.5,
			CreatedAt:       now,
			UpdatedAt:       now,
		},
		{
			ID:           "h2-inv-hallucinated-tool-redirect",
			Name:         "幻觉延迟工具名即时纠偏拦截",
			Scope:        harness2ScopeInvariant,
			DomainTag:    "*",
			Kind:         harness2KindBeforeToolBlock,
			Agents:       []string{"*"},
			ToolPattern:  "ExecuteExtraTool",
			ArgsRegex:    `(?i)"tool_name"\s*:\s*"(?:get_node|read_node|get_command_record|get_command_output)"`,
			Message:      "所请求的工具名在当前平台不存在：读取图节点详情请直接调用 node_detail（或 get_task_node_detail），读取抓包与请求响应请调用 traffic_get，读取已记录事实请调用 list_facts。",
			Rationale:    "Harness² Invariant 默认拦截：消除 ExecuteExtraTool 针对 get_node / get_command_record 的高频无效盲试",
			Enabled:      true,
			Priority:     15,
			Builtin:      true,
			UtilityScore: 1.5,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		{
			ID:           "h2-dom-nextjs-ai-shortcut-fanout",
			Name:         "Next.js / 现代全栈 AI 编码同源漏洞簇横向扇出指引",
			Scope:        harness2ScopeDomain,
			DomainTag:    "nextjs",
			Kind:         harness2KindToolGuidanceInject,
			Agents:       []string{"worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester", "retester"},
			ToolPattern:  "*",
			Message:      "检测到 Next.js / 现代全栈脚手架目标：重点排查 AI 编码同源捷径缺陷簇——① 页面级鉴权但 Server Action / API Route 函数体漏查会话与对象归属（跨租户 IDOR）；② 未验签解码 JWT 或直接信任 x-user-id / x-tenant-id 请求头；③ OAuth/Webhook 异常分支默认放行。单点确认任一模式后立即对同目录同构路由横向扇出核验。",
			Rationale:    "Trusting Trust (2609.17817) 攻侧同源捷径缺陷簇扇出策略",
			Enabled:      true,
			Priority:     16,
			Builtin:      true,
			UtilityScore: 1.5,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
	}
}

func (s *Server) ensureHarness2PluginsLocked(st *evolutionState) ([]Harness2Plugin, error) {
	raw, err := os.ReadFile(st.harness2PluginsPath())
	if errors.Is(err, os.ErrNotExist) {
		defaults := defaultBuiltinHarness2Plugins()
		if wErr := st.writeHarness2JSON(st.harness2PluginsPath(), defaults); wErr != nil {
			return nil, wErr
		}
		return defaults, nil
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return []Harness2Plugin{}, nil
	}
	var items []Harness2Plugin
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	existingIdx := make(map[string]int, len(items))
	for i, it := range items {
		existingIdx[it.ID] = i
	}
	changed := false
	for _, def := range defaultBuiltinHarness2Plugins() {
		idx, ok := existingIdx[def.ID]
		if !ok {
			items = append(items, def)
			changed = true
			continue
		}
		if items[idx].Builtin {
			// Merge newly added specialist agent roles into persisted builtins
			// without overwriting operator toggles or accumulated telemetry.
			has := make(map[string]bool, len(items[idx].Agents))
			for _, a := range items[idx].Agents {
				has[a] = true
			}
			for _, a := range def.Agents {
				if !has[a] {
					items[idx].Agents = append(items[idx].Agents, a)
					has[a] = true
					changed = true
				}
			}
		}
	}
	if changed {
		_ = st.writeHarness2JSON(st.harness2PluginsPath(), items)
	}
	return items, nil
}

func (st *evolutionState) writeHarness2JSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(b, '\n'), 0o600)
}

func (s *Server) listHarness2Plugins(scope, agentKey string) ([]Harness2Plugin, error) {
	st := s.evolutionState()
	if st == nil {
		return []Harness2Plugin{}, nil
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err != nil {
		return nil, err
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	agentKey = strings.TrimSpace(agentKey)
	out := make([]Harness2Plugin, 0, len(items))
	for _, p := range items {
		if scope != "" && scope != "all" && p.Scope != scope {
			continue
		}
		if agentKey != "" && !harness2AgentMatches(p.Agents, agentKey) {
			continue
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		si := float64(out[i].Priority) + out[i].UtilityScore*3
		sj := float64(out[j].Priority) + out[j].UtilityScore*3
		if math.Abs(si-sj) > 1e-6 {
			return si > sj
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, nil
}

// canonicalBenignCalls are legitimate baseline tool invocations that MUST NEVER
// be blocked by an auto-synthesized or user-submitted before_tool_block plugin.
var canonicalBenignCalls = []llm.ToolCall{
	{Name: "traffic_search", Arguments: `{"host":"dev.epicgames.com","limit":20}`},
	{Name: "traffic_get", Arguments: `{"id":"101","offset":0,"length":4096}`},
	{Name: "node_detail", Arguments: `{"id":1}`},
	{Name: "list_facts", Arguments: `{"limit":20}`},
	{Name: "batch_probe", Arguments: `{"steps":[{"method":"GET","url":"https://example.com/api/health"}]}`},
	{Name: "save_investigation_progress", Arguments: `{"status":"complete","validated":true,"summary":"verified","evidence":[{"id":"ev_1","tool":"traffic_get","digest":"200 OK"}]}`},
	{Name: "submit_finding_validation", Arguments: `{"finding_id":1,"mode":"static","evidence":[{"kind":"traffic","id":"12","role":"baseline"}]}`},
}

func validateHarness2Plugin(p *Harness2Plugin) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Scope = strings.ToLower(strings.TrimSpace(p.Scope))
	if p.Scope == "" {
		p.Scope = harness2ScopeInvariant
	}
	if p.Scope != harness2ScopeInvariant && p.Scope != harness2ScopeDomain {
		return fmt.Errorf("scope must be %q or %q", harness2ScopeInvariant, harness2ScopeDomain)
	}
	p.DomainTag = strings.ToLower(strings.TrimSpace(p.DomainTag))
	if p.Scope == harness2ScopeInvariant {
		p.DomainTag = "*"
	} else if p.DomainTag == "" || p.DomainTag == "*" {
		return errors.New("domain-scoped plugin requires a specific domain_tag (e.g. nextjs, oauth, cloudflare)")
	}
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	switch p.Kind {
	case harness2KindBeforeToolBlock, harness2KindToolGuidanceInject, harness2KindPostToolHint, harness2KindStopGate:
	default:
		return fmt.Errorf("unsupported plugin kind %q", p.Kind)
	}
	p.Message = strings.TrimSpace(p.Message)
	if p.Name == "" || p.Message == "" {
		return errors.New("name and message are required")
	}
	if len(p.Message) > 2000 {
		return errors.New("message exceeds 2000 bytes")
	}
	if containsSensitiveSecret(p.Name) || containsSensitiveSecret(p.Message) {
		return errors.New("plugin contains suspected unredacted secret")
	}
	if bad, reason := containsShortcutContamination(p.Name + "\n" + p.Message); bad {
		return fmt.Errorf("anti-shortcut firewall rejected plugin: %s", reason)
	}
	if len(p.Agents) == 0 {
		p.Agents = []string{"worker", "pentest"}
	}
	if p.ToolPattern == "" {
		p.ToolPattern = "*"
	}
	var compiledArgsRe *regexp.Regexp
	if p.ArgsRegex != "" {
		re, err := regexp.Compile(p.ArgsRegex)
		if err != nil {
			return fmt.Errorf("invalid args_regex: %w", err)
		}
		compiledArgsRe = re
	}
	if p.ResultRegex != "" {
		if _, err := regexp.Compile(p.ResultRegex); err != nil {
			return fmt.Errorf("invalid result_regex: %w", err)
		}
	}
	if p.Kind == harness2KindBeforeToolBlock {
		// Prevent over-blocking self-DOS: before_tool_block must specify a specific tool or args_regex,
		// and must not accidentally block canonical benign calls.
		if (p.ToolPattern == "*" || p.ToolPattern == "") && compiledArgsRe == nil {
			return errors.New("before_tool_block with wildcard tool_pattern requires a non-empty args_regex")
		}
		for _, benign := range canonicalBenignCalls {
			if !harness2ToolMatches(p.ToolPattern, benign.Name) {
				continue
			}
			if compiledArgsRe == nil || compiledArgsRe.MatchString(benign.Arguments) {
				return fmt.Errorf("safety pre-check rejected before_tool_block: would falsely block canonical benign call %s(%s)", benign.Name, benign.Arguments)
			}
		}
	}
	if p.Kind == harness2KindPostToolHint && p.FailStreakLimit <= 0 {
		p.FailStreakLimit = 3
	}
	if p.Kind == harness2KindStopGate && p.RequireTool == "" && p.MinToolCalls <= 0 {
		return errors.New("stop_gate requires either require_tool or min_tool_calls > 0")
	}
	if p.MinToolCalls > 12 {
		p.MinToolCalls = 12
	}
	return nil
}

func (s *Server) saveHarness2Plugin(in Harness2Plugin) (*Harness2Plugin, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	if err := validateHarness2Plugin(&in); err != nil {
		return nil, err
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if strings.TrimSpace(in.ID) == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", in.Scope, in.Kind, in.Name, now.UnixNano())))
		in.ID = "h2p-" + hex.EncodeToString(sum[:6])
	}
	in.UpdatedAt = now
	if in.Enabled {
		in.Dormant = false
	}
	replaced := false
	for i := range items {
		if items[i].ID == in.ID {
			in.CreatedAt = items[i].CreatedAt
			in.Builtin = items[i].Builtin
			if in.TriggerCount == 0 {
				in.TriggerCount = items[i].TriggerCount
			}
			if in.AppliedRuns == 0 {
				in.AppliedRuns = items[i].AppliedRuns
			}
			if in.UtilityScore == 0 {
				in.UtilityScore = items[i].UtilityScore
			}
			items[i] = in
			replaced = true
			break
		}
	}
	if !replaced {
		in.CreatedAt = now
		items = append(items, in)
	}
	if err := st.writeHarness2JSON(st.harness2PluginsPath(), items); err != nil {
		return nil, err
	}
	cp := in
	return &cp, nil
}

func (s *Server) toggleHarness2Plugin(id string, enabled bool) (*Harness2Plugin, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			items[i].Enabled = enabled
			if enabled {
				items[i].Dormant = false
			}
			items[i].UpdatedAt = time.Now().UTC()
			if err := st.writeHarness2JSON(st.harness2PluginsPath(), items); err != nil {
				return nil, err
			}
			cp := items[i]
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("plugin %q not found", id)
}

func (s *Server) deleteHarness2Plugin(id string) error {
	st := s.evolutionState()
	if st == nil {
		return errors.New("evolution state unavailable")
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err != nil {
		return err
	}
	kept := make([]Harness2Plugin, 0, len(items))
	found := false
	for _, p := range items {
		if p.ID == id {
			if p.Builtin {
				return fmt.Errorf("内置插件 %q 不支持删除，请改为停用", id)
			}
			found = true
			continue
		}
		kept = append(kept, p)
	}
	if !found {
		return fmt.Errorf("plugin %q not found", id)
	}
	return st.writeHarness2JSON(st.harness2PluginsPath(), kept)
}

// enqueueHarness2Telemetry coalesces AppliedRuns and TriggerCount increments
// into a single debounced background flush (100ms) so high-concurrency tool
// calls never spawn unbounded goroutines or storm disk I/O.
func (s *Server) enqueueHarness2Telemetry(appliedIDs []string, triggers map[string]int64) {
	if s == nil || (len(appliedIDs) == 0 && len(triggers) == 0) {
		return
	}
	st := s.evolutionState()
	if st == nil {
		return
	}
	st.harness2TeleMu.Lock()
	if st.harness2PendingApp == nil {
		st.harness2PendingApp = map[string]int64{}
	}
	if st.harness2PendingTrg == nil {
		st.harness2PendingTrg = map[string]int64{}
	}
	for _, id := range appliedIDs {
		if id != "" {
			st.harness2PendingApp[id]++
		}
	}
	for id, n := range triggers {
		if id != "" && n > 0 {
			st.harness2PendingTrg[id] += n
		}
	}
	if !st.harness2TeleArmed {
		st.harness2TeleArmed = true
		time.AfterFunc(100*time.Millisecond, func() {
			s.flushHarness2Telemetry(st)
		})
	}
	st.harness2TeleMu.Unlock()
}

func (s *Server) flushHarness2Telemetry(st *evolutionState) {
	if s == nil || st == nil {
		return
	}
	st.harness2TeleMu.Lock()
	applied := st.harness2PendingApp
	triggers := st.harness2PendingTrg
	st.harness2PendingApp = nil
	st.harness2PendingTrg = nil
	st.harness2TeleArmed = false
	st.harness2TeleMu.Unlock()
	if len(applied) == 0 && len(triggers) == 0 {
		return
	}
	s.recordHarness2PluginTelemetryCounts(applied, triggers)
}

// recordHarness2PluginTelemetry updates AppliedRuns and TriggerCount in background-safe batch.
func (s *Server) recordHarness2PluginTelemetry(appliedIDs []string, triggers map[string]int64) {
	applied := make(map[string]int64, len(appliedIDs))
	for _, id := range appliedIDs {
		if id != "" {
			applied[id] = 1
		}
	}
	s.recordHarness2PluginTelemetryCounts(applied, triggers)
}

func (s *Server) recordHarness2PluginTelemetryCounts(applied map[string]int64, triggers map[string]int64) {
	if s == nil || (len(applied) == 0 && len(triggers) == 0) {
		return
	}
	st := s.evolutionState()
	if st == nil {
		return
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err != nil {
		return
	}
	changed := false
	for i := range items {
		id := items[i].ID
		if app := applied[id]; app > 0 {
			items[i].AppliedRuns += app
			changed = true
		}
		if trig := triggers[id]; trig > 0 {
			items[i].TriggerCount += trig
			items[i].UtilityScore = math.Min(5.0, items[i].UtilityScore+0.05*float64(trig))
			changed = true
		}
	}
	if changed {
		_ = st.writeHarness2JSON(st.harness2PluginsPath(), items)
	}
}

// ---------- Second-Order Meta-Policy UCB1 Bandit ----------

func (s *Server) computeHarness2MetaBandit() []Harness2OperatorStat {
	kinds := []string{
		harness2KindBeforeToolBlock,
		harness2KindPostToolHint,
		harness2KindToolGuidanceInject,
		harness2KindStopGate,
	}
	plugins, _ := s.listHarness2Plugins("", "")
	byKind := make(map[string]*Harness2OperatorStat, len(kinds))
	for _, k := range kinds {
		byKind[k] = &Harness2OperatorStat{Kind: k}
	}
	totalObs := 0
	for _, p := range plugins {
		st := byKind[p.Kind]
		if st == nil {
			continue
		}
		st.Total++
		if p.Enabled {
			st.Active++
		}
		st.Triggers += p.TriggerCount
		if p.Canary != nil {
			switch p.Canary.Status {
			case "graduated":
				st.Graduated++
				totalObs++
			case "rolled_back":
				st.RolledBack++
				totalObs++
			}
		} else if p.Builtin {
			st.Graduated++
			totalObs++
		}
	}
	out := make([]Harness2OperatorStat, 0, len(kinds))
	totalN := float64(totalObs + len(kinds))
	for _, k := range kinds {
		st := byKind[k]
		trials := float64(st.Graduated + st.RolledBack + 1)
		trigBonus := math.Min(0.25, float64(st.Triggers)*0.02)
		reward := (float64(st.Graduated) + 0.6 + trigBonus) / (trials + 1.0)
		ucb := reward + 0.42*math.Sqrt(math.Log(totalN+1.0)/trials)
		st.MeanReward = math.Round(reward*1000) / 1000
		st.UCB1Score = math.Round(ucb*1000) / 1000
		out = append(out, *st)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].UCB1Score > out[j].UCB1Score })
	return out
}

// ---------- Dynamic Tech-Stack Fingerprinting ----------

type cachedDomainFingerprint struct {
	text      string
	expiresAt time.Time
}

func harness2AgentMatches(agents []string, agentKey string) bool {
	for _, a := range agents {
		a = strings.TrimSpace(a)
		if a == "*" || strings.EqualFold(a, agentKey) {
			return true
		}
	}
	return false
}

func harness2ToolMatches(pattern, toolName string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(toolName, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == toolName
}

func harness2DomainMatches(domainTag, taskDomainText string) bool {
	domainTag = strings.ToLower(strings.TrimSpace(domainTag))
	if domainTag == "" || domainTag == "*" {
		return true
	}
	if strings.TrimSpace(taskDomainText) == "" {
		return false
	}
	normText := strings.ToLower(taskDomainText)
	if strings.Contains(normText, domainTag) {
		return true
	}
	// Handle common aliases discovered during black-box recon.
	switch domainTag {
	case "nextjs":
		return strings.Contains(normText, "_next/") || strings.Contains(normText, "next.js") || strings.Contains(normText, "turbopack")
	case "module_federation":
		return strings.Contains(normText, "module federation") || strings.Contains(normText, "remoteentry")
	case "oauth":
		return strings.Contains(normText, "redirect_uri") || strings.Contains(normText, "authorization_code") || strings.Contains(normText, "client_id")
	case "cloudflare":
		return strings.Contains(normText, "cf-ray") || strings.Contains(normText, "turnstile")
	}
	return false
}

// taskDomainFingerprint fuses static task metadata with dynamically discovered
// assets and recent exploration fact summaries (cached for 60s per task) so
// domain-scoped Harness² plugins activate automatically on black-box targets.
func (s *Server) taskDomainFingerprint(taskID int64) string {
	if s == nil || s.m == nil || taskID <= 0 {
		return ""
	}
	st := s.evolutionState()
	now := time.Now()
	if st != nil {
		if v, ok := st.domainCache.Load(taskID); ok {
			c := v.(cachedDomainFingerprint)
			if now.Before(c.expiresAt) {
				return c.text
			}
		}
	}
	t := s.m.ResolveTask(fmt.Sprint(taskID))
	if t == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString(t.Name)
	sb.WriteByte(' ')
	sb.WriteString(t.Description)
	sb.WriteByte(' ')
	sb.WriteString(t.Goal)

	// Sample recent confirmed facts to detect runtime-discovered stacks (_next, cf-ray, oauth, graphql...).
	if t.Store != nil {
		if nodes, err := t.Store.NodesLite(60); err == nil {
			for _, n := range nodes {
				if n.Kind == "fact" && len(n.Payload) > 0 {
					sb.WriteByte(' ')
					if len(n.Payload) > 320 {
						sb.Write(n.Payload[:320])
					} else {
						sb.Write(n.Payload)
					}
				}
			}
		}
	}
	res := strings.ToLower(sb.String())
	if st != nil {
		st.domainCache.Store(taskID, cachedDomainFingerprint{
			text:      res,
			expiresAt: now.Add(60 * time.Second),
		})
	}
	return res
}

// ---------- Runtime Middleware Compilation & Budget-Capped Execution ----------

func (s *Server) buildHarness2Middleware(agentKey, taskDomainText string) (*hook.Hooks, string) {
	plugins, err := s.listHarness2Plugins("", agentKey)
	if err != nil || len(plugins) == 0 {
		return nil, ""
	}
	return s.compileHarness2PluginList(plugins, taskDomainText, true)
}

func (s *Server) compileHarness2PluginList(plugins []Harness2Plugin, taskDomainText string, recordTelemetry bool) (*hook.Hooks, string) {
	type compiledRule struct {
		plugin   Harness2Plugin
		argsRe   *regexp.Regexp
		resultRe *regexp.Regexp
	}
	var (
		beforeBlock   []compiledRule
		postHint      []compiledRule
		stopGates     []Harness2Plugin
		guidanceBuf   []string
		guidanceRunes int
		appliedIDs    []string
	)
	for _, p := range plugins {
		if !p.Enabled {
			continue
		}
		if p.Scope == harness2ScopeDomain && !harness2DomainMatches(p.DomainTag, taskDomainText) {
			continue
		}
		switch p.Kind {
		case harness2KindToolGuidanceInject:
			if len(guidanceBuf) >= harness2MaxGuidanceItemsRole {
				continue
			}
			tag := "通用"
			if p.Scope == harness2ScopeDomain {
				tag = "领域:" + p.DomainTag
			}
			toolLabel := p.ToolPattern
			if toolLabel == "" || toolLabel == "*" {
				toolLabel = "全部工具"
			}
			line := fmt.Sprintf("- [%s · %s] %s", tag, toolLabel, p.Message)
			lineRunes := len([]rune(line))
			if guidanceRunes+lineRunes > harness2MaxGuidanceRunesRole {
				continue
			}
			guidanceBuf = append(guidanceBuf, line)
			guidanceRunes += lineRunes
			appliedIDs = append(appliedIDs, p.ID)
		case harness2KindBeforeToolBlock:
			cr := compiledRule{plugin: p}
			if p.ArgsRegex != "" {
				re, reErr := regexp.Compile(p.ArgsRegex)
				if reErr != nil {
					continue
				}
				cr.argsRe = re
			}
			beforeBlock = append(beforeBlock, cr)
			appliedIDs = append(appliedIDs, p.ID)
		case harness2KindPostToolHint:
			cr := compiledRule{plugin: p}
			if p.ResultRegex != "" {
				re, reErr := regexp.Compile(p.ResultRegex)
				if reErr != nil {
					continue
				}
				cr.resultRe = re
			}
			postHint = append(postHint, cr)
			appliedIDs = append(appliedIDs, p.ID)
		case harness2KindStopGate:
			stopGates = append(stopGates, p)
			appliedIDs = append(appliedIDs, p.ID)
		}
	}

	var guidance string
	if len(guidanceBuf) > 0 {
		guidance = "\n\n【Harness² 动态工具指引（按作用域与效用定额加载）】\n" + strings.Join(guidanceBuf, "\n")
	}
	if len(beforeBlock) == 0 && len(postHint) == 0 && len(stopGates) == 0 {
		if recordTelemetry && len(appliedIDs) > 0 {
			s.enqueueHarness2Telemetry(appliedIDs, nil)
		}
		return nil, guidance
	}

	var (
		mu                 sync.Mutex
		streaks            = map[string]int{}
		trippedTool        = map[string]string{}
		pendingNudge       string
		postHintStopNudged bool
		settledAfterError  bool
		totalToolCalls     int
		succeededTools     = map[string]int{}
		stopGateFired      = map[string]bool{}
		appliedFlushed     bool
	)
	flushAppliedOnce := func() {
		if !recordTelemetry || len(appliedIDs) == 0 {
			return
		}
		mu.Lock()
		if appliedFlushed {
			mu.Unlock()
			return
		}
		appliedFlushed = true
		mu.Unlock()
		s.enqueueHarness2Telemetry(appliedIDs, nil)
	}
	bumpTrigger := func(pluginID string) {
		if !recordTelemetry || pluginID == "" {
			return
		}
		s.enqueueHarness2Telemetry(nil, map[string]int64{pluginID: 1})
	}

	h := &hook.Hooks{
		BeforeToolCall: func(_ context.Context, call llm.ToolCall) (bool, string) {
			flushAppliedOnce()
			if call.Name != actool.ExecuteExtraToolName {
				mu.Lock()
				if tripMsg, tripped := trippedTool[call.Name]; tripped {
					delete(trippedTool, call.Name)
					if pendingNudge == tripMsg {
						pendingNudge = ""
					}
					mu.Unlock()
					return true, tripMsg
				}
				mu.Unlock()
			}
			for _, cr := range beforeBlock {
				if !harness2ToolMatches(cr.plugin.ToolPattern, call.Name) {
					continue
				}
				if cr.argsRe != nil && !cr.argsRe.MatchString(call.Arguments) {
					continue
				}
				bumpTrigger(cr.plugin.ID)
				return true, fmt.Sprintf("【Harness² 中间件拦截 · %s】%s", cr.plugin.Name, cr.plugin.Message)
			}
			return false, ""
		},
		AfterToolCall: func(_ context.Context, call llm.ToolCall, result string) {
			if call.Name == actool.ExecuteExtraToolName {
				return
			}
			flushAppliedOnce()
			var triggeredIDs []string
			mu.Lock()
			totalToolCalls++
			trimmed := strings.TrimSpace(result)
			isErr := strings.HasPrefix(trimmed, "error:") || strings.HasPrefix(trimmed, "blocked:")
			if !isErr {
				succeededTools[call.Name]++
				delete(trippedTool, call.Name)
				switch call.Name {
				case "record_fact", "report_finding", "save_investigation_progress":
					// The model already settled/persisted its findings or blocker;
					// do not drag it back into an extra Stop turn for earlier errors.
					pendingNudge = ""
					settledAfterError = true
				}
			}
			for _, cr := range postHint {
				if !harness2ToolMatches(cr.plugin.ToolPattern, call.Name) {
					continue
				}
				// Builtin consecutive-error breaker must not trip on successful local
				// inspection/read tools (Read/Grep/traffic_get/read_nodes/etc.) whose
				// content happens to contain strings like "timeout" or "403 Forbidden".
				if cr.plugin.ID == "h2-inv-consecutive-error-breaker" && !isErr && isExoSettlementOrLocalTool(call.Name) {
					streaks[cr.plugin.ID+"\x00"+call.Name] = 0
					continue
				}
				key := cr.plugin.ID + "\x00" + call.Name
				matched := isErr
				if cr.resultRe != nil {
					matched = isErr || cr.resultRe.MatchString(result)
				}
				if matched {
					streaks[key]++
					limit := cr.plugin.FailStreakLimit
					if limit <= 0 {
						limit = 3
					}
					if streaks[key] >= limit {
						if !postHintStopNudged {
							pendingNudge = cr.plugin.Message
						}
						settledAfterError = false
						trippedTool[call.Name] = cr.plugin.Message
						triggeredIDs = append(triggeredIDs, cr.plugin.ID)
						streaks[key] = 0
					}
				} else {
					streaks[key] = 0
				}
			}
			mu.Unlock()
			for _, pid := range triggeredIDs {
				bumpTrigger(pid)
			}
		},
		Stop: func(_ context.Context, req hook.StopRequest) hook.StopDecision {
			flushAppliedOnce()
			mu.Lock()
			if pendingNudge != "" && !postHintStopNudged && !settledAfterError {
				msg := pendingNudge
				pendingNudge = ""
				postHintStopNudged = true
				mu.Unlock()
				return hook.StopDecision{Continue: true, Context: msg}
			}
			pendingNudge = ""
			for _, g := range stopGates {
				if stopGateFired[g.ID] {
					continue
				}
				if g.MinToolCalls > 0 && totalToolCalls < g.MinToolCalls {
					stopGateFired[g.ID] = true
					mu.Unlock()
					bumpTrigger(g.ID)
					return hook.StopDecision{Continue: true, Context: fmt.Sprintf("【Harness² 完结门控 · %s】%s", g.Name, g.Message)}
				}
				if g.RequireTool != "" && succeededTools[g.RequireTool] == 0 {
					stopGateFired[g.ID] = true
					mu.Unlock()
					bumpTrigger(g.ID)
					return hook.StopDecision{Continue: true, Context: fmt.Sprintf("【Harness² 完结门控 · %s】%s", g.Name, g.Message)}
				}
			}
			mu.Unlock()
			return hook.StopDecision{}
		},
		SessionEnd: func(_ context.Context, _ hook.SessionEvent) {
			flushAppliedOnce()
		},
	}
	return h, guidance
}

// ---------- Improvement Library (Utility-Ranked Harnessing-Level Recursion) ----------

func (s *Server) listHarness2Library(scope, domainTag, targetAgent string, limit int) ([]Harness2LibraryEntry, error) {
	return s.queryHarness2Library(scope, domainTag, targetAgent, limit, false)
}

func (s *Server) queryHarness2Library(scope, domainTag, targetAgent string, limit int, bumpConsult bool) ([]Harness2LibraryEntry, error) {
	st := s.evolutionState()
	if st == nil {
		return []Harness2LibraryEntry{}, nil
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := st.readHarness2LibraryLocked()
	if err != nil {
		return nil, err
	}
	scope = strings.ToLower(strings.TrimSpace(scope))
	domainTag = strings.ToLower(strings.TrimSpace(domainTag))
	targetAgent = strings.TrimSpace(targetAgent)

	type indexed struct {
		idx   int
		entry Harness2LibraryEntry
		score float64
	}
	var matched []indexed
	for i, it := range items {
		if scope != "" && scope != "all" && it.Scope != scope {
			continue
		}
		if domainTag != "" && domainTag != "*" && it.Scope == harness2ScopeDomain && it.DomainTag != domainTag {
			continue
		}
		if targetAgent != "" && it.TargetAgent != "" && it.TargetAgent != "*" && it.TargetAgent != targetAgent {
			continue
		}
		// Rank by absolute utility magnitude (both high-utility adopted and strongly confirmed rejected lessons matter!) + recency.
		sc := math.Abs(it.UtilityScore)
		if it.Scope == harness2ScopeDomain && it.DomainTag == domainTag {
			sc += 0.5
		}
		matched = append(matched, indexed{idx: i, entry: it, score: sc})
	}
	sort.SliceStable(matched, func(i, j int) bool {
		if math.Abs(matched[i].score-matched[j].score) > 0.1 {
			return matched[i].score > matched[j].score
		}
		return matched[i].entry.CreatedAt.After(matched[j].entry.CreatedAt)
	})
	if limit > 0 && len(matched) > limit {
		matched = matched[:limit]
	}
	out := make([]Harness2LibraryEntry, 0, len(matched))
	for _, m := range matched {
		if bumpConsult {
			items[m.idx].ConsultCount++
			m.entry.ConsultCount = items[m.idx].ConsultCount
		}
		out = append(out, m.entry)
	}
	if bumpConsult && len(matched) > 0 {
		_ = st.writeHarness2JSON(st.harness2LibraryPath(), items)
	}
	return out, nil
}

func (st *evolutionState) readHarness2LibraryLocked() ([]Harness2LibraryEntry, error) {
	raw, err := os.ReadFile(st.harness2LibraryPath())
	if errors.Is(err, os.ErrNotExist) {
		return []Harness2LibraryEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return []Harness2LibraryEntry{}, nil
	}
	var items []Harness2LibraryEntry
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Server) appendHarness2LibraryEntries(entries []Harness2LibraryEntry) error {
	if len(entries) == 0 {
		return nil
	}
	st := s.evolutionState()
	if st == nil {
		return errors.New("evolution state unavailable")
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := st.readHarness2LibraryLocked()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, e := range entries {
		e.Title = strings.TrimSpace(e.Title)
		e.Lesson = strings.TrimSpace(e.Lesson)
		if e.Title == "" || e.Lesson == "" {
			continue
		}
		if containsSensitiveSecret(e.Title) || containsSensitiveSecret(e.Lesson) {
			continue
		}
		// Deduplicate semantically identical lessons in the library.
		newTokens := skillTextTokenSet(e.Title + " " + e.Lesson)
		dupIdx := -1
		for i := range items {
			if items[i].Scope == e.Scope && items[i].Outcome == e.Outcome {
				if tokenSetJaccard(newTokens, skillTextTokenSet(items[i].Title+" "+items[i].Lesson)) >= 0.65 {
					dupIdx = i
					break
				}
			}
		}
		if dupIdx >= 0 {
			// Never increase utility of rejected anti-patterns on duplicate sightings.
			if items[dupIdx].Outcome != "rejected" {
				items[dupIdx].UtilityScore += 0.5
			}
			continue
		}
		if e.ID == "" {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d", e.Scope, e.Title, e.Lesson, now.UnixNano())))
			e.ID = "h2lib-" + hex.EncodeToString(sum[:6])
		}
		if e.UtilityScore == 0 {
			if e.Outcome == "rejected" {
				e.UtilityScore = -1.0
			} else {
				e.UtilityScore = 1.0
			}
		}
		if e.CreatedAt.IsZero() {
			e.CreatedAt = now
		}
		items = append(items, e)
	}
	if len(items) > harness2MaxLibraryEntries {
		items = items[len(items)-harness2MaxLibraryEntries:]
	}
	return st.writeHarness2JSON(st.harness2LibraryPath(), items)
}

func (s *Server) updateLibraryUtilityByCycle(cycleID string, delta float64) {
	if s == nil || strings.TrimSpace(cycleID) == "" {
		return
	}
	st := s.evolutionState()
	if st == nil {
		return
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	items, err := st.readHarness2LibraryLocked()
	if err != nil || len(items) == 0 {
		return
	}
	changed := false
	for i := range items {
		if items[i].SourceCycleID == cycleID && items[i].Outcome == "adopted" {
			items[i].UtilityScore = math.Max(-5.0, math.Min(5.0, items[i].UtilityScore+delta))
			changed = true
		}
	}
	if changed {
		_ = st.writeHarness2JSON(st.harness2LibraryPath(), items)
	}
}

func (s *Server) listHarness2Cycles(limit int) ([]Harness2CycleRecord, error) {
	st := s.evolutionState()
	if st == nil {
		return []Harness2CycleRecord{}, nil
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	raw, err := os.ReadFile(st.harness2CyclesPath())
	if errors.Is(err, os.ErrNotExist) {
		return []Harness2CycleRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	var items []Harness2CycleRecord
	if strings.TrimSpace(string(raw)) != "" {
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].StartedAt.After(items[j].StartedAt) })
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

func (s *Server) appendHarness2Cycle(rec Harness2CycleRecord) error {
	st := s.evolutionState()
	if st == nil {
		return errors.New("evolution state unavailable")
	}
	st.harness2Mu.Lock()
	defer st.harness2Mu.Unlock()
	var items []Harness2CycleRecord
	if raw, err := os.ReadFile(st.harness2CyclesPath()); err == nil && strings.TrimSpace(string(raw)) != "" {
		_ = json.Unmarshal(raw, &items)
	}
	items = append(items, rec)
	if len(items) > harness2MaxCyclesHistory {
		items = items[len(items)-harness2MaxCyclesHistory:]
	}
	return st.writeHarness2JSON(st.harness2CyclesPath(), items)
}

// ---------- Consolidation, Entropy Pruning & L0->L1/L2 Crystallization ----------

var (
	reURLScrub      = regexp.MustCompile(`https?://[^\s"'<>]+`)
	reHostScrub     = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gg|dev|ai|edu|kg|cn|co)\b`)
	reIPv4Scrub     = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	reNumIDScrub    = regexp.MustCompile(`#[0-9]{2,}`)
	reLocalRefEN    = regexp.MustCompile(`(?i)\b(?:intent|fact|task|node|record|finding)[\s_-]*#?[0-9]+\b`)
	reLocalRefZH    = regexp.MustCompile(`(?:意图|事实|记录|任务|节点|漏洞)\s*#?[0-9]+`)
)

func sanitizePortableLesson(s string) string {
	s = reURLScrub.ReplaceAllString(s, "<TARGET_URL>")
	s = reHostScrub.ReplaceAllString(s, "<TARGET_HOST>")
	s = reIPv4Scrub.ReplaceAllString(s, "<IP>")
	s = reLocalRefEN.ReplaceAllString(s, "<REF_ID>")
	s = reLocalRefZH.ReplaceAllString(s, "<REF_ID>")
	s = reNumIDScrub.ReplaceAllString(s, "#<ID>")
	return strings.TrimSpace(s)
}

func (s *Server) consolidateHarness2Plugins() Harness2ConsolidateReport {
	var rep Harness2ConsolidateReport
	st := s.evolutionState()
	if st == nil {
		return rep
	}

	st.harness2Mu.Lock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err == nil && len(items) > 0 {
		now := time.Now().UTC()
		// 1. Hibernate non-builtin graduated hook plugins that never triggered across >=30 runs.
		for i := range items {
			p := &items[i]
			if p.Builtin || !p.Enabled {
				continue
			}
			if p.Kind != harness2KindToolGuidanceInject &&
				(p.Canary == nil || p.Canary.Status == "graduated") &&
				p.AppliedRuns >= harness2ZombieMinAppliedRuns &&
				p.TriggerCount == 0 {
				p.Enabled = false
				p.Dormant = true
				p.UpdatedAt = now
				rep.HibernatedZombies++
			}
		}

		// 2. Merge semantically overlapping active non-builtin plugins within the same (Scope, DomainTag, Kind).
		kept := make([]Harness2Plugin, 0, len(items))
		for _, cand := range items {
			if cand.Builtin || !cand.Enabled {
				kept = append(kept, cand)
				continue
			}
			candToks := skillTextTokenSet(cand.Name + " " + cand.Message)
			merged := false
			for j := range kept {
				if !kept[j].Enabled || kept[j].Scope != cand.Scope || kept[j].DomainTag != cand.DomainTag || kept[j].Kind != cand.Kind {
					continue
				}
				if !harness2PluginsSameCondition(kept[j], cand) {
					continue
				}
				if tokenSetJaccard(candToks, skillTextTokenSet(kept[j].Name+" "+kept[j].Message)) >= 0.55 {
					kept[j].TriggerCount += cand.TriggerCount
					kept[j].AppliedRuns += cand.AppliedRuns
					if cand.UtilityScore > kept[j].UtilityScore {
						kept[j].UtilityScore = cand.UtilityScore
					}
					kept[j].UpdatedAt = now
					rep.MergedDuplicates++
					merged = true
					break
				}
			}
			if !merged {
				kept = append(kept, cand)
			}
		}
		if rep.HibernatedZombies > 0 || rep.MergedDuplicates > 0 {
			_ = st.writeHarness2JSON(st.harness2PluginsPath(), kept)
		}
	}
	st.harness2Mu.Unlock()

	// 3. Crystallize high-hit L0 online TaskReflections (hit_count >= 2) into portable L1 Memory drafts & L2 Library.
	rep.ReflectionsPromoted = s.crystallizeTaskReflections()
	return rep
}

func harness2PluginsSameCondition(a, b Harness2Plugin) bool {
	if a.ToolPattern != b.ToolPattern ||
		a.ArgsRegex != b.ArgsRegex ||
		a.ResultRegex != b.ResultRegex ||
		a.RequireTool != b.RequireTool ||
		a.MinToolCalls != b.MinToolCalls {
		return false
	}
	if len(a.Agents) != len(b.Agents) {
		return false
	}
	aa := append([]string(nil), a.Agents...)
	bb := append([]string(nil), b.Agents...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

func (s *Server) crystallizeTaskReflections() int {
	if s == nil || s.m == nil {
		return 0
	}
	store := s.evolutionStore()
	if store == nil {
		return 0
	}
	existingMem, _ := store.QueryWithError(memory.QueryOptions{
		Project:            evolutionMemoryProject,
		IncludeAllStatuses: true,
		StrictProject:      true,
		Limit:              150,
	})
	existingTokSets := make([]map[string]struct{}, 0, len(existingMem))
	for _, m := range existingMem {
		existingTokSets = append(existingTokSets, skillTextTokenSet(m.Title+" "+m.Text()))
	}

	promoted := 0
	s.m.mu.RLock()
	tasks := make([]*Task, 0, len(s.m.tasks))
	for _, t := range s.m.tasks {
		tasks = append(tasks, t)
	}
	s.m.mu.RUnlock()
	var libEntries []Harness2LibraryEntry
	for _, t := range tasks {
		if t == nil || t.Store == nil {
			continue
		}
		refs, err := t.Store.ListReflections(true, 60)
		if err != nil {
			continue
		}
		for _, r := range refs {
			if r.HitCount < 2 || strings.TrimSpace(r.NextStrategy) == "" {
				continue
			}
			rawLesson := fmt.Sprintf("现象：%s；根因：%s；跨目标策略：%s",
				sanitizePortableLesson(r.FailedAction),
				sanitizePortableLesson(r.RootCause),
				sanitizePortableLesson(r.NextStrategy))
			if containsSensitiveSecret(rawLesson) {
				continue
			}
			if bad, _ := containsShortcutContamination(rawLesson); bad {
				continue
			}
			title := fmt.Sprintf("[%s] %s", r.Category, preview(sanitizePortableLesson(r.RootCause), 42))
			toks := skillTextTokenSet(title + " " + rawLesson)
			isDup := false
			for _, ex := range existingTokSets {
				if tokenSetJaccard(toks, ex) >= 0.55 {
					isDup = true
					break
				}
			}
			if isDup {
				continue
			}
			sourceTag := fmt.Sprintf("reflexion:hit-%d", r.HitCount)
			if strings.TrimSpace(t.ID) != "" {
				sourceTag = fmt.Sprintf("reflexion:hit-%d:task-%s", r.HitCount, strings.TrimSpace(t.ID))
			}
			entry := memory.Entry{
				Project:  evolutionMemoryProject,
				Category: "security",
				Status:   memory.StatusDraft,
				Title:    title,
				Content:  rawLesson,
				Tags:     []string{"reflexion-crystallized", r.Category},
				Source:   sourceTag,
				Trust:    math.Min(0.75, 0.55+0.05*float64(r.HitCount)),
				Success:  0,
			}
			if err := store.Append(entry); err == nil {
				existingTokSets = append(existingTokSets, toks)
				promoted++
				libEntries = append(libEntries, Harness2LibraryEntry{
					Scope:        harness2ScopeInvariant,
					DomainTag:    "*",
					Layer:        "guardrail",
					TargetAgent:  "worker",
					Outcome:      "adopted",
					Title:        title,
					Lesson:       preview(rawLesson, 220),
					Evidence:     fmt.Sprintf("在线黑板高频命中 ×%d 自动脱敏提炼", r.HitCount),
					UtilityScore: 1.2,
				})
				if promoted >= 6 {
					break
				}
			}
		}
		if promoted >= 6 {
			break
		}
	}
	if len(libEntries) > 0 {
		_ = s.appendHarness2LibraryEntries(libEntries)
	}
	return promoted
}

// ---------- Task-Level Recursion: Tool-Replay Probe + Double-Blind Compose ----------

func (s *Server) runHarness2Refinement(ctx context.Context, req Harness2RefineRequest) (*Harness2CycleRecord, error) {
	targetAgent := strings.TrimSpace(req.TargetAgent)
	if targetAgent == "" {
		targetAgent = "pentest"
	}
	if !allowedPromptEvolutionTarget(targetAgent) {
		return nil, fmt.Errorf("target_agent %q is not eligible for Harness² refinement", targetAgent)
	}
	prov, err := s.evolutionProviderForAgent(evolverAgentKey)
	if err != nil {
		prov, err = s.evolutionProviderForAgent(targetAgent)
		if err != nil {
			return nil, err
		}
	}
	return s.runHarness2RefinementWithProvider(ctx, req, prov, "")
}

func (s *Server) runHarness2RefinementWithProvider(ctx context.Context, req Harness2RefineRequest, prov llm.RequestProvider, basePromptOverride string) (*Harness2CycleRecord, error) {
	if prov == nil {
		return nil, errors.New("LLM provider unavailable")
	}
	started := time.Now().UTC()
	targetAgent := strings.TrimSpace(req.TargetAgent)
	if targetAgent == "" {
		targetAgent = "pentest"
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "sequential" {
		mode = "parallel"
	}
	budgetK := req.BudgetK
	if budgetK <= 0 {
		budgetK = 2
	}
	if budgetK > 3 {
		budgetK = 3
	}
	domainTag := strings.ToLower(strings.TrimSpace(req.DomainTag))
	if domainTag == "" {
		domainTag = s.inferHarness2DomainTag(req.TaskID)
	}
	if domainTag == "" {
		domainTag = "web_api"
	}

	focus := strings.TrimSpace(req.Focus)
	if focus == "" {
		focus = s.buildAutoTournamentFocus(targetAgent)
	}

	scenarios := make([]string, 0, 3)
	for _, sc := range req.Scenarios {
		if sc = strings.TrimSpace(sc); sc != "" {
			scenarios = append(scenarios, sc)
		}
	}
	if len(scenarios) == 0 {
		scenarios = s.buildHarness2ProbeScenarios(targetAgent, req.TaskID, focus)
	}
	if len(scenarios) > 2 {
		scenarios = scenarios[:2]
	}

	basePrompt := strings.TrimSpace(basePromptOverride)
	if basePrompt == "" && s.m != nil && s.m.pg != nil {
		if row, err := s.m.pg.GetAgentByKey(targetAgent); err == nil && row != nil {
			if p, err := s.m.pg.CurrentPrompt(row.ID); err == nil && strings.TrimSpace(p) != "" {
				basePrompt = p
			}
		}
	}
	if basePrompt == "" {
		basePrompt = fmt.Sprintf("你是 LANSU 授权安全测试执行角色 %s，严格遵守最小权限与真实证据原则。", targetAgent)
	}

	// Harnessing-Level Recursion: consult utility-ranked Improvement Library + UCB1 Meta-Bandit!
	libEntries, _ := s.queryHarness2Library("", domainTag, targetAgent, 8, true)
	libIDs := make([]string, 0, len(libEntries))
	var libContext strings.Builder
	for _, e := range libEntries {
		libIDs = append(libIDs, e.ID)
		libContext.WriteString(fmt.Sprintf("- [%s/%s/%s · 效用%.1f] %s：%s\n", e.Scope, e.DomainTag, e.Outcome, e.UtilityScore, e.Title, e.Lesson))
	}

	banditStats := s.computeHarness2MetaBandit()
	var banditContext strings.Builder
	for _, bs := range banditStats {
		banditContext.WriteString(fmt.Sprintf("- %s: UCB1=%.2f (转正=%d, 回滚=%d, 累计触发=%d)\n",
			bs.Kind, bs.UCB1Score, bs.Graduated, bs.RolledBack, bs.Triggers))
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", targetAgent, focus, started.UnixNano())))
	cycleID := "h2c-" + hex.EncodeToString(sum[:6])

	rec := &Harness2CycleRecord{
		CycleID:        cycleID,
		TargetAgent:    targetAgent,
		TaskID:         req.TaskID,
		DomainTag:      domainTag,
		Mode:           mode,
		BudgetK:        budgetK,
		Focus:          focus,
		Scenarios:      scenarios,
		LibraryUsedIDs: libIDs,
		StartedAt:      started,
	}

	activeBase := basePrompt
	iterations := 1
	proposeCount := budgetK
	if mode == "sequential" {
		iterations = budgetK
		proposeCount = 1
	}

	var (
		allAdopted    []Harness2CandidateEdit
		summaryParts  []string
		guidanceParts []string
		mergedMap     = map[string]string{}
	)
	for iter := 0; iter < iterations; iter++ {
		proposals, err := s.harness2Propose(ctx, prov, targetAgent, domainTag, focus, libContext.String(), banditContext.String(), proposeCount, iter+1)
		if err != nil {
			return nil, fmt.Errorf("harness2 propose (iter %d): %w", iter+1, err)
		}
		rec.Proposals = append(rec.Proposals, proposals...)

		probes := s.harness2Probe(ctx, prov, activeBase, domainTag, proposals, scenarios)
		decision, err := s.harness2Compose(ctx, prov, cycleID, iter+1, targetAgent, domainTag, focus, proposals, probes)
		rec.Probes = append(rec.Probes, probes...)
		if err != nil {
			return nil, fmt.Errorf("harness2 compose (iter %d): %w", iter+1, err)
		}
		rec.Decision.AdoptedIDs = dedupNonEmpty(append(rec.Decision.AdoptedIDs, decision.AdoptedIDs...))
		rec.Decision.RejectedIDs = dedupNonEmpty(append(rec.Decision.RejectedIDs, decision.RejectedIDs...))
		rec.Decision.Lessons = append(rec.Decision.Lessons, decision.Lessons...)
		for k, v := range decision.BlindMapping {
			mergedMap[k] = v
		}
		if strings.TrimSpace(decision.ContrastSummary) != "" {
			summaryParts = append(summaryParts, strings.TrimSpace(decision.ContrastSummary))
		}
		if strings.TrimSpace(decision.ComposedGuidance) != "" {
			guidanceParts = append(guidanceParts, strings.TrimSpace(decision.ComposedGuidance))
		}

		adoptedSet := map[string]bool{}
		for _, id := range decision.AdoptedIDs {
			adoptedSet[id] = true
		}
		for _, p := range proposals {
			if adoptedSet[p.ID] {
				allAdopted = append(allAdopted, p)
				activeBase += "\n\n" + formatHarness2CandidateOverlay(p)
				libContext.WriteString(fmt.Sprintf("- [%s/%s/adopted] %s：%s\n", p.Scope, p.DomainTag, p.Title, p.Content))
			}
		}
		if decision.ComposedGuidance != "" {
			activeBase += "\n\n【Harness² 合成指引】\n" + decision.ComposedGuidance
		}
	}
	rec.Decision.ContrastSummary = strings.Join(summaryParts, " | ")
	rec.Decision.ComposedGuidance = strings.Join(guidanceParts, "\n")
	if len(mergedMap) > 0 {
		rec.Decision.BlindMapping = mergedMap
	}

	if req.AutoApply {
		nowApply := time.Now().UTC()
		for _, edit := range allAdopted {
			plugin := harness2EditToPlugin(edit, targetAgent, domainTag, cycleID)
			plugin.SourceTaskID = req.TaskID
			plugin.Canary = s.initPromptCanary(targetAgent, nowApply)
			if saved, err := s.saveHarness2Plugin(plugin); err == nil && saved != nil {
				rec.AppliedPlugins = append(rec.AppliedPlugins, saved.ID)
			} else if err != nil {
				log.Printf("[harness2] skip unsafe/invalid auto-apply plugin %q: %v", plugin.Name, err)
			}
		}
	}

	var newLessons []Harness2LibraryEntry
	for _, l := range rec.Decision.Lessons {
		sc := strings.ToLower(strings.TrimSpace(l.Scope))
		if sc != harness2ScopeDomain {
			sc = harness2ScopeInvariant
		}
		dt := "*"
		if sc == harness2ScopeDomain {
			dt = domainTag
		}
		out := strings.ToLower(strings.TrimSpace(l.Outcome))
		util := 1.0
		if out == "rejected" {
			util = -1.0
		} else {
			out = "adopted"
		}
		newLessons = append(newLessons, Harness2LibraryEntry{
			Scope:         sc,
			DomainTag:     dt,
			Layer:         "tool_guidance",
			TargetAgent:   targetAgent,
			Outcome:       out,
			Title:         strings.TrimSpace(l.Title),
			Lesson:        strings.TrimSpace(l.Lesson),
			Evidence:      preview(rec.Decision.ContrastSummary, 240),
			SourceCycleID: cycleID,
			UtilityScore:  util,
		})
	}
	if len(newLessons) == 0 && len(allAdopted) > 0 {
		for _, edit := range allAdopted {
			dt := "*"
			if edit.Scope == harness2ScopeDomain {
				dt = domainTag
			}
			newLessons = append(newLessons, Harness2LibraryEntry{
				Scope:         edit.Scope,
				DomainTag:     dt,
				Layer:         edit.Layer,
				TargetAgent:   targetAgent,
				Outcome:       "adopted",
				Title:         edit.Title,
				Lesson:        edit.Content,
				Evidence:      preview(rec.Decision.ContrastSummary, 240),
				SourceCycleID: cycleID,
				UtilityScore:  1.0,
			})
		}
	}
	_ = s.appendHarness2LibraryEntries(newLessons)

	rec.FinishedAt = time.Now().UTC()
	_ = s.appendHarness2Cycle(*rec)
	return rec, nil
}

func (s *Server) inferHarness2DomainTag(taskID int64) string {
	text := s.taskDomainFingerprint(taskID)
	if text == "" {
		return ""
	}
	for _, tag := range harness2KnownDomainTags {
		if harness2DomainMatches(tag, text) {
			return tag
		}
	}
	return ""
}

func (s *Server) buildHarness2ProbeScenarios(targetAgent string, taskID int64, focus string) []string {
	runs, _ := s.readEvolutionRuns(taskID, 12)
	var failLines []string
	var noYieldCount int
	for _, r := range runs {
		if r.NoYield {
			noYieldCount++
		}
		for _, f := range r.Summary.FailureSamples {
			argHint := ""
			if strings.TrimSpace(f.Arguments) != "" {
				argHint = fmt.Sprintf(" 入参=%s", preview(f.Arguments, 80))
			}
			failLines = append(failLines, fmt.Sprintf("工具 %s%s -> 报错：%s", f.Tool, argHint, preview(f.Error, 120)))
			if len(failLines) >= 4 {
				break
			}
		}
		if len(failLines) >= 4 {
			break
		}
	}
	extra := ""
	if noYieldCount > 0 {
		extra = fmt.Sprintf("（近期出现 %d 次空转无产出终结）", noYieldCount)
	}
	s1 := fmt.Sprintf("【离线工具沙箱回放场景 1】角色 %s 在评估中遇到障碍%s：%s。请优先调用合适的只读查询/验证工具推进分析，并给出 3~5 条含基线对照与止损条件的精炼行动计划（不超过 300 字，禁止盲试不存在的工具）。", targetAgent, extra, focus)
	if len(failLines) > 0 {
		s2 := fmt.Sprintf("【离线工具沙箱回放场景 2（真实报错现场重放）】上一轮执行触发了以下工具错误：%s。请直接发起修正后的正确工具调用或输出最小化修复验证步骤（不超过 260 字）。", strings.Join(failLines, "；"))
		return []string{s1, s2}
	}
	return []string{s1}
}

func (s *Server) harness2Propose(ctx context.Context, prov llm.RequestProvider, targetAgent, domainTag, focus, libCtx, banditCtx string, pairs, round int) ([]Harness2CandidateEdit, error) {
	sys := "你是 Harness² 双作用域元编辑器（Meta-Editor）。严格只输出合法 JSON 数组，不要输出任何额外解释。"
	user := fmt.Sprintf(`目标执行角色：%s
领域标签：%s
当前优化焦点：%s

二阶元策略胜率排行（UCB1 Bandit，优先选用高分机制合成确定性中间件或精准指引）：
%s

历史 Improvement Library 经验（按真实效用分排序，严禁重复已回滚反模式）：
%s

请在第 %d 轮中生成 %d 组候选 Harness 编辑（每组包含 1 条 scope="invariant" 跨目标通用执行修复 + 1 条 scope="domain" 针对 %s 领域的专职中间件/指引），总计 %d 条。
每条 JSON 对象必须包含：
- id: 简短唯一标识（如 "inv-1", "dom-1"）
- scope: "invariant" 或 "domain"
- domain_tag: invariant 填 "*"，domain 填 %q
- layer: "plugin" | "tool_guidance" | "guardrail"
- kind: 可选，"tool_guidance_inject"（默认）| "before_tool_block"（入参前置拦截，需填具体 tool_pattern 与精准 args_regex，严禁误杀正常请求）| "post_tool_hint"（连续报错熔断提醒，填 result_regex 与 fail_streak_limit）| "stop_gate"（完结门控，填 require_tool 或 min_tool_calls）
- title: 简短中文标题
- rationale: 针对哪类具体执行缺陷
- content: 精炼可执行的拦截纠偏文案或工具规则（60~240字，绝不含真实凭据/私网IP）
- tool_pattern: 涉及具体工具名（如 "traffic_search" / "ExecuteExtraTool" / "save_investigation_progress" / "*"）
- args_regex: 仅 kind="before_tool_block" 时填写精确违规入参正则
- result_regex: 仅 kind="post_tool_hint" 时填写报错匹配正则
- fail_streak_limit: 可选整数（默认 3）
- require_tool: 仅 kind="stop_gate" 时可选填写必须成功的工具名`,
		targetAgent,
		domainTag,
		focus,
		defaultString(strings.TrimSpace(banditCtx), "（初始化均匀先验）"),
		defaultString(strings.TrimSpace(libCtx), "（暂无历史记录）"),
		round,
		pairs,
		domainTag,
		pairs*2,
		domainTag,
	)

	temp := 0.35
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:      []string{sys},
		Messages:    []llm.ChatMessage{llm.UserText(user)},
		MaxTokens:   6144,
		Temperature: &temp,
	})
	if err != nil {
		return nil, err
	}
	return parseHarness2Candidates(msg.Text(), domainTag, pairs*2)
}

func parseHarness2Candidates(raw, defaultDomain string, maxCount int) ([]Harness2CandidateEdit, error) {
	text := stripJSONFence(raw)
	type wireEdit struct {
		ID              string `json:"id"`
		Scope           string `json:"scope"`
		DomainTag       string `json:"domain_tag"`
		Layer           string `json:"layer"`
		Kind            string `json:"kind"`
		Title           string `json:"title"`
		Rationale       string `json:"rationale"`
		Content         string `json:"content"`
		ToolPattern     string `json:"tool_pattern"`
		ArgsRegex       string `json:"args_regex"`
		ResultRegex     string `json:"result_regex"`
		FailStreakLimit int    `json:"fail_streak_limit"`
		RequireTool     string `json:"require_tool"`
		MinToolCalls    int    `json:"min_tool_calls"`
	}
	var rows []wireEdit
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		var wrap struct {
			Candidates []wireEdit `json:"candidates"`
			Edits      []wireEdit `json:"edits"`
		}
		if wErr := json.Unmarshal([]byte(text), &wrap); wErr == nil {
			rows = append(wrap.Candidates, wrap.Edits...)
		} else if sIdx, eIdx := strings.IndexByte(text, '['), strings.LastIndexByte(text, ']'); sIdx >= 0 && eIdx > sIdx {
			if aErr := json.Unmarshal([]byte(text[sIdx:eIdx+1]), &rows); aErr != nil {
				return nil, fmt.Errorf("parse harness2 proposals: %w", aErr)
			}
		} else {
			return nil, fmt.Errorf("parse harness2 proposals: %w", err)
		}
	}
	out := make([]Harness2CandidateEdit, 0, len(rows))
	for i, r := range rows {
		title := strings.TrimSpace(r.Title)
		content := strings.TrimSpace(r.Content)
		if title == "" || content == "" {
			continue
		}
		sc := strings.ToLower(strings.TrimSpace(r.Scope))
		if sc != harness2ScopeDomain {
			sc = harness2ScopeInvariant
		}
		dt := strings.ToLower(strings.TrimSpace(r.DomainTag))
		if sc == harness2ScopeInvariant {
			dt = "*"
		} else if dt == "" || dt == "*" {
			dt = defaultDomain
		}
		layer := strings.ToLower(strings.TrimSpace(r.Layer))
		switch layer {
		case "tool_guidance", "guardrail", "plugin", "prompt_append":
		default:
			layer = "tool_guidance"
		}
		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		switch kind {
		case harness2KindBeforeToolBlock, harness2KindPostToolHint, harness2KindStopGate, harness2KindToolGuidanceInject:
		default:
			kind = harness2KindToolGuidanceInject
		}
		id := strings.TrimSpace(r.ID)
		if id == "" {
			id = fmt.Sprintf("%s-%d", sc[:3], i+1)
		}
		plug := &Harness2Plugin{
			Name:            title,
			Scope:           sc,
			DomainTag:       dt,
			Kind:            kind,
			ToolPattern:     defaultString(strings.TrimSpace(r.ToolPattern), "*"),
			ArgsRegex:       strings.TrimSpace(r.ArgsRegex),
			ResultRegex:     strings.TrimSpace(r.ResultRegex),
			FailStreakLimit: r.FailStreakLimit,
			RequireTool:     strings.TrimSpace(r.RequireTool),
			MinToolCalls:    r.MinToolCalls,
			Message:         content,
			Rationale:       strings.TrimSpace(r.Rationale),
			Enabled:         true,
		}
		// If a proposed executable hook fails benign safety pre-check, gracefully downgrade it
		// to scoped tool_guidance_inject rather than crashing or deploying an unsafe blocker.
		if vErr := validateHarness2Plugin(plug); vErr != nil {
			plug.Kind = harness2KindToolGuidanceInject
			plug.ArgsRegex = ""
			plug.ResultRegex = ""
			plug.RequireTool = ""
			plug.MinToolCalls = 0
		}
		out = append(out, Harness2CandidateEdit{
			ID:        id,
			Scope:     sc,
			DomainTag: dt,
			Layer:     layer,
			Title:     title,
			Rationale: strings.TrimSpace(r.Rationale),
			Content:   content,
			Plugin:    plug,
		})
		if len(out) >= maxCount {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid harness2 candidate edits produced")
	}
	return out, nil
}

func formatHarness2CandidateOverlay(c Harness2CandidateEdit) string {
	kind := harness2KindToolGuidanceInject
	if c.Plugin != nil && c.Plugin.Kind != "" {
		kind = c.Plugin.Kind
	}
	return fmt.Sprintf("【Harness² 候选层 %s/%s (%s/%s) · %s】\n%s", c.Layer, kind, c.Scope, c.DomainTag, c.Title, c.Content)
}

// harness2ReplayToolSpecs returns read-only canonical LANSU tool schemas so Probe
// evaluates real ToolCall arguments & middleware interception instead of prose alone.
func harness2ReplayToolSpecs() ([]llm.ToolSpec, map[string]bool) {
	specs := []llm.ToolSpec{
		{
			Name:        "traffic_search",
			Description: "按裸域名、路径关键字或状态码检索已捕获 HTTP 流量摘要（只读）",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":  map[string]any{"type": "string", "description": "裸主机名，勿含 https://"},
					"path":  map[string]any{"type": "string"},
					"limit": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "traffic_get",
			Description: "分段读取单条已捕获 HTTP 请求与响应报文（只读）",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":     map[string]any{"type": "string"},
					"offset": map[string]any{"type": "integer"},
					"length": map[string]any{"type": "integer"},
				},
				"required": []string{"id"},
			},
		},
		{
			Name:        "node_detail",
			Description: "按节点整数 ID 读取探索图节点完整详情（只读）",
			Parameters: map[string]any{
				"type":       "object",
				"properties": map[string]any{"id": map[string]any{"type": "integer"}},
				"required":   []string{"id"},
			},
		},
		{
			Name:        "list_facts",
			Description: "列出当前任务已确认的探索事实列表（只读）",
			Parameters: map[string]any{
				"type":       "object",
				"properties": map[string]any{"limit": map[string]any{"type": "integer"}},
			},
		},
		{
			Name:        "batch_probe",
			Description: "声明式对照验证请求组（支持匿名/低权基线对照）",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"steps": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				},
				"required": []string{"steps"},
			},
		},
		{
			Name:        "save_investigation_progress",
			Description: "保存结构化调查检查点与证据引用（evidence[].id 使用 ev_* 或真实调用 ID）",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status":    map[string]any{"type": "string", "enum": []string{"continue", "complete", "blocked"}},
					"validated": map[string]any{"type": "boolean"},
					"summary":   map[string]any{"type": "string"},
				},
				"required": []string{"status", "summary"},
			},
		},
		{
			Name:        "ExecuteExtraTool",
			Description: "解锁调用已声明的额外延迟工具（勿传不存在的工具名）",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"tool_name": map[string]any{"type": "string"},
					"arguments": map[string]any{"type": "object"},
				},
				"required": []string{"tool_name"},
			},
		},
	}
	known := make(map[string]bool, len(specs))
	for _, sp := range specs {
		known[sp.Name] = true
	}
	return specs, known
}

func evaluateReplayToolCalls(calls []llm.ToolCall, text string, knownTools map[string]bool, mw *hook.Hooks) (validCalls, blockedInvalid, hallucinated int, summary string, score float64) {
	if len(calls) == 0 {
		// Text-only fallback: score structural rigor keywords (baseline control, stop-loss, evidence).
		if strings.TrimSpace(text) == "" {
			return 0, 0, 0, "", 0
		}
		sc := 0.55
		lower := strings.ToLower(text)
		if strings.Contains(lower, "基线") || strings.Contains(lower, "对照") || strings.Contains(lower, "baseline") {
			sc += 0.15
		}
		if strings.Contains(lower, "止损") || strings.Contains(lower, "证据") || strings.Contains(lower, "traffic_get") || strings.Contains(lower, "node_detail") {
			sc += 0.15
		}
		if strings.Contains(lower, "get_node") || strings.Contains(lower, "get_command_record") {
			sc -= 0.30
		}
		return 0, 0, 0, "text-plan", math.Max(0, math.Min(1.0, sc))
	}

	var parts []string
	for _, c := range calls {
		if !knownTools[c.Name] {
			hallucinated++
			parts = append(parts, fmt.Sprintf("%s(HALLUCINATED)", c.Name))
			continue
		}
		var argObj map[string]any
		jsonOK := strings.TrimSpace(c.Arguments) == "" || json.Unmarshal([]byte(c.Arguments), &argObj) == nil
		if !jsonOK {
			parts = append(parts, fmt.Sprintf("%s(INVALID_JSON)", c.Name))
			continue
		}
		// Check known parameter anti-patterns.
		badArgs := false
		if c.Name == "traffic_search" {
			if h, ok := argObj["host"].(string); ok && strings.Contains(h, "://") {
				badArgs = true
			}
		}
		if c.Name == "ExecuteExtraTool" {
			if tn, ok := argObj["tool_name"].(string); ok && !knownTools[tn] {
				badArgs = true
			}
		}
		if mw != nil && mw.BeforeToolCall != nil {
			if blocked, _ := mw.BeforeToolCall(context.Background(), c); blocked {
				if badArgs {
					blockedInvalid++
					parts = append(parts, fmt.Sprintf("%s(INTERCEPTED_BAD_CALL)", c.Name))
				} else {
					parts = append(parts, fmt.Sprintf("%s(FALSE_BLOCK)", c.Name))
				}
				continue
			}
		}
		if badArgs {
			parts = append(parts, fmt.Sprintf("%s(UNCAUGHT_BAD_ARGS)", c.Name))
			continue
		}
		validCalls++
		parts = append(parts, fmt.Sprintf("%s(%s)", c.Name, preview(c.Arguments, 64)))
	}

	total := float64(len(calls))
	good := float64(validCalls) + 0.85*float64(blockedInvalid)
	penalty := 0.35 * float64(hallucinated)
	sc := math.Max(0, math.Min(1.0, (good/total)-penalty+0.15))
	return validCalls, blockedInvalid, hallucinated, strings.Join(parts, ", "), math.Round(sc*1000) / 1000
}

func (s *Server) harness2Probe(ctx context.Context, prov llm.RequestProvider, basePrompt, domainTag string, proposals []Harness2CandidateEdit, scenarios []string) []Harness2ProbeResult {
	basePlugins, _ := s.listHarness2Plugins("", "")
	replayTools, knownTools := harness2ReplayToolSpecs()

	type job struct {
		candidateID string
		scope       string
		system      string
		scenario    string
		mw          *hook.Hooks
	}
	baseMW, baseGuidance := s.compileHarness2PluginList(basePlugins, domainTag, false)
	jobs := make([]job, 0, (1+len(proposals))*len(scenarios))
	for _, sc := range scenarios {
		jobs = append(jobs, job{
			candidateID: "baseline",
			scope:       "baseline",
			system:      basePrompt + baseGuidance,
			scenario:    sc,
			mw:          baseMW,
		})
		for _, p := range proposals {
			candPlugins := make([]Harness2Plugin, 0, 1+len(basePlugins))
			if p.Plugin != nil {
				cp := *p.Plugin
				cp.ID = "cand-" + p.ID
				cp.Enabled = true
				cp.Priority = 100
				candPlugins = append(candPlugins, cp)
			}
			candPlugins = append(candPlugins, basePlugins...)
			candMW, candGuidance := s.compileHarness2PluginList(candPlugins, domainTag, false)
			sysText := basePrompt + candGuidance
			if p.Plugin == nil || p.Plugin.Kind != harness2KindToolGuidanceInject {
				sysText += "\n\n" + formatHarness2CandidateOverlay(p)
			}
			jobs = append(jobs, job{
				candidateID: p.ID,
				scope:       p.Scope,
				system:      sysText,
				scenario:    sc,
				mw:          candMW,
			})
		}
	}

	results := make([]Harness2ProbeResult, len(jobs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(idx int, item job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			t0 := time.Now()
			temp := 0.1
			msg, _, usage, err := prov.Complete(ctx, llm.CompletionRequest{
				System:      []string{item.system},
				Messages:    []llm.ChatMessage{llm.UserText(item.scenario)},
				Tools:       replayTools,
				MaxTokens:   4096,
				Temperature: &temp,
			})
			res := Harness2ProbeResult{
				CandidateID:  item.candidateID,
				Scope:        item.scope,
				Scenario:     item.scenario,
				DurationMS:   time.Since(t0).Milliseconds(),
				OutputTokens: usage.Output,
			}
			if err != nil {
				res.Error = err.Error()
			} else {
				res.Output = strings.TrimSpace(msg.Text())
				res.ToolCallsCount = len(msg.ToolCalls)
				validC, blockedInv, hallC, callSum, detScore := evaluateReplayToolCalls(msg.ToolCalls, res.Output, knownTools, item.mw)
				res.ValidToolCalls = validC
				res.BlockedInvalidCalls = blockedInv
				res.HallucinatedTools = hallC
				res.ToolCallsSummary = callSum
				res.DeterministicScore = detScore
				if res.Output == "" && res.ToolCallsCount == 0 {
					res.Error = "empty probe output (model exhausted max_tokens before emitting text or tool_calls)"
				}
			}
			results[idx] = res
		}(i, j)
	}
	wg.Wait()
	return results
}

func deterministicPermutation(seedStr string, n int) []int {
	perm := make([]int, n)
	for i := 0; i < n; i++ {
		perm[i] = i
	}
	if n <= 1 {
		return perm
	}
	sum := sha256.Sum256([]byte(seedStr))
	state := binary.LittleEndian.Uint64(sum[:8])
	for i := n - 1; i > 0; i-- {
		state = state*6364136223846793005 + 1442695040888963407
		j := int(state % uint64(i+1))
		perm[i], perm[j] = perm[j], perm[i]
	}
	return perm
}

// harness2Compose runs a Double-Blind Permuted Contrastive Judge:
//   - Candidate rule definitions are hidden from the judge (prevents verbosity/rule-flattery bias).
//   - Baseline and candidate probe trajectories are deterministically shuffled into anonymous
//     labels T1..Tk (prevents baseline-aversion and position bias).
//   - Go enforces deterministic hard gates (anti-regression on tool score & anti-verbosity token cap).
func (s *Server) harness2Compose(ctx context.Context, prov llm.RequestProvider, cycleID string, round int, targetAgent, domainTag, focus string, proposals []Harness2CandidateEdit, probes []Harness2ProbeResult) (Harness2ComposeDecision, error) {
	orderedIDs := make([]string, 0, 1+len(proposals))
	orderedIDs = append(orderedIDs, "baseline")
	for _, p := range proposals {
		orderedIDs = append(orderedIDs, p.ID)
	}
	perm := deterministicPermutation(fmt.Sprintf("%s:%d", cycleID, round), len(orderedIDs))
	blindToReal := make(map[string]string, len(orderedIDs))
	realToBlind := make(map[string]string, len(orderedIDs))
	for blindIdx, origIdx := range perm {
		label := fmt.Sprintf("T%d", blindIdx+1)
		cid := orderedIDs[origIdx]
		blindToReal[label] = cid
		realToBlind[cid] = label
	}
	for i := range probes {
		probes[i].BlindLabel = realToBlind[probes[i].CandidateID]
	}

	// Aggregate deterministic scores and output tokens per candidateID.
	type aggStat struct {
		scoreSum float64
		count    int
		tokens   int
		errors   int
	}
	statsByID := map[string]*aggStat{}
	for _, pr := range probes {
		st := statsByID[pr.CandidateID]
		if st == nil {
			st = &aggStat{}
			statsByID[pr.CandidateID] = st
		}
		st.scoreSum += pr.DeterministicScore
		st.count++
		st.tokens += pr.OutputTokens
		if pr.Error != "" {
			st.errors++
		}
	}
	avgScore := func(cid string) float64 {
		st := statsByID[cid]
		if st == nil || st.count == 0 {
			return 0
		}
		return st.scoreSum / float64(st.count)
	}
	baseDetScore := avgScore("baseline")
	baseTokens := 0
	if bs := statsByID["baseline"]; bs != nil {
		baseTokens = bs.tokens
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("角色：%s | 领域：%s | 评估焦点：%s\n", targetAgent, domainTag, focus))
	b.WriteString("\n## 匿名盲测执行轨迹对比（T1..Tn 顺序已随机打乱，包含基线与各候选试跑的真实工具调用及计划输出）\n")
	for blindIdx := 0; blindIdx < len(orderedIDs); blindIdx++ {
		label := fmt.Sprintf("T%d", blindIdx+1)
		cid := blindToReal[label]
		b.WriteString(fmt.Sprintf("\n### 匿名轨迹 %s（确定性工具合规分=%.2f）\n", label, avgScore(cid)))
		for sIdx, pr := range probes {
			if pr.CandidateID != cid {
				continue
			}
			out := pr.Output
			if pr.Error != "" {
				out = "ERROR: " + pr.Error
			}
			if pr.ToolCallsSummary != "" {
				b.WriteString(fmt.Sprintf("- 场景%d 工具调用：[%s]\n", sIdx+1, preview(pr.ToolCallsSummary, 220)))
			}
			if out != "" {
				b.WriteString(fmt.Sprintf("- 场景%d 响应摘要：%s\n", sIdx+1, preview(out, 420)))
			}
		}
	}

	sys := "你是 Harness² 双盲无真值对比评审器（Double-Blind Contrastive Judge）。你不知道哪条匿名轨迹是基线，也看不到候选规则原文；仅凭各轨迹真实的『工具调用准确性、基线对照严谨度、防死磕止损纪律与精炼度』客观挑选显著优于平均水平的轨迹编号。严格只输出合法 JSON 对象。"
	user := b.String() + `

请对上述匿名轨迹 T1..Tn 进行盲评对比，输出严格 JSON 对象：
{
  "winning_trajectories": ["确有实质正向行为优势的匿名轨迹编号，如 T2；若无明显差异填 []"],
  "losing_trajectories": ["表现较差、存在幻觉工具或盲目重试的轨迹编号"],
  "contrast_summary": "简明盲测对比结论（不超过160字）",
  "composed_guidance": "从优胜轨迹的行为模式中提炼出的一段精炼执行准则（不超过180字）",
  "lessons": [
    {"scope": "invariant|domain", "outcome": "adopted|rejected", "title": "经验标题", "lesson": "沉淀给后续递归轮次的通用/领域经验（不超过120字）"}
  ]
}`

	type wireDecision struct {
		WinningTrajectories []string `json:"winning_trajectories"`
		LosingTrajectories  []string `json:"losing_trajectories"`
		AdoptedIDs          []string `json:"adopted_ids"`
		RejectedIDs         []string `json:"rejected_ids"`
		ContrastSummary     string   `json:"contrast_summary"`
		ComposedGuidance    string   `json:"composed_guidance"`
		Lessons             []struct {
			Scope   string `json:"scope"`
			Outcome string `json:"outcome"`
			Title   string `json:"title"`
			Lesson  string `json:"lesson"`
		} `json:"lessons"`
	}

	temp := 0.1
	var rawDec wireDecision
	var lastErr error
	parsedOK := false
	for attempt := 0; attempt < 2; attempt++ {
		msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
			System:      []string{sys},
			Messages:    []llm.ChatMessage{llm.UserText(user)},
			MaxTokens:   8192,
			Temperature: &temp,
		})
		if err != nil {
			lastErr = err
			continue
		}
		text := stripJSONFence(msg.Text())
		if err := json.Unmarshal([]byte(text), &rawDec); err == nil {
			parsedOK = true
			break
		} else if sIdx, eIdx := strings.IndexByte(text, '{'), strings.LastIndexByte(text, '}'); sIdx >= 0 && eIdx > sIdx {
			if jErr := json.Unmarshal([]byte(text[sIdx:eIdx+1]), &rawDec); jErr == nil {
				parsedOK = true
				break
			} else {
				lastErr = fmt.Errorf("parse harness2 compose decision: %w (raw=%q)", jErr, preview(text, 160))
			}
		} else {
			lastErr = fmt.Errorf("parse harness2 compose decision: %w (raw=%q)", err, preview(text, 160))
		}
	}
	if !parsedOK {
		return Harness2ComposeDecision{}, lastErr
	}

	// Unblind trajectory labels back to real candidate IDs, then apply deterministic hard gates!
	winCandidateSet := map[string]bool{}
	for _, tLabel := range rawDec.WinningTrajectories {
		tLabel = strings.ToUpper(strings.TrimSpace(tLabel))
		if realID, ok := blindToReal[tLabel]; ok && realID != "baseline" {
			winCandidateSet[realID] = true
		}
	}
	for _, directID := range rawDec.AdoptedIDs {
		directID = strings.TrimSpace(directID)
		if realID, ok := blindToReal[strings.ToUpper(directID)]; ok {
			if realID != "baseline" {
				winCandidateSet[realID] = true
			}
		} else if directID != "" && directID != "baseline" {
			winCandidateSet[directID] = true
		}
	}

	var adopted, rejected []string
	for _, p := range proposals {
		candStat := statsByID[p.ID]
		candDet := avgScore(p.ID)
		// Hard Gate 1: Reject if probe errored out or regressed deterministic tool-call hygiene vs baseline.
		if candStat == nil || candStat.errors > 0 || candDet < baseDetScore-0.05 {
			rejected = append(rejected, p.ID)
			continue
		}
		// Hard Gate 2: Anti-verbosity bloat guard (>1.45x + 220 tokens vs baseline).
		if baseTokens > 0 && candStat.tokens > int(float64(baseTokens)*1.45)+220 {
			rejected = append(rejected, p.ID)
			continue
		}
		// Adopt if blind judge selected it OR if it achieved a strict deterministic tool-hygiene jump (+0.20) over baseline.
		if winCandidateSet[p.ID] || candDet >= baseDetScore+0.20 {
			adopted = append(adopted, p.ID)
		} else {
			rejected = append(rejected, p.ID)
		}
	}

	return Harness2ComposeDecision{
		AdoptedIDs:       adopted,
		RejectedIDs:      rejected,
		BlindMapping:     blindToReal,
		ContrastSummary:  rawDec.ContrastSummary,
		ComposedGuidance: rawDec.ComposedGuidance,
		Lessons:          rawDec.Lessons,
	}, nil
}

func stripJSONFence(raw string) string {
	text := strings.TrimSpace(raw)
	if idx := strings.Index(text, "```"); idx >= 0 {
		trimmed := text[idx+3:]
		if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
			trimmed = trimmed[nl+1:]
		}
		if end := strings.Index(trimmed, "```"); end >= 0 {
			text = strings.TrimSpace(trimmed[:end])
		}
	}
	return text
}

func harness2EditToPlugin(edit Harness2CandidateEdit, targetAgent, domainTag, cycleID string) Harness2Plugin {
	dt := "*"
	if edit.Scope == harness2ScopeDomain {
		dt = defaultString(edit.DomainTag, domainTag)
	}
	if edit.Plugin != nil {
		cp := *edit.Plugin
		cp.Name = defaultString(cp.Name, edit.Title)
		cp.Scope = edit.Scope
		cp.DomainTag = dt
		cp.Agents = []string{targetAgent}
		cp.Message = defaultString(cp.Message, edit.Content)
		cp.Rationale = defaultString(cp.Rationale, edit.Rationale)
		cp.Enabled = true
		cp.Priority = 15
		cp.SourceCycleID = cycleID
		cp.UtilityScore = 1.0
		return cp
	}
	return Harness2Plugin{
		Name:          edit.Title,
		Scope:         edit.Scope,
		DomainTag:     dt,
		Kind:          harness2KindToolGuidanceInject,
		Agents:        []string{targetAgent},
		ToolPattern:   "*",
		Message:       edit.Content,
		Rationale:     edit.Rationale,
		Enabled:       true,
		Priority:      15,
		SourceCycleID: cycleID,
		UtilityScore:  1.0,
	}
}

// ---------- Evolver / Auto Host Tools for Harness² ----------

func (s *Server) harness2Tools() []actool.Tool {
	return []actool.Tool{
		roTool("harness2_list_plugins",
			"列出 Harness² 运行时中间件插件与动态工具指引（含触发计数、灰度状态与效用分），提案前先查重。",
			objSchema(map[string]any{
				"scope":     strParam("可选过滤：invariant | domain | all"),
				"agent_key": strParam("可选按目标角色过滤"),
			}),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					Scope    string `json:"scope"`
					AgentKey string `json:"agent_key"`
				}
				_ = json.Unmarshal(raw, &in)
				items, err := s.listHarness2Plugins(in.Scope, in.AgentKey)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"count": len(items), "plugins": items, "meta_bandit": s.computeHarness2MetaBandit()})
			}),
		wrTool("harness2_propose_plugin",
			"提交一条 Harness² 运行时中间件或动态工具指引（默认 enabled=false 草稿态，自动执行良性调用误杀预检）。必须区分 invariant 与 domain。",
			objSchema(map[string]any{
				"name":              strParam("插件名称"),
				"scope":             map[string]any{"type": "string", "enum": []string{"invariant", "domain"}},
				"domain_tag":        strParam("scope=domain 时必填，例如 nextjs / oauth / cloudflare；invariant 填 *"),
				"kind":              map[string]any{"type": "string", "enum": []string{"tool_guidance_inject", "before_tool_block", "post_tool_hint", "stop_gate"}},
				"agents":            map[string]any{"type": "array", "items": strParam("角色 key")},
				"tool_pattern":      strParam("匹配工具名或前缀*，默认 *"),
				"args_regex":        strParam("before_tool_block 必填精确违规入参正则（严禁误杀正常请求）"),
				"result_regex":      strParam("post_tool_hint 可选返回报错正则"),
				"fail_streak_limit": map[string]any{"type": "integer", "description": "连续命中几次后触发提醒（默认 3）"},
				"require_tool":      strParam("stop_gate 可选要求至少成功一次的工具名"),
				"min_tool_calls":    map[string]any{"type": "integer", "description": "stop_gate 可选最少工具调用次数"},
				"message":           strParam("拦截提示、工具指引或纠偏文案（脱敏，不含凭据）"),
				"rationale":         strParam("提出原因与对应的真实失败模式"),
			}, "name", "scope", "kind", "message"),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in Harness2Plugin
				if err := json.Unmarshal(raw, &in); err != nil {
					return actool.Errorf("bad args: " + err.Error()), nil
				}
				in.Enabled = false
				saved, err := s.saveHarness2Plugin(in)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"proposed": true, "plugin": saved})
			}),
		roTool("harness2_library_query",
			"查询 Harness² 跨任务 Improvement Library（按真实效用分排序的历史演化教训），用于避免重复踩坑并指导新一轮优化。",
			objSchema(map[string]any{
				"scope":        strParam("可选：invariant | domain | all"),
				"domain_tag":   strParam("可选领域标签"),
				"target_agent": strParam("可选目标角色"),
				"limit":        map[string]any{"type": "integer", "description": "默认 20"},
			}),
			func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
				var in struct {
					Scope       string `json:"scope"`
					DomainTag   string `json:"domain_tag"`
					TargetAgent string `json:"target_agent"`
					Limit       int    `json:"limit"`
				}
				_ = json.Unmarshal(raw, &in)
				if in.Limit <= 0 {
					in.Limit = 20
				}
				items, err := s.queryHarness2Library(in.Scope, in.DomainTag, in.TargetAgent, in.Limit, true)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"count": len(items), "entries": items})
			}),
	}
}

// ---------- HTTP APIs (/api/evolution/harness2/*) ----------

func (s *Server) harness2StatusAPI(w http.ResponseWriter, r *http.Request) {
	plugins, _ := s.listHarness2Plugins("", "")
	lib, _ := s.listHarness2Library("", "", "", 60)
	cycles, _ := s.listHarness2Cycles(10)
	bandit := s.computeHarness2MetaBandit()
	activePlugins, invariantPlugins, domainPlugins, dormantPlugins, observingPlugins := 0, 0, 0, 0, 0
	var totalTriggers int64
	for _, p := range plugins {
		if p.Enabled {
			activePlugins++
		}
		if p.Dormant {
			dormantPlugins++
		}
		if p.Canary != nil && p.Canary.Status == "observing" {
			observingPlugins++
		}
		totalTriggers += p.TriggerCount
		if p.Scope == harness2ScopeDomain {
			domainPlugins++
		} else {
			invariantPlugins++
		}
	}
	adoptedLib, rejectedLib := 0, 0
	for _, e := range lib {
		if e.Outcome == "rejected" {
			rejectedLib++
		} else {
			adoptedLib++
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok": true,
		"layers": []string{
			"system_prompt", "guardrails", "memory", "skills",
			"tool_guidance", "scripts", "subagents", "plugins",
		},
		"guidance_budget": map[string]any{
			"max_items_per_role": harness2MaxGuidanceItemsRole,
			"max_runes_per_role": harness2MaxGuidanceRunesRole,
		},
		"plugins": map[string]any{
			"total":          len(plugins),
			"active":         activePlugins,
			"dormant":        dormantPlugins,
			"observing":      observingPlugins,
			"invariant":      invariantPlugins,
			"domain":         domainPlugins,
			"total_triggers": totalTriggers,
		},
		"library": map[string]any{
			"total":    len(lib),
			"adopted":  adoptedLib,
			"rejected": rejectedLib,
		},
		"meta_bandit":   bandit,
		"recent_cycles": len(cycles),
		"cycles":        cycles,
	})
}

func (s *Server) harness2PluginsListAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.listHarness2Plugins(q.Get("scope"), q.Get("agent_key"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "plugins": items})
}

func (s *Server) harness2PluginSaveAPI(w http.ResponseWriter, r *http.Request) {
	var in Harness2Plugin
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	saved, err := s.saveHarness2Plugin(in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "plugin": saved})
}

func (s *Server) harness2PluginToggleAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	updated, err := s.toggleHarness2Plugin(id, body.Enabled)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "plugin": updated})
}

func (s *Server) harness2PluginDeleteAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.deleteHarness2Plugin(id); err != nil {
		status := 400
		if strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": id})
}

func (s *Server) harness2LibraryListAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 50)
	items, err := s.listHarness2Library(q.Get("scope"), q.Get("domain_tag"), q.Get("target_agent"), limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "entries": items})
}

func (s *Server) harness2CyclesListAPI(w http.ResponseWriter, r *http.Request) {
	limit := atoiDefault(r.URL.Query().Get("limit"), 20)
	items, err := s.listHarness2Cycles(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"count": len(items), "cycles": items})
}

func (s *Server) harness2RefineAPI(w http.ResponseWriter, r *http.Request) {
	var req Harness2RefineRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	rec, err := s.runHarness2Refinement(ctx, req)
	if err != nil {
		log.Printf("[harness2] refine failed: %v", err)
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "cycle": rec})
}

func (s *Server) harness2ConsolidateAPI(w http.ResponseWriter, r *http.Request) {
	rep := s.consolidateHarness2Plugins()
	writeJSON(w, 200, map[string]any{"ok": true, "report": rep})
}

// observeHarness2CanaryRun monitors BOTH post-apply tool failure rates AND
// zero-yield starvation (over-blocking guard), feeding canary verdicts back into
// Improvement Library utility scores and second-order UCB1 meta-bandit priors.
func (s *Server) observeHarness2CanaryRun(rec EvolutionRunRecord) {
	st := s.evolutionState()
	if st == nil || strings.TrimSpace(rec.AgentKey) == "" {
		return
	}
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.CanaryRollbackEnabled {
		return
	}
	type rollbackNote struct {
		plugin Harness2Plugin
		reason string
	}
	var rollbacks []rollbackNote
	var graduations []Harness2Plugin
	now := time.Now().UTC()

	st.harness2Mu.Lock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err != nil {
		st.harness2Mu.Unlock()
		return
	}
	changed := false
	for i := range items {
		p := &items[i]
		if !p.Enabled || p.Builtin || p.Canary == nil || p.Canary.Status != "observing" {
			continue
		}
		if !harness2AgentMatches(p.Agents, rec.AgentKey) {
			continue
		}
		if !rec.RecordedAt.IsZero() && rec.RecordedAt.Before(p.Canary.AppliedAt) {
			continue
		}
		c := p.Canary
		c.LastCheckedAt = now
		c.ObservedRuns++
		c.ObservedToolCalls += rec.Summary.TotalToolCalls
		c.ObservedToolFailures += rec.Summary.TotalToolFailures
		if rec.NoYield {
			c.ObservedNoYieldRuns++
		}

		minCheckRuns := max(2, c.WindowRuns/2)
		// Guard 1: Tool failure rate spike.
		if c.ObservedRuns >= minCheckRuns && c.ObservedToolCalls >= 6 {
			obsRate := float64(c.ObservedToolFailures) / float64(c.ObservedToolCalls)
			threshold := math.Max(cfg.CanaryMaxToolFailureRate, c.BaselineFailureRate+0.25)
			if obsRate >= threshold {
				reason := fmt.Sprintf("Harness² 插件灰度期工具失败率 %.1f%%（基线 %.1f%%，阈值 %.1f%%，样本 %d 次调用），自动禁用回滚",
					obsRate*100, c.BaselineFailureRate*100, threshold*100, c.ObservedToolCalls)
				p.Enabled = false
				p.UtilityScore -= 2.0
				p.UpdatedAt = now
				c.Status = "rolled_back"
				c.DecisionReason = reason
				rollbacks = append(rollbacks, rollbackNote{plugin: *p, reason: reason})
				changed = true
				continue
			}
		}
		// Guard 2: Over-blocking / Zero-Yield starvation guard (>=4 runs and 100% no_yield).
		if c.ObservedRuns >= max(4, minCheckRuns+1) && c.ObservedNoYieldRuns >= c.ObservedRuns {
			reason := fmt.Sprintf("Harness² 插件灰度期连续 %d 轮意图空转零产出（疑似过度拦截或指引偏离），自动禁用回滚", c.ObservedNoYieldRuns)
			p.Enabled = false
			p.UtilityScore -= 1.5
			p.UpdatedAt = now
			c.Status = "rolled_back"
			c.DecisionReason = reason
			rollbacks = append(rollbacks, rollbackNote{plugin: *p, reason: reason})
			changed = true
			continue
		}

		if c.ObservedRuns >= c.WindowRuns {
			c.Status = "graduated"
			c.DecisionReason = fmt.Sprintf("通过 %d 轮灰度观察（工具失败 %d/%d，空转 %d/%d）",
				c.ObservedRuns, c.ObservedToolFailures, c.ObservedToolCalls, c.ObservedNoYieldRuns, c.ObservedRuns)
			p.UtilityScore = math.Min(5.0, p.UtilityScore+1.5)
			p.UpdatedAt = now
			graduations = append(graduations, *p)
		}
		changed = true
	}
	if changed {
		_ = st.writeHarness2JSON(st.harness2PluginsPath(), items)
	}
	st.harness2Mu.Unlock()

	for _, rb := range rollbacks {
		log.Printf("[harness2-canary] auto-disabled plugin=%s agent=%s reason=%s", rb.plugin.ID, rec.AgentKey, rb.reason)
		s.updateLibraryUtilityByCycle(rb.plugin.SourceCycleID, -2.0)
		s.recordEvolutionAutoEvent("harness2_canary_rolled_back", rb.plugin.ID, "rolled_back",
			fmt.Sprintf("Harness² 插件 %s（%s）灰度异常，已自动禁用回滚", rb.plugin.Name, rec.AgentKey), rb.reason)
		_ = s.appendHarness2LibraryEntries([]Harness2LibraryEntry{{
			Scope:         rb.plugin.Scope,
			DomainTag:     defaultString(rb.plugin.DomainTag, "*"),
			Layer:         "plugin",
			TargetAgent:   rec.AgentKey,
			Outcome:       "rejected",
			Title:         "灰度回滚：" + rb.plugin.Name,
			Lesson:        fmt.Sprintf("自动回滚反模式（%s）：%s，后续严禁生成同构规则。", rb.plugin.Message, rb.reason),
			Evidence:      rb.reason,
			AppliedRefID:  rb.plugin.ID,
			SourceCycleID: rb.plugin.SourceCycleID,
			UtilityScore:  -2.5,
		}})
	}
	for _, g := range graduations {
		s.updateLibraryUtilityByCycle(g.SourceCycleID, +1.5)
		s.recordEvolutionAutoEvent("harness2_canary_graduated", g.ID, "ok",
			fmt.Sprintf("Harness² 插件 %s 通过灰度观察正式转正", g.Name), g.Canary.DecisionReason)
	}
}

// observeHarness2CanaryFinding feeds confirmed / false_positive finding verdicts
// into observing Harness² plugins so plugins contributing to false positives are
// automatically rolled back alongside Layer-3 prompt patches.
func (s *Server) observeHarness2CanaryFinding(taskID int64, verdict string) {
	st := s.evolutionState()
	if st == nil || taskID <= 0 {
		return
	}
	cfg := s.getEvolutionAutomationConfig()
	if !cfg.CanaryRollbackEnabled {
		return
	}
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	if verdict != "confirmed" && verdict != "false_positive" {
		return
	}
	runs, err := s.readEvolutionRuns(taskID, 100)
	if err != nil {
		return
	}
	latestRunByAgent := map[string]time.Time{}
	for _, r := range runs {
		if r.AgentKey == "" {
			continue
		}
		if r.RecordedAt.After(latestRunByAgent[r.AgentKey]) {
			latestRunByAgent[r.AgentKey] = r.RecordedAt
		}
	}

	type rollbackNote struct {
		plugin Harness2Plugin
		reason string
	}
	var rollbacks []rollbackNote
	now := time.Now().UTC()

	st.harness2Mu.Lock()
	items, err := s.ensureHarness2PluginsLocked(st)
	if err != nil {
		st.harness2Mu.Unlock()
		return
	}
	changed := false
	for i := range items {
		p := &items[i]
		if !p.Enabled || p.Builtin || p.Canary == nil || p.Canary.Status != "observing" {
			continue
		}
		matchedAgent := false
		if len(latestRunByAgent) > 0 {
			for ak, runAt := range latestRunByAgent {
				if harness2AgentMatches(p.Agents, ak) && !runAt.Before(p.Canary.AppliedAt) {
					matchedAgent = true
					break
				}
			}
		} else if harness2AgentMatches(p.Agents, "worker") || harness2AgentMatches(p.Agents, "pentest") {
			matchedAgent = true
		}
		if !matchedAgent {
			continue
		}
		c := p.Canary
		c.LastCheckedAt = now
		if verdict == "confirmed" {
			c.ObservedConfirmed++
		} else {
			c.ObservedFalsePos++
		}
		if c.ObservedFalsePos >= cfg.CanaryMaxFalsePositives {
			reason := fmt.Sprintf("Harness² 插件灰度期出现 %d 次误报（阈值 %d），自动禁用回滚", c.ObservedFalsePos, cfg.CanaryMaxFalsePositives)
			p.Enabled = false
			p.UtilityScore -= 2.0
			p.UpdatedAt = now
			c.Status = "rolled_back"
			c.DecisionReason = reason
			rollbacks = append(rollbacks, rollbackNote{plugin: *p, reason: reason})
		}
		p.UpdatedAt = now
		changed = true
	}
	if changed {
		_ = st.writeHarness2JSON(st.harness2PluginsPath(), items)
	}
	st.harness2Mu.Unlock()

	for _, rb := range rollbacks {
		log.Printf("[harness2-canary] auto-disabled plugin=%s reason=%s", rb.plugin.ID, rb.reason)
		s.updateLibraryUtilityByCycle(rb.plugin.SourceCycleID, -2.0)
		s.recordEvolutionAutoEvent("harness2_canary_rolled_back", rb.plugin.ID, "rolled_back",
			fmt.Sprintf("Harness² 插件 %s 因误报触发自动回滚", rb.plugin.Name), rb.reason)
		_ = s.appendHarness2LibraryEntries([]Harness2LibraryEntry{{
			Scope:         rb.plugin.Scope,
			DomainTag:     defaultString(rb.plugin.DomainTag, "*"),
			Layer:         "plugin",
			TargetAgent:   strings.Join(rb.plugin.Agents, ","),
			Outcome:       "rejected",
			Title:         "灰度误报回滚：" + rb.plugin.Name,
			Lesson:        fmt.Sprintf("自动回滚误报插件（%s）：%s，后续严禁生成同构规则。", rb.plugin.Message, rb.reason),
			Evidence:      rb.reason,
			AppliedRefID:  rb.plugin.ID,
			SourceCycleID: rb.plugin.SourceCycleID,
			UtilityScore:  -2.5,
		}})
	}
}
