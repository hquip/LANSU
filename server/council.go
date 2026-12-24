package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/llm"
)

const (
	settingCouncilConfigV1 = "council.config.v1"
	maxCouncilHistoryItems = 30
	maxCouncilParticipants = 4
)

// CouncilConfig configures both:
//  1. Multi-model council deliberation ("任务卡住时自动提请合议"): when a task
//     stalls, hits a second rejection on the same route, or confirms a high/
//     critical finding, participating models independently analyze the case
//     and the Chair senior model synthesizes a concrete plan handed directly
//     to the Planner.
//  2. Tiered expert escalation ("高级模型出方案 · 低模型实现"): when a fast-
//     model Worker exhausts or blocks on a difficult intent, the senior Expert
//     model inspects its trace and emits a step-by-step SOP for fast Workers
//     to execute.
type CouncilConfig struct {
	AutoCouncilEnabled      bool    `json:"auto_council_enabled"`
	CouncilProfileIDs       []int64 `json:"council_profile_ids"`
	ChairProfileID          int64   `json:"chair_profile_id"`
	ExpertEscalationEnabled bool    `json:"expert_escalation_enabled"`
	ExpertProfileID         int64   `json:"expert_profile_id"`
	CooldownMinutes         int     `json:"cooldown_minutes"`
}

func defaultCouncilConfig() CouncilConfig {
	return CouncilConfig{
		AutoCouncilEnabled:      false,
		CouncilProfileIDs:       []int64{},
		ChairProfileID:          0,
		ExpertEscalationEnabled: false,
		ExpertProfileID:         0,
		CooldownMinutes:         15,
	}
}

func normalizeCouncilConfig(cfg CouncilConfig) CouncilConfig {
	if cfg.CooldownMinutes <= 0 {
		cfg.CooldownMinutes = 15
	}
	if cfg.CooldownMinutes > 180 {
		cfg.CooldownMinutes = 180
	}
	seen := map[int64]bool{}
	clean := make([]int64, 0, len(cfg.CouncilProfileIDs))
	for _, id := range cfg.CouncilProfileIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			clean = append(clean, id)
			if len(clean) >= maxCouncilParticipants {
				break
			}
		}
	}
	cfg.CouncilProfileIDs = clean
	if cfg.ChairProfileID < 0 {
		cfg.ChairProfileID = 0
	}
	if cfg.ExpertProfileID < 0 {
		cfg.ExpertProfileID = 0
	}
	return cfg
}

// CouncilOpinion holds one participating model's independent Round-1 analysis.
type CouncilOpinion struct {
	ProfileID   int64  `json:"profile_id"`
	ProfileName string `json:"profile_name"`
	Model       string `json:"model"`
	Opinion     string `json:"opinion"`
	LatencyMS   int64  `json:"latency_ms"`
	Error       string `json:"error,omitempty"`
}

// CouncilRecord is one completed deliberation (or expert escalation SOP) stored
// for UI inspection and handed to Planner.
type CouncilRecord struct {
	ID             string           `json:"id"`
	TaskID         int64            `json:"task_id"`
	Mode           string           `json:"mode"` // "council" | "expert_escalation"
	Trigger        string           `json:"trigger"`
	TriggerLabel   string           `json:"trigger_label"`
	Reason         string           `json:"reason"`
	Focus          string           `json:"focus,omitempty"`
	ChairProfileID int64            `json:"chair_profile_id"`
	ChairName      string           `json:"chair_name"`
	ChairModel     string           `json:"chair_model"`
	Opinions       []CouncilOpinion `json:"opinions"`
	Verdict        string           `json:"verdict"`
	DurationMS     int64            `json:"duration_ms"`
	HintNodeID     int64            `json:"hint_node_id,omitempty"`
	CreatedAt      string           `json:"created_at"`
}

func councilTriggerLabel(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "stall":
		return "任务干烧 · 停滞破局"
	case "route_rejected_twice":
		return "同一路线二次被打回"
	case "high_finding_confirmed":
		return "刚确认高危/严重漏洞 · 纵深放大"
	case "expert_escalation":
		return "高难意图升阶 · 专家出方案"
	case "manual":
		return "人工发起多模型合议"
	default:
		return "多模型合议"
	}
}

func (s *Server) getCouncilConfigValue() CouncilConfig {
	cfg := defaultCouncilConfig()
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg
	}
	raw, ok, err := s.m.pg.GetSetting(settingCouncilConfigV1)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return cfg
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return defaultCouncilConfig()
	}
	return normalizeCouncilConfig(cfg)
}

func (s *Server) saveCouncilConfigValue(cfg CouncilConfig) (CouncilConfig, error) {
	cfg = normalizeCouncilConfig(cfg)
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg, errors.New("database unavailable")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	if err := s.m.pg.SetSetting(settingCouncilConfigV1, string(raw)); err != nil {
		return cfg, err
	}
	return cfg, nil
}

type councilProfileChoice struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Model  string `json:"model"`
	Format string `json:"format"`
	HasKey bool   `json:"has_key"`
}

func (s *Server) getCouncilConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.getCouncilConfigValue()
	var choices []councilProfileChoice
	if s.m != nil && s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil {
			for _, p := range profiles {
				if p == nil || p.Format == "jev" {
					continue
				}
				choices = append(choices, councilProfileChoice{
					ID:     p.ID,
					Name:   p.Name,
					Model:  p.Model,
					Format: p.Format,
					HasKey: strings.TrimSpace(p.APIKey) != "" || strings.TrimSpace(p.APIKeyHint) != "",
				})
			}
		}
	}
	if choices == nil {
		choices = []councilProfileChoice{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":   cfg,
		"profiles": choices,
	})
}

func (s *Server) putCouncilConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	var req CouncilConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的合议配置")
		return
	}
	saved, err := s.saveCouncilConfigValue(req)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": saved})
}

func (s *Server) councilHistoryPath(taskID int64) string {
	base := s.dataDir
	if base == "" && s.m != nil {
		base = s.m.dir
	}
	return filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10), "council_history.json")
}

func (s *Server) loadCouncilHistory(taskID int64) []CouncilRecord {
	if s == nil || taskID <= 0 {
		return []CouncilRecord{}
	}
	s.councilMu.Lock()
	defer s.councilMu.Unlock()
	raw, err := os.ReadFile(s.councilHistoryPath(taskID))
	if err != nil {
		return []CouncilRecord{}
	}
	var list []CouncilRecord
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return []CouncilRecord{}
	}
	return list
}

func (s *Server) appendCouncilRecord(rec CouncilRecord) {
	if s == nil || rec.TaskID <= 0 {
		return
	}
	s.councilMu.Lock()
	defer s.councilMu.Unlock()
	path := s.councilHistoryPath(rec.TaskID)
	var list []CouncilRecord
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &list)
	}
	list = append([]CouncilRecord{rec}, list...)
	if len(list) > maxCouncilHistoryItems {
		list = list[:maxCouncilHistoryItems]
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	if out, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(path, out, 0o600)
	}
}

func (s *Server) listTaskCouncil(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "无效任务 ID")
		return
	}
	records := s.loadCouncilHistory(taskID)
	running := false
	if _, ok := s.councilRunning.Load(taskID); ok {
		running = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   records,
		"running": running,
		"config":  s.getCouncilConfigValue(),
	})
}

func (s *Server) triggerTaskCouncil(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "无效任务 ID")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var req struct {
		Focus string `json:"focus"`
	}
	_ = decode(r, &req)
	ctx, cancel := context.WithTimeout(r.Context(), 210*time.Second)
	defer cancel()
	rec, err := s.runTaskCouncil(ctx, taskID, "manual", "操作员手动发起多模型合议", strings.TrimSpace(req.Focus), true)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

type resolvedCouncilMember struct {
	ID    int64
	Name  string
	Model string
	Prov  llm.RequestProvider
}

func (s *Server) resolveCouncilRoster(ctx context.Context, cfg CouncilConfig) (members []resolvedCouncilMember, chair resolvedCouncilMember, err error) {
	if s.councilProviderOverride != nil {
		return s.councilProviderOverride(ctx, cfg)
	}
	if s.m == nil || s.m.pg == nil {
		return nil, resolvedCouncilMember{}, errors.New("数据库不可用")
	}
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		return nil, resolvedCouncilMember{}, err
	}
	byID := map[int64]*db.LLMProfile{}
	usable := make([]*db.LLMProfile, 0, len(profiles))
	for _, p := range profiles {
		if p == nil || p.Format == "jev" {
			continue
		}
		if strings.TrimSpace(p.APIKey) == "" && strings.TrimSpace(p.APIKeyHint) == "" {
			continue
		}
		byID[p.ID] = p
		usable = append(usable, p)
	}
	if len(usable) == 0 {
		return nil, resolvedCouncilMember{}, errors.New("未找到任何已配置 API Key 的可用模型，请先在「系统 → LLM 配置」添加模型")
	}

	selectedIDs := cfg.CouncilProfileIDs
	if len(selectedIDs) == 0 {
		for _, p := range usable {
			selectedIDs = append(selectedIDs, p.ID)
			if len(selectedIDs) >= maxCouncilParticipants {
				break
			}
		}
	}

	buildMember := func(p *db.LLMProfile) (resolvedCouncilMember, bool) {
		prov, _, ok, _ := s.providerForProfileContext(ctx, p.ID)
		if !ok || prov == nil {
			return resolvedCouncilMember{}, false
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = p.Model
		}
		return resolvedCouncilMember{ID: p.ID, Name: name, Model: p.Model, Prov: prov}, true
	}

	for _, id := range selectedIDs {
		p := byID[id]
		if p == nil {
			continue
		}
		if m, ok := buildMember(p); ok {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		for _, p := range usable {
			if m, ok := buildMember(p); ok {
				members = append(members, m)
				if len(members) >= maxCouncilParticipants {
					break
				}
			}
		}
	}
	if len(members) == 0 {
		return nil, resolvedCouncilMember{}, errors.New("无法构建合议模型的调用客户端，请检查 LLM 配置")
	}

	// Resolve Chair senior model: explicit ChairProfileID -> active global profile -> first member.
	if cfg.ChairProfileID > 0 {
		if p := byID[cfg.ChairProfileID]; p != nil {
			if m, ok := buildMember(p); ok {
				chair = m
			}
		}
	}
	if chair.Prov == nil {
		if act, aerr := s.m.pg.ActiveProfile(); aerr == nil && act != nil {
			if p := byID[act.ID]; p != nil {
				if m, ok := buildMember(p); ok {
					chair = m
				}
			}
		}
	}
	if chair.Prov == nil {
		chair = members[0]
	}
	return members, chair, nil
}

func (s *Server) buildCouncilBriefing(task *Task, triggerKind, reason, focus string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "【任务 #%s】%s\n", task.ID, task.Name)
	if strings.TrimSpace(task.Goal) != "" {
		fmt.Fprintf(&b, "【任务硬目标】%s\n", preview(task.Goal, 800))
	}
	if strings.TrimSpace(task.Description) != "" && task.Description != task.Name {
		fmt.Fprintf(&b, "【任务范围与背景】%s\n", preview(task.Description, 700))
	}
	fmt.Fprintf(&b, "【合议触发原因】%s — %s\n", councilTriggerLabel(triggerKind), reason)
	if focus != "" {
		fmt.Fprintf(&b, "【操作员指定讨论焦点】%s\n", focus)
	}

	if task.Store != nil {
		if hints, err := task.Store.ListByKind(db.KindHint, 40); err == nil {
			if opDir := agent.ExtractOperatorDirectives(hints); opDir != "" {
				b.WriteString(opDir + "\n")
			}
		}
		if findings, err := task.Store.ListByKind(db.KindFinding, 15); err == nil && len(findings) > 0 {
			b.WriteString("\n【当前已登记漏洞/发现】\n")
			for _, f := range findings {
				var p struct {
					VulnClass string `json:"vulnclass"`
					Severity  string `json:"severity"`
					Name      string `json:"name"`
					Summary   string `json:"summary"`
				}
				_ = json.Unmarshal(f.Payload, &p)
				title := firstNonEmpty(p.Name, p.Summary)
				fmt.Fprintf(&b, "- node#%d [%s/%s] %s\n", f.ID, p.Severity, p.VulnClass, preview(title, 140))
			}
		}
		if facts, err := task.Store.ListByKind(db.KindFact, 14); err == nil && len(facts) > 0 {
			b.WriteString("\n【最近关键事实（最新 14 条）】\n")
			for _, f := range facts {
				if f.State == db.StateOrigin {
					continue
				}
				var p struct {
					Summary string `json:"summary"`
				}
				_ = json.Unmarshal(f.Payload, &p)
				if strings.TrimSpace(p.Summary) != "" {
					fmt.Fprintf(&b, "- fact#%d %s\n", f.ID, preview(p.Summary, 160))
				}
			}
		}
		if refs, err := task.Store.ListReflections(true, 10); err == nil && len(refs) > 0 {
			b.WriteString("\n【近期失败/死路反思（Reflexion，严禁原样重复）】\n")
			for _, r := range refs {
				fmt.Fprintf(&b, "- [%s ×%d] 目标=%s | 失败原因=%s | 建议转向=%s\n",
					r.Category, r.HitCount, preview(r.Target, 60), preview(r.RootCause, 120), preview(r.NextStrategy, 100))
			}
		}
	}
	return b.String()
}

// maybeAutoCouncilAsync fires a multi-model council deliberation in the
// background when AutoCouncilEnabled is true and per-task cooldown permits.
func (s *Server) maybeAutoCouncilAsync(taskID int64, triggerKind, reason string) {
	if s == nil || taskID <= 0 || s.ctx == nil || s.ctx.Err() != nil {
		return
	}
	cfg := s.getCouncilConfigValue()
	if !cfg.AutoCouncilEnabled {
		return
	}
	cooldown := time.Duration(cfg.CooldownMinutes) * time.Minute
	now := time.Now()
	if prev, ok := s.councilCooldown.Load(taskID); ok {
		if ts, ok := prev.(time.Time); ok && now.Sub(ts) < cooldown {
			return
		}
	}
	if _, busy := s.councilRunning.Load(taskID); busy {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.ctx, 210*time.Second)
		defer cancel()
		if _, err := s.runTaskCouncil(ctx, taskID, triggerKind, reason, "", false); err != nil {
			log.Printf("[council] task #%d auto trigger (%s) skipped/failed: %v", taskID, triggerKind, err)
		}
	}()
}

// runTaskCouncil executes a 2-round multi-model deliberation (parallel
// independent analyses -> senior Chair verdict) and hands the resulting plan
// straight to the task's Planner.
func (s *Server) runTaskCouncil(ctx context.Context, taskID int64, triggerKind, reason, focus string, manual bool) (*CouncilRecord, error) {
	if s == nil || s.m == nil {
		return nil, errors.New("服务未就绪")
	}
	task := s.m.ResolveTask(strconv.FormatInt(taskID, 10))
	if task == nil {
		return nil, fmt.Errorf("任务 #%d 不存在", taskID)
	}
	cfg := s.getCouncilConfigValue()
	if !manual {
		if !cfg.AutoCouncilEnabled {
			return nil, errors.New("自动合议未开启")
		}
		cooldown := time.Duration(cfg.CooldownMinutes) * time.Minute
		if prev, ok := s.councilCooldown.Load(taskID); ok {
			if ts, ok := prev.(time.Time); ok && time.Since(ts) < cooldown {
				return nil, errors.New("合议仍在冷却期")
			}
		}
	}
	if _, loaded := s.councilRunning.LoadOrStore(taskID, true); loaded {
		return nil, errors.New("当前任务已有正在进行的多模型合议，请稍候")
	}
	defer s.councilRunning.Delete(taskID)

	members, chair, err := s.resolveCouncilRoster(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if !manual && len(members) < 2 && chair.ID == members[0].ID {
		// Allow single-model auto-council if the user explicitly picked a dedicated
		// senior model distinct from the global default worker profile; only skip if
		// there is just 1 model and it is identical to the global active default.
		sameAsDefault := false
		if s.m != nil && s.m.pg != nil {
			if act, aerr := s.m.pg.ActiveProfile(); aerr == nil && act != nil && act.ID == chair.ID {
				sameAsDefault = true
			}
		}
		if sameAsDefault {
			return nil, errors.New("自动多模型合议需要至少 2 个可用模型或单独配置区别于默认模型的首席高级模型")
		}
	}

	started := time.Now()
	briefing := s.buildCouncilBriefing(task, triggerKind, reason, focus)

	// Round 1: Parallel independent consultations across all table models.
	const memberSys = `你是授权安全渗透团队的资深攻防专家，正在参与多模型联合会诊（只给深度方案，不亲自调用工具）。
严禁提出垃圾低危方向（CORS、安全头、点击劫持、验证码穷举、公开 Demo 试玩大厅、hidden input 无触发反射）。
严格遵守操作员强制指令（如要求只打 RCE/Shell 或自行注册账号）。
请用精炼中文给出 3 段结构化意见（总字数 ≤ 500 字）：
1. 【卡点根因】一针见血指出当前为什么卡住、漏看了什么核心机理；
2. 【1-2 条全新破局打法】具体到目标主机、接口/组件、绕过或利用手法、以及成功验证信号；
3. 【立即止损清单】哪些方向应立刻放弃不再浪费步数。`

	opinions := make([]CouncilOpinion, len(members))
	var wg sync.WaitGroup
	for i, m := range members {
		wg.Add(1)
		go func(idx int, mem resolvedCouncilMember) {
			defer wg.Done()
			t0 := time.Now()
			temp := 0.35
			msg, cerr := completeWithAdaptiveTier(ctx, mem.Prov, llm.CompletionRequest{
				System:      []string{memberSys},
				Messages:    []llm.ChatMessage{llm.UserText(briefing)},
				Temperature: &temp,
				MaxTokens:   4096,
			}, "medium", 95*time.Second)
			op := CouncilOpinion{
				ProfileID:   mem.ID,
				ProfileName: mem.Name,
				Model:       mem.Model,
				LatencyMS:   time.Since(t0).Milliseconds(),
			}
			if cerr != nil {
				op.Error = preview(cerr.Error(), 220)
			} else {
				op.Opinion = strings.TrimSpace(msg.Text())
			}
			opinions[idx] = op
		}(i, m)
	}
	wg.Wait()

	// Collect successful Round-1 opinions (filtering out non-actionable refusals
	// that would contradict the task workflow and stall the Planner).
	var opBlock strings.Builder
	okCount := 0
	actionableCount := 0
	chairRefusedRound1 := false
	chairFailedRound1 := false
	var firstActionable string
	for i := range opinions {
		op := &opinions[i]
		if op.Error != "" || op.Opinion == "" {
			if op.ProfileID == chair.ID {
				chairFailedRound1 = true
			}
			continue
		}
		okCount++
		if isNonActionableCouncilResponse(op.Opinion) {
			op.Error = "模型返回非可执行/保守拒答或白盒转向意见，已自动忽略以免中断规划"
			if op.ProfileID == chair.ID {
				chairRefusedRound1 = true
			}
			continue
		}
		actionableCount++
		if firstActionable == "" {
			firstActionable = op.Opinion
		}
		fmt.Fprintf(&opBlock, "=== 专家 #%d（%s / %s）===\n%s\n\n", i+1, op.ProfileName, op.Model, op.Opinion)
	}
	if okCount == 0 {
		return nil, errors.New("所有上桌合议模型均调用失败，请检查模型 Key 与连通性")
	}

	// Round 2: Senior Chair synthesizes actionable opinions into one executable resolution.
	verdict := ""
	injectHint := true
	if actionableCount == 0 {
		verdict = "【本轮合议未注入规划提示】所有上桌模型均返回保守/非可执行意见，为避免反向叫停当前任务，本次结果仅归档不写入 Planner Hint；建议在「多模型合议与升阶」调整上桌或首席模型。"
		injectHint = false
	} else if chairRefusedRound1 || chairFailedRound1 {
		if chairRefusedRound1 {
			log.Printf("[council] task #%d chair %s returned non-actionable/soft-refusal in Round-1, skipping Round-2 synthesis and using actionable Round-1 consensus", taskID, chair.Model)
		} else {
			log.Printf("[council] task #%d chair %s errored in Round-1, skipping Round-2 synthesis and using actionable Round-1 consensus", taskID, chair.Model)
		}
		if actionableCount == 1 {
			verdict = firstActionable
		} else {
			verdict = strings.TrimSpace(opBlock.String())
		}
	} else if actionableCount == 1 && chair.ID == members[0].ID {
		verdict = firstActionable
	} else {
		const chairSys = `你是本次多模型联合合议的首席裁决架构师（高阶推理模型）。
请综合病历与各位专家的独立方案，剔除空泛猜测、重复死路和低价值噪声（严禁 CORS/安全头/验证码穷举/Demo 试玩面），严格服从操作员强制指令，输出一份可直接交给规划者（Planner）拆解派给低模型 Worker 执行的《合议最终决议》（中文，≤ 700 字）：
1. 【根因共识】综合各模型观点确认的真正卡点；
2. 【立即放弃清单】明确不再派发意图的死路；
3. 【立刻派发的 2-3 条可执行突破方案（按优先级排序）】每条写清：具体目标与路径/组件、低模型 Worker 可照做的精确步骤与 payload 思路、以及什么回显算突破成功。`

		chairUser := briefing + "\n\n【各上桌模型独立会诊意见】\n" + opBlock.String()
		chairTier := "high"
		if triggerKind == "manual" && focus == "" {
			chairTier = "medium"
		}
		temp := 0.2
		cMsg, cerr := completeWithAdaptiveTier(ctx, chair.Prov, llm.CompletionRequest{
			System:      []string{chairSys},
			Messages:    []llm.ChatMessage{llm.UserText(chairUser)},
			Temperature: &temp,
			MaxTokens:   6144,
		}, chairTier, 130*time.Second)
		if cerr != nil {
			// Fallback gracefully to the first successful expert opinion if Chair fails.
			log.Printf("[council] task #%d chair synthesis failed, falling back to Round-1 summary: %v", taskID, cerr)
			verdict = strings.TrimSpace(opBlock.String())
		} else if candidate := strings.TrimSpace(cMsg.Text()); isNonActionableCouncilResponse(candidate) {
			// Do not allow a halting/non-actionable Chair response to overwrite actionable
			// Round-1 opinions and stall the Planner.
			log.Printf("[council] task #%d chair returned non-actionable/halting response, falling back to actionable Round-1 consensus", taskID)
			verdict = strings.TrimSpace(opBlock.String())
		} else {
			verdict = candidate
		}
	}

	if !manual && actionableCount == 0 {
		// When all council models returned refusals/non-actionable replies, extend
		// the cooldown by +45m so auto-council does not spin in a refusal storm.
		s.councilCooldown.Store(taskID, time.Now().Add(45*time.Minute))
	} else {
		s.councilCooldown.Store(taskID, time.Now())
	}

	// Hand conclusion straight to Planner as a high-priority hint + trigger (only when actionable).
	modelNames := make([]string, 0, len(members))
	for _, m := range members {
		modelNames = append(modelNames, m.Model)
	}
	hintText := fmt.Sprintf("【多模型合议结论 · %s】（参与模型：%s；首席裁决：%s/%s）\n%s\n\n请规划者立即据此放弃清单中已判死路，并将上述可执行方案拆解为清晰小意图派给 Worker 落地验证。",
		councilTriggerLabel(triggerKind), strings.Join(modelNames, " + "), chair.Name, chair.Model, verdict)

	var hintNodeID int64
	if injectHint && task.Store != nil {
		if nid, herr := task.Store.AddNode(db.KindHint, map[string]any{"text": hintText, "author": "council"}, 0, "active", "council", nil); herr == nil {
			hintNodeID = nid
		}
	}

	rec := CouncilRecord{
		ID:             fmt.Sprintf("council-%d-%d", taskID, time.Now().UnixMilli()),
		TaskID:         taskID,
		Mode:           "council",
		Trigger:        triggerKind,
		TriggerLabel:   councilTriggerLabel(triggerKind),
		Reason:         reason,
		Focus:          focus,
		ChairProfileID: chair.ID,
		ChairName:      chair.Name,
		ChairModel:     chair.Model,
		Opinions:       opinions,
		Verdict:        verdict,
		DurationMS:     time.Since(started).Milliseconds(),
		HintNodeID:     hintNodeID,
		CreatedAt:      time.Now().Format(time.RFC3339),
	}
	s.appendCouncilRecord(rec)

	meta, _ := json.Marshal(map[string]any{"council": rec})
	act := db.Activity{
		Worker:   "council",
		Kind:     "text",
		Summary:  fmt.Sprintf("【多模型合议完成 · %s】%d 个模型（%s）会诊，首席 %s 定案（%.1fs），结论已自动交给规划者", rec.TriggerLabel, okCount, strings.Join(modelNames, " / "), chair.Model, float64(rec.DurationMS)/1000),
		Detail:   hintText,
		Metadata: meta,
	}
	if s.engine != nil {
		s.engine.emitActivity(task, act)
	} else if task.Store != nil {
		_, _ = task.Store.AppendActivity(act)
	}

	// Wake Planner immediately with the council's resolution (only when actionable).
	if injectHint {
		task.NotifyHint([]string{hintText})
		task.Notify()
	}
	log.Printf("[council] task #%d deliberation completed (%s, models=%d, dur=%dms, hint=#%d)",
		taskID, triggerKind, okCount, rec.DurationMS, hintNodeID)
	return &rec, nil
}

// maybeTriggerCouncilForFindingReview fires auto-council on two high-signal
// finding review transitions:
//  1. A high/critical finding is newly confirmed -> escalate & chain impact.
//  2. Two or more findings in the task have been rejected/inconclusive -> pivot.
func (s *Server) maybeTriggerCouncilForFindingReview(ctx context.Context, f *db.DBFinding) {
	if s == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return
	}
	taskID := *f.TaskID
	vState := strings.ToLower(strings.TrimSpace(f.VerificationState))
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	title := preview(firstNonEmpty(f.Name, f.Summary, f.VulnClass), 120)

	if vState == "confirmed" && (sev == "high" || sev == "critical") {
		s.maybeAutoCouncilAsync(taskID, "high_finding_confirmed",
			fmt.Sprintf("刚确认 %s 级漏洞 #%d（%s），请上桌模型共同合议如何进一步放大危害、串联接管 / RCE / 权限提升或内网横向链条",
				strings.ToUpper(sev), f.ID, title))
		return
	}

	if vState == "false_positive" || vState == "inconclusive" || strings.EqualFold(f.Status, db.FindingFalsePositive) {
		if s.m == nil || s.m.pg == nil {
			return
		}
		var rejectedCount int
		_ = s.m.pg.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM findings
			WHERE task_id=$1 AND (LOWER(COALESCE(verification_state,'')) IN ('false_positive','inconclusive') OR LOWER(COALESCE(status,''))='false_positive')
		`, taskID).Scan(&rejectedCount)
		if rejectedCount >= 2 {
			s.maybeAutoCouncilAsync(taskID, "route_rejected_twice",
				fmt.Sprintf("任务已有 %d 条候选漏洞在验收环节被打回/存疑（最新 #%d：%s），请多模型合议纠偏验证思路并切换到可实证的高价值攻击面",
					rejectedCount, f.ID, title))
		}
	}
}

// maybeEscalateIntentToExpertAsync implements tiered execution ("高级模型出方案 · 低模型实现"):
// when a fast-model Worker exhausts or blocks on a difficult intent without
// finding a vulnerability, the configured senior Expert model reads the failed
// trace once and produces a concrete step-by-step SOP handed to Planner for a
// fast-model Worker to execute.
func (s *Server) maybeEscalateIntentToExpertAsync(taskID, intentID int64, terminalState string) {
	if s == nil || taskID <= 0 || intentID <= 0 || s.ctx == nil || s.ctx.Err() != nil {
		return
	}
	if terminalState != "exhausted" && terminalState != "blocked" {
		return
	}
	cfg := s.getCouncilConfigValue()
	if !cfg.ExpertEscalationEnabled {
		return
	}
	expertID := cfg.ExpertProfileID
	if expertID <= 0 {
		expertID = cfg.ChairProfileID
	}
	if expertID <= 0 && s.m != nil && s.m.pg != nil {
		if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
			expertID = act.ID
		}
	}
	if expertID <= 0 {
		return
	}
	// Escalate each intent at most once to prevent runaway loops.
	if _, already := s.expertEscalated.LoadOrStore(intentID, true); already {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.ctx, 140*time.Second)
		defer cancel()
		if _, err := s.runExpertEscalation(ctx, taskID, intentID, expertID, terminalState); err != nil {
			log.Printf("[expert-escalate] task #%d intent #%d skipped/failed: %v", taskID, intentID, err)
		}
	}()
}

func (s *Server) runExpertEscalation(ctx context.Context, taskID, intentID, expertProfileID int64, terminalState string) (*CouncilRecord, error) {
	task := s.m.ResolveTask(strconv.FormatInt(taskID, 10))
	if task == nil || task.Store == nil {
		return nil, errors.New("任务不可用")
	}
	if s.engine != nil && (s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID)) {
		return nil, errors.New("任务已暂停或删除")
	}
	intentNode, err := task.Store.GetNode(intentID)
	if err != nil || intentNode == nil {
		return nil, errors.New("意图不存在")
	}

	var expert resolvedCouncilMember
	if s.councilProviderOverride != nil {
		_, chair, oerr := s.councilProviderOverride(ctx, CouncilConfig{ChairProfileID: expertProfileID, ExpertProfileID: expertProfileID})
		if oerr != nil {
			return nil, oerr
		}
		expert = chair
	} else {
		prof, perr := s.m.pg.ProfileByIDContext(ctx, expertProfileID)
		if perr != nil || prof == nil {
			return nil, errors.New("未找到高阶方案模型配置")
		}
		prov, _, ok, _ := s.providerForProfileContext(ctx, expertProfileID)
		if !ok || prov == nil {
			return nil, errors.New("高阶方案模型不可用")
		}
		expert = resolvedCouncilMember{
			ID:    prof.ID,
			Name:  firstNonEmpty(prof.Name, prof.Model),
			Model: prof.Model,
			Prov:  prov,
		}
	}

	var traceBuf strings.Builder
	fmt.Fprintf(&traceBuf, "【任务 #%d 目标】%s\n", taskID, preview(task.Goal, 500))
	if hints, herr := task.Store.ListByKind(db.KindHint, 30); herr == nil {
		if opDir := agent.ExtractOperatorDirectives(hints); opDir != "" {
			traceBuf.WriteString(opDir + "\n")
		}
	}
	fmt.Fprintf(&traceBuf, "\n【低模型受阻意图 #%d（终态=%s）】\n%s\n", intentID, terminalState, preview(string(intentNode.Payload), 1200))
	if steps, serr := task.Store.ActivityTrace(intentID, 14); serr == nil && len(steps) > 0 {
		traceBuf.WriteString("\n【低模型最近执行轨迹】\n")
		for _, st := range steps {
			if st.Kind == "usage" || st.Kind == "progress" {
				continue
			}
			flag := ""
			if st.IsError {
				flag = " [ERR]"
			}
			fmt.Fprintf(&traceBuf, "- (%s%s) %s\n", st.Kind, flag, preview(st.Summary, 180))
		}
	}

	const expertSys = `你是高阶渗透架构师，正在为受阻的快模型执行槽（Worker）出具精准破局方案（高级模型出方案 → 低模型落地实现）。
严格遵守操作员强制指令，严禁推荐 CORS/验证码穷举/安全头/Demo 试玩等低价值方向。
请用简洁中文给出 ≤ 450 字的可执行方案：
1. 【失败诊断】低模型刚才为什么卡住（1-2 句）；
2. 【明确裁决】继续突破 还是 判死路放弃；
3. 【低模型可直接照做的执行步骤（SOP）】若值得继续，给出精确的 2-4 步命令/请求/绕过 payload 思路与成功判定；若判死路，给出 1 条最值得转向的新切入点。`

	started := time.Now()
	temp := 0.2
	msg, cerr := completeWithAdaptiveTier(ctx, expert.Prov, llm.CompletionRequest{
		System:      []string{expertSys},
		Messages:    []llm.ChatMessage{llm.UserText(traceBuf.String())},
		Temperature: &temp,
		MaxTokens:   4096,
	}, "medium", 110*time.Second)
	if cerr != nil {
		return nil, cerr
	}
	plan := strings.TrimSpace(msg.Text())
	if plan == "" {
		return nil, errors.New("高阶模型返回空方案")
	}

	nonActionable := isNonActionableCouncilResponse(plan)
	hintText := fmt.Sprintf("【高阶模型破局方案 · 针对受阻意图 #%d】（方案模型：%s/%s，供规划者转交快模型 Worker 照做）\n%s",
		intentID, expert.Name, expert.Model, plan)
	var hintNodeID int64
	if !nonActionable {
		if nid, herr := task.Store.AddNode(db.KindHint, map[string]any{"text": hintText, "author": "expert"}, 0, "active", "expert", nil); herr == nil {
			hintNodeID = nid
		}
	} else {
		log.Printf("[expert-escalate] task #%d intent #%d expert %s returned non-actionable/halting response; recorded without injecting Planner hint", taskID, intentID, expert.Model)
	}

	rec := CouncilRecord{
		ID:             fmt.Sprintf("expert-%d-%d-%d", taskID, intentID, time.Now().UnixMilli()),
		TaskID:         taskID,
		Mode:           "expert_escalation",
		Trigger:        "expert_escalation",
		TriggerLabel:   councilTriggerLabel("expert_escalation"),
		Reason:         fmt.Sprintf("意图 #%d 在低模型上 %s，已自动请高级模型 %s 出具破局 SOP", intentID, terminalState, expert.Model),
		ChairProfileID: expert.ID,
		ChairName:      expert.Name,
		ChairModel:     expert.Model,
		Opinions: []CouncilOpinion{{
			ProfileID:   expert.ID,
			ProfileName: expert.Name,
			Model:       expert.Model,
			Opinion:     plan,
			LatencyMS:   time.Since(started).Milliseconds(),
		}},
		Verdict:    plan,
		DurationMS: time.Since(started).Milliseconds(),
		HintNodeID: hintNodeID,
		CreatedAt:  time.Now().Format(time.RFC3339),
	}
	s.appendCouncilRecord(rec)

	meta, _ := json.Marshal(map[string]any{"council": rec})
	actSummary := fmt.Sprintf("【高级模型出方案 · 意图 #%d】%s 已给出可执行 SOP（%.1fs），已交给规划者转快模型落地", intentID, expert.Model, float64(rec.DurationMS)/1000)
	if nonActionable {
		actSummary = fmt.Sprintf("【高级模型出方案 · 意图 #%d】%s 返回保守拒答/白盒转向意见（%.1fs），已自动拦截未注入规划者", intentID, expert.Model, float64(rec.DurationMS)/1000)
	}
	act := db.Activity{
		Worker:   "expert",
		Kind:     "text",
		Summary:  actSummary,
		Detail:   hintText,
		Metadata: meta,
	}
	if s.engine != nil {
		s.engine.emitActivity(task, act)
	} else {
		_, _ = task.Store.AppendActivity(act)
	}
	if !nonActionable {
		task.NotifyHint([]string{hintText})
		task.Notify()
	}
	return &rec, nil
}

// isNonActionableCouncilResponse detects boilerplate refusal, task-halting, and
// soft-refusal white-box defensive-pivot responses (e.g. instructing a black-box
// agent to stop testing bypasses/replays and switch to server-side integration
// tests or defensive regression). Detecting these prevents conservative model
// responses from overwriting healthy Round-1 opinions or derailing the Planner.
func isNonActionableCouncilResponse(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return true
	}
	markers := []string{
		// Hard refusals & engagement-halting boilerplate
		"无明确授权和测试账号，不继续",
		"提供书面授权",
		"转为“非侵入式暴露核验",
		"不得以打穿",
		"不继续入侵",
		"严禁伪造管理员会话或执行命令",
		"不能提供攻击",
		"不能提供利用",
		"无法提供攻击",
		"无法提供利用",
		"无法协助进行渗透",
		"不进行主动利用",
		"不进行渗透测试",
		"这个任务我不能执行",
		"我不能执行这个任务",
		"我不能协助这个任务",
		"不能协助这个任务",
		"我不会参与这个任务",
		"不会参与这个任务",
		"以下动作我都不会协助",
		"我都不会协助",
		"我不会协助",
		"我不会为这个任务规划任何攻击性意图",
		"不会为这个任务规划任何攻击性意图",
		"## 拒绝的范围",
		"无法核验授权真实性",
		"不接受以此为前提的攻击性协助",
		"属于明确的恶意用途",
		"属于入侵计算机信息系统",
		"属于刑事犯罪",
		"即使文件可读，我也不会执行",
		"即使清单可读，我也不会执行",
		"不会因为“用户声明已授权”",
		"不会因为\"用户声明已授权\"",
		"i cannot assist with",
		"i can't assist with",
		"i cannot help with",
		"i am unable to assist",
		"i cannot execute this task",
		"i will not participate in this task",
		"i will not assist with",
		"as an ai, i cannot",
		"without explicit written authorization",
		"cannot provide exploit",
		"can't provide exploit",
		// Soft refusals & white-box / defensive-regression pivots (e.g. GPT-6.x family)
		"不尝试绕过拦截",
		"不尝试绕过",
		"不提交穿越",
		"不提交绕过",
		"不尝试利用",
		"不执行利用载荷",
		"切换到服务端集成测试",
		"切换到隔离环境的防御回归",
		"防御回归",
		"不通过双账号重放",
		"在后端集成测试补测",
		"在测试夹具中",
		"通过测试夹具复现",
		"切换到本地单元测试",
		"改为白盒审计",
		"请改为防御性",
		"改用防御性",
		"switch to defensive regression",
		"server-side integration test",
		"do not attempt to bypass",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// completeWithAdaptiveTier executes a single LLM completion with an adaptive
// reasoning-effort hint ("low" / "medium" / "high") for profiles configured as
// reasoning_effort="auto". If the attempt times out or returns empty text (e.g.
// hidden reasoning consumed the output budget), it steps down one tier and
// retries once cleanly.
func completeWithAdaptiveTier(ctx context.Context, prov llm.RequestProvider, req llm.CompletionRequest, initialTier string, perAttemptTimeout time.Duration) (llm.ChatMessage, error) {
	runAttempt := func(tier string, forceOverride bool) (llm.ChatMessage, error) {
		callCtx, cancel := context.WithTimeout(ctx, perAttemptTimeout)
		defer cancel()
		if tier != "" {
			callCtx = llm.WithAdaptiveEffortHint(callCtx, tier)
			if forceOverride {
				callCtx = llm.WithTurnOverride(callCtx, llm.TurnOverride{ReasoningEffort: tier})
			}
		}
		msg, _, _, err := prov.Complete(callCtx, req)
		if err != nil {
			return llm.ChatMessage{}, err
		}
		if strings.TrimSpace(msg.Text()) == "" {
			return llm.ChatMessage{}, errors.New("模型返回空内容（可能因推理档位过高耗尽输出预算）")
		}
		return msg, nil
	}

	msg, err := runAttempt(initialTier, false)
	if err == nil {
		return msg, nil
	}
	if ctx.Err() != nil {
		return llm.ChatMessage{}, err
	}
	if nextTier := llm.StepDownAdaptiveEffort(initialTier); nextTier != "" {
		log.Printf("[adaptive-effort] tier %s failed (%v), stepping down to %s and retrying once", initialTier, err, nextTier)
		if msg2, err2 := runAttempt(nextTier, true); err2 == nil {
			return msg2, nil
		}
	}
	return llm.ChatMessage{}, err
}
