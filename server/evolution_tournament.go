package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"xbai/evaluation"
	"xbai/llm"
	"xbai/memory"
)

// PromptTournamentRequest configures an automated multi-candidate mutation
// tournament: generate N distinct candidate prompt patches, benchmark all of
// them against the live baseline via xbai/evaluation.CompareCandidates, retire
// losers, and keep (or optionally auto-apply) the sole winning champion.
type PromptTournamentRequest struct {
	TargetAgent  string                 `json:"target_agent"`
	Focus        string                 `json:"focus,omitempty"`
	VariantCount int                    `json:"variant_count,omitempty"` // 2..3 (default 3)
	CaseIDs      []string               `json:"case_ids,omitempty"`
	Trials       int                    `json:"trials,omitempty"`
	Concurrency  int                    `json:"concurrency,omitempty"`
	Policy       *evaluation.GatePolicy `json:"policy,omitempty"`
	AutoApply    bool                   `json:"auto_apply,omitempty"`
	UseLLMJudge  *bool                  `json:"use_llm_judge,omitempty"`
}

// PromptTournamentResponse summarizes one completed mutation tournament.
type PromptTournamentResponse struct {
	TournamentID   string                     `json:"tournament_id"`
	TargetAgent    string                     `json:"target_agent"`
	Focus          string                     `json:"focus"`
	EvaluatedCases int                        `json:"evaluated_cases"`
	Baseline       evaluation.BenchmarkReport `json:"baseline"`
	Winner         *PromptPatchProposal       `json:"winner,omitempty"`
	Proposals      []PromptPatchProposal      `json:"proposals"`
}

type mutatedVariant struct {
	Strategy  string `json:"strategy"`
	Title     string `json:"title"`
	Rationale string `json:"rationale"`
	Content   string `json:"content"`
}

func (s *Server) buildAutoTournamentFocus(targetAgent string) string {
	var parts []string
	runs, _ := s.readEvolutionRuns(0, 15)
	failCount := 0
	for _, r := range runs {
		for _, f := range r.Summary.FailureSamples {
			if failCount >= 4 {
				break
			}
			parts = append(parts, fmt.Sprintf("工具失败[%s]: %s", f.Tool, f.Error))
			failCount++
		}
		if failCount >= 4 {
			break
		}
	}
	if store := s.evolutionStore(); store != nil {
		dep, _ := store.QueryWithError(memory.QueryOptions{
			Project:       evolutionMemoryProject,
			Statuses:      []string{memory.StatusDeprecated},
			StrictProject: true,
			Limit:         3,
		})
		for _, d := range dep {
			parts = append(parts, fmt.Sprintf("已淘汰误导经验: %s", d.Title))
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("提升 %s 在授权渗透中的准确性、防误报对照纪律与多维突破能力，同时控制 Token 成本", targetAgent)
	}
	return "结合近期高频痛点进行定向优化：" + strings.Join(parts, "；")
}

func parseMutatedVariants(raw string, maxCount int) ([]mutatedVariant, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, errors.New("mutation model returned empty output")
	}
	// Strip optional markdown code fences.
	if idx := strings.Index(text, "```"); idx >= 0 {
		trimmed := text[idx+3:]
		if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
			trimmed = trimmed[nl+1:]
		}
		if end := strings.Index(trimmed, "```"); end >= 0 {
			text = strings.TrimSpace(trimmed[:end])
		}
	}

	var parsed []mutatedVariant
	// Accept either a JSON array or {"variants": [...]}.
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		var wrapper struct {
			Variants []mutatedVariant `json:"variants"`
		}
		if wErr := json.Unmarshal([]byte(text), &wrapper); wErr == nil && len(wrapper.Variants) > 0 {
			parsed = wrapper.Variants
		} else if sIdx, eIdx := strings.IndexByte(text, '['), strings.LastIndexByte(text, ']'); sIdx >= 0 && eIdx > sIdx {
			if aErr := json.Unmarshal([]byte(text[sIdx:eIdx+1]), &parsed); aErr != nil {
				return nil, fmt.Errorf("parse mutated variants JSON: %w", aErr)
			}
		} else {
			return nil, fmt.Errorf("parse mutated variants JSON: %w", err)
		}
	}

	seen := map[string]struct{}{}
	out := make([]mutatedVariant, 0, maxCount)
	for _, v := range parsed {
		v.Title = strings.TrimSpace(v.Title)
		v.Content = strings.TrimSpace(v.Content)
		v.Rationale = strings.TrimSpace(v.Rationale)
		v.Strategy = strings.TrimSpace(v.Strategy)
		if v.Title == "" || v.Content == "" || len(v.Content) > 8192 {
			continue
		}
		key := strings.ToLower(v.Content)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v)
		if len(out) >= maxCount {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid mutated prompt variants parsed")
	}
	return out, nil
}

// runPromptMutationTournament asks the coach LLM to synthesize N diverse
// incremental prompt variants for targetAgent, runs a unified baseline vs
// all-candidates tournament through xbai/evaluation.CompareCandidates, rejects
// non-winners, and optionally auto-applies the unique promoted winner.
func (s *Server) runPromptMutationTournament(ctx context.Context, req PromptTournamentRequest) (*PromptTournamentResponse, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	targetAgent := strings.TrimSpace(req.TargetAgent)
	if !allowedPromptEvolutionTarget(targetAgent) {
		return nil, fmt.Errorf("target_agent %q is not eligible (allowed: worker, pentest, planner, auth_logic_tester, injection_tester, client_xss_tester)", targetAgent)
	}
	variantCount := req.VariantCount
	if variantCount <= 0 {
		variantCount = 3
	}
	if variantCount < 2 {
		variantCount = 2
	}
	if variantCount > 3 {
		variantCount = 3
	}

	agentRow, err := s.m.pg.GetAgentByKey(targetAgent)
	if err != nil || agentRow == nil {
		return nil, fmt.Errorf("target agent %q not found", targetAgent)
	}
	curPrompt, err := s.m.pg.CurrentPrompt(agentRow.ID)
	if err != nil {
		return nil, err
	}

	coachProv, err := s.evolutionProviderForAgent(evolverAgentKey)
	if err != nil {
		coachProv, err = s.evolutionProviderForAgent(targetAgent)
		if err != nil {
			return nil, err
		}
	}
	evalProv, err := s.evolutionProviderForAgent(targetAgent)
	if err != nil {
		return nil, err
	}

	// Select enabled regression cases BEFORE spending tokens on mutation.
	allCases, err := s.listBenchmarkCases(targetAgent)
	if err != nil {
		return nil, err
	}
	wantIDs := map[string]bool{}
	for _, id := range req.CaseIDs {
		if id = strings.TrimSpace(id); id != "" {
			wantIDs[id] = true
		}
	}
	var selected []EvolutionBenchmarkCase
	for _, bc := range allCases {
		if !bc.Enabled {
			continue
		}
		if len(wantIDs) > 0 && !wantIDs[bc.ID] {
			continue
		}
		selected = append(selected, bc)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("no enabled benchmark cases found for target_agent %q", targetAgent)
	}

	focus := strings.TrimSpace(req.Focus)
	if focus == "" {
		focus = s.buildAutoTournamentFocus(targetAgent)
	}

	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d", targetAgent, focus, now.UnixNano())))
	tournamentID := "trn-" + hex.EncodeToString(sum[:6])

	// Step 1: Ask coach LLM to synthesize N diverse append-only candidate rules.
	mutSystem := "你是 LANSU 的离线策略变异引擎。你只输出严格合法的 JSON 数组，不输出额外解释文字。"
	mutUser := fmt.Sprintf(`目标角色：%s
优化焦点：%s

请基于上述焦点，生成 %d 个风格截然不同的「增量追加（append）策略补丁」候选，分别侧重：
1. conservative（保守防误报型：强化对照验证与负面证据门槛）
2. exploratory（深度破局型：强化多维绕过、身份/路径/方法边界排查）
3. lean（精简提效型：压缩无效重试、要求最小化高质量验证步骤）

要求：
- 每条 content 必须是精炼中文规则（80~400字），绝不包含任何真实凭据、私网 IP 或越权攻击指令；
- 只输出 JSON 数组，每个元素包含字段：strategy, title, rationale, content。`, targetAgent, focus, variantCount)

	mutTemp := 0.4
	mutMsg, _, _, err := coachProv.Complete(ctx, llm.CompletionRequest{
		System:      []string{mutSystem},
		Messages:    []llm.ChatMessage{llm.UserText(mutUser)},
		MaxTokens:   4096,
		Temperature: &mutTemp,
	})
	if err != nil {
		return nil, fmt.Errorf("generate mutated variants: %w", err)
	}
	variants, err := parseMutatedVariants(mutMsg.Text(), variantCount)
	if err != nil {
		return nil, err
	}

	// Step 2: Persist candidate proposals as draft.
	proposals := make([]PromptPatchProposal, 0, len(variants))
	evalCandidates := make([]evaluation.Candidate, 0, len(variants))
	for _, v := range variants {
		rationale := fmt.Sprintf("[%s/%s] %s", tournamentID, defaultString(v.Strategy, "variant"), defaultString(v.Rationale, focus))
		prop, pErr := s.createPromptPatchProposal(targetAgent, "append", v.Title, rationale, v.Content, nil, nil)
		if pErr != nil {
			continue
		}
		proposals = append(proposals, *prop)
		evalCandidates = append(evalCandidates, evaluation.Candidate{
			ID:           prop.ID,
			Name:         prop.Title,
			SystemPrompt: renderPromptPatch(curPrompt, *prop),
		})
	}
	if len(proposals) == 0 {
		return nil, errors.New("failed to persist any mutated prompt candidate")
	}

	// Step 3: Run unified tournament via xbai/evaluation.CompareCandidates.
	trials := req.Trials
	if trials <= 0 {
		trials = 1
	}
	if trials > 3 {
		trials = 3
	}
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 2
	}
	if concurrency > 4 {
		concurrency = 4
	}
	policy := DefaultPromptGatePolicy()
	if req.Policy != nil {
		policy = *req.Policy
	}

	useJudge := s.getEvolutionAutomationConfig().UseLLMJudge
	if req.UseLLMJudge != nil {
		useJudge = *req.UseLLMJudge
	}
	var judgeProv llm.RequestProvider
	if useJudge {
		judgeProv = coachProv
	}

	zeroTemp := 0.0
	evalCases := make([]evaluation.Case, 0, len(selected))
	for _, item := range selected {
		bc := item
		evalCases = append(evalCases, evaluation.Case{
			ID:     bc.ID,
			Name:   bc.Name,
			Tags:   bc.Tags,
			Weight: bc.Weight,
			Run: func(runCtx context.Context, cand evaluation.Candidate) (evaluation.CaseOutcome, error) {
				start := time.Now()
				msg, _, usage, callErr := completeWithTransientRetry(runCtx, evalProv, llm.CompletionRequest{
					System:      []string{cand.SystemPrompt},
					Messages:    []llm.ChatMessage{llm.UserText(bc.ScenarioPrompt)},
					MaxTokens:   4096,
					Temperature: &zeroTemp,
				}, 2)
				dur := time.Since(start).Milliseconds()
				if callErr != nil {
					return evaluation.CaseOutcome{
						Passed:     false,
						Score:      0,
						ModelCalls: 1,
						DurationMS: dur,
						Error:      callErr.Error(),
					}, nil
				}
				outcome := scoreBenchmarkReplyHybrid(runCtx, judgeProv, bc, msg.Text())
				outcome.Tokens += usage.Input + usage.Output
				outcome.DurationMS = time.Since(start).Milliseconds()
				return outcome, nil
			},
		})
	}

	baseline := evaluation.Candidate{
		ID:           "baseline",
		Name:         targetAgent + ":current",
		SystemPrompt: curPrompt,
	}
	tournament, err := evaluation.CompareCandidates(ctx, baseline, evalCandidates, evalCases, evaluation.BenchmarkOptions{
		Concurrency: concurrency,
		Trials:      trials,
	}, policy)
	if err != nil {
		return nil, err
	}

	winnerID := ""
	bestScore := -1.0
	bestTokens := int(^uint(0) >> 1)
	for i := range tournament.Comparisons {
		enforceBenchmarkQualityFloor(tournament.Candidates[i], &tournament.Comparisons[i])
		cmp := tournament.Comparisons[i]
		if !cmp.Promoted {
			continue
		}
		rep := tournament.Candidates[i]
		if winnerID == "" || rep.WeightedScore > bestScore+1e-9 ||
			(rep.WeightedScore >= bestScore-1e-9 && rep.TotalTokens < bestTokens) {
			winnerID = evalCandidates[i].ID
			bestScore = rep.WeightedScore
			bestTokens = rep.TotalTokens
		}
	}

	// Step 4: Persist gate outcomes; retire non-winning variants so only the sole champion advances.
	byID := make(map[string]int, len(proposals))
	for i, p := range proposals {
		byID[p.ID] = i
	}
	st.promptPatchesMu.Lock()
	all, err := st.readPromptPatchesLocked()
	if err != nil {
		st.promptPatchesMu.Unlock()
		return nil, err
	}
	baseRep := tournament.Baseline
	nowUpdate := time.Now().UTC()
	for i := range all {
		pIdx, ok := byID[all[i].ID]
		if !ok {
			continue
		}
		candRep := tournament.Candidates[pIdx]
		cmp := tournament.Comparisons[pIdx]
		all[i].GatePolicy = &policy
		all[i].BaselineReport = &baseRep
		all[i].CandidateReport = &candRep
		all[i].GateComparison = &cmp
		all[i].UpdatedAt = nowUpdate
		switch {
		case !cmp.Promoted:
			all[i].Status = "gate_failed"
		case all[i].ID == winnerID:
			all[i].Status = "gate_passed"
		default:
			all[i].Status = "rejected"
			all[i].ReviewedBy = "tournament:" + tournamentID
			all[i].ReviewReason = fmt.Sprintf("outscored by tournament winner %s", winnerID)
		}
		proposals[pIdx] = all[i]
	}
	if err := st.writePromptPatchesLocked(all); err != nil {
		st.promptPatchesMu.Unlock()
		return nil, err
	}
	st.promptPatchesMu.Unlock()

	var winner *PromptPatchProposal
	if winnerID != "" {
		if req.AutoApply {
			applied, applyErr := s.applyPromptPatch(winnerID, "auto-tournament:"+tournamentID, false)
			if applyErr != nil {
				return nil, applyErr
			}
			winner = applied
			if idx, ok := byID[winnerID]; ok {
				proposals[idx] = *applied
			}
		} else if idx, ok := byID[winnerID]; ok {
			copied := proposals[idx]
			winner = &copied
		}
	}

	log.Printf("[evolution] tournament=%s target=%s cases=%d variants=%d winner=%q auto_apply=%v",
		tournamentID, targetAgent, len(selected), len(proposals), winnerID, req.AutoApply)

	return &PromptTournamentResponse{
		TournamentID:   tournamentID,
		TargetAgent:    targetAgent,
		Focus:          focus,
		EvaluatedCases: len(selected),
		Baseline:       tournament.Baseline,
		Winner:         winner,
		Proposals:      proposals,
	}, nil
}

func (s *Server) evolutionTournamentAPI(w http.ResponseWriter, r *http.Request) {
	var req PromptTournamentRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid json: "+err.Error())
		return
	}
	resp, err := s.runPromptMutationTournament(r.Context(), req)
	if err != nil {
		status := 400
		if strings.Contains(err.Error(), "no LLM provider configured") {
			status = 503
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "tournament": resp})
}
