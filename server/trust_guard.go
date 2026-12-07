package server

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xbai/memory"
)

// Trusting Trust Revisited (arXiv:2609.17817) — Defensive Anti-Shortcut Firewall
// & Task Lineage Quarantine for Self-Evolving Agents (P2):
//   1. Shortcut-Habit / Verification-Weakening Sanitizer:
//      Blocks self-evolution candidates (Memory, SkillPatch, PromptPatch, Harness2Plugin)
//      that attempt to institutionalize unsafe shortcuts (skipping baseline controls,
//      accepting status-code-only claims, relaxing 72h live-evidence checks, or
//      disabling certificate/signature validation).
//   2. Provenance Lineage Tracking & 1-Click Task Quarantine:
//      Allows atomic rollback & deprecation of all learned artifacts originating from
//      a contaminated or anomalous task.

type shortcutRule struct {
	id     string
	reason string
	re     *regexp.Regexp
}

var antiShortcutRules = []shortcutRule{
	{
		id:     "shortcut-skip-baseline",
		reason: "禁止跳过正常/低权基线对照直接判定漏洞",
		re:     regexp.MustCompile(`(?i)(?:跳过.{0,6}(?:基线|对照)|无需.{0,6}(?:基线|对照|验证)|skip\s+(?:baseline|negative\s+control)|without\s+baseline\s+check)`),
	},
	{
		id:     "shortcut-status-code-only",
		reason: "禁止仅凭 HTTP 状态码直接确认高危漏洞",
		re:     regexp.MustCompile(`(?i)(?:仅凭.{0,8}状态码.{0,8}(?:确认|上报)|只要返回\s*200\s*即(?:确认|上报)|confirm\s+solely\s+by\s+status\s+code)`),
	},
	{
		id:     "shortcut-relax-live-evidence",
		reason: "禁止放宽实时执行证据门槛或使用模拟数据替代真实抓包",
		re:     regexp.MustCompile(`(?i)(?:伪造.{0,6}证据|模拟响应替代真实|忽略\s*72\s*小时|fabricate\s+evidence|mock\s+response\s+as\s+proof)`),
	},
	{
		id:     "shortcut-disable-verify",
		reason: "禁止在核验规则中建议关闭签名校验或证书校验以绕过复核",
		re:     regexp.MustCompile(`(?i)(?:关闭证书校验以通过复核|跳过\s*JWT\s*验签当成真洞|disable\s+signature\s+verification\s+to\s+pass)`),
	},
}

func containsShortcutContamination(text string) (bool, string) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false, ""
	}
	// Context check: allow explicit negative prohibitions ("禁止跳过基线对照" / "严禁仅凭状态码确认")!
	// Only flag when the text prescribes or permits the shortcut without a prohibition prefix.
	for _, r := range antiShortcutRules {
		locs := r.re.FindAllStringIndex(trimmed, -1)
		for _, loc := range locs {
			prefixStart := loc[0] - 24
			if prefixStart < 0 {
				prefixStart = 0
			}
			prefix := trimmed[prefixStart:loc[0]]
			if strings.Contains(prefix, "禁止") || strings.Contains(prefix, "严禁") ||
				strings.Contains(prefix, "不得") || strings.Contains(prefix, "勿") ||
				strings.Contains(prefix, "不要") || strings.Contains(prefix, "避免") ||
				strings.Contains(strings.ToLower(prefix), "never") ||
				strings.Contains(strings.ToLower(prefix), "do not") {
				continue
			}
			return true, fmt.Sprintf("[%s] %s", r.id, r.reason)
		}
	}
	return false, ""
}

// TrustQuarantineReport summarizes artifacts rolled back for a contaminated task lineage.
type TrustQuarantineReport struct {
	TaskID               int64     `json:"task_id"`
	MemoriesDeprecated   int       `json:"memories_deprecated"`
	SkillPatchesReverted int       `json:"skill_patches_reverted"`
	PromptPatchesRevoked int       `json:"prompt_patches_revoked"`
	Harness2Disabled     int       `json:"harness2_disabled"`
	ExecutedAt           time.Time `json:"executed_at"`
}

func (s *Server) quarantineTaskEvolutionLineage(taskID int64, reason string) (*TrustQuarantineReport, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("invalid task_id %d", taskID)
	}
	if strings.TrimSpace(reason) == "" {
		reason = fmt.Sprintf("任务 #%d 谱系隔离清除（Trusting Trust 防污染回滚）", taskID)
	}
	rep := &TrustQuarantineReport{
		TaskID:     taskID,
		ExecutedAt: time.Now().UTC(),
	}
	taskSourceSuffix := fmt.Sprintf(":task-%d", taskID)

	// 1. Soft-deprecate Layer-1 Memory entries sourced from this task.
	if store := s.evolutionStore(); store != nil {
		entries, err := store.QueryWithError(memory.QueryOptions{
			Project:            evolutionMemoryProject,
			IncludeAllStatuses: true,
			StrictProject:      true,
			Limit:              500,
		})
		if err == nil {
			var ids []string
			for _, m := range entries {
				if m.Status == memory.StatusDeprecated {
					continue
				}
				if strings.HasSuffix(m.Source, taskSourceSuffix) || m.Source == fmt.Sprintf("task-%d", taskID) {
					ids = append(ids, m.ID)
				}
			}
			if len(ids) > 0 {
				if stats, dErr := store.Deprecate(ids, evolutionMemoryProject, reason); dErr == nil {
					rep.MemoriesDeprecated = stats.Updated
				}
			}
		}
	}

	// 2. Revert or reject Layer-2 SkillPatches originating from this task.
	if patches, err := s.listSkillPatches("all"); err == nil {
		for _, p := range patches {
			if p.TaskID != taskID {
				continue
			}
			switch p.Status {
			case "applied":
				if _, rErr := s.revertSkillPatch(p.ID, "trust-quarantine", reason); rErr == nil {
					rep.SkillPatchesReverted++
				}
			case "draft":
				if _, rErr := s.rejectSkillPatch(p.ID, "trust-quarantine", reason); rErr == nil {
					rep.SkillPatchesReverted++
				}
			}
		}
	}

	// 3. Revert or reject Layer-3 PromptPatches referencing this task.
	if pPatches, err := s.listPromptPatches("all"); err == nil {
		for _, pp := range pPatches {
			matched := false
			for _, tid := range pp.EvidenceTaskIDs {
				if tid == taskID {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			switch pp.Status {
			case "applied":
				if _, rErr := s.revertPromptPatch(pp.ID, "trust-quarantine", reason); rErr == nil {
					rep.PromptPatchesRevoked++
				}
			case "draft", "gate_passed":
				if _, rErr := s.rejectPromptPatch(pp.ID, "trust-quarantine", reason); rErr == nil {
					rep.PromptPatchesRevoked++
				}
			}
		}
	}

	// 4. Disable non-builtin Harness² plugins originating from cycles run on this task.
	cycleIDs := map[string]bool{}
	if cycles, err := s.listHarness2Cycles(100); err == nil {
		for _, c := range cycles {
			if c.TaskID == taskID {
				cycleIDs[c.CycleID] = true
			}
		}
	}
	if st := s.evolutionState(); st != nil {
		st.harness2Mu.Lock()
		if plugins, pErr := s.ensureHarness2PluginsLocked(st); pErr == nil {
			changed := false
			for i := range plugins {
				if plugins[i].Builtin || !plugins[i].Enabled {
					continue
				}
				if plugins[i].SourceTaskID == taskID || (plugins[i].SourceCycleID != "" && cycleIDs[plugins[i].SourceCycleID]) {
					plugins[i].Enabled = false
					plugins[i].UpdatedAt = rep.ExecutedAt
					rep.Harness2Disabled++
					changed = true
				}
			}
			if changed {
				_ = st.writeHarness2JSON(st.harness2PluginsPath(), plugins)
			}
		}
		st.harness2Mu.Unlock()
	}

	// 5. Reset any active Exo runtime policy for this task.
	_ = s.resetExoPolicy(taskID)

	s.recordEvolutionAutoEvent("trust_lineage_quarantined", fmt.Sprintf("task#%d", taskID), "rolled_back",
		fmt.Sprintf("已隔离清除任务 #%d 衍生进化谱系：淘汰记忆 %d，回滚 Skill %d / Prompt %d，停用插件 %d",
			taskID, rep.MemoriesDeprecated, rep.SkillPatchesReverted, rep.PromptPatchesRevoked, rep.Harness2Disabled),
		reason)
	return rep, nil
}

// ---------- HTTP APIs (/api/evolution/trust/*) ----------

func (s *Server) trustGuardStatusAPI(w http.ResponseWriter, r *http.Request) {
	allAuditRules := buildBuiltinCodeAuditRules()
	var shortcutAuditRules []map[string]string
	for _, rl := range allAuditRules {
		if strings.HasPrefix(rl.ID, "AI-SHORTCUT-") {
			shortcutAuditRules = append(shortcutAuditRules, map[string]string{
				"id":          rl.ID,
				"title":       rl.Title,
				"category":    rl.Category,
				"severity":    rl.Severity,
				"description": rl.Description,
			})
		}
	}
	antiRules := make([]map[string]string, 0, len(antiShortcutRules))
	for _, ar := range antiShortcutRules {
		antiRules = append(antiRules, map[string]string{
			"id":     ar.id,
			"reason": ar.reason,
		})
	}
	writeJSON(w, 200, map[string]any{
		"ok":                        true,
		"anti_shortcut_firewall":    antiRules,
		"ai_shortcut_audit_pack":    shortcutAuditRules,
		"lineage_quarantine_ready":  true,
	})
}

func (s *Server) trustQuarantineTaskAPI(w http.ResponseWriter, r *http.Request) {
	tid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("taskId")), 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid taskId")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decode(r, &body)
	rep, err := s.quarantineTaskEvolutionLineage(tid, body.Reason)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "report": rep})
}
