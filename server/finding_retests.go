package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	actool "xbai/tool"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "复测补充说明最多 4000 个字符")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "漏洞复测 Agent 不存在或未启用，请在 Agent 管理中配置 retester")
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			writeErr(w, 409, "请为复测 Agent 启用并绑定工具："+key)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "服务正在停止")
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.Tool {
	return []actool.Tool{
		roTool("get_finding_retest_context", "读取当前复测会话关联的漏洞证据快照、复测状态、补充说明与当前任务约束。无参数，只能读取本会话。",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("当前会话未关联复测记录，请从漏洞详情发起复测"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				reviewID, _, reviewErr := s.reviewContext(ctx)
				var verification any
				var reviewIdentities []map[string]any
				if reviewErr == nil && f != nil && f.TaskID != nil {
					if profiles, e := s.identityStore(ctx).List(ctx, *f.TaskID); e == nil {
						for _, p := range profiles {
							reviewIdentities = append(reviewIdentities, map[string]any{"id": p.ID, "label": p.Label, "origin": p.Origin, "state": p.State, "role": p.Role, "valid_until": p.ValidUntil})
						}
					}
				}
				if reviewErr == nil {
					value, e := s.m.pg.FindingVerification(ctx, reviewID)
					if e == nil {
						for i := range value.Snapshots {
							value.Snapshots[i].Content = ""
						}
						verification = value
					}
				}
				if reviewErr == nil {
					r.Snapshot = slimReviewSnapshot(r.Snapshot)
				}
				return jsonResult(map[string]any{"retest": r, "current_constraints": constraints, "verification_review": reviewErr == nil, "verification": verification, "review_identities": reviewIdentities, "review_instructions": "verification_review=true 时先 get_finding_validation，再 read_finding_validation_evidence 阅读对照与证明，保存 record_finding_verification；不要另存 record_finding_retest_result，不重复上报或自行扩大探测。仅当唯一缺口是一条独立只读读回或对照基线时，可用 review_identities 中已验证身份调用一次 " + findingReprobeToolName + "；补证不是默认步骤，仍需独立 baseline 与反证，否则 inconclusive。"})
			}),
		wrTool("record_finding_retest_result", "为当前复测会话保存唯一结论；原漏洞证据与报告保持不变。会话成功结束且结论为 fixed 时，系统自动将漏洞状态改为已修复；其他结论保留原状态。必须提供本次实际检查的证据，无法确认时写明阻塞原因。",
			objSchema(map[string]any{
				"verdict":       map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":       strParam("本次复测结论摘要"),
				"evidence":      strParam("Markdown：本次实际步骤、观察、对照、结论依据；无法确认则列出已检查内容和阻塞原因"),
				"evidence_refs": map[string]any{"type": "array", "maxItems": 8, "items": objSchema(map[string]any{"kind": strParam("command/conversation_command/traffic"), "id": strParam("当前轮实际证据ID"), "role": strParam("baseline/proof/supporting")}, "kind", "id", "role"), "description": "任务流程发起的已复现/已修复结论必须引用本轮真实正常对照与证明"},
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string             `json:"verdict"`
					Summary  string             `json:"summary"`
					Evidence string             `json:"evidence"`
					Refs     []db.ValidationRef `json:"evidence_refs"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if _, _, e := s.reviewContext(ctx); e == nil {
					return actool.Errorf("独立证据复核只可保存 record_finding_verification，不能改漏洞修复状态"), nil
				}
				ret, e := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if e != nil || ret == nil {
					return actool.Errorf("未绑定复现或复测记录"), nil
				}
				if ret.Purpose == "reproduce" && a.Verdict == "fixed" {
					return actool.Errorf("首次复现不能标记已修复；无法确认用 inconclusive"), nil
				}
				if ret.Purpose == "reproduce" && a.Verdict == "reproduced" {
					f, e := s.m.pg.GetFinding(ret.FindingID)
					if e != nil || f == nil || (f.VerificationState != "evidence_ready" && f.VerificationState != "confirmed") {
						return actool.Errorf("先用submit_finding_validation提交真实正常对照和证明，再保存已复现结论"), nil
					}
				}
				if ret.TaskStepID != nil && (a.Verdict == "fixed" || a.Verdict == "reproduced") {
					snapshots, e := s.evidenceStore().ValidationTraffic(ctx, ret.FindingID, a.Refs)
					if e != nil {
						return actool.Errorf("流程复现/复测需本轮真实证据: " + e.Error()), nil
					}
					if _, e = s.m.pg.RetestExecutionEvidence(ctx, ret, a.Refs, snapshots); e != nil {
						return actool.Errorf(e.Error()), nil
					}
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.Spec().Parameters)
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Spec().Name, t.Spec().Description, schema, bindings); err != nil {
			return err
		}
		if properties, ok := t.Spec().Parameters["properties"].(map[string]any); ok {
			if refs, exists := properties["evidence_refs"]; exists {
				definition, _ := json.Marshal(refs)
				if err := s.m.pg.EnsureToolParameter(t.Spec().Name, "evidence_refs", definition); err != nil {
					return err
				}
			}
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'漏洞复测','从漏洞详情手动启动，读取原证据并保存独立复测结论。','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'内置默认','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) finishRetest(id int64, status, reason string) {
	defer s.finishVerificationReview(id)
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
	}
}

const (
	reviewEvidencePreviewRunes = 1500
	reviewPreGraderRunes       = 600
)

// slimReviewSnapshot drops the finding's full Markdown report and caps its free-text
// evidence excerpt for independent review. The authoritative baseline/proof evidence is
// still read byte-for-byte (with sha256) via read_finding_validation_evidence, and
// assets/constraints are untouched, so nothing affecting authenticity or scope is lost.
func slimReviewSnapshot(raw json.RawMessage) json.RawMessage {
	var snap map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &snap) != nil || len(snap["finding"]) == 0 {
		return raw
	}
	var finding map[string]any
	if json.Unmarshal(snap["finding"], &finding) != nil || finding == nil {
		return raw
	}
	delete(finding, "report")
	if ev, ok := finding["evidence"].(string); ok {
		finding["evidence"] = trimReviewText(ev, reviewEvidencePreviewRunes)
	}
	nf, err := json.Marshal(finding)
	if err != nil {
		return raw
	}
	snap["finding"] = nf
	out, err := json.Marshal(snap)
	if err != nil {
		return raw
	}
	return out
}

func trimReviewText(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…[已截断；完整证据以 read_finding_validation_evidence 为准]"
}
