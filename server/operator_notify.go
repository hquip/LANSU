package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"lansu/notify"
	actool "xbai/tool"
)

// OperatorAlert represents an actionable non-finding notification sent through
// the user's configured IM / Email notification channels (DingTalk, Feishu,
// WeCom, Telegram, Webhook, Email) — e.g. agent finished unauthenticated
// surfaces and needs a test account, hit captcha/MFA, awaits intercept approval,
// or paused after exhausting unattended self-correction cycles.
type OperatorAlert struct {
	TaskID     int64
	Kind       string // need_account | auth_wait | approval_needed | task_paused | need_decision | blocked | milestone
	Title      string
	Detail     string
	Target     string
	ActionPath string
	DedupeKey  string
	Cooldown   time.Duration
}

// OperatorAlertResult reports delivery outcomes for an OperatorAlert.
type OperatorAlertResult struct {
	SentChannels       int    `json:"sent_channels"`
	FailedChannels     int    `json:"failed_channels"`
	ConfiguredChannels int    `json:"configured_channels"`
	Deduped            bool   `json:"deduped,omitempty"`
	Disabled           bool   `json:"disabled,omitempty"`
	DetailURL          string `json:"detail_url,omitempty"`
}

func operatorAlertMeta(kind string) (label, severity string) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "need_account":
		return "人工协助 · 需要测试账号/登录态", "high"
	case "auth_wait":
		return "人工协助 · 需要登录认证/验证码", "high"
	case "approval_needed":
		return "人工协助 · 需要工具审批", "high"
	case "task_paused":
		return "任务状态 · 自动矫正后已暂停", "high"
	case "need_decision":
		return "人工协助 · 需要决策确认", "medium"
	case "blocked":
		return "任务阻塞 · 需要协助", "medium"
	case "milestone":
		return "任务进展 · 阶段汇报", "low"
	default:
		return "平台提醒", "medium"
	}
}

func defaultOperatorAlertPath(alert OperatorAlert) string {
	if p := strings.TrimSpace(alert.ActionPath); p != "" {
		return p
	}
	switch strings.ToLower(strings.TrimSpace(alert.Kind)) {
	case "need_account", "auth_wait":
		if alert.TaskID > 0 {
			return fmt.Sprintf("/function/identities?task=%d", alert.TaskID)
		}
		return "/function/identities"
	case "approval_needed":
		return "/system/intercept/approvals"
	default:
		if alert.TaskID > 0 {
			return fmt.Sprintf("/function/tasks/detail?id=%d", alert.TaskID)
		}
		return "/function/tasks"
	}
}

func (s *Server) sendOperatorAlertAsync(alert OperatorAlert) {
	if s == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = s.sendOperatorAlert(ctx, alert)
	}()
}

// sendOperatorAlert broadcasts an operator-facing alert across all enabled
// notification channels (respecting global notify_enabled, optional channel
// task_ids scope, and per-alert cooldown deduplication so unattended agents
// never spam the operator).
func (s *Server) sendOperatorAlert(ctx context.Context, alert OperatorAlert) OperatorAlertResult {
	var res OperatorAlertResult
	if s == nil || s.m == nil || s.m.pg == nil {
		return res
	}
	if !s.m.pg.GetBool(settingNotifyEnabled, true) {
		res.Disabled = true
		return res
	}

	cooldown := alert.Cooldown
	if cooldown <= 0 {
		switch alert.Kind {
		case "auth_wait", "approval_needed":
			cooldown = 5 * time.Minute
		default:
			cooldown = 30 * time.Minute
		}
	}
	dedupeKey := strings.TrimSpace(alert.DedupeKey)
	if dedupeKey == "" {
		dedupeKey = fmt.Sprintf("%d|%s|%s", alert.TaskID, strings.ToLower(strings.TrimSpace(alert.Kind)), strings.ToLower(strings.TrimSpace(alert.Target)))
	}
	now := time.Now()
	if prev, ok := s.opAlertCooldown.Load(dedupeKey); ok {
		if ts, ok := prev.(time.Time); ok && now.Sub(ts) < cooldown {
			res.Deduped = true
			return res
		}
	}
	// Task-wide cooldown for need_account so a multi-hundred-domain task cannot
	// bypass per-target cooldown by rotating hostnames and spamming the operator.
	taskWideKey := ""
	if alert.TaskID > 0 && strings.EqualFold(strings.TrimSpace(alert.Kind), "need_account") {
		taskWideKey = fmt.Sprintf("%d|need_account|*", alert.TaskID)
		if prev, ok := s.opAlertCooldown.Load(taskWideKey); ok {
			if ts, ok := prev.(time.Time); ok && now.Sub(ts) < 20*time.Minute {
				res.Deduped = true
				return res
			}
		}
	}

	channels, err := s.m.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[notify-op] 读取通知渠道失败: %v", err)
		return res
	}
	baseURL := ""
	if v, ok, _ := s.m.pg.GetSetting(settingNotifyPublicBaseURL); ok {
		baseURL = trimTrailingSlash(strings.TrimSpace(v))
	}
	actionPath := defaultOperatorAlertPath(alert)
	if baseURL != "" && actionPath != "" {
		res.DetailURL = baseURL + actionPath
	}

	label, severity := operatorAlertMeta(alert.Kind)
	title := strings.TrimSpace(alert.Title)
	if title == "" {
		title = label
	}
	if alert.TaskID > 0 && !strings.Contains(title, fmt.Sprintf("#%d", alert.TaskID)) {
		title = fmt.Sprintf("[任务 #%d] %s", alert.TaskID, title)
	}
	var assets []string
	if t := strings.TrimSpace(alert.Target); t != "" {
		assets = []string{t}
	}
	msg := notify.Message{
		HomeURL: baseURL,
		Items: []notify.Item{
			{
				Name:      title,
				VulnClass: label,
				Severity:  severity,
				Summary:   strings.TrimSpace(alert.Detail),
				Assets:    assets,
				DetailURL: res.DetailURL,
			},
		},
	}

	enabledMatched := 0
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		filter := notify.ParseFilter(ch.Filter)
		if alert.TaskID > 0 && len(filter.TaskIDs) > 0 && !slices.Contains(filter.TaskIDs, alert.TaskID) {
			continue
		}
		enabledMatched++
		adapter, ok := notify.Get(ch.Kind)
		if !ok {
			res.FailedChannels++
			continue
		}
		var cfg map[string]any
		if len(ch.Config) > 0 {
			_ = json.Unmarshal(ch.Config, &cfg)
		}
		if cfg == nil {
			cfg = map[string]any{}
		}
		sendCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, sendErr := adapter.Send(sendCtx, cfg, msg)
		cancel()
		if sendErr != nil {
			res.FailedChannels++
			log.Printf("[notify-op] 推送失败 channel=%d kind=%s alert=%s: %v", ch.ID, ch.Kind, alert.Kind, sendErr)
			continue
		}
		res.SentChannels++
	}
	res.ConfiguredChannels = enabledMatched
	if res.SentChannels > 0 {
		s.opAlertCooldown.Store(dedupeKey, now)
		if taskWideKey != "" {
			s.opAlertCooldown.Store(taskWideKey, now)
		}
	}
	return res
}

// notifyOperatorTool lets Planner / Workers / Pentest / Auto proactively alert
// the operator via IM / Email push channels (e.g. after exhausting unauthenticated
// surfaces and discovering high-value logged-in endpoints that need a test
// account) WITHOUT blocking execution.
func (s *Server) notifyOperatorTool() actool.Tool {
	return wrTool(
		"notify_operator",
		"向操作员推送实时提醒（经系统「通知推送」已配渠道：钉钉/飞书/企微/Telegram/Webhook/邮件，并在任务流水高亮显示）。适用场景：① 未授权面已测完或发现高价值登录后业务功能但当前无测试账号时传 kind=\"need_account\"（写明目标 URL、功能点、所需账号角色，并提示用户在「登录身份」页录入）；② 遇验证码/人机/环境缺失阻塞传 kind=\"blocked\"；③ 需要范围或高风险决策传 kind=\"need_decision\"；④ 阶段性重要线索汇报传 kind=\"milestone\"。本工具是非阻塞的：发送提醒后不要原地干等，应立即转向其它未测未登录面或新产品线；严禁在内容中夹带明文密码、Cookie 或 Token。",
		objSchema(map[string]any{
			"kind": map[string]any{
				"type":        "string",
				"enum":        []string{"need_account", "need_decision", "blocked", "milestone"},
				"description": "提醒类型：need_account（需要登录账号/Cookie/Token）、need_decision（需要拍板）、blocked（阻塞求助）、milestone（重要进展）",
			},
			"title":  strParam("简短标题（例如：Google Cloud / Kaggle 需要测试账号以继续深挖登录后越权）"),
			"detail": strParam("具体说明：已测完哪些未授权面、发现了什么高价值入口、需要操作员提供什么账号/角色或做什么决策（不含明文凭据）"),
			"target": strParam("可选：涉及的目标域名或入口 URL"),
		}, "kind", "title", "detail"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var input struct {
				Kind   string `json:"kind"`
				Title  string `json:"title"`
				Detail string `json:"detail"`
				Target string `json:"target"`
			}
			if err := json.Unmarshal(raw, &input); err != nil {
				return actool.Errorf("参数格式错误"), nil
			}
			input.Kind = strings.ToLower(strings.TrimSpace(input.Kind))
			input.Title = strings.TrimSpace(input.Title)
			input.Detail = strings.TrimSpace(input.Detail)
			input.Target = strings.TrimSpace(input.Target)
			switch input.Kind {
			case "need_account", "need_decision", "blocked", "milestone":
			default:
				return actool.Errorf("kind 仅支持 need_account / need_decision / blocked / milestone"), nil
			}
			if input.Title == "" || input.Detail == "" {
				return actool.Errorf("title 和 detail 不能为空"), nil
			}

			info := agent.RunInfoFrom(ctx)
			taskID := info.TaskID
			if input.Kind == "need_account" && taskID > 0 && s.m != nil {
				if task := s.m.ResolveTask(fmt.Sprint(taskID)); task != nil {
					texts := []string{task.Description, task.Goal}
					if task.Store != nil {
						if hints, err := task.Store.ListByKind(db.KindHint, 50); err == nil {
							for _, h := range hints {
								if h != nil && (h.State == "" || h.State == "active") {
									texts = append(texts, string(h.Payload))
								}
							}
						}
					}
					if snippet, forbidden := agent.OperatorForbidsAccountPrompt(texts...); forbidden {
						return actool.Errorf(fmt.Sprintf("已拦截 need_account 索要账号提醒（未发送通知）：操作员已明确授权自行创建/自行注册账号并禁止再询问（依据：%s）。有注册入口请直接自行注册测试账号并复用；无注册入口的管理后台请自行通过认证绕过/弱口令/注入/密钥泄露推进，或立即转向其它可打穿目标，严禁再调用 notify_operator(need_account)。", snippet)), nil
					}
				}
			}
			convID := intercept.ConvIDFromContext(ctx)
			agentKey := "planner"
			if info.IntentID > 0 {
				agentKey = "worker"
			} else if convID > 0 && s.m != nil && s.m.pg != nil {
				if c, err := s.m.pg.GetConversation(convID); err == nil && c != nil && c.AgentKey != "" {
					agentKey = c.AgentKey
				}
			}

			res := s.sendOperatorAlert(ctx, OperatorAlert{
				TaskID: taskID,
				Kind:   input.Kind,
				Title:  input.Title,
				Detail: input.Detail,
				Target: input.Target,
			})

			label, _ := operatorAlertMeta(input.Kind)
			summary := fmt.Sprintf("【%s】%s — %s", label, input.Title, input.Detail)
			if input.Target != "" {
				summary += fmt.Sprintf("（目标：%s）", input.Target)
			}
			meta, _ := json.Marshal(map[string]any{
				"operator_alert": map[string]any{
					"kind":                input.Kind,
					"title":               input.Title,
					"target":              input.Target,
					"sent_channels":       res.SentChannels,
					"configured_channels": res.ConfiguredChannels,
					"deduped":             res.Deduped,
					"detail_url":          res.DetailURL,
				},
			})
			act := db.Activity{Worker: agentKey, Kind: "progress", Summary: summary, Metadata: meta}
			if taskID > 0 && s.m != nil {
				if task := s.m.ResolveTask(fmt.Sprint(taskID)); task != nil {
					if s.engine != nil {
						s.engine.emitActivity(task, act)
					} else {
						_, _ = task.Store.AppendActivity(act)
					}
				}
				if s.m.pg != nil {
					var ctrlConv int64
					if s.m.pg.QueryRowContext(ctx, "SELECT conversation_id FROM agent_task_runs WHERE task_id=$1", taskID).Scan(&ctrlConv) == nil && ctrlConv > 0 {
						_, _ = s.m.pg.AppendConvActivity(ctrlConv, act)
					}
				}
			} else if convID > 0 && s.m != nil && s.m.pg != nil {
				_, _ = s.m.pg.AppendConvActivity(convID, act)
			}

			nextStep := "提醒已发出，不要原地阻塞干等：请立即继续推进其它不依赖该条件的未登录面或新产品线；若为账号请求，后续轮次检查 auth_list_identities 出现已验证身份后即可自动续打登录后功能。"
			if res.ConfiguredChannels == 0 && !res.Deduped && !res.Disabled {
				nextStep = "提醒已写入任务与对话记录（当前未配置外部 IM/邮件推送渠道，用户可在「通知推送」页配置钉钉/飞书/企微/Telegram/邮件以接收实时手机推送）；请继续推进其它不依赖该条件的未登录面或新产品线。"
			}
			return jsonResult(map[string]any{
				"ok":                  true,
				"kind":                input.Kind,
				"sent_channels":       res.SentChannels,
				"failed_channels":     res.FailedChannels,
				"configured_channels": res.ConfiguredChannels,
				"deduped":             res.Deduped,
				"disabled":            res.Disabled,
				"detail_url":          res.DetailURL,
				"next_step":           nextStep,
			})
		},
	)
}

func (s *Server) seedOperatorNotifyToolBindings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	def := s.notifyOperatorTool()
	roles := []string{
		"auto", "mainagent", "planner", "worker", "pentest",
		"auth_logic_tester", "injection_tester", "client_xss_tester",
	}
	bindings, _ := json.Marshal(roles)
	schema, _ := json.Marshal(def.Spec().Parameters)
	if err := s.m.pg.SeedTool(def.Spec().Name, def.Spec().Description, schema, bindings); err != nil {
		log.Printf("[notify-op] seed notify_operator tool failed: %v", err)
	}
	if !s.m.pg.GetBool("notify_operator_tool_bound_v1", false) {
		for _, role := range roles {
			_, _ = s.m.pg.Exec(`
UPDATE tools
SET agents = (
  SELECT jsonb_agg(DISTINCT elem)
  FROM jsonb_array_elements_text(COALESCE(agents, '[]'::jsonb) || jsonb_build_array($2::text)) AS elem
)
WHERE key = $1 AND NOT (COALESCE(agents, '[]'::jsonb) ? $2)`, def.Spec().Name, role)
		}
		_ = s.m.pg.SetBool("notify_operator_tool_bound_v1", true)
	}
}
