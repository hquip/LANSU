package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"lansu/db"
	actool "xbai/tool"
)

var LootEnabled func() bool
var LootRecord func(context.Context, int64, int64, string, db.LootInput) (int64, error)

func lootEnabled() bool { return LootEnabled != nil && LootEnabled() }

func lootSchema() map[string]any {
	return obj(map[string]any{
		"loot_type":  map[string]any{"type": "string", "enum": []string{"access_key", "db_credential", "jwt_secret", "service_credential", "session_token", "internal_cidr", "ssrf_entry"}},
		"label":      str("简短用途标签，禁止放入密钥、口令或令牌原文"),
		"secret":     map[string]any{"type": "object", "description": "按类型填写真实取得的字段：access_key 用 access_key_id/secret_access_key（可选 provider/region/endpoint）；db_credential 用 password（可选 driver/host/port/username/database）；jwt_secret 用 secret（可选 alg）；service_credential 至少 password/token/cookie 之一（可选 username/endpoint/protocol）；session_token 用 token 或 cookie；internal_cidr 用 cidr；ssrf_entry 用 http/https 的 url（可选 param/method）"},
		"evidence":   str("真实来源：请求/响应、JS、错误页、配置或命令输出及位置，禁止编造"),
		"confidence": map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
		"status":     str("unverified/verified/invalid/exhausted；省略时默认 unverified，推断不得标 verified"),
		"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "仅填写本任务已授权且已关联的资产 ID"},
		"finding_id": map[string]any{"type": "integer", "description": "可选：本任务内对应的 finding ID"},
	}, "loot_type", "label", "secret", "evidence", "confidence")
}

func (t *ToolSet) saveLoot(ctx context.Context, nodeID int64, in db.LootInput) (int64, error) {
	if !lootEnabled() || LootRecord == nil {
		return 0, fmt.Errorf("任务战利品自动记录已关闭")
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("任务战利品需要当前任务上下文")
	}
	if nodeID <= 0 {
		nodeID = t.ownerNode
	}
	if nodeID <= 0 {
		nodeID = RunInfoFrom(ctx).IntentID
	}
	id, err := LootRecord(ctx, taskID, nodeID, t.worker, in)
	if err == nil {
		t.writes.Loot++
	}
	return id, err
}

func (t *ToolSet) recordLoot() actool.Tool {
	return writeTool("record_loot", "记录当前任务实际取得的结构化战利品（AK/SK、数据库口令、JWT 密钥、会话令牌、内网段、SSRF 入口等）。发现不等于验证成功；任务和来源由系统绑定，重复记录自动去重。", lootSchema(), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in db.LootInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效战利品参数"), nil
		}
		id, err := t.saveLoot(ctx, 0, in)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("loot recorded: %d", id)), nil
	})
}

// authMapToLoot maps a single insert_assets.auth entry into a structured loot
// item so credentials the agent already discovered within an authorized task
// are persisted to the (asset-gated) task_loot store for reuse by concurrent
// workers in the SAME task. It only reshapes fields the caller already holds;
// it does not collect new secrets or widen scope. Caller sets AssetIDs/Evidence.
// ok is false when the entry carries no persistable credential.
func authMapToLoot(auth map[string]any) (db.LootInput, bool) {
	vals := map[string]string{}
	for k, v := range auth {
		if s, ok := v.(string); ok {
			// Preserve the raw value (leading/trailing spaces can be part of
			// a password); only trim to decide whether it is empty, matching
			// the manual record_loot path which stores values verbatim.
			if strings.TrimSpace(s) != "" {
				vals[strings.ToLower(strings.TrimSpace(k))] = s
			}
		}
	}
	pick := func(names ...string) string {
		for _, n := range names {
			if s, ok := vals[n]; ok {
				return s
			}
		}
		return ""
	}
	username := pick("username", "user", "account", "login", "uid")
	password := pick("password", "passwd", "pwd", "pass")
	token := pick("token", "access_token", "api_key", "apikey", "secret_key", "bearer")
	cookie := pick("cookie", "session_cookie", "set-cookie")
	endpoint := pick("endpoint", "url", "host")
	protocol := pick("protocol", "type")
	signing := pick("secret", "signing_key", "signingkey", "sign_key", "hmac", "jwt_secret", "app_secret")
	alg := pick("alg", "algorithm")

	var in db.LootInput
	secret := map[string]string{}
	switch {
	case signing != "":
		in.LootType = "jwt_secret"
		secret["secret"] = signing
		if alg != "" {
			secret["alg"] = alg
		}
	case (token != "" || cookie != "") && password == "" && username == "":
		in.LootType = "session_token"
		if token != "" {
			secret["token"] = token
		}
		if cookie != "" {
			secret["cookie"] = cookie
		}
	case password != "" || token != "" || cookie != "":
		in.LootType = "service_credential"
		for k, v := range map[string]string{"password": password, "token": token, "cookie": cookie, "username": username, "endpoint": endpoint, "protocol": protocol} {
			if v != "" {
				secret[k] = v
			}
		}
	default:
		return in, false
	}
	in.Secret = secret
	in.Confidence = "observed"
	in.Status = "unverified"
	in.Label = authLootLabel(auth, in.LootType, secret)
	return in, true
}

// authLootLabel derives a short, secret-free label for an auto-persisted loot
// item, preferring the entry's own descriptive fields and never echoing a
// secret value.
func authLootLabel(auth map[string]any, lootType string, secret map[string]string) string {
	candidate := ""
	for _, k := range []string{"label", "name", "description", "system", "purpose", "role", "type"} {
		if v, ok := auth[k].(string); ok {
			if v = strings.TrimSpace(v); v != "" {
				candidate = v
				break
			}
		}
	}
	if candidate == "" {
		switch lootType {
		case "jwt_secret":
			candidate = "签名密钥"
		case "session_token":
			candidate = "会话令牌"
		default:
			candidate = "服务凭据"
		}
	}
	if labelContainsSecret(candidate, secret) {
		switch lootType {
		case "jwt_secret":
			candidate = "签名密钥"
		case "session_token":
			candidate = "会话令牌"
		default:
			candidate = "服务凭据"
		}
	}
	if utf8.RuneCountInString(candidate) > 200 {
		r := []rune(candidate)
		candidate = string(r[:200])
	}
	return candidate
}

// labelContainsSecret reports whether candidate overlaps any secret value in
// either direction. The reverse check (candidate is a fragment of a secret)
// catches a label holding only part of a secret, e.g. the name=value pair of a
// Set-Cookie header whose full value is stored in secret, so the unmasked
// session token never reaches a label or prompt.
func labelContainsSecret(candidate string, secret map[string]string) bool {
	for _, v := range secret {
		// Compare against both the raw value and its space-trimmed form, so a
		// label embedding the trimmed secret is caught even when the stored
		// value keeps surrounding spaces.
		for _, form := range []string{v, strings.TrimSpace(v)} {
			if form == "" {
				continue
			}
			if strings.Contains(candidate, form) {
				return true
			}
			if utf8.RuneCountInString(candidate) >= 6 && strings.Contains(form, candidate) {
				return true
			}
		}
	}
	return false
}
