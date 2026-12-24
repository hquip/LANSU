package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"lansu/db"
	"xbai/hook"
	"xbai/llm"
	actool "xbai/tool"
)

var LootEnabled func() bool
var LootRecord func(context.Context, int64, int64, string, db.LootInput) (int64, error)
var LootUpdateStatus func(context.Context, int64, int64, string) error
var LootList func(context.Context, db.LootFilter) (*db.LootPage, error)

func lootEnabled() bool { return LootEnabled != nil && LootEnabled() }

func lootSchema() map[string]any {
	return obj(map[string]any{
		"loot_type":  map[string]any{"type": "string", "enum": []string{"access_key", "db_credential", "jwt_secret", "service_credential", "session_token", "internal_cidr", "ssrf_entry"}},
		"label":      str("简短用途标签，禁止放入密钥、口令或令牌原文"),
		"secret":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "每个值都必须是字符串（数字/端口等请转成字符串，如 \"5432\"）。按类型填写真实取得的字段：access_key 用 access_key_id/secret_access_key（可选 provider/region/endpoint）；db_credential 用 password（可选 driver/host/port/username/database）；jwt_secret 用 secret（可选 alg）；service_credential 至少 password/token/cookie 之一（可选 username/endpoint/protocol）；session_token 用 token 或 cookie；internal_cidr 用 cidr；ssrf_entry 用 http/https 的 url（可选 param/method）"},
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
	// Redact a worker-supplied label that embeds a secret value (e.g. a
	// Set-Cookie fragment) so an unmasked credential never reaches the label
	// column, prompts or loot search. Mirror paths already pass a safe label, so
	// this is idempotent for them.
	in.Label = safeLootLabel(in.Label, in.LootType, in.Secret)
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

func (t *ToolSet) listLoot() actool.Tool {
	return readTool("list_loot", "查询当前任务已记录的结构化战利品（task_loot），返回 ID、类型、标签、明文 secret、证据来源、关联资产 ID 与核验状态。核验 unverified 凭据或复盘已收割凭据前先调本工具，再结合 update_loot 标记 verified/invalid/exhausted。", obj(map[string]any{
		"status":    map[string]any{"type": "string", "enum": []string{"", "unverified", "verified", "invalid", "exhausted"}, "description": "可选：按核验状态过滤"},
		"loot_type": map[string]any{"type": "string", "enum": []string{"", "access_key", "db_credential", "jwt_secret", "service_credential", "session_token", "internal_cidr", "ssrf_entry"}, "description": "可选：按战利品类型过滤"},
		"query":     str("可选：按标签/证据/worker 关键字过滤"),
		"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "description": "可选：单页条数，默认 25，上限 100"},
		"offset":    map[string]any{"type": "integer", "minimum": 0, "description": "可选：分页偏移"},
	}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		if !lootEnabled() || LootList == nil {
			return actool.Errorf("任务战利品记录未开启或不支持查询"), nil
		}
		var in struct {
			Status   string `json:"status"`
			LootType string `json:"loot_type"`
			Query    string `json:"query"`
			Limit    int    `json:"limit"`
			Offset   int    `json:"offset"`
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("无效战利品查询参数"), nil
			}
		}
		taskID := t.taskID
		if taskID <= 0 {
			taskID = RunInfoFrom(ctx).TaskID
		}
		if taskID <= 0 {
			return actool.Errorf("任务战利品需要当前任务上下文"), nil
		}
		page, err := LootList(ctx, db.LootFilter{
			TaskID:   taskID,
			LootType: strings.TrimSpace(in.LootType),
			Status:   strings.TrimSpace(in.Status),
			Query:    strings.TrimSpace(in.Query),
			Limit:    in.Limit,
			Offset:   in.Offset,
		})
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(page)
	})
}

func (t *ToolSet) updateLoot() actool.Tool {
	return writeTool("update_loot", "更新当前任务已有战利品（task_loot）的核验状态（verified/invalid/exhausted）。确认某条自动提取的令牌/Cookie 为无效占位串或已过期时，直接调用本工具标记 invalid，不要新建假凭据情报。", obj(map[string]any{
		"id":     idp("要更新的战利品 ID（task_loot id）"),
		"status": map[string]any{"type": "string", "enum": []string{"unverified", "verified", "invalid", "exhausted"}, "description": "目标状态：verified(真实认证可用) / invalid(无效或占位串) / exhausted(已耗尽过期)"},
	}, "id", "status"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		if !lootEnabled() || LootUpdateStatus == nil {
			return actool.Errorf("任务战利品记录未开启或不支持更新"), nil
		}
		var in struct {
			ID     json.RawMessage `json:"id"`
			Status string          `json:"status"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效战利品更新参数"), nil
		}
		id := pid(in.ID)
		if id <= 0 {
			return actool.Errorf("id 必须为正整数"), nil
		}
		taskID := t.taskID
		if taskID <= 0 {
			taskID = RunInfoFrom(ctx).TaskID
		}
		if taskID <= 0 {
			return actool.Errorf("任务战利品需要当前任务上下文"), nil
		}
		if err := LootUpdateStatus(ctx, taskID, id, in.Status); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("loot #%d status updated to %s", id, in.Status)), nil
	})
}

// authMapToLoot maps a single insert_assets.auth entry into a structured loot
// item so credentials the agent already discovered within an authorized task
// are persisted to the (asset-gated) task_loot store for reuse by concurrent
// workers in the SAME task. It only reshapes fields the caller already holds;
// it does not collect new secrets or widen scope. Caller sets AssetIDs/Evidence.
// ok is false when the entry carries no persistable credential.
func authMapToLoot(auth map[string]any) (db.LootInput, bool) {
	in, secret, ok := credentialValsToLoot(credentialVals(auth))
	if !ok {
		return in, false
	}
	in.Confidence = "observed"
	in.Status = "unverified"
	in.Label = authLootLabel(auth, in.LootType, secret)
	return in, true
}

// credentialVals flattens a credential map into lowercased-key -> raw-value
// pairs. The raw value is preserved verbatim (leading/trailing spaces can be
// part of a password); only a trimmed form decides whether it is empty, matching
// the manual record_loot path which stores values as given. Non-string values
// are skipped.
func credentialVals(m map[string]any) map[string]string {
	vals := map[string]string{}
	for k, v := range m {
		if s, ok := v.(string); ok {
			if strings.TrimSpace(s) != "" {
				vals[strings.ToLower(strings.TrimSpace(k))] = s
			}
		}
	}
	return vals
}

// credentialValsToLoot maps already-held credential fields into a structured
// loot item's type + secret. It only reshapes fields the caller already holds;
// it collects no new secrets and widens no scope. ok is false when the fields
// carry no persistable credential. The caller sets label/confidence/status and
// asset/evidence provenance.
func credentialValsToLoot(vals map[string]string) (db.LootInput, map[string]string, bool) {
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
	signing := pick("secret", "signing_key", "signingkey", "sign_key", "hmac", "hmac_secret", "hmac_key", "signature_secret", "jwt_secret", "app_secret", "api_secret")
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
		return in, nil, false
	}
	in.Secret = secret
	return in, secret, true
}

// intelCredentialToLoot maps a record_intelligence / record_fact credential item
// into a structured loot item so credentials the agent reports as intelligence —
// without ever calling insert_assets or record_loot — still land in the
// (asset-gated) task_loot store for reuse by concurrent workers in the SAME task.
// The intelligence content is a JSON object of the credential fields; only those
// the caller already holds are reshaped, collecting no new secrets and widening no
// scope. ok is false when the item is not a parseable credential. asset
// provenance is carried straight from the intelligence item's own asset_ids, so
// the loot is gated to exactly the assets the intelligence was already scoped to.
func intelCredentialToLoot(in db.IntelligenceInput) (db.LootInput, bool) {
	if strings.TrimSpace(in.Kind) != "credential" {
		return db.LootInput{}, false
	}
	var fields map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(in.Content)), &fields) != nil || len(fields) == 0 {
		return db.LootInput{}, false
	}
	loot, secret, ok := credentialValsToLoot(credentialVals(fields))
	if !ok {
		return db.LootInput{}, false
	}
	// confidence/status must satisfy the loot store; skip rather than record an
	// item the loot normalizer would reject. Intelligence credentials only ever
	// carry unverified/verified/invalid, all valid loot statuses.
	if in.Confidence != "observed" && in.Confidence != "inferred" {
		return db.LootInput{}, false
	}
	loot.Confidence = in.Confidence
	loot.Status = strings.TrimSpace(in.Status)
	if loot.Status == "" {
		loot.Status = "unverified"
	}
	if !db.ValidLootStatus(loot.Status) {
		return db.LootInput{}, false
	}
	loot.AssetIDs = in.AssetIDs
	loot.Evidence = strings.TrimSpace(in.Evidence)
	// Reuse the secret-free label derivation, feeding the intelligence title as
	// the label candidate so an unmasked secret never reaches the loot label.
	loot.Label = authLootLabel(map[string]any{"label": in.Title}, loot.LootType, secret)
	return loot, true
}

// mirrorCredentialLoot best-effort persists a credential reported via
// record_intelligence / record_fact into task_loot. It is a no-op when loot
// recording is off or the item is not a parseable credential, and it never fails
// the originating intelligence write (the credential is already saved there).
func (t *ToolSet) mirrorCredentialLoot(ctx context.Context, nodeID int64, in db.IntelligenceInput) {
	if !lootEnabled() {
		return
	}
	if loot, ok := intelCredentialToLoot(in); ok {
		_, _ = t.saveLoot(ctx, nodeID, loot)
	}
}

// authLootLabel derives a short, secret-free label for an auto-persisted loot
// item, preferring the entry's own descriptive fields and never echoing a
// secret value.
// lootTypeLabel is the safe, secret-free fallback label for a loot type.
func lootTypeLabel(lootType string) string {
	switch lootType {
	case "jwt_secret":
		return "签名密钥"
	case "session_token":
		return "会话令牌"
	default:
		return "服务凭据"
	}
}

// safeLootLabel redacts a worker-supplied loot label that embeds any secret
// value, replacing it with a type-based label. An empty label is left untouched
// so NormalizeLoot still rejects it as before.
func safeLootLabel(label, lootType string, secret map[string]string) string {
	if strings.TrimSpace(label) != "" && labelContainsSecret(label, secret) {
		return lootTypeLabel(lootType)
	}
	return label
}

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
		candidate = lootTypeLabel(lootType)
	}
	if labelContainsSecret(candidate, secret) {
		candidate = lootTypeLabel(lootType)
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
		// Compare against the raw value, its space-trimmed form and any embedded
		// value fragments, so a label embedding the trimmed secret or only the
		// bare value of a name=value; attr=... secret is caught.
		for _, form := range secretForms(v) {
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

// secretForms returns the comparison forms of a stored secret value: the raw
// value, its space-trimmed form, and the value fragment of each "name=value"
// segment of a ";"-separated secret. A Set-Cookie value is often stored with
// its header attributes (e.g. "SESSION=abc123def; Path=/; HttpOnly"); a label
// embedding only the bare "abc123def" matches neither the full stored string
// nor its trimmed form, so the fragment after each '=' (up to the next ';') is
// compared too. Fragments shorter than 6 runes (e.g. a "/" path) are dropped to
// avoid over-redacting labels on incidental overlap.
func secretForms(v string) []string {
	forms := []string{v}
	if t := strings.TrimSpace(v); t != v {
		forms = append(forms, t)
	}
	for idx, seg := range strings.Split(v, ";") {
		i := strings.Index(seg, "=")
		if i < 0 {
			continue
		}
		// The first "name=value" pair of a Set-Cookie string is the cookie value
		// itself (RFC 6265); only the attributes that follow carry non-secret
		// values such as Path/Domain. So skip an attribute key only after the
		// first pair — otherwise a cookie whose name happens to equal an attribute
		// name (e.g. "version=...") would leak its value past redaction.
		if idx > 0 && cookieAttrKeys[strings.ToLower(strings.TrimSpace(seg[:i]))] {
			continue
		}
		if frag := strings.TrimSpace(seg[i+1:]); utf8.RuneCountInString(frag) >= 6 {
			forms = append(forms, frag)
		}
	}
	return forms
}

// cookieAttrKeys are the standard Set-Cookie attribute names, matched
// case-insensitively so their values are never mistaken for the cookie value.
var cookieAttrKeys = map[string]bool{
	"path": true, "domain": true, "expires": true, "max-age": true,
	"samesite": true, "priority": true, "secure": true, "httponly": true,
	"partitioned": true, "version": true, "comment": true,
}

var (
	reLootSigningSecret   = regexp.MustCompile(`(?i)(?:\b(?:hmac(?:[\s_-]*sha\d+)?[\s_-]*(?:secret|key)|hmacsecret|signing[\s_-]*key|signingkey|sign[\s_-]*key|signkey|signature[\s_-]*secret|jwt[\s_-]*secret|jwtsecret|app[\s_-]*secret|appsecret|secret[\s_-]*key)|hmac(?:[\s_-]*sha\d+)?\s*(?:签名)?密钥|签名密钥)\s*(?:[:：=为是]\s*|\s+)["'\x60]([A-Za-z0-9_+=./:@!#$%&*?^~-]{6,128})["'\x60]|(?:\b(?:hmac(?:[_-]?sha\d+)?[_-]?(?:secret|key)|hmacsecret|signing[_-]?key|signingkey|sign[_-]?key|signkey|signature[_-]?secret|jwt[_-]?secret|jwtsecret|app[_-]?secret|appsecret|secret[_-]?key)|hmac(?:[\s_-]*sha\d+)?\s*(?:签名)?密钥|签名密钥)\s*[:：=为是]\s*([A-Za-z0-9_+=./:@!#$%&*?^~-]{6,128})`)
	reLootGenericSecret   = regexp.MustCompile(`(?i)(?:\b(?:secret|key)\s*[:=]\s*["'\x60]([A-Za-z0-9_+=./:@!#$%&*?^~-]{8,128})["'\x60]|密钥\s*[:：=为是]\s*["'\x60]?([A-Za-z0-9_+=./:@!#$%&*?^~-]{8,128})["'\x60]?)`)
	reLootHMACContext     = regexp.MustCompile(`(?i)(?:hmac|jwt|签名|x-admin-sign|signature)`)
	reLootNamedToken      = regexp.MustCompile(`(?i)(?:\b(?:admin[\s_-]*token|auth[\s_-]*token|access[\s_-]*token|session[\s_-]*token|api[\s_-]*token|x-admin-token|x-auth-token|x-api-key)|管理员\s*token)\s*(?:[:：=为是]\s*|\s+)["'\x60]([A-Za-z0-9_+=./:@!#$%*^~-]{8,256})["'\x60]|(?:\b(?:admin[_-]?token|auth[_-]?token|access[_-]?token|session[_-]?token|api[_-]?token|x-admin-token|x-auth-token|x-api-key)|管理员\s*token)\s*[:：=为是]\s*([A-Za-z0-9_+./:@!#$%*^~-]{8,256})`)
	reLootJSONToken       = regexp.MustCompile(`(?i)["'](token|access_token|admin_token|auth_token|session_token|jwt)["']\s*:\s*["']([A-Za-z0-9_+=./:@!#$%*^~-]{8,512})["']`)
	reLootSetCookieHeader = regexp.MustCompile(`(?i)(?:^|[\r\n\s{"\[,<])(?:"?set-cookie"?\s*:\s*(?:\[\s*)?"?|Set-Cookie\s*:\s*)([A-Za-z0-9_.-]{2,48}=[A-Za-z0-9_.%+/=:|~-]{6,256})`)
	reLootCookieHeader    = regexp.MustCompile(`(?i)(?:\bCookie\s*:\s*|(?:^|\s)(?:-b|--cookie)\s+["']?)([A-Za-z0-9_.-]*(?:sess|sid|token|auth|jwt|uid|user)[A-Za-z0-9_.-]*=[A-Za-z0-9_.%+/=:|~-]{6,256})`)
	reLootKVSessionCookie = regexp.MustCompile(`(?i)(?:['"]?(session_?id|user_?session|connect\.sid|sid|session|session_?token|auth_?cookie)['"]?\s*[:=]\s*['"\x60]([A-Za-z0-9_.%+/=:|~-]{6,256})['"\x60]|\b(session_?id|user_?session|connect\.sid|session|session_?token)=([A-Za-z0-9_.%+/=:|~-]{6,256}))`)
	reLootNetscapeCookie  = regexp.MustCompile(`(?m)^[^\s#][^\t\r\n]*\t(?:TRUE|FALSE)\t/[^\t\r\n]*\t(?:TRUE|FALSE)\t\d+\t([A-Za-z0-9_.-]{2,48})\t([A-Za-z0-9_.%+/=:|~-]{6,256})\s*$`)
	reLootBearerToken     = regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9_.:+/=-]{12,512})`)
	reLoginEndpointCall   = regexp.MustCompile(`(?i)(?:/(?:api/)?(?:login|signin|sign-in|register|signup|sign-up|auth/|oauth|token|session)\b)`)
	reAuthOutputSignal    = regexp.MustCompile(`(?i)(?:set-cookie|logged[_ -]?in|login|register|signup|session|user_?id|role["']?\s*[:=]|"username"|"email")`)
)

var nonAuthCookieNames = map[string]bool{
	// Locale / UI / cookie attributes
	"lang": true, "locale": true, "theme": true, "tz": true, "timezone": true,
	"currency": true, "country": true, "region": true,
	"path": true, "domain": true, "expires": true, "max-age": true, "samesite": true,
	"secure": true, "httponly": true, "priority": true, "partitioned": true,
	// Load balancer / CDN / WAF infrastructure cookies (not application auth sessions)
	"awsalb": true, "awsalbcors": true, "awselb": true, "awselbcors": true,
	"__cf_bm": true, "_cfuvid": true, "cf_clearance": true, "cf_use_ob": true, "cf_ob_info": true,
	"__cflb": true, "__cfduid": true, "ak_bmsc": true, "bm_sz": true, "bm_sv": true, "_abck": true,
	"datadome": true, "routeid": true, "serverid": true, "ingresscookie": true, "haproxyid": true,
	"srv_id": true, "sticky": true, "x-mapping": true,
	// Analytics / consent cookies
	"ga": true, "_ga": true, "_gid": true, "_gat": true, "_fbp": true, "_fbc": true, "_gcl_au": true,
	"gclid": true, "fbclid": true, "consent": true, "cookieconsent": true, "cookie_consent": true,
	"optanonconsent": true, "optanonalertboxclosed": true,
}

var nonAuthCookiePrefixes = []string{
	"__cf_", "cf_chl_", "awsalb", "awselb",
	"incap_ses_", "visid_incap_", "nlbi_",
	"bigipserver", "ts01",
	"_ga_", "_gat_", "_pk_", "utm_", "ph_", "optimizely", "mp_", "ajs_", "intercom-", "amplitude_",
}

func isPlaceholderLootValue(v string) bool {
	trimmed := strings.TrimSpace(v)
	low := strings.ToLower(trimmed)
	if len(low) < 6 {
		return true
	}
	// Reject query-string fragments accidentally concatenated into a token (e.g. "abc123&currency=USD").
	if strings.Contains(trimmed, "&") || strings.Contains(trimmed, "?") {
		return true
	}
	for _, marker := range []string{
		"example", "dummy", "change_me", "changeme", "placeholder",
		"your_secret", "your-secret", "your_token", "your-token",
		"redacted", "xxxx", "****", "<secret>", "<token>",
		"undefined", "null", "false", "true", "invalid", "expired",
		"fake", "bogus", "forged", "tamper", "garbage", "junk",
		"nonexist", "nosuch", "rand0m", "random", "control",
		"test_token", "testtoken", "sample", "mock",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

var reRejectedHTTPOutput = regexp.MustCompile(`(?i)(?:"status"\s*:\s*(?:30[12378]|40[0134]|429|5\d\d)\b|HTTP/\d(?:\.\d)?\s+(?:30[12378]|40[0134]|429|5\d\d)\b|CREDENTIALS_MISSING|UNAUTHENTICATED|Invalid Value|ServiceLogin|Access Denied|Unauthorized|Forbidden)`)

func isRejectedHTTPOutput(output string) bool {
	return reRejectedHTTPOutput.MatchString(output)
}

func isAuthCookiePair(pair string) bool {
	name, val, ok := strings.Cut(strings.TrimSpace(pair), "=")
	if !ok {
		return false
	}
	nameLow := strings.ToLower(strings.TrimSpace(name))
	if nameLow == "" || nonAuthCookieNames[nameLow] {
		return false
	}
	for _, pfx := range nonAuthCookiePrefixes {
		if strings.HasPrefix(nameLow, pfx) {
			return false
		}
	}
	return !isPlaceholderLootValue(val)
}

func firstSubmatch(m []string) string {
	for i := 1; i < len(m); i++ {
		if s := strings.TrimSpace(m[i]); s != "" {
			return s
		}
	}
	return ""
}

// saveLootAuto persists auto-derived loot with graceful fallback if an
// unlinked asset_id or non-matching node_id would otherwise reject the insert.
// Uses WithoutCancel + bounded timeout so credentials discovered right at a
// worker timeout/settlement boundary are still durably recorded.
func (t *ToolSet) saveLootAuto(ctx context.Context, nodeID int64, lt db.LootInput) {
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := t.saveLoot(saveCtx, nodeID, lt); err == nil {
		return
	} else {
		if len(lt.AssetIDs) > 0 {
			ltNoAssets := lt
			ltNoAssets.AssetIDs = nil
			if _, err2 := t.saveLoot(saveCtx, nodeID, ltNoAssets); err2 == nil {
				return
			} else if nodeID > 0 {
				if _, err3 := t.saveLoot(saveCtx, 0, ltNoAssets); err3 == nil {
					return
				}
			}
		} else if nodeID > 0 {
			if _, err2 := t.saveLoot(saveCtx, 0, lt); err2 == nil {
				return
			}
		}
		log.Printf("[loot-auto] save failed (type=%s label=%q): %v", lt.LootType, lt.Label, err)
	}
}

// ExtractLootFromText deterministically derives structured loot entries from
// observed fact or finding prose when the model reported a discovered signing
// key, admin/session token, session cookie, or bearer token in free text
// without explicitly calling record_loot or filling record_fact.loot.
func ExtractLootFromText(summary, detail, evidence, confidence string, assetIDs []int64, findingID int64) []db.LootInput {
	conf := strings.ToLower(strings.TrimSpace(confidence))
	if conf != "" && conf != "observed" {
		return nil
	}
	if reNegativeFactText.MatchString(strings.TrimSpace(summary)) {
		return nil
	}
	combined := strings.TrimSpace(summary + "\n" + detail + "\n" + evidence)
	if combined == "" {
		return nil
	}
	ev := strings.TrimSpace(evidence)
	if ev == "" {
		ev = trimPreview(summary, 280)
	} else {
		ev = trimPreview(ev, 400)
	}
	var out []db.LootInput
	seen := map[string]bool{}
	add := func(lt db.LootInput, dedupKey string) {
		if len(out) >= 6 || seen[dedupKey] {
			return
		}
		seen[dedupKey] = true
		lt.Confidence = "observed"
		lt.Status = "unverified"
		lt.Evidence = ev
		lt.AssetIDs = assetIDs
		if findingID > 0 {
			fid := findingID
			lt.FindingID = &fid
		}
		lt.Label = safeLootLabel(lt.Label, lt.LootType, lt.Secret)
		out = append(out, lt)
	}

	signingCount := 0
	for _, m := range reLootSigningSecret.FindAllStringSubmatch(combined, 4) {
		val := firstSubmatch(m)
		if isPlaceholderLootValue(val) {
			continue
		}
		alg := "HMAC"
		if strings.Contains(strings.ToLower(m[0]), "jwt") {
			alg = "JWT"
		}
		signingCount++
		add(db.LootInput{
			LootType: "jwt_secret",
			Label:    "自动提取签名密钥",
			Secret:   map[string]string{"secret": val, "alg": alg},
		}, "jwt_secret\x00"+val)
	}
	if signingCount == 0 && reLootHMACContext.MatchString(combined) {
		for _, m := range reLootGenericSecret.FindAllStringSubmatch(combined, 2) {
			val := firstSubmatch(m)
			if isPlaceholderLootValue(val) {
				continue
			}
			add(db.LootInput{
				LootType: "jwt_secret",
				Label:    "自动提取签名密钥",
				Secret:   map[string]string{"secret": val, "alg": "HMAC"},
			}, "jwt_secret\x00"+val)
		}
	}
	for _, m := range reLootNamedToken.FindAllStringSubmatch(combined, 4) {
		val := firstSubmatch(m)
		if isPlaceholderLootValue(val) {
			continue
		}
		label := "自动提取认证令牌"
		if strings.Contains(strings.ToLower(m[0]), "admin") || strings.Contains(m[0], "管理员") {
			label = "自动提取管理员令牌"
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    label,
			Secret:   map[string]string{"token": val},
		}, "token\x00"+val)
	}
	for _, m := range reLootJSONToken.FindAllStringSubmatch(combined, 4) {
		if len(m) < 3 {
			continue
		}
		key, val := strings.ToLower(strings.TrimSpace(m[1])), strings.TrimSpace(m[2])
		if isPlaceholderLootValue(val) {
			continue
		}
		label := "自动提取认证令牌"
		if strings.Contains(key, "admin") {
			label = "自动提取管理员令牌"
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    label,
			Secret:   map[string]string{"token": val},
		}, "token\x00"+val)
	}
	for _, m := range reLootSetCookieHeader.FindAllStringSubmatch(combined, 4) {
		cookie := firstSubmatch(m)
		if !isAuthCookiePair(cookie) {
			continue
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    "自动提取会话 Cookie",
			Secret:   map[string]string{"cookie": cookie},
		}, "cookie\x00"+cookie)
	}
	for _, m := range reLootCookieHeader.FindAllStringSubmatch(combined, 4) {
		cookie := firstSubmatch(m)
		if !isAuthCookiePair(cookie) {
			continue
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    "自动提取会话 Cookie",
			Secret:   map[string]string{"cookie": cookie},
		}, "cookie\x00"+cookie)
	}
	for _, m := range reLootKVSessionCookie.FindAllStringSubmatch(combined, 4) {
		var k, v string
		if len(m) >= 5 && m[1] != "" && m[2] != "" {
			k, v = m[1], m[2]
		} else if len(m) >= 5 && m[3] != "" && m[4] != "" {
			k, v = m[3], m[4]
		}
		pair := k + "=" + v
		if k == "" || !isAuthCookiePair(pair) {
			continue
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    "自动提取会话 Cookie",
			Secret:   map[string]string{"cookie": pair},
		}, "cookie\x00"+pair)
	}
	for _, m := range reLootBearerToken.FindAllStringSubmatch(combined, 4) {
		tok := firstSubmatch(m)
		if isPlaceholderLootValue(tok) {
			continue
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    "自动提取 Bearer 令牌",
			Secret:   map[string]string{"token": tok},
		}, "token\x00"+tok)
	}
	return out
}

// ExtractLootFromLoginResponse extracts session cookies, auth tokens, or
// signing secrets returned by live HTTP/script execution so newly obtained
// credentials land in task_loot immediately for reuse by concurrent workers.
func ExtractLootFromLoginResponse(toolName, args, output string, assetIDs []int64) []db.LootInput {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" || strings.HasPrefix(trimmed, "error:") || strings.HasPrefix(trimmed, "blocked:") {
		return nil
	}
	if len(trimmed) > 32768 {
		trimmed = trimmed[:32768]
	}
	rejected := isRejectedHTTPOutput(trimmed)
	isAuthCall := reLoginEndpointCall.MatchString(args) || reAuthOutputSignal.MatchString(trimmed)
	ev := trimPreview(toolName+" auth/session response", 160)
	var out []db.LootInput
	seen := map[string]bool{}
	add := func(lt db.LootInput, dedupKey string) {
		if len(out) >= 6 || seen[dedupKey] {
			return
		}
		seen[dedupKey] = true
		lt.Confidence = "observed"
		lt.Status = "unverified"
		lt.Evidence = ev
		lt.AssetIDs = assetIDs
		lt.Label = safeLootLabel(lt.Label, lt.LootType, lt.Secret)
		out = append(out, lt)
	}
	// Always capture explicit Set-Cookie headers (both raw HTTP, curl -v, and JSON header maps),
	// Netscape cookie-jar lines (curl -c), and explicit Cookie: headers even when Bash ran a helper script.
	for _, m := range reLootSetCookieHeader.FindAllStringSubmatch(trimmed, 4) {
		cookie := firstSubmatch(m)
		if !isAuthCookiePair(cookie) {
			continue
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    "登录响应自动提取 Cookie",
			Secret:   map[string]string{"cookie": cookie},
		}, "cookie\x00"+cookie)
	}
	for _, m := range reLootNetscapeCookie.FindAllStringSubmatch(trimmed, 4) {
		if len(m) < 3 {
			continue
		}
		pair := strings.TrimSpace(m[1]) + "=" + strings.TrimSpace(m[2])
		if !isAuthCookiePair(pair) {
			continue
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    "登录响应自动提取 Cookie",
			Secret:   map[string]string{"cookie": pair},
		}, "cookie\x00"+pair)
	}
	for _, m := range reLootCookieHeader.FindAllStringSubmatch(trimmed, 4) {
		cookie := firstSubmatch(m)
		if !isAuthCookiePair(cookie) {
			continue
		}
		add(db.LootInput{
			LootType: "session_token",
			Label:    "响应自动提取会话 Cookie",
			Secret:   map[string]string{"cookie": cookie},
		}, "cookie\x00"+cookie)
	}
	// Capture signing secrets (e.g. JS-embedded HMAC/JWT keys printed via curl/node/python) directly from output.
	signingCount := 0
	for _, m := range reLootSigningSecret.FindAllStringSubmatch(trimmed, 4) {
		val := firstSubmatch(m)
		if isPlaceholderLootValue(val) {
			continue
		}
		alg := "HMAC"
		if strings.Contains(strings.ToLower(m[0]), "jwt") {
			alg = "JWT"
		}
		signingCount++
		add(db.LootInput{
			LootType: "jwt_secret",
			Label:    "自动提取签名密钥",
			Secret:   map[string]string{"secret": val, "alg": alg},
		}, "jwt_secret\x00"+val)
	}
	if signingCount == 0 && reLootHMACContext.MatchString(trimmed) {
		for _, m := range reLootGenericSecret.FindAllStringSubmatch(trimmed, 2) {
			val := firstSubmatch(m)
			if isPlaceholderLootValue(val) {
				continue
			}
			add(db.LootInput{
				LootType: "jwt_secret",
				Label:    "自动提取签名密钥",
				Secret:   map[string]string{"secret": val, "alg": "HMAC"},
			}, "jwt_secret\x00"+val)
		}
	}
	// Skip token extraction from rejected HTTP responses (e.g. batch_probe JSON
	// echoing `?access_token=<random-control>` on HTTP 400 Invalid Value / 401 / 403).
	if !rejected {
		for _, m := range reLootNamedToken.FindAllStringSubmatch(trimmed, 4) {
			val := firstSubmatch(m)
			if isPlaceholderLootValue(val) {
				continue
			}
			label := "登录响应自动提取令牌"
			if strings.Contains(strings.ToLower(m[0]), "admin") || strings.Contains(m[0], "管理员") {
				label = "登录响应自动提取管理员令牌"
			}
			add(db.LootInput{
				LootType: "session_token",
				Label:    label,
				Secret:   map[string]string{"token": val},
			}, "token\x00"+val)
		}
		for _, m := range reLootJSONToken.FindAllStringSubmatch(trimmed, 4) {
			if len(m) < 3 {
				continue
			}
			key, val := strings.ToLower(strings.TrimSpace(m[1])), strings.TrimSpace(m[2])
			if isPlaceholderLootValue(val) {
				continue
			}
			// Generic "token" key requires auth call or auth-shaped output; explicit
			// access_token/admin_token/auth_token/session_token/jwt keys trigger on any response.
			if key == "token" && !isAuthCall {
				continue
			}
			label := "登录响应自动提取令牌"
			if strings.Contains(key, "admin") {
				label = "登录响应自动提取管理员令牌"
			}
			add(db.LootInput{
				LootType: "session_token",
				Label:    label,
				Secret:   map[string]string{"token": val},
			}, "token\x00"+val)
		}
		for _, m := range reLootKVSessionCookie.FindAllStringSubmatch(trimmed, 4) {
			var k, v string
			if len(m) >= 5 && m[1] != "" && m[2] != "" {
				k, v = m[1], m[2]
			} else if len(m) >= 5 && m[3] != "" && m[4] != "" {
				k, v = m[3], m[4]
			}
			pair := k + "=" + v
			if k == "" || !isAuthCookiePair(pair) {
				continue
			}
			add(db.LootInput{
				LootType: "session_token",
				Label:    "登录响应自动提取 Cookie",
				Secret:   map[string]string{"cookie": pair},
			}, "cookie\x00"+pair)
		}
		for _, m := range reLootBearerToken.FindAllStringSubmatch(trimmed, 2) {
			tok := firstSubmatch(m)
			if isPlaceholderLootValue(tok) {
				continue
			}
			add(db.LootInput{
				LootType: "session_token",
				Label:    "登录响应自动提取 Bearer 令牌",
				Secret:   map[string]string{"token": tok},
			}, "token\x00"+tok)
		}
	}
	// Also capture active session cookies/tokens passed explicitly in live HTTP request args
	// (e.g. curl -H "Cookie: session=..." or -b "sid=...") ONLY when the response output
	// does not indicate HTTP/auth rejection (prevents synthetic probe headers like
	// "Bearer fake123" that got 400/401/403/302 from polluting task_loot).
	if argsTrimmed := strings.TrimSpace(args); argsTrimmed != "" && !rejected {
		if len(argsTrimmed) > 8192 {
			argsTrimmed = argsTrimmed[:8192]
		}
		for _, m := range reLootCookieHeader.FindAllStringSubmatch(argsTrimmed, 2) {
			cookie := firstSubmatch(m)
			if !isAuthCookiePair(cookie) {
				continue
			}
			add(db.LootInput{
				LootType: "session_token",
				Label:    "请求复用自动提取会话 Cookie",
				Secret:   map[string]string{"cookie": cookie},
			}, "cookie\x00"+cookie)
		}
		for _, m := range reLootBearerToken.FindAllStringSubmatch(argsTrimmed, 2) {
			tok := firstSubmatch(m)
			if isPlaceholderLootValue(tok) {
				continue
			}
			add(db.LootInput{
				LootType: "session_token",
				Label:    "请求复用自动提取 Bearer 令牌",
				Secret:   map[string]string{"token": tok},
			}, "token\x00"+tok)
		}
	}
	return out
}

func newLoginLootHooks(tsx *ToolSet, intentID int64, assetIDs []int64) *hook.Hooks {
	if tsx == nil {
		return nil
	}
	return &hook.Hooks{
		RewriteToolResult: func(ctx context.Context, call llm.ToolCall, result string) string {
			if !lootEnabled() {
				return result
			}
			switch strings.ToLower(strings.TrimSpace(call.Name)) {
			case "bash", "shell_exec", "http_request", "http_get", "auth_request", "batch_probe", "api_test", "webfetch", "repeater_send":
			default:
				return result
			}
			for _, lt := range ExtractLootFromLoginResponse(call.Name, call.Arguments, result, assetIDs) {
				tsx.saveLootAuto(ctx, intentID, lt)
			}
			return result
		},
	}
}
