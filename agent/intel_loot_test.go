package agent

import (
	"context"
	"strings"
	"testing"

	nativeTool "xbai/tool"

	"lansu/db"
)

func TestIntelCredentialToLootMapping(t *testing.T) {
	cases := []struct {
		name   string
		in     db.IntelligenceInput
		ok     bool
		typ    string
		secret map[string]string
		conf   string
		status string
		assets []int64
		noLeak bool
		label  string
	}{
		{
			name:   "service credential from json",
			in:     db.IntelligenceInput{Kind: "credential", Title: "后台登录", Content: `{"username":"admin","password":"p@ss","endpoint":"https://t.example/login"}`, Evidence: "登录响应", Confidence: "observed", Status: "verified", AssetIDs: []int64{7}},
			ok:     true,
			typ:    "service_credential",
			secret: map[string]string{"username": "admin", "password": "p@ss", "endpoint": "https://t.example/login"},
			conf:   "observed",
			status: "verified",
			assets: []int64{7},
		},
		{
			name:   "hmac signing key becomes jwt_secret",
			in:     db.IntelligenceInput{Kind: "credential", Title: "前端 JS 中的签名密钥", Content: `{"hmac":"s3cr3t-signing-key","alg":"HS256"}`, Evidence: "混淆 JS 还原", Confidence: "observed"},
			ok:     true,
			typ:    "jwt_secret",
			secret: map[string]string{"secret": "s3cr3t-signing-key", "alg": "HS256"},
			conf:   "observed",
			status: "unverified",
		},
		{
			name:   "session token from cookie only",
			in:     db.IntelligenceInput{Kind: "credential", Title: "登录态", Content: `{"cookie":"SESSION=abc123"}`, Evidence: "Bash curl", Confidence: "observed"},
			ok:     true,
			typ:    "session_token",
			secret: map[string]string{"cookie": "SESSION=abc123"},
			conf:   "observed",
			status: "unverified",
		},
		{
			name: "non-credential kind skipped",
			in:   db.IntelligenceInput{Kind: "lead", Title: "线索", Content: `{"password":"x"}`, Evidence: "e", Confidence: "observed"},
			ok:   false,
		},
		{
			name: "non-json content skipped",
			in:   db.IntelligenceInput{Kind: "credential", Title: "原始 cookie", Content: "SESSION=abc123", Evidence: "e", Confidence: "observed"},
			ok:   false,
		},
		{
			name: "json without usable secret skipped",
			in:   db.IntelligenceInput{Kind: "credential", Title: "仅用户名", Content: `{"username":"only-user"}`, Evidence: "e", Confidence: "observed"},
			ok:   false,
		},
		{
			name: "invalid confidence skipped",
			in:   db.IntelligenceInput{Kind: "credential", Title: "t", Content: `{"password":"p"}`, Evidence: "e", Confidence: ""},
			ok:   false,
		},
		{
			name:   "title leaking secret falls back to generic label",
			in:     db.IntelligenceInput{Kind: "credential", Title: "SESSION=abc123", Content: `{"cookie":"SESSION=abc123"}`, Evidence: "e", Confidence: "observed"},
			ok:     true,
			typ:    "session_token",
			secret: map[string]string{"cookie": "SESSION=abc123"},
			conf:   "observed",
			status: "unverified",
			label:  "会话令牌",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			loot, ok := intelCredentialToLoot(c.in)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if loot.LootType != c.typ {
				t.Fatalf("loot_type = %q, want %q", loot.LootType, c.typ)
			}
			if len(loot.Secret) != len(c.secret) {
				t.Fatalf("secret = %v, want %v", loot.Secret, c.secret)
			}
			for k, v := range c.secret {
				if loot.Secret[k] != v {
					t.Fatalf("secret[%q] = %q, want %q", k, loot.Secret[k], v)
				}
			}
			if loot.Confidence != c.conf || loot.Status != c.status {
				t.Fatalf("confidence/status = %q/%q, want %q/%q", loot.Confidence, loot.Status, c.conf, c.status)
			}
			if c.assets != nil {
				if len(loot.AssetIDs) != len(c.assets) || loot.AssetIDs[0] != c.assets[0] {
					t.Fatalf("asset_ids = %v, want %v", loot.AssetIDs, c.assets)
				}
			}
			if loot.Label == "" {
				t.Fatal("label must not be empty")
			}
			for _, v := range loot.Secret {
				if strings.Contains(loot.Label, v) {
					t.Fatalf("label %q leaks secret %q", loot.Label, v)
				}
			}
			if c.label != "" && loot.Label != c.label {
				t.Fatalf("label = %q, want %q", loot.Label, c.label)
			}
			if loot.Evidence == "" {
				t.Fatal("evidence must carry over")
			}
		})
	}
}

// setupLootFixture wires a task-scoped ToolSet with intelligence+loot recording
// backed by the real DB, returning the toolset, task id and a cleanup.
func setupLootFixture(t *testing.T) (*ToolSet, *db.DB, int64, func()) {
	t.Helper()
	d := testDB(t)
	task, err := d.CreateTask("intel loot mirror", "local fixtures", nil, 0, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "qa")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	node, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "qa")
	if err != nil {
		d.DeleteTask(task.ID)
		d.Close()
		t.Fatal(err)
	}
	ts.SetOwnerNode(node)

	oldIE, oldIR := IntelligenceEnabled, IntelligenceRecord
	oldLE, oldLR := LootEnabled, LootRecord
	IntelligenceEnabled = func() bool { return true }
	IntelligenceRecord = func(ctx context.Context, tid, nid int64, w string, in db.IntelligenceInput) (int64, error) {
		item, err := d.RecordIntelligence(ctx, tid, nid, w, in)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	LootEnabled = func() bool { return true }
	LootRecord = func(ctx context.Context, tid, nid int64, w string, in db.LootInput) (int64, error) {
		item, err := d.RecordLoot(ctx, tid, nid, w, in)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	cleanup := func() {
		IntelligenceEnabled, IntelligenceRecord = oldIE, oldIR
		LootEnabled, LootRecord = oldLE, oldLR
		d.DeleteTask(task.ID)
		d.Close()
	}
	return ts, d, task.ID, cleanup
}

// TestRecordIntelligenceCredentialAutoPersistsLoot verifies a credential reported
// via record_intelligence (without insert_assets or record_loot) still lands in
// task_loot for reuse by concurrent workers in the same task.
func TestRecordIntelligenceCredentialAutoPersistsLoot(t *testing.T) {
	ts, d, taskID, cleanup := setupLootFixture(t)
	defer cleanup()

	res, err := nativeTool.CallResult(context.Background(), ts.recordIntelligence(),
		[]byte(`{"kind":"credential","title":"后台登录态","content":"{\"cookie\":\"SESSION=zzz999\"}","evidence":"bash curl 拿到登录态","confidence":"observed"}`), nil)
	if err != nil {
		t.Fatalf("record_intelligence error: %v", err)
	}
	if res.IsError {
		t.Fatalf("record_intelligence returned error: %s", res.Flatten())
	}
	page, err := d.ListLoot(context.Background(), db.LootFilter{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || page.Counts["session_token"] != 1 {
		t.Fatalf("loot = %d %+v, want 1 session_token", page.Total, page.Counts)
	}
	if strings.Contains(page.Items[0].Label, "SESSION=zzz999") {
		t.Fatalf("label %q leaks secret", page.Items[0].Label)
	}
}

// TestRecordFactCredentialAutoPersistsLoot verifies a credential attached to a
// record_fact intelligence array also lands in task_loot.
func TestRecordFactCredentialAutoPersistsLoot(t *testing.T) {
	ts, d, taskID, cleanup := setupLootFixture(t)
	defer cleanup()

	res, err := nativeTool.CallResult(context.Background(), ts.recordFact(),
		[]byte(`{"summary":"还原混淆 JS 得到签名密钥","detail":"HS256","evidence":"js beautify","confidence":"observed","intelligence":[{"kind":"credential","title":"JS 签名密钥","content":"{\"signing_key\":\"hmac-abc\",\"alg\":\"HS256\"}","evidence":"js 还原","confidence":"observed"}]}`), nil)
	if err != nil {
		t.Fatalf("record_fact error: %v", err)
	}
	if res.IsError {
		t.Fatalf("record_fact returned error: %s", res.Flatten())
	}
	page, err := d.ListLoot(context.Background(), db.LootFilter{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || page.Counts["jwt_secret"] != 1 {
		t.Fatalf("loot = %d %+v, want 1 jwt_secret", page.Total, page.Counts)
	}
}

// TestLabelRedactsCookieValueFragment verifies that a label embedding only the
// bare value of a cookie stored with its header attributes is still redacted,
// so the unmasked token never reaches a loot label (and thus the model prompt).
func TestLabelRedactsCookieValueFragment(t *testing.T) {
	secret := map[string]string{"cookie": "SESSION=abc123def; Path=/admin/panel; Domain=example.com; HttpOnly"}

	if !labelContainsSecret("登录态 abc123def 复用", secret) {
		t.Fatal("bare cookie value fragment must be detected")
	}
	if !labelContainsSecret("x SESSION=abc123def; Path=/admin/panel; Domain=example.com; HttpOnly y", secret) {
		t.Fatal("full stored secret must still be detected")
	}
	if labelContainsSecret("后台登录态", secret) {
		t.Fatal("unrelated label must not be over-redacted")
	}
	// Standard Cookie attribute values (Path/Domain) are not secrets and must
	// not redact a label that legitimately names them.
	if labelContainsSecret("后台 /admin/panel 接口", secret) {
		t.Fatal("cookie Path attribute value must not be treated as a secret")
	}
	if labelContainsSecret("目标站点 example.com", secret) {
		t.Fatal("cookie Domain attribute value must not be treated as a secret")
	}
	// A cookie whose own name collides with an attribute name must still have its
	// first-pair value redacted (only trailing attributes are skipped).
	attrNamed := map[string]string{"cookie": "version=abc123def; Path=/admin/panel"}
	if !labelContainsSecret("登录态 abc123def 复用", attrNamed) {
		t.Fatal("first Set-Cookie pair value must be detected even when its name matches an attribute")
	}
	if labelContainsSecret("后台 /admin/panel 接口", attrNamed) {
		t.Fatal("trailing Path attribute value must not be treated as a secret")
	}

	// End to end: a credential whose title embeds the bare value falls back to
	// the generic session-token label instead of leaking the value.
	loot, ok := intelCredentialToLoot(db.IntelligenceInput{
		Kind:       "credential",
		Title:      "登录 abc123def 的会话",
		Content:    `{"cookie":"SESSION=abc123def; Path=/; HttpOnly"}`,
		Evidence:   "bash curl",
		Confidence: "observed",
	})
	if !ok {
		t.Fatal("expected a session_token loot")
	}
	if loot.Label != "会话令牌" {
		t.Fatalf("label = %q, want generic 会话令牌 (no leaked value)", loot.Label)
	}
	if strings.Contains(loot.Label, "abc123def") {
		t.Fatalf("label %q leaks cookie value fragment", loot.Label)
	}
}
