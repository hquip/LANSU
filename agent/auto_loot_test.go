package agent

import (
	"context"
	"strings"
	"testing"

	"lansu/db"
)

func TestAuthMapToLootMapping(t *testing.T) {
	cases := []struct {
		name   string
		auth   map[string]any
		ok     bool
		typ    string
		secret map[string]string
		label  string
	}{
		{
			name:   "session token from cookie only",
			auth:   map[string]any{"type": "session", "cookie": "SESSION=abc123"},
			ok:     true,
			typ:    "session_token",
			secret: map[string]string{"cookie": "SESSION=abc123"},
		},
		{
			name:   "service credential from user+password",
			auth:   map[string]any{"label": "admin panel", "username": "admin", "password": "p@ss", "endpoint": "https://t.example/login"},
			ok:     true,
			typ:    "service_credential",
			secret: map[string]string{"password": "p@ss", "username": "admin", "endpoint": "https://t.example/login"},
		},
		{
			name:   "jwt secret from signing key",
			auth:   map[string]any{"name": "api sign key", "signing_key": "hmac-key-xyz", "alg": "HS256"},
			ok:     true,
			typ:    "jwt_secret",
			secret: map[string]string{"secret": "hmac-key-xyz", "alg": "HS256"},
		},
		{
			name: "no persistable credential",
			auth: map[string]any{"username": "only-user", "note": "no secret here"},
			ok:   false,
		},
		{
			name:   "password keeps surrounding spaces",
			auth:   map[string]any{"username": "admin", "password": " p@ss "},
			ok:     true,
			typ:    "service_credential",
			secret: map[string]string{"username": "admin", "password": " p@ss "},
		},
		{
			name:   "label must not leak set-cookie fragment",
			auth:   map[string]any{"description": "SESSION=abc123", "set-cookie": "SESSION=abc123; Path=/; HttpOnly"},
			ok:     true,
			typ:    "session_token",
			secret: map[string]string{"cookie": "SESSION=abc123; Path=/; HttpOnly"},
			label:  "会话令牌",
		},
		{
			name:   "label must not leak space-trimmed secret",
			auth:   map[string]any{"description": "prefixsecretval", "username": "adm", "password": "secretval "},
			ok:     true,
			typ:    "service_credential",
			secret: map[string]string{"username": "adm", "password": "secretval "},
			label:  "服务凭据",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in, ok := authMapToLoot(c.auth)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v", ok, c.ok)
			}
			if !ok {
				return
			}
			if in.LootType != c.typ {
				t.Fatalf("loot_type = %q, want %q", in.LootType, c.typ)
			}
			if len(in.Secret) != len(c.secret) {
				t.Fatalf("secret = %v, want %v", in.Secret, c.secret)
			}
			for k, v := range c.secret {
				if in.Secret[k] != v {
					t.Fatalf("secret[%q] = %q, want %q", k, in.Secret[k], v)
				}
			}
			if in.Confidence != "observed" || in.Status != "unverified" {
				t.Fatalf("confidence/status = %q/%q", in.Confidence, in.Status)
			}
			if in.Label == "" {
				t.Fatal("label must not be empty")
			}
			for _, v := range in.Secret {
				if strings.Contains(in.Label, v) {
					t.Fatalf("label %q leaks secret %q", in.Label, v)
				}
			}
			if c.label != "" && in.Label != c.label {
				t.Fatalf("label = %q, want %q", in.Label, c.label)
			}
		})
	}
}

// TestInsertAssetsAuthAutoPersistsLoot verifies that credentials registered via
// insert_assets.auth are auto-persisted into the asset-gated task_loot store so
// concurrent workers in the same task can reuse them.
func TestInsertAssetsAuthAutoPersistsLoot(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("auto loot integration", "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "qa")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	node, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetOwnerNode(node)

	oldIE, oldIR := IntelligenceEnabled, IntelligenceRecord
	oldLE, oldLR := LootEnabled, LootRecord
	defer func() {
		IntelligenceEnabled, IntelligenceRecord = oldIE, oldIR
		LootEnabled, LootRecord = oldLE, oldLR
	}()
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

	defer d.Exec(`DELETE FROM assets WHERE domain='auto-loot.example' OR root_domain='auto-loot.example'`)
	result := callInsertAssets(t, ts, map[string]any{"assets": []any{map[string]any{
		"type": "service",
		"url":  "https://auto-loot.example",
		"auth": []any{
			map[string]any{"type": "session", "cookie": "SESSION=abc123"},
			map[string]any{"label": "admin", "username": "admin", "password": "p@ss"},
			map[string]any{"name": "api sign key", "signing_key": "hmac-key-xyz", "alg": "HS256"},
		},
	}}})
	if errs, ok := result["errors"].([]any); ok && len(errs) > 0 {
		t.Fatalf("unexpected errors: %v", result)
	}

	page, err := d.ListLoot(context.Background(), db.LootFilter{TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 {
		t.Fatalf("loot total = %d, want 3: %+v", page.Total, page.Counts)
	}
	for _, typ := range []string{"session_token", "service_credential", "jwt_secret"} {
		if page.Counts[typ] != 1 {
			t.Fatalf("loot count[%s] = %d, want 1", typ, page.Counts[typ])
		}
	}
	for _, item := range page.Items {
		if len(item.AssetIDs) != 1 {
			t.Fatalf("loot %d asset_ids = %v, want exactly the service asset", item.ID, item.AssetIDs)
		}
	}
}
