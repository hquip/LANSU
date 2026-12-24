package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
	"xbai/scope"
)

func TestLootFilterRejectsInfraCookiesAndQueryBleed(t *testing.T) {
	infraCookies := []string{
		"AWSALB=y1BIvo+ODSl4dq30rqVQzfhvAPDqD7ANqVAG8MJXiDe0",
		"AWSALBCORS=y1BIvo+ODSl4dq30rqVQzfhvAPDqD7ANqVAG8MJXiDe0",
		"__cf_bm=jMxrH4qPV9fcFMsNYzhRN9UEBybYsHbiF4fwRvvMRPs-1798089679",
		"cf_clearance=abcdef1234567890",
		"_cfuvid=abcdef1234567890",
		"incap_ses_123_456=abcdef1234567890",
		"BIGipServerpool_web=123456789.20480.0000",
		"_ga_XYZ123=GS1.1.1700000000.1",
	}
	for _, pair := range infraCookies {
		if isAuthCookiePair(pair) {
			t.Fatalf("expected infra cookie %q to be rejected by isAuthCookiePair", pair)
		}
	}
	if !isAuthCookiePair("PHPSESSID=980ed90e58d4fc9be34e8802f61f7adf") {
		t.Fatal("expected PHPSESSID to remain accepted")
	}
	if !isAuthCookiePair("session_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig") {
		t.Fatal("expected session_token to remain accepted")
	}

	// Ensure query-string trailing params do NOT bleed into extracted tokens.
	raw := `HTTP/1.1 200 OK
Set-Cookie: AWSALB=y1BIvo+ODSl4dq30rqVQzfhvAPDqD7ANqVAG8MJXiDe0; Path=/
Set-Cookie: __cf_bm=jMxrH4qPV9fcFMsNYzhRN9UEBybYsHbiF4fwRvvMRPs; Path=/
Location: https://game.example.test/launch?access_token=d20739d57f9c8b1d2416abf1306d9aa0&currency=USD&lang=en&theme=dark
`
	items := ExtractLootFromLoginResponse("Bash", "curl -i https://game.example.test/api/login", raw, nil)
	for _, item := range items {
		if c := item.Secret["cookie"]; strings.Contains(c, "AWSALB") || strings.Contains(c, "__cf_bm") {
			t.Fatalf("infra cookie leaked into loot: %+v", item)
		}
		if tok := item.Secret["token"]; strings.Contains(tok, "&") || strings.Contains(tok, "currency=") {
			t.Fatalf("query string bled into extracted token: %q", tok)
		}
	}
}

func TestListLootToolReturnsTaskScopedPage(t *testing.T) {
	origEnabled, origList := LootEnabled, LootList
	defer func() {
		LootEnabled, LootList = origEnabled, origList
	}()
	LootEnabled = func() bool { return true }
	var capturedFilter db.LootFilter
	LootList = func(_ context.Context, f db.LootFilter) (*db.LootPage, error) {
		capturedFilter = f
		return &db.LootPage{
			Total:   1,
			Enabled: true,
			Items: []*db.LootItem{{
				ID:       3073,
				TaskID:   f.TaskID,
				LootType: "session_token",
				Label:    "登录响应自动提取 Cookie",
				Status:   "unverified",
				Secret:   map[string]string{"cookie": "PHPSESSID=980ed90e58d4fc9be34e8802f61f7adf"},
			}},
		}, nil
	}

	ts := &ToolSet{taskID: 11}
	tool := ts.listLoot()
	out, err := tool.Call(context.Background(), `{"status":"unverified","limit":10}`, scope.Scope{})
	if err != nil {
		t.Fatalf("list_loot call failed: %v", err)
	}
	if capturedFilter.TaskID != 11 || capturedFilter.Status != "unverified" || capturedFilter.Limit != 10 {
		t.Fatalf("unexpected filter: %+v", capturedFilter)
	}
	var got db.LootPage
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("invalid json from list_loot: %v (%s)", err, out)
	}
	if got.Total != 1 || len(got.Items) != 1 || got.Items[0].ID != 3073 {
		t.Fatalf("unexpected list_loot result: %+v", got)
	}
}
