package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lansu/db"
)

func TestAPIInventoryPassiveExtractionAndAuthDiffSynthesis(t *testing.T) {
	srv, _, _ := managedTaskFixture(t)
	srv.jwtKey = []byte("test-api-inventory-jwt-32bytes")

	tr := srv.m.Traffic()
	if tr == nil {
		t.Fatal("expected managedTaskFixture to provide traffic store")
	}

	task, err := srv.m.CreateTaskWithOptions("API Inventory Target", "Audit passive API surface", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}

	origin := "https://app.example.test"
	insertEx := func(id, method, path, reqHead, contentType string, status int, respBody string) {
		t.Helper()
		fullURL := origin + path
		tmpl := db.TemplatePath(path)
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,body_truncated)
			VALUES(?,?,?,?,?,?,?,?,?,?,'',0)`,
			id, time.Now().Unix(), "app.example.test", method, tmpl, fullURL, status, contentType, 0, len(respBody)); err != nil {
			t.Fatal(err)
		}
		respHead := fmt.Sprintf("HTTP %d\nContent-Type: %s", status, contentType)
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
			VALUES(?,?,?,?,?)`, id, reqHead, []byte{}, respHead, []byte(respBody)); err != nil {
			t.Fatal(err)
		}
	}

	// 1. POST /api/orders creates order_id=88421 under a credentialed identity (secret must NEVER leak!)
	insertEx("ex-1", "POST", "/api/orders",
		"POST /api/orders HTTP/1.1\nHost: app.example.test\nAuthorization: Bearer top_secret_alice_jwt_9999",
		"application/json", 201,
		`{"ok":true,"data":{"order_id":88421,"invoice_id":"INV-9001","owner":"alice"}}`,
	)
	// 2. OpenAPI 3.0 doc captured in traffic declares GET /api/orders/{order_id} and GET /api/admin/audit
	insertEx("ex-2", "GET", "/openapi.json",
		"GET /openapi.json HTTP/1.1\nHost: app.example.test",
		"application/json", 200,
		`{"openapi":"3.0.1","paths":{"/api/orders/{order_id}":{"get":{"parameters":[{"name":"detail","in":"query"}]}},"/api/admin/audit":{"get":{}},"/api/orders/delete":{"get":{}}}}`,
	)
	// 3. JS bundle captured in traffic references an unvisited GET route /api/v2/reports/summary
	insertEx("ex-3", "GET", "/static/app.js",
		"GET /static/app.js HTTP/1.1\nHost: app.example.test",
		"application/javascript", 200,
		`export async function load(){ return fetch("/api/v2/reports/summary"); }`,
	)

	tok, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%s/api-inventory?origin=%s", task.ID, origin), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET api-inventory status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Zero plaintext credential leakage check
	if bytes.Contains(rr.Body.Bytes(), []byte("top_secret_alice_jwt_9999")) {
		t.Fatal("plaintext authorization token leaked in api-inventory response!")
	}

	var report APIInventoryReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.OpenAPISpecsFound != 1 || report.JSBundlesScanned != 1 {
		t.Fatalf("expected 1 OpenAPI spec & 1 JS bundle scanned, got %+v", report)
	}

	// Verify object ownership extraction with anonymized identity tag
	foundOrderObj := false
	for _, obj := range report.Objects {
		if obj.Field == "order_id" && obj.Value == "88421" && strings.HasPrefix(obj.IdentityTag, "id-") {
			foundOrderObj = true
		}
	}
	if !foundOrderObj {
		t.Fatalf("expected order_id=88421 with anonymized id- tag, got %+v", report.Objects)
	}

	// Verify synthesized read-only GET URLs hydrate {order_id} -> 88421 and exclude /delete!
	synthSet := map[string]bool{}
	for _, u := range report.SynthesizedGETURLs {
		synthSet[u] = true
	}
	if !synthSet[origin+"/api/orders/88421"] {
		t.Fatalf("expected synthesized hydrated GET %s/api/orders/88421, got %v", origin, report.SynthesizedGETURLs)
	}
	if !synthSet[origin+"/api/admin/audit"] || !synthSet[origin+"/api/v2/reports/summary"] {
		t.Fatalf("expected OpenAPI & JS unvisited GET routes synthesized, got %v", report.SynthesizedGETURLs)
	}
	if synthSet[origin+"/api/orders/delete"] {
		t.Fatalf("unsafe /delete route must never be synthesized into read-only GET candidates!")
	}

	// Verify harvestReadonlyDiffCandidates automatically pulls the synthesized hydrated URL!
	cands, err := srv.harvestReadonlyDiffCandidates(origin, "/api/", 20)
	if err != nil {
		t.Fatal(err)
	}
	foundHydrated := false
	for _, c := range cands {
		if c.URL == origin+"/api/orders/88421" && c.HasObjectID {
			foundHydrated = true
		}
	}
	if !foundHydrated {
		t.Fatalf("expected harvestReadonlyDiffCandidates to include synthesized %s/api/orders/88421, got %+v", origin, cands)
	}
}
