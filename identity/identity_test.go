package identity

import (
	"context"
	"encoding/json"
	"lansu/db"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func identityTestStore(t *testing.T) *Store {
	t.Helper()
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	database, err := db.Open(os.Getenv("LANSU_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	return &Store{DB: database, Directory: t.TempDir(), Client: &http.Client{Transport: &http.Transport{Proxy: nil}}}
}
func TestIdentityLoginVerificationAnonymousControlAndScopedRequests(t *testing.T) {
	store := identityTestStore(t)
	task, err := store.DB.CreateTask("auth fixture", "owned local authentication", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer store.DB.DeleteTask(task.ID)
	secret := "opaque-owned-fixture-cookie-A"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: secret, Path: "/", HttpOnly: true})
			w.Write([]byte(`{"ok":true}`))
			return
		}
		cookie, _ := r.Cookie("sid")
		authenticated := cookie != nil && cookie.Value == secret
		if r.URL.Path == "/me" {
			if !authenticated {
				w.WriteHeader(401)
				w.Write([]byte(`{"anonymous":true}`))
				return
			}
			w.Write([]byte(`{"user":{"id":"user-A","role":"member"}}`))
			return
		}
		if r.URL.Path == "/private" {
			if !authenticated {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"value": "owned fixture", "cookie": secret})
			return
		}
		if r.URL.Path == "/denied" {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/private", 302)
			return
		}
	}))
	defer server.Close()
	p, err := store.Import(t.Context(), task.ID, Import{Label: "A", Origin: server.URL, Login: Login{URL: server.URL + "/login"}, Probe: Probe{URL: server.URL + "/me", SubjectPath: "user.id", ExpectedSubject: "user-A", RolePath: "user.role", ExpectedRole: "member"}, Credentials: Credentials{Username: "fixture-A", Password: "private-fixture-password"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.State != "unverified" || !p.HasPassword {
		t.Fatal("import falsely verified", p)
	}
	if _, err = store.Request(t.Context(), task.ID, p.ID, "GET", server.URL+"/private", nil, nil); err == nil {
		t.Fatal("unverified identity used")
	}
	p, err = store.Login(t.Context(), task.ID, p.ID)
	if err != nil || p.State != "verified" || p.Subject != "user-A" {
		t.Fatal("login did not verify actual identity", p, err)
	}
	result, err := store.Request(t.Context(), task.ID, p.ID, "GET", server.URL+"/private", nil, nil)
	if err != nil || result.Status != 200 {
		t.Fatal(result, err)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), secret) {
		t.Fatal("credential echoed to model")
	}
	result, err = store.Request(t.Context(), task.ID, p.ID, "GET", server.URL+"/denied", nil, nil)
	if err != nil || result.Status != 403 {
		t.Fatal(err)
	}
	latest, _, _ := store.Load(t.Context(), task.ID, p.ID)
	if latest.State != "verified" {
		t.Fatal("authorization denial treated as logout")
	}
	result, err = store.Request(t.Context(), task.ID, p.ID, "GET", server.URL+"/redirect", nil, nil)
	if err != nil || result.Status != 302 {
		t.Fatal("followed redirect", result, err)
	}
	if _, _, err = store.AuthorizedHeaders(t.Context(), task.ID, p.ID, "http://foreign.invalid/"); err == nil {
		t.Fatal("credential sent cross origin")
	}
	other, _ := store.DB.CreateTask("foreign identity fixture", "owned", nil, 0, 0)
	defer store.DB.DeleteTask(other.ID)
	if _, _, err = store.Load(t.Context(), other.ID, p.ID); err == nil {
		t.Fatal("cross-task identity loaded")
	}
	row, err := store.DB.AuthProfile(t.Context(), task.ID, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(row.Metadata), secret) || strings.Contains(string(row.Sealed), secret) || strings.Contains(string(row.Sealed), "private-fixture-password") {
		t.Fatal("stored credential plaintext")
	}
}
func TestIdentityRejectsWrongAccountAndPublicProbe(t *testing.T) {
	store := identityTestStore(t)
	task, _ := store.DB.CreateTask("probe fixture", "owned", nil, 0, 0)
	defer store.DB.DeleteTask(task.ID)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"public-A"}`))
	}))
	defer server.Close()
	p, err := store.Import(t.Context(), task.ID, Import{Label: "label-B", Origin: server.URL, Probe: Probe{URL: server.URL + "/me", SubjectPath: "id", ExpectedSubject: "B"}, Credentials: Credentials{Headers: map[string]string{"Authorization": "Bearer dummy-fixture-token"}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err = store.Verify(t.Context(), task.ID, p.ID)
	if err != nil || p.State != "identity_mismatch" {
		t.Fatal("wrong account accepted", p, err)
	}
	p, err = store.Import(t.Context(), task.ID, Import{Label: "public", Origin: server.URL, Probe: Probe{URL: server.URL + "/me", SubjectPath: "id", ExpectedSubject: "public-A"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err = store.Verify(t.Context(), task.ID, p.ID)
	if err != nil || p.State == "verified" {
		t.Fatal("anonymous public endpoint proved login", p, err)
	}
}
func TestIdentityEncryptionBindsTaskAndProfile(t *testing.T) {
	store := identityTestStore(t)
	raw, err := store.seal(1, "profile-A", Credentials{Password: "private fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.open(db.AuthProfileRecord{TaskID: 2, ID: "profile-A", Sealed: raw}); err == nil {
		t.Fatal("cross-task ciphertext substitution")
	}
	if _, err = store.open(db.AuthProfileRecord{TaskID: 1, ID: "profile-B", Sealed: raw}); err == nil {
		t.Fatal("cross-profile ciphertext substitution")
	}
}

var _ = context.Background
