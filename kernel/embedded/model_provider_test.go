package embedded

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestExplicitHostModelProviderRefusesRedirects(t *testing.T) {
	var unintended atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unintended.Add(1)
		fmt.Fprint(w, `{"choices":[{"message":{"content":"unexpected"}}]}`)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	provider := NewModelProvider(ModelConfig{Enabled: true, Provider: "openai-compatible", Model: "fixture", BaseURL: redirect.URL, APIKey: "fixture-secret"})
	if _, err := provider.Complete(context.Background(), []ModelMessage{{Role: "user", Content: "frozen context"}}, nil); err == nil {
		t.Fatal("redirect accepted")
	}
	if unintended.Load() != 0 {
		t.Fatal("explicit route forwarded secret or context to redirect target")
	}
	if ModelProviderIdentity(provider) == ModelProviderIdentity(NewModelProvider(ModelConfig{Enabled: true, Provider: "openai-compatible", Model: "fixture", BaseURL: redirect.URL, APIKey: "another-fixture"})) {
		t.Fatal("circuit identity ignored credential change")
	}
}
