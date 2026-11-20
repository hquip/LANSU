package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"xbai/internal/filesystem"
)

// OAuthConfig supports a pre-registered public client (authorization code +
// PKCE S256). Tokens are resource-bound; no client secret or implicit grant.
type OAuthConfig struct {
	Resource    string   `json:"resource"`
	ClientID    string   `json:"client_id"`
	RedirectURL string   `json:"redirect_url"`
	Issuer      string   `json:"issuer,omitempty"`
	MetadataURL string   `json:"metadata_url,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
}
type OAuthFlow struct {
	Config           OAuthConfig `json:"config"`
	State            string      `json:"state"`
	Verifier         string      `json:"verifier"`
	TokenEndpoint    string      `json:"token_endpoint"`
	AuthorizationURL string      `json:"authorization_url"`
	Created          time.Time   `json:"created"`
}
type OAuthToken struct {
	Resource      string    `json:"resource"`
	ClientID      string    `json:"client_id"`
	TokenEndpoint string    `json:"token_endpoint"`
	AccessToken   string    `json:"access_token"`
	RefreshToken  string    `json:"refresh_token,omitempty"`
	Expiry        time.Time `json:"expiry"`
}

func oauthURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("invalid OAuth URL")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback())) {
		return nil, fmt.Errorf("OAuth requires HTTPS or loopback HTTP")
	}
	return u, nil
}
func oauthHTTP(client *http.Client) *http.Client {
	c := http.Client{Timeout: 30 * time.Second}
	if client != nil {
		c = *client
		if c.Timeout == 0 {
			c.Timeout = 30 * time.Second
		}
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}
func oauthJSON(ctx context.Context, client *http.Client, endpoint string, out any) error {
	if _, e := oauthURL(endpoint); e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if e != nil {
		return e
	}
	r, e := oauthHTTP(client).Do(req)
	if e != nil {
		return fmt.Errorf("OAuth metadata request failed")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("OAuth metadata HTTP %d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return fmt.Errorf("OAuth metadata too large or unreadable")
	}
	return json.Unmarshal(b, out)
}
func nonce() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

var metadataChallenge = regexp.MustCompile(`(?i)resource_metadata\s*=\s*"([^"\r\n]+)"`)

func BeginOAuth(ctx context.Context, c OAuthConfig, client *http.Client) (*OAuthFlow, error) {
	u, e := oauthURL(c.Resource)
	if e != nil {
		return nil, e
	}
	if c.ClientID == "" {
		return nil, fmt.Errorf("OAuth requires a registered public client_id")
	}
	if _, e = oauthURL(c.RedirectURL); e != nil {
		return nil, e
	}
	metadata := c.MetadataURL
	if metadata == "" {
		req, _ := http.NewRequestWithContext(ctx, "GET", c.Resource, nil)
		req.Header.Set("Accept", "application/json, text/event-stream")
		r, err := oauthHTTP(client).Do(req)
		if err == nil {
			match := metadataChallenge.FindStringSubmatch(r.Header.Get("WWW-Authenticate"))
			if len(match) > 1 {
				metadata = match[1]
			}
			r.Body.Close()
		}
		if metadata == "" {
			v := *u
			v.RawQuery = ""
			v.Path = "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.Path, "/")
			metadata = v.String()
		}
	}
	var resource struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	if e = oauthJSON(ctx, client, metadata, &resource); e != nil {
		return nil, e
	}
	if strings.TrimRight(resource.Resource, "/") != strings.TrimRight(c.Resource, "/") {
		return nil, fmt.Errorf("OAuth resource metadata audience mismatch")
	}
	issuer := c.Issuer
	if issuer == "" && len(resource.Servers) == 1 {
		issuer = resource.Servers[0]
	}
	found := false
	for _, s := range resource.Servers {
		if s == issuer {
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("select an issuer advertised by resource metadata")
	}
	ai, e := oauthURL(issuer)
	if e != nil || ai.RawQuery != "" {
		return nil, fmt.Errorf("invalid OAuth issuer")
	}
	meta := *ai
	meta.Path = "/.well-known/oauth-authorization-server" + strings.TrimSuffix(ai.Path, "/")
	var server struct {
		Issuer    string   `json:"issuer"`
		Authorize string   `json:"authorization_endpoint"`
		Token     string   `json:"token_endpoint"`
		Methods   []string `json:"code_challenge_methods_supported"`
	}
	if e = oauthJSON(ctx, client, meta.String(), &server); e != nil {
		return nil, e
	}
	if server.Issuer != issuer {
		return nil, fmt.Errorf("OAuth issuer mismatch")
	}
	s256 := false
	for _, v := range server.Methods {
		if v == "S256" {
			s256 = true
		}
	}
	if !s256 {
		return nil, fmt.Errorf("OAuth server must advertise PKCE S256")
	}
	auth, e := oauthURL(server.Authorize)
	if e != nil {
		return nil, e
	}
	if _, e = oauthURL(server.Token); e != nil {
		return nil, e
	}
	f := &OAuthFlow{Config: c, State: nonce(), Verifier: nonce(), TokenEndpoint: server.Token, Created: time.Now().UTC()}
	h := sha256.Sum256([]byte(f.Verifier))
	q := auth.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", c.RedirectURL)
	q.Set("resource", c.Resource)
	q.Set("state", f.State)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(h[:]))
	q.Set("code_challenge_method", "S256")
	if len(c.Scopes) > 0 {
		q.Set("scope", strings.Join(c.Scopes, " "))
	}
	auth.RawQuery = q.Encode()
	f.AuthorizationURL = auth.String()
	return f, nil
}

func FinishOAuth(ctx context.Context, f OAuthFlow, callbackURL string, client *http.Client) (OAuthToken, error) {
	if time.Since(f.Created) < 0 || time.Since(f.Created) > 10*time.Minute {
		return OAuthToken{}, fmt.Errorf("OAuth pending login expired")
	}
	u, e := url.Parse(callbackURL)
	if e != nil {
		return OAuthToken{}, e
	}
	redirect, e := url.Parse(f.Config.RedirectURL)
	if e != nil {
		return OAuthToken{}, e
	}
	if u.Scheme != redirect.Scheme || u.Host != redirect.Host || u.Path != redirect.Path || u.Fragment != "" {
		return OAuthToken{}, fmt.Errorf("OAuth callback redirect mismatch")
	}
	q := u.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1 || q.Get("state") == "" {
		return OAuthToken{}, fmt.Errorf("OAuth callback state mismatch")
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		return OAuthToken{}, fmt.Errorf("OAuth authorization denied or missing code")
	}
	return exchangeOAuth(ctx, client, f.Config.Resource, f.Config.ClientID, f.TokenEndpoint, url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {f.Config.RedirectURL}, "code_verifier": {f.Verifier}})
}
func exchangeOAuth(ctx context.Context, client *http.Client, resource, id, endpoint string, form url.Values) (OAuthToken, error) {
	if _, e := oauthURL(endpoint); e != nil {
		return OAuthToken{}, e
	}
	form.Set("client_id", id)
	form.Set("resource", resource)
	req, e := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(form.Encode()))
	if e != nil {
		return OAuthToken{}, e
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r, e := oauthHTTP(client).Do(req)
	if e != nil {
		return OAuthToken{}, fmt.Errorf("OAuth token exchange failed")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return OAuthToken{}, fmt.Errorf("OAuth token exchange HTTP %d", r.StatusCode)
	}
	var t struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Type    string `json:"token_type"`
		Expires int64  `json:"expires_in"`
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return OAuthToken{}, fmt.Errorf("invalid OAuth token response")
	}
	if json.Unmarshal(b, &t) != nil || t.Access == "" || strings.ContainsAny(t.Access, "\r\n") || !strings.EqualFold(t.Type, "Bearer") || t.Expires <= 0 || t.Expires > 31536000 {
		return OAuthToken{}, fmt.Errorf("invalid OAuth bearer token or expiry")
	}
	return OAuthToken{Resource: resource, ClientID: id, TokenEndpoint: endpoint, AccessToken: t.Access, RefreshToken: t.Refresh, Expiry: time.Now().Add(time.Duration(t.Expires) * time.Second)}, nil
}

// SaveOAuthFile writes owner-only state atomically and rejects symlink targets.
func SaveOAuthFile(path string, value any) error {
	dir, e := filesystem.PrivateDir(filepath.Dir(path))
	if e != nil {
		return e
	}
	path = filepath.Join(dir, filepath.Base(path))
	if st, e := os.Lstat(path); e == nil && (!st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("OAuth state must be a regular file")
	}
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".oauth-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = protectOAuthFile(f.Name()); e != nil {
		f.Close()
		return e
	}
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
func LoadOAuthFile(path string, value any) error {
	if _, e := filesystem.PrivateDir(filepath.Dir(path)); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Size() > 1<<20 {
		return fmt.Errorf("invalid OAuth state file")
	}
	if e = protectOAuthFile(path); e != nil {
		return e
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, value)
}

// OAuthTransport refreshes before sending, and never retries a side-effecting
// request on 401. It attaches a token only to the exact configured MCP URL.
type OAuthTransport struct {
	Base                          http.RoundTripper
	Resource, ClientID, TokenFile string
	mu                            sync.Mutex
}

func (t *OAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if _, e := oauthURL(t.Resource); e != nil {
		return nil, e
	}
	if req.URL.String() != t.Resource {
		return nil, fmt.Errorf("OAuth request outside bound resource")
	}
	t.mu.Lock()
	var token OAuthToken
	err := LoadOAuthFile(t.TokenFile, &token)
	if err == nil && (token.Resource != t.Resource || token.ClientID != t.ClientID) {
		err = fmt.Errorf("OAuth saved token audience/client mismatch")
	}
	if err == nil && (token.AccessToken == "" || strings.ContainsAny(token.AccessToken, "\r\n")) {
		err = fmt.Errorf("invalid saved OAuth access token")
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if err == nil && time.Until(token.Expiry) < 30*time.Second {
		if token.RefreshToken == "" {
			err = fmt.Errorf("OAuth token expired; sign in again")
		} else {
			var refreshed OAuthToken
			refreshed, err = exchangeOAuth(req.Context(), &http.Client{Transport: base}, token.Resource, token.ClientID, token.TokenEndpoint, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken}})
			if err == nil {
				if refreshed.RefreshToken == "" {
					refreshed.RefreshToken = token.RefreshToken
				}
				token = refreshed
				err = SaveOAuthFile(t.TokenFile, token)
			}
		}
	}
	t.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("MCP OAuth credential unavailable: %w", err)
	}
	clone := req.Clone(req.Context())
	clone.Header = req.Header.Clone()
	clone.Header.Set("Authorization", "Bearer "+token.AccessToken)
	return base.RoundTrip(clone)
}
