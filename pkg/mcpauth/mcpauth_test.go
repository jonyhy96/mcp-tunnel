package mcpauth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOAuth21FullFlowRotationReuseRevocationAndDelegation(t *testing.T) {
	lp := NewLocalProvider()
	lp.AddUser("alice", "s3cr3t!", "alice@example.com", false)
	otc := lp.IssueOneTimeCode(Identity{Subject: "local:bob", Username: "bob", Provider: "local"}, 5*time.Minute)
	if id, err := lp.AuthenticateLocal("", otc); err != nil || id.Username != "bob" {
		t.Fatalf("one-time code auth failed: id=%+v err=%v", id, err)
	}
	if _, err := lp.AuthenticateLocal("", otc); err == nil {
		t.Fatal("one-time code must be single-use")
	}

	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()

	srv, err := NewServer(ServerConfig{
		Issuer:           ts.URL,
		Resource:         ts.URL + "/mcp",
		IdentityProvider: lp,
		AccessTokenTTL:   5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.RegisterRoutes(mux)

	// 1. RFC 9728 Protected Resource Metadata & RFC 8414 AS Metadata & JWKS
	for _, ep := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/.well-known/jwks.json",
	} {
		resp, err := http.Get(ts.URL + ep)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("GET %s failed: err=%v status=%d", ep, err, resp.StatusCode)
		}
		resp.Body.Close()
	}

	// 2. RFC 7591 Dynamic Client Registration
	regBody, _ := json.Marshal(map[string]any{
		"client_name":   "test-mcp-cli",
		"redirect_uris": []string{"http://127.0.0.1:9999/cb"},
	})
	regResp, err := http.Post(ts.URL+"/oauth/register", "application/json", bytes.NewReader(regBody))
	if err != nil || regResp.StatusCode != http.StatusCreated {
		t.Fatalf("DCR failed: err=%v status=%d", err, regResp.StatusCode)
	}
	var dcr map[string]any
	_ = json.NewDecoder(regResp.Body).Decode(&dcr)
	regResp.Body.Close()
	clientID := dcr["client_id"].(string)

	// 3. Reject non-S256 PKCE
	noRedirectClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	badPKCE := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:9999/cb"},
		"response_type":         {"code"},
		"code_challenge":        {"plain-not-allowed"},
		"code_challenge_method": {"plain"},
		"resource":              {ts.URL + "/mcp"},
	}
	rBad, _ := noRedirectClient.Get(ts.URL + "/oauth/authorize?" + badPKCE.Encode())
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for plain PKCE, got %d", rBad.StatusCode)
	}
	rBad.Body.Close()

	// 4. Authorize with PKCE S256 + RFC 8707 resource
	verifier := "super-random-pkce-verifier-string-0123456789abcdef"
	challenge := pkceS256(verifier)
	authForm := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:9999/cb"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {ts.URL + "/mcp"},
		"state":                 {"st-1"},
		"username":              {"alice"},
		"password":              {"s3cr3t!"},
	}
	authResp, err := noRedirectClient.PostForm(ts.URL+"/oauth/authorize", authForm)
	if err != nil || authResp.StatusCode != http.StatusFound {
		t.Fatalf("authorize POST failed: err=%v status=%d", err, authResp.StatusCode)
	}
	loc, _ := url.Parse(authResp.Header.Get("Location"))
	authResp.Body.Close()
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st-1" {
		t.Fatalf("unexpected redirect location: %s", loc)
	}

	// 5. Exchange code for Ed25519 JWT + refresh token
	tokResp, err := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"client_id":     {clientID},
		"redirect_uri":  {"http://127.0.0.1:9999/cb"},
		"code_verifier": {verifier},
		"resource":      {ts.URL + "/mcp"},
	})
	if err != nil || tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token exchange failed: err=%v status=%d", err, tokResp.StatusCode)
	}
	var tok1 map[string]any
	_ = json.NewDecoder(tokResp.Body).Decode(&tok1)
	tokResp.Body.Close()
	at1 := tok1["access_token"].(string)
	rt1 := tok1["refresh_token"].(string)

	claims, err := srv.VerifyAccessToken(at1)
	if err != nil || claims.Subject != "local:alice" || claims.Audience != ts.URL+"/mcp" {
		t.Fatalf("VerifyAccessToken failed: claims=%+v err=%v", claims, err)
	}

	// Reject forged HMAC (HS256) JWT!
	hmacHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"at+jwt"}`))
	hmacPay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + ts.URL + `","sub":"admin","aud":"` + ts.URL + `/mcp","exp":9999999999}`))
	mac := hmac.New(sha256.New, []byte("shared-secret"))
	mac.Write([]byte(hmacHdr + "." + hmacPay))
	forged := hmacHdr + "." + hmacPay + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err := srv.VerifyAccessToken(forged); err == nil {
		t.Fatal("HMAC JWT MUST be rejected")
	}

	// 6. Refresh Token Rotation (rt1 -> rt2)
	rotResp, err := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt1},
		"client_id":     {clientID},
	})
	if err != nil || rotResp.StatusCode != http.StatusOK {
		t.Fatalf("refresh rotation failed: err=%v status=%d", err, rotResp.StatusCode)
	}
	var tok2 map[string]any
	_ = json.NewDecoder(rotResp.Body).Decode(&tok2)
	rotResp.Body.Close()
	at2 := tok2["access_token"].(string)
	rt2 := tok2["refresh_token"].(string)
	if rt2 == rt1 {
		t.Fatal("refresh token must rotate")
	}

	// 7. RFC 9700 Replay Detection: reusing rt1 MUST revoke the ENTIRE family (including rt2 & at2)!
	replayResp, _ := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt1},
		"client_id":     {clientID},
	})
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on refresh token reuse, got %d", replayResp.StatusCode)
	}
	replayResp.Body.Close()

	// rt2 MUST now also be revoked!
	afterReplay, _ := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt2},
		"client_id":     {clientID},
	})
	if afterReplay.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected rt2 revoked after family compromise, got %d", afterReplay.StatusCode)
	}
	afterReplay.Body.Close()

	// at2 MUST also fail verification due to family revocation!
	if _, err := srv.VerifyAccessToken(at2); err == nil {
		t.Fatal("access token from compromised family must be rejected")
	}

	// 8. Delegation Token mint & verify
	dlg, err := srv.MintDelegationToken("local:alice", "ak1234567890abcdef", "github", 60*time.Second)
	if err != nil {
		t.Fatalf("MintDelegationToken: %v", err)
	}
	dlgClaims, err := srv.VerifyDelegationToken(dlg, "github")
	if err != nil || dlgClaims.Subject != "local:alice" || dlgClaims.Group != "github" {
		t.Fatalf("VerifyDelegationToken failed: claims=%+v err=%v", dlgClaims, err)
	}
	if _, err := srv.VerifyDelegationToken(dlg, "other-group"); err == nil {
		t.Fatal("delegation token with wrong group audience must be rejected")
	}

	// 9. RFC 7009 Revocation
	revResp, err := http.PostForm(ts.URL+"/oauth/revoke", url.Values{"token": {at1}})
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed: err=%v status=%d", err, revResp.StatusCode)
	}
	revResp.Body.Close()
}

func TestOIDCAndGitHubProviders(t *testing.T) {
	// Mock OIDC IdP
	var oidcSrv *httptest.Server
	oidcSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]string{
				"authorization_endpoint": oidcSrv.URL + "/auth",
				"token_endpoint":         oidcSrv.URL + "/token",
				"userinfo_endpoint":      oidcSrv.URL + "/userinfo",
			})
		case "/token":
			writeJSON(w, 200, map[string]string{"access_token": "oidc-at"})
		case "/userinfo":
			writeJSON(w, 200, map[string]string{"sub": "u-42", "email": "admin@example.com", "preferred_username": "admin"})
		}
	}))
	defer oidcSrv.Close()

	oidc := NewOIDCProvider(OIDCConfig{
		IssuerURL:    oidcSrv.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		AdminEmails:  []string{"admin@example.com"},
	})
	authURL, err := oidc.AuthURL("st1", "http://example.com/cb")
	if err != nil || !strings.Contains(authURL, "client_id=cid") {
		t.Fatalf("OIDC AuthURL failed: %q (%v)", authURL, err)
	}
	id, err := oidc.ExchangeCode(context.Background(), "code1", "http://example.com/cb")
	if err != nil || id.Subject != "oidc:u-42" || !id.IsAdmin {
		t.Fatalf("OIDC ExchangeCode failed: id=%+v err=%v", id, err)
	}

	// Mock GitHub OAuth
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			writeJSON(w, 200, map[string]string{"access_token": "mock-github-access-token"})
		case "/user":
			writeJSON(w, 200, map[string]any{"id": 99, "login": "octocat", "email": "octocat@example.com"})
		}
	}))
	defer ghSrv.Close()

	gh := NewGitHubProvider(GitHubConfig{
		ClientID:     "ghcid",
		ClientSecret: "ghsec",
		AdminLogins:  []string{"octocat"},
		AuthBaseURL:  ghSrv.URL,
		APIBaseURL:   ghSrv.URL,
	})
	ghID, err := gh.ExchangeCode(context.Background(), "ghcode", "http://example.com/cb")
	if err != nil || ghID.Subject != "github:99" || !ghID.IsAdmin {
		t.Fatalf("GitHub ExchangeCode failed: id=%+v err=%v", ghID, err)
	}
}

func TestOAuthStatePersistenceAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ed25519.pem")
	statePath := filepath.Join(dir, "oauth_state.json")

	lp := NewLocalProvider()
	lp.AddUser("alice", "pw123", "alice@example.com", false)

	km1, err := LoadOrCreateKeyManager(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyManager: %v", err)
	}

	var activeHandler http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		activeHandler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	mountServer := func(km *KeyManager) *Server {
		srv, err := NewServer(ServerConfig{
			Issuer:           ts.URL,
			Resource:         ts.URL + "/mcp",
			KeyManager:       km,
			IdentityProvider: lp,
			StatePath:        statePath,
			AccessTokenTTL:   5 * time.Minute,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		mux := http.NewServeMux()
		srv.RegisterRoutes(mux)
		activeHandler = mux
		return srv
	}

	srv1 := mountServer(km1)

	// Register client + complete PKCE auth code flow on srv1
	regBody, _ := json.Marshal(map[string]any{"client_name": "persist-cli", "redirect_uris": []string{"http://127.0.0.1:8888/cb"}})
	regResp, _ := http.Post(ts.URL+"/oauth/register", "application/json", bytes.NewReader(regBody))
	var dcr map[string]any
	_ = json.NewDecoder(regResp.Body).Decode(&dcr)
	regResp.Body.Close()
	clientID := dcr["client_id"].(string)

	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := "persist-verifier-0123456789abcdef0123456789"
	authResp, _ := noRedir.PostForm(ts.URL+"/oauth/authorize", url.Values{
		"client_id": {clientID}, "redirect_uri": {"http://127.0.0.1:8888/cb"},
		"response_type": {"code"}, "code_challenge": {pkceS256(verifier)}, "code_challenge_method": {"S256"},
		"resource": {ts.URL + "/mcp"}, "username": {"alice"}, "password": {"pw123"},
	})
	loc, _ := url.Parse(authResp.Header.Get("Location"))
	authResp.Body.Close()
	code := loc.Query().Get("code")

	tokResp, _ := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID},
		"redirect_uri": {"http://127.0.0.1:8888/cb"}, "code_verifier": {verifier}, "resource": {ts.URL + "/mcp"},
	})
	var tok1 map[string]any
	_ = json.NewDecoder(tokResp.Body).Decode(&tok1)
	tokResp.Body.Close()
	rt1 := tok1["refresh_token"].(string)
	at1 := tok1["access_token"].(string)

	// Verify plaintext refresh token is NOT on disk
	rawDisk, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read oauth_state.json: %v", err)
	}
	if strings.Contains(string(rawDisk), rt1) {
		t.Fatal("SECURITY VIOLATION: plaintext refresh token written to oauth_state.json!")
	}
	if _, err := srv1.VerifyAccessToken(at1); err != nil {
		t.Fatalf("verify at1 before restart: %v", err)
	}

	// Simulate Gateway restart: reload KeyManager and mount a brand new Server on statePath!
	km2, err := LoadOrCreateKeyManager(keyPath)
	if err != nil {
		t.Fatalf("reload key manager: %v", err)
	}
	srv2 := mountServer(km2)
	if _, err := srv2.VerifyAccessToken(at1); err != nil {
		t.Fatalf("verify at1 after restart: %v", err)
	}

	// Refresh rotation MUST still work across restart!
	rotResp, err := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt1}, "client_id": {clientID},
	})
	if err != nil || rotResp.StatusCode != 200 {
		t.Fatalf("refresh after restart failed: err=%v status=%d", err, rotResp.StatusCode)
	}
	var tok2 map[string]any
	_ = json.NewDecoder(rotResp.Body).Decode(&tok2)
	rotResp.Body.Close()
	at2 := tok2["access_token"].(string)

	// Simulate a SECOND restart and replay rt1 -> MUST still detect reuse and revoke the entire family!
	srv3 := mountServer(km2)
	repResp, _ := http.PostForm(ts.URL+"/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {rt1}, "client_id": {clientID},
	})
	if repResp.StatusCode != 400 {
		t.Fatalf("expected 400 on rt1 replay after restart, got %d", repResp.StatusCode)
	}
	repResp.Body.Close()

	// And simulate a THIRD restart -> family revocation MUST remain persisted!
	srv4 := mountServer(km2)
	if _, err := srv3.VerifyAccessToken(at2); err == nil {
		t.Fatal("at2 should be revoked on srv3")
	}
	if _, err := srv4.VerifyAccessToken(at2); err == nil {
		t.Fatal("at2 revocation MUST persist across restarts on srv4")
	}
}
