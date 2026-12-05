package mcpauth

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const ssoStateCookieName = "mcp_tunnel_sso_state"

// ServerConfig configures the pure-stdlib MCP OAuth 2.1 Authorization Server.
type ServerConfig struct {
	Issuer           string        // e.g. "https://mcp.example.com"
	Resource         string        // RFC 8707 canonical resource URI, defaults to Issuer + "/mcp"
	KeyManager       *KeyManager   // Ed25519 key manager (generated if nil)
	IdentityProvider IdentityProvider
	StatePath        string        // Optional path (e.g. <dataDir>/oauth_state.json) to persist DCR clients, refresh tokens & revocations
	AccessTokenTTL   time.Duration // default 1h
	RefreshTokenTTL  time.Duration // default 30d
	AuthCodeTTL      time.Duration // default 5m
	// Optional callback allowing an already logged-in Portal session cookie to satisfy /oauth/authorize.
	SessionIdentity func(r *http.Request) (*Identity, bool)
	// Optional callback invoked when Portal SSO completes at /oauth/callback.
	OnPortalSSOLogin func(w http.ResponseWriter, r *http.Request, id Identity, returnTo string)
}

type registeredClient struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name,omitempty"`
	RedirectURIs []string `json:"redirect_uris"`
	GrantTypes   []string `json:"grant_types"`
	CreatedAt    int64    `json:"client_id_issued_at"`
}

type authCodeEntry struct {
	Code          string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	Scope         string
	Identity      Identity
	ExpiresAt     time.Time
}

type refreshTokenEntry struct {
	Hash      string    `json:"hash"`
	FamilyID  string    `json:"family_id"`
	ClientID  string    `json:"client_id"`
	Resource  string    `json:"resource"`
	Scope     string    `json:"scope"`
	Identity  Identity  `json:"identity"`
	Used      bool      `json:"used,omitempty"`
	Revoked   bool      `json:"revoked,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type pendingExternalState struct {
	IsPortalSSO   bool
	ReturnTo      string
	CookieBind    string // SHA-256 of ssoStateCookieName value (Login CSRF protection)
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	Scope         string
	ClientState   string
	ExpiresAt     time.Time
}

type oauthDiskState struct {
	Clients         []registeredClient   `json:"clients"`
	RefreshTokens   []refreshTokenEntry  `json:"refresh_tokens"`
	RevokedFamilies []string             `json:"revoked_families"`
	RevokedJTIs     map[string]time.Time `json:"revoked_jtis"`
}

// Server implements RFC 9728, RFC 8414, RFC 7591, RFC 8707, RFC 9700, RFC 7009,
// EdDSA (Ed25519) JWTs, persistent state, Portal SSO callback, and end-to-end
// Delegation Tokens with zero external dependencies.
type Server struct {
	cfg       ServerConfig
	km        *KeyManager
	idp       IdentityProvider
	statePath string

	mu              sync.RWMutex
	clients         map[string]registeredClient
	authCodes       map[string]authCodeEntry
	refreshTokens   map[string]*refreshTokenEntry // hash -> entry
	revokedFamilies map[string]bool
	revokedJTIs     map[string]time.Time
	extStates       map[string]pendingExternalState
}

// NewServer constructs an OAuth 2.1 Authorization Server and loads persisted state if StatePath is set.
func NewServer(cfg ServerConfig) (*Server, error) {
	cfg.Issuer = strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	if cfg.Issuer == "" {
		cfg.Issuer = "http://127.0.0.1:8080"
	}
	if cfg.Resource == "" {
		cfg.Resource = cfg.Issuer + "/mcp"
	}
	if cfg.AccessTokenTTL <= 0 {
		cfg.AccessTokenTTL = 1 * time.Hour
	}
	if cfg.RefreshTokenTTL <= 0 {
		cfg.RefreshTokenTTL = 30 * 24 * time.Hour
	}
	if cfg.AuthCodeTTL <= 0 {
		cfg.AuthCodeTTL = 5 * time.Minute
	}
	km := cfg.KeyManager
	if km == nil {
		var err error
		km, err = NewEphemeralKeyManager()
		if err != nil {
			return nil, err
		}
	}
	idp := cfg.IdentityProvider
	if idp == nil {
		idp = NewLocalProvider()
	}
	s := &Server{
		cfg:             cfg,
		km:              km,
		idp:             idp,
		statePath:       strings.TrimSpace(cfg.StatePath),
		clients:         make(map[string]registeredClient),
		authCodes:       make(map[string]authCodeEntry),
		refreshTokens:   make(map[string]*refreshTokenEntry),
		revokedFamilies: make(map[string]bool),
		revokedJTIs:     make(map[string]time.Time),
		extStates:       make(map[string]pendingExternalState),
	}
	if err := s.loadState(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) loadState() error {
	if s.statePath == "" {
		return nil
	}
	b, err := os.ReadFile(s.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read oauth state %s: %w", s.statePath, err)
	}
	var st oauthDiskState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("parse oauth state %s: %w", s.statePath, err)
	}
	now := time.Now()
	for _, c := range st.Clients {
		if c.ClientID != "" {
			s.clients[c.ClientID] = c
		}
	}
	for i := range st.RefreshTokens {
		rt := st.RefreshTokens[i]
		if rt.Hash != "" && now.Before(rt.ExpiresAt) {
			cp := rt
			s.refreshTokens[cp.Hash] = &cp
		}
	}
	for _, fam := range st.RevokedFamilies {
		if fam != "" {
			s.revokedFamilies[fam] = true
		}
	}
	for jti, exp := range st.RevokedJTIs {
		if now.Before(exp) {
			s.revokedJTIs[jti] = exp
		}
	}
	return nil
}

func (s *Server) persistStateLocked() error {
	if s.statePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.statePath), 0700); err != nil {
		return err
	}
	now := time.Now()
	st := oauthDiskState{
		Clients:         make([]registeredClient, 0, len(s.clients)),
		RefreshTokens:   make([]refreshTokenEntry, 0, len(s.refreshTokens)),
		RevokedFamilies: make([]string, 0, len(s.revokedFamilies)),
		RevokedJTIs:     make(map[string]time.Time),
	}
	for _, c := range s.clients {
		st.Clients = append(st.Clients, c)
	}
	for h, rt := range s.refreshTokens {
		if now.After(rt.ExpiresAt) {
			delete(s.refreshTokens, h)
			continue
		}
		st.RefreshTokens = append(st.RefreshTokens, *rt)
	}
	for fam := range s.revokedFamilies {
		st.RevokedFamilies = append(st.RevokedFamilies, fam)
	}
	for jti, exp := range s.revokedJTIs {
		if now.After(exp) {
			delete(s.revokedJTIs, jti)
			continue
		}
		st.RevokedJTIs[jti] = exp
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.statePath + ".tmp." + randomBase64URL(6)
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath)
}

// SetPortalSSOCallback configures the handler invoked when a Portal SSO login finishes at /oauth/callback.
func (s *Server) SetPortalSSOCallback(fn func(w http.ResponseWriter, r *http.Request, id Identity, returnTo string)) {
	s.mu.Lock()
	s.cfg.OnPortalSSOLogin = fn
	s.mu.Unlock()
}

// StartPortalSSO initiates an external IdP (OIDC / GitHub) redirect flow for the Portal UI
// reusing the single /oauth/callback redirect URI and binding state to an HttpOnly cookie (Login CSRF guard).
func (s *Server) StartPortalSSO(w http.ResponseWriter, r *http.Request, returnTo string) {
	if s.idp.SupportsPassword() {
		http.Error(w, "external SSO is only available when configured with oidc or github IdP", http.StatusBadRequest)
		return
	}
	if returnTo == "" || !strings.HasPrefix(returnTo, "/") || strings.HasPrefix(returnTo, "//") {
		returnTo = "/portal"
	}
	extState := "psso_" + randomBase64URL(24)
	nonceCookie := randomBase64URL(24)

	s.mu.Lock()
	now := time.Now()
	for k, v := range s.extStates {
		if now.After(v.ExpiresAt) {
			delete(s.extStates, k)
		}
	}
	s.extStates[extState] = pendingExternalState{
		IsPortalSSO: true,
		ReturnTo:    returnTo,
		CookieBind:  sha256Hex(nonceCookie),
		ExpiresAt:   now.Add(10 * time.Minute),
	}
	s.mu.Unlock()

	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || strings.HasPrefix(strings.ToLower(s.cfg.Issuer), "https://")
	http.SetCookie(w, &http.Cookie{
		Name:     ssoStateCookieName,
		Value:    nonceCookie,
		Path:     "/oauth/callback",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	authURL, err := s.idp.AuthURL(extState, s.cfg.Issuer+"/oauth/callback")
	if err != nil {
		http.Error(w, "failed to initiate upstream SSO login: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) KeyManager() *KeyManager        { return s.km }
func (s *Server) IdentityProvider() IdentityProvider { return s.idp }
func (s *Server) ResourceURI() string            { return s.cfg.Resource }

func (s *Server) WWWAuthenticateHeader() string {
	return fmt.Sprintf(`Bearer realm="mcp-tunnel", resource_metadata="%s/.well-known/oauth-protected-resource"`, s.cfg.Issuer)
}

func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-protected-resource/", s.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.handleAuthServerMetadata)
	mux.HandleFunc("/.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("/oauth/register", s.handleDynamicRegister)
	mux.HandleFunc("/oauth/authorize", s.handleAuthorize)
	mux.HandleFunc("/oauth/callback", s.handleExternalCallback)
	mux.HandleFunc("/oauth/token", s.handleToken)
	mux.HandleFunc("/oauth/revoke", s.handleRevoke)
}

func (s *Server) VerifyAccessToken(token string) (*Claims, error) {
	claims, err := s.km.VerifyJWT(token, TokenTypeAccess, s.cfg.Issuer, s.cfg.Resource)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	_, revokedJTI := s.revokedJTIs[claims.JTI]
	revokedFam := claims.FamilyID != "" && s.revokedFamilies[claims.FamilyID]
	s.mu.RUnlock()

	if revokedJTI || revokedFam {
		return nil, errors.New("token has been revoked")
	}
	return claims, nil
}

func (s *Server) MintDelegationToken(callerSub, agentAK, group string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	now := time.Now().Unix()
	claims := Claims{
		Issuer:    s.cfg.Issuer,
		Subject:   callerSub,
		Audience:  "sub-mcp:" + group,
		IssuedAt:  now,
		NotBefore: now,
		ExpiresAt: now + int64(ttl.Seconds()),
		JTI:       "dlg_" + randomBase64URL(12),
		Scope:     "sub-mcp:call",
		AgentAK:   agentAK,
		Group:     group,
		Actor:     map[string]string{"sub": "mcp-tunnel-gateway"},
	}
	return s.km.SignJWT(TokenTypeDelegation, claims)
}

func (s *Server) VerifyDelegationToken(token, expectedGroup string) (*Claims, error) {
	return s.km.VerifyJWT(token, TokenTypeDelegation, s.cfg.Issuer, "sub-mcp:"+expectedGroup)
}

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.cfg.Resource,
		"authorization_servers":    []string{s.cfg.Issuer},
		"jwks_uri":                 s.cfg.Issuer + "/.well-known/jwks.json",
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"mcp:tools", "mcp:skills", "mcp:tasks", "offline_access"},
	})
}

func (s *Server) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.cfg.Issuer,
		"authorization_endpoint":                s.cfg.Issuer + "/oauth/authorize",
		"token_endpoint":                        s.cfg.Issuer + "/oauth/token",
		"registration_endpoint":                 s.cfg.Issuer + "/oauth/register",
		"revocation_endpoint":                   s.cfg.Issuer + "/oauth/revoke",
		"jwks_uri":                              s.cfg.Issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      []string{"mcp:tools", "mcp:skills", "mcp:tasks", "offline_access"},
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.km.JWKS())
}

func (s *Server) handleDynamicRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
		GrantTypes   []string `json:"grant_types"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "malformed JSON")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "at least one redirect_uri is required")
		return
	}
	for _, ru := range req.RedirectURIs {
		u, err := url.Parse(ru)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http" && !strings.Contains(ru, "://")) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "invalid redirect_uri")
			return
		}
	}
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	client := registeredClient{
		ClientID:     "mcpc_" + randomBase64URL(16),
		ClientName:   req.ClientName,
		RedirectURIs: req.RedirectURIs,
		GrantTypes:   req.GrantTypes,
		CreatedAt:    time.Now().Unix(),
	}
	s.mu.Lock()
	s.clients[client.ClientID] = client
	_ = s.persistStateLocked()
	s.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  client.ClientID,
		"client_name":                client.ClientName,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                client.GrantTypes,
		"token_endpoint_auth_method": "none",
		"client_id_issued_at":        client.CreatedAt,
	})
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	responseType := strings.TrimSpace(r.FormValue("response_type"))
	codeChallenge := strings.TrimSpace(r.FormValue("code_challenge"))
	challengeMethod := strings.TrimSpace(r.FormValue("code_challenge_method"))
	state := r.FormValue("state")
	scope := strings.TrimSpace(r.FormValue("scope"))
	if scope == "" {
		scope = "mcp:tools mcp:skills mcp:tasks"
	}
	resource := strings.TrimSpace(r.FormValue("resource"))
	if resource == "" {
		resource = s.cfg.Resource
	}

	s.mu.RLock()
	client, ok := s.clients[clientID]
	s.mu.RUnlock()
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", "unknown client_id")
		return
	}
	if !sliceContains(client.RedirectURIs, redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri not registered for client")
		return
	}
	if responseType != "code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	if codeChallenge == "" || challengeMethod != "S256" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "PKCE with code_challenge_method=S256 is mandatory")
		return
	}
	if resource != s.cfg.Resource {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "requested resource does not match protected resource")
		return
	}

	if r.Method == http.MethodGet && s.cfg.SessionIdentity != nil {
		if id, ok := s.cfg.SessionIdentity(r); ok && id != nil {
			s.redirectWithAuthCode(w, r, clientID, redirectURI, codeChallenge, resource, scope, state, *id)
			return
		}
	}

	if !s.idp.SupportsPassword() {
		extState := randomBase64URL(24)
		s.mu.Lock()
		s.extStates[extState] = pendingExternalState{
			ClientID:      clientID,
			RedirectURI:   redirectURI,
			CodeChallenge: codeChallenge,
			Resource:      resource,
			Scope:         scope,
			ClientState:   state,
			ExpiresAt:     time.Now().Add(10 * time.Minute),
		}
		s.mu.Unlock()
		authURL, err := s.idp.AuthURL(extState, s.cfg.Issuer+"/oauth/callback")
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to initiate upstream IdP login")
			return
		}
		http.Redirect(w, r, authURL, http.StatusFound)
		return
	}

	if r.Method == http.MethodPost {
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		id, err := s.idp.AuthenticateLocal(username, password)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			s.renderLocalAuthorizeForm(w, client.ClientName, clientID, redirectURI, codeChallenge, resource, scope, state, "Invalid credentials")
			return
		}
		s.redirectWithAuthCode(w, r, clientID, redirectURI, codeChallenge, resource, scope, state, *id)
		return
	}

	s.renderLocalAuthorizeForm(w, client.ClientName, clientID, redirectURI, codeChallenge, resource, scope, state, "")
}

func (s *Server) handleExternalCallback(w http.ResponseWriter, r *http.Request) {
	extState := strings.TrimSpace(r.URL.Query().Get("state"))
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	s.mu.Lock()
	pending, ok := s.extStates[extState]
	if ok {
		delete(s.extStates, extState)
	}
	onPortalSSO := s.cfg.OnPortalSSOLogin
	s.mu.Unlock()
	if !ok || time.Now().After(pending.ExpiresAt) || code == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid or expired external IdP state")
		return
	}

	if pending.IsPortalSSO {
		// Verify HttpOnly Login CSRF cookie matches pending state binding.
		c, err := r.Cookie(ssoStateCookieName)
		http.SetCookie(w, &http.Cookie{Name: ssoStateCookieName, Value: "", Path: "/oauth/callback", HttpOnly: true, MaxAge: -1})
		if err != nil || subtle.ConstantTimeCompare([]byte(sha256Hex(c.Value)), []byte(pending.CookieBind)) != 1 {
			writeOAuthError(w, http.StatusForbidden, "access_denied", "SSO login CSRF check failed")
			return
		}
	}

	id, err := s.idp.ExchangeCode(r.Context(), code, s.cfg.Issuer+"/oauth/callback")
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "access_denied", "upstream authentication failed")
		return
	}

	if pending.IsPortalSSO {
		if onPortalSSO == nil {
			http.Error(w, "portal SSO handler not configured", http.StatusInternalServerError)
			return
		}
		onPortalSSO(w, r, *id, pending.ReturnTo)
		return
	}

	s.redirectWithAuthCode(w, r, pending.ClientID, pending.RedirectURI, pending.CodeChallenge, pending.Resource, pending.Scope, pending.ClientState, *id)
}

func (s *Server) redirectWithAuthCode(w http.ResponseWriter, r *http.Request, clientID, redirectURI, challenge, resource, scope, state string, id Identity) {
	code := "ac_" + randomBase64URL(24)
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.authCodes {
		if now.After(v.ExpiresAt) {
			delete(s.authCodes, k)
		}
	}
	s.authCodes[code] = authCodeEntry{
		Code:          code,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		CodeChallenge: challenge,
		Resource:      resource,
		Scope:         scope,
		Identity:      id,
		ExpiresAt:     now.Add(s.cfg.AuthCodeTTL),
	}
	s.mu.Unlock()

	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *Server) renderLocalAuthorizeForm(w http.ResponseWriter, clientName, clientID, redirectURI, challenge, resource, scope, state, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	if clientName == "" {
		clientName = clientID
	}
	errHTML := ""
	if errMsg != "" {
		errHTML = `<p style="color:#dc2626;font-weight:600">` + html.EscapeString(errMsg) + `</p>`
	}
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Authorize MCP Client</title></head>
<body style="font-family:system-ui,sans-serif;max-width:420px;margin:48px auto;padding:24px;border:1px solid #ddd;border-radius:10px">
<h2>Authorize %s</h2>
<p>Resource: <code>%s</code><br>Scopes: <code>%s</code></p>
%s
<form method="POST" action="/oauth/authorize">
<input type="hidden" name="client_id" value="%s">
<input type="hidden" name="redirect_uri" value="%s">
<input type="hidden" name="response_type" value="code">
<input type="hidden" name="code_challenge" value="%s">
<input type="hidden" name="code_challenge_method" value="S256">
<input type="hidden" name="resource" value="%s">
<input type="hidden" name="scope" value="%s">
<input type="hidden" name="state" value="%s">
<label>Username<br><input name="username" required style="width:100%%;padding:8px;margin:6px 0"></label><br>
<label>Password or One-Time Code<br><input name="password" type="password" required style="width:100%%;padding:8px;margin:6px 0"></label><br>
<button type="submit" style="padding:10px 18px;margin-top:8px">Approve &amp; Authorize</button>
</form></body></html>`,
		html.EscapeString(clientName), html.EscapeString(resource), html.EscapeString(scope), errHTML,
		html.EscapeString(clientID), html.EscapeString(redirectURI), html.EscapeString(challenge),
		html.EscapeString(resource), html.EscapeString(scope), html.EscapeString(state))
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	switch r.FormValue("grant_type") {
	case "authorization_code":
		s.handleAuthCodeGrant(w, r)
	case "refresh_token":
		s.handleRefreshTokenGrant(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported: authorization_code, refresh_token")
	}
}

func (s *Server) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.FormValue("code"))
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	redirectURI := strings.TrimSpace(r.FormValue("redirect_uri"))
	verifier := strings.TrimSpace(r.FormValue("code_verifier"))
	resource := strings.TrimSpace(r.FormValue("resource"))

	s.mu.Lock()
	entry, ok := s.authCodes[code]
	if ok {
		delete(s.authCodes, code)
	}
	s.mu.Unlock()

	if !ok || time.Now().After(entry.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}
	if entry.ClientID != clientID || entry.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id or redirect_uri mismatch")
		return
	}
	if resource != "" && resource != entry.Resource {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource parameter does not match authorization request")
		return
	}
	if verifier == "" || pkceS256(verifier) != entry.CodeChallenge {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE S256 verification failed")
		return
	}

	familyID := "fam_" + randomBase64URL(12)
	s.issueTokenPair(w, entry.ClientID, entry.Resource, entry.Scope, familyID, entry.Identity)
}

func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	rt := strings.TrimSpace(r.FormValue("refresh_token"))
	clientID := strings.TrimSpace(r.FormValue("client_id"))
	resource := strings.TrimSpace(r.FormValue("resource"))
	if rt == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	hash := sha256Hex(rt)
	s.mu.Lock()
	entry, ok := s.refreshTokens[hash]
	if !ok {
		s.mu.Unlock()
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh_token")
		return
	}

	if entry.Used || entry.Revoked || s.revokedFamilies[entry.FamilyID] {
		s.revokeFamilyLocked(entry.FamilyID)
		_ = s.persistStateLocked()
		s.mu.Unlock()
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token reuse detected; token family revoked")
		return
	}
	if time.Now().After(entry.ExpiresAt) {
		entry.Revoked = true
		_ = s.persistStateLocked()
		s.mu.Unlock()
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token expired")
		return
	}
	if clientID != "" && clientID != entry.ClientID {
		s.mu.Unlock()
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}
	if resource != "" && resource != entry.Resource {
		s.mu.Unlock()
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource mismatch")
		return
	}

	entry.Used = true
	familyID := entry.FamilyID
	cid := entry.ClientID
	res := entry.Resource
	scope := entry.Scope
	id := entry.Identity
	_ = s.persistStateLocked()
	s.mu.Unlock()

	s.issueTokenPair(w, cid, res, scope, familyID, id)
}

func (s *Server) revokeFamilyLocked(familyID string) {
	if familyID == "" {
		return
	}
	s.revokedFamilies[familyID] = true
	for _, rt := range s.refreshTokens {
		if rt.FamilyID == familyID {
			rt.Revoked = true
		}
	}
}

func (s *Server) issueTokenPair(w http.ResponseWriter, clientID, resource, scope, familyID string, id Identity) {
	now := time.Now()
	claims := Claims{
		Issuer:    s.cfg.Issuer,
		Subject:   id.Subject,
		Audience:  resource,
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		ExpiresAt: now.Add(s.cfg.AccessTokenTTL).Unix(),
		JTI:       "at_" + randomBase64URL(16),
		Scope:     scope,
		ClientID:  clientID,
		FamilyID:  familyID,
		IsAdmin:   id.IsAdmin,
	}
	accessJWT, err := s.km.SignJWT(TokenTypeAccess, claims)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to sign access token")
		return
	}

	newRT := "rt_" + randomBase64URL(32)
	rtHash := sha256Hex(newRT)
	s.mu.Lock()
	s.refreshTokens[rtHash] = &refreshTokenEntry{
		Hash:      rtHash,
		FamilyID:  familyID,
		ClientID:  clientID,
		Resource:  resource,
		Scope:     scope,
		Identity:  id,
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL),
	}
	_ = s.persistStateLocked()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessJWT,
		"token_type":    "Bearer",
		"expires_in":    int(s.cfg.AccessTokenTTL.Seconds()),
		"refresh_token": newRT,
		"scope":         scope,
	})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	tok := strings.TrimSpace(r.FormValue("token"))
	if tok != "" {
		changed := false
		h := sha256Hex(tok)
		s.mu.Lock()
		if entry, ok := s.refreshTokens[h]; ok {
			s.revokeFamilyLocked(entry.FamilyID)
			changed = true
		}
		s.mu.Unlock()

		if claims, err := s.km.VerifyJWT(tok, TokenTypeAccess, s.cfg.Issuer, ""); err == nil {
			s.mu.Lock()
			s.revokedJTIs[claims.JTI] = time.Unix(claims.ExpiresAt, 0)
			if claims.FamilyID != "" {
				s.revokeFamilyLocked(claims.FamilyID)
			}
			changed = true
			s.mu.Unlock()
		}
		if changed {
			s.mu.Lock()
			_ = s.persistStateLocked()
			s.mu.Unlock()
		}
	}
	w.WriteHeader(http.StatusOK)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func sliceContains(list []string, item string) bool {
	for _, s := range list {
		if s == item {
			return true
		}
	}
	return false
}
