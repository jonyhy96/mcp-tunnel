package mcpauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Identity represents an authenticated end-user returned by an IdentityProvider.
type Identity struct {
	Subject  string `json:"sub"`
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
	Name     string `json:"name,omitempty"`
	IsAdmin  bool   `json:"is_admin,omitempty"`
	Provider string `json:"provider"`
}

// IdentityProvider is the pluggable upstream authentication interface.
// Built-in implementations: LocalProvider ("local"), OIDCProvider ("oidc"), GitHubProvider ("github").
type IdentityProvider interface {
	Name() string
	SupportsPassword() bool
	AuthenticateLocal(username, passwordOrCode string) (*Identity, error)
	AuthURL(state, redirectURI string) (string, error)
	ExchangeCode(ctx context.Context, code, redirectURI string) (*Identity, error)
}

// ---- 1. LocalProvider (username/password + one-time login codes for self-hosted/dev) ----

type localUser struct {
	identity     Identity
	passwordHash string // SHA-256(username + ":" + password)
}

type oneTimeCode struct {
	identity  Identity
	expiresAt time.Time
}

// LocalProvider supports local self-hosted accounts and single-use login codes.
type LocalProvider struct {
	mu    sync.RWMutex
	users map[string]localUser
	codes map[string]oneTimeCode // code hash -> oneTimeCode
}

// NewLocalProvider creates an empty LocalProvider.
func NewLocalProvider() *LocalProvider {
	return &LocalProvider{
		users: make(map[string]localUser),
		codes: make(map[string]oneTimeCode),
	}
}

func (p *LocalProvider) Name() string           { return "local" }
func (p *LocalProvider) SupportsPassword() bool { return true }

// AddUser registers or updates a local user account.
func (p *LocalProvider) AddUser(username, password, email string, isAdmin bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users[username] = localUser{
		identity: Identity{
			Subject:  "local:" + username,
			Username: username,
			Email:    email,
			Name:     username,
			IsAdmin:  isAdmin,
			Provider: "local",
		},
		passwordHash: sha256Hex(username + ":" + password),
	}
}

// IssueOneTimeCode generates a single-use login code valid for ttl.
func (p *LocalProvider) IssueOneTimeCode(id Identity, ttl time.Duration) string {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	code := "otc_" + randomBase64URL(18)
	p.mu.Lock()
	p.codes[sha256Hex(code)] = oneTimeCode{
		identity:  id,
		expiresAt: time.Now().Add(ttl),
	}
	p.mu.Unlock()
	return code
}

// AuthenticateLocal validates username+password OR a one-time login code (when passwordOrCode starts with otc_).
func (p *LocalProvider) AuthenticateLocal(username, passwordOrCode string) (*Identity, error) {
	if strings.HasPrefix(passwordOrCode, "otc_") {
		h := sha256Hex(passwordOrCode)
		p.mu.Lock()
		entry, ok := p.codes[h]
		if ok {
			delete(p.codes, h)
		}
		p.mu.Unlock()
		if !ok || time.Now().After(entry.expiresAt) {
			return nil, errors.New("invalid or expired one-time login code")
		}
		id := entry.identity
		return &id, nil
	}

	p.mu.RLock()
	u, ok := p.users[username]
	p.mu.RUnlock()
	if !ok {
		return nil, errors.New("invalid username or password")
	}
	cand := sha256Hex(username + ":" + passwordOrCode)
	if subtle.ConstantTimeCompare([]byte(cand), []byte(u.passwordHash)) != 1 {
		return nil, errors.New("invalid username or password")
	}
	id := u.identity
	return &id, nil
}

func (p *LocalProvider) AuthURL(_, _ string) (string, error) {
	return "", errors.New("local provider does not use external redirect")
}

func (p *LocalProvider) ExchangeCode(_ context.Context, _, _ string) (*Identity, error) {
	return nil, errors.New("local provider does not exchange external OAuth codes")
}

// ---- 2. Generic OIDCProvider (compatible with Google, Keycloak, Authentik, Dex, Okta) ----

// OIDCConfig configures a standards-compliant OIDC identity provider.
type OIDCConfig struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string
	Scopes       []string
	AdminEmails  []string
	HTTPClient   *http.Client
}

// OIDCProvider discovers endpoints via /.well-known/openid-configuration and exchanges codes.
type OIDCProvider struct {
	cfg        OIDCConfig
	httpClient *http.Client

	mu       sync.Mutex
	authEP   string
	tokenEP  string
	userEP   string
	loadedAt time.Time
}

// NewOIDCProvider creates a generic OIDC provider.
func NewOIDCProvider(cfg OIDCConfig) *OIDCProvider {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	return &OIDCProvider{cfg: cfg, httpClient: hc}
}

func (p *OIDCProvider) Name() string           { return "oidc" }
func (p *OIDCProvider) SupportsPassword() bool { return false }
func (p *OIDCProvider) AuthenticateLocal(_, _ string) (*Identity, error) {
	return nil, errors.New("oidc provider requires browser redirect flow")
}

func (p *OIDCProvider) discover(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.authEP != "" && time.Since(p.loadedAt) < 10*time.Minute {
		return nil
	}
	discURL := strings.TrimRight(p.cfg.IssuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidc discovery HTTP %d", resp.StatusCode)
	}
	var doc struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		UserinfoEndpoint      string `json:"userinfo_endpoint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.UserinfoEndpoint == "" {
		return errors.New("oidc discovery missing required endpoints")
	}
	p.authEP = doc.AuthorizationEndpoint
	p.tokenEP = doc.TokenEndpoint
	p.userEP = doc.UserinfoEndpoint
	p.loadedAt = time.Now()
	return nil
}

func (p *OIDCProvider) AuthURL(state, redirectURI string) (string, error) {
	if err := p.discover(context.Background()); err != nil {
		return "", err
	}
	q := url.Values{
		"response_type": {"code"},
		"client_id":     {p.cfg.ClientID},
		"redirect_uri":  {redirectURI},
		"scope":         {strings.Join(p.cfg.Scopes, " ")},
		"state":         {state},
	}
	return p.authEP + "?" + q.Encode(), nil
}

func (p *OIDCProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*Identity, error) {
	if err := p.discover(ctx); err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {p.cfg.ClientID},
		"client_secret": {p.cfg.ClientSecret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenEP, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc token exchange HTTP %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		return nil, errors.New("oidc token response missing access_token")
	}

	uReq, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userEP, nil)
	if err != nil {
		return nil, err
	}
	uReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uResp, err := p.httpClient.Do(uReq)
	if err != nil {
		return nil, err
	}
	defer uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc userinfo HTTP %d", uResp.StatusCode)
	}
	var info struct {
		Sub               string `json:"sub"`
		Email             string `json:"email"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := json.NewDecoder(uResp.Body).Decode(&info); err != nil || info.Sub == "" {
		return nil, errors.New("oidc userinfo missing sub")
	}
	uname := info.PreferredUsername
	if uname == "" {
		uname = info.Email
	}
	if uname == "" {
		uname = info.Sub
	}
	isAdmin := false
	for _, ae := range p.cfg.AdminEmails {
		if strings.EqualFold(strings.TrimSpace(ae), info.Email) && info.Email != "" {
			isAdmin = true
			break
		}
	}
	return &Identity{
		Subject:  "oidc:" + info.Sub,
		Username: uname,
		Email:    info.Email,
		Name:     info.Name,
		IsAdmin:  isAdmin,
		Provider: "oidc",
	}, nil
}

// ---- 3. GitHubProvider (GitHub OAuth) ----

// GitHubConfig configures GitHub OAuth login.
type GitHubConfig struct {
	ClientID     string
	ClientSecret string
	AdminLogins  []string
	AuthBaseURL  string // defaults to https://github.com
	APIBaseURL   string // defaults to https://api.github.com
	HTTPClient   *http.Client
}

// GitHubProvider implements IdentityProvider for GitHub OAuth.
type GitHubProvider struct {
	cfg        GitHubConfig
	httpClient *http.Client
}

// NewGitHubProvider creates a GitHub OAuth provider.
func NewGitHubProvider(cfg GitHubConfig) *GitHubProvider {
	if cfg.AuthBaseURL == "" {
		cfg.AuthBaseURL = "https://github.com"
	}
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = "https://api.github.com"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &GitHubProvider{cfg: cfg, httpClient: hc}
}

func (g *GitHubProvider) Name() string           { return "github" }
func (g *GitHubProvider) SupportsPassword() bool { return false }
func (g *GitHubProvider) AuthenticateLocal(_, _ string) (*Identity, error) {
	return nil, errors.New("github provider requires browser redirect flow")
}

func (g *GitHubProvider) AuthURL(state, redirectURI string) (string, error) {
	q := url.Values{
		"client_id":    {g.cfg.ClientID},
		"redirect_uri": {redirectURI},
		"scope":        {"read:user user:email"},
		"state":        {state},
	}
	return strings.TrimRight(g.cfg.AuthBaseURL, "/") + "/login/oauth/authorize?" + q.Encode(), nil
}

func (g *GitHubProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*Identity, error) {
	form := url.Values{
		"client_id":     {g.cfg.ClientID},
		"client_secret": {g.cfg.ClientSecret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
	}
	tokenURL := strings.TrimRight(g.cfg.AuthBaseURL, "/") + "/login/oauth/access_token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github token exchange HTTP %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
		return nil, fmt.Errorf("github token exchange failed: %s", tok.Error)
	}

	uReq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(g.cfg.APIBaseURL, "/")+"/user", nil)
	if err != nil {
		return nil, err
	}
	uReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uReq.Header.Set("Accept", "application/vnd.github+json")
	uReq.Header.Set("User-Agent", "mcp-tunnel-gateway")
	uResp, err := g.httpClient.Do(uReq)
	if err != nil {
		return nil, err
	}
	defer uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github user API HTTP %d", uResp.StatusCode)
	}
	var ghUser struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := json.NewDecoder(uResp.Body).Decode(&ghUser); err != nil || ghUser.Login == "" {
		return nil, errors.New("github user response invalid")
	}
	isAdmin := false
	for _, al := range g.cfg.AdminLogins {
		if strings.EqualFold(strings.TrimSpace(al), ghUser.Login) {
			isAdmin = true
			break
		}
	}
	return &Identity{
		Subject:  fmt.Sprintf("github:%d", ghUser.ID),
		Username: ghUser.Login,
		Email:    ghUser.Email,
		Name:     ghUser.Name,
		IsAdmin:  isAdmin,
		Provider: "github",
	}, nil
}
