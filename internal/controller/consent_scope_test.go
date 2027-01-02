package controller

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"

	root "github.com/bravo68web/atrium"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/oidc"
	"github.com/bravo68web/atrium/internal/queue"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/pkg/passhash"
)

const consentRedirect = "http://localhost/cb"
const consentScope = "openid profile custom_a reports:read"

func TestConsentScopeSelection(t *testing.T) {
	env := newConsentEnv(t)

	page := env.get(t, "/consent?"+consentQuery("cli-checked", "s-checked"))
	assertOptionalForm(t, page.body)

	checked := env.approve(t, "cli-checked", "s-checked", []string{"custom_a", "reports:read"})
	assertIssued(t, checked, "openid profile custom_a reports:read", true)
	env.refreshKeepsClaim(t, "cli-checked", checked.refresh)

	smaller := env.authorize(t, "cli-checked", "openid", "s-smaller")
	assertIssued(t, smaller, "openid", false)

	unchecked := env.approve(t, "cli-open", "s-open", nil)
	assertIssued(t, unchecked, "openid profile", true)
	env.refreshKeepsClaim(t, "cli-open", unchecked.refresh)

	some := env.approve(t, "cli-some", "s-some", []string{"reports:read"})
	assertIssued(t, some, "openid profile reports:read", true)
	someSaved, err := env.consents.Get(env.userID, "cli-some")
	if err != nil || scopeListHas(someSaved.Scopes, "custom_a") || !scopeListHas(someSaved.Scopes, "reports:read") || !scopeListHas(someSaved.Scopes, service.ScopeConsentClaim) {
		t.Fatalf("partial grant %v err=%v", someSaved, err)
	}

	tampered := env.approve(t, "cli-tamper", "s-tamper", []string{"admin", "unknown", "openid", "custom_a"})
	assertIssued(t, tampered, "openid profile custom_a", true)
	if scopeHas(tampered.scope, "admin") || scopeHas(tampered.scope, "unknown") || claimHas(t, tampered.access, "admin") {
		t.Fatalf("tampered scope issued %q", tampered.scope)
	}
	saved, err := env.consents.Get(env.userID, "cli-tamper")
	if err != nil || scopeListHas(saved.Scopes, "admin") || scopeListHas(saved.Scopes, "unknown") || scopeListHas(saved.Scopes, "reports:read") || !scopeListHas(saved.Scopes, service.ScopeConsentClaim) || !scopeListHas(saved.Scopes, "openid") {
		t.Fatalf("stored grant %v err=%v", saved, err)
	}

	denied := env.postConsent(t, "cli-deny", "s-deny", "deny", nil)
	if denied.code != http.StatusFound || !strings.Contains(denied.location, "error=access_denied") {
		t.Fatalf("deny %d %s", denied.code, denied.location)
	}
	if _, err := env.consents.Get(env.userID, "cli-deny"); err == nil {
		t.Fatal("deny stored a grant")
	}

	devicePage := env.get(t, "/device?user_code=OPEN-CODE")
	assertOptionalForm(t, devicePage.body)
	deviceOff := env.device(t, "OPEN-CODE", "dev-open", nil)
	assertIssued(t, deviceOff, "openid profile", true)
	deviceSome := env.device(t, "SOME-CODE", "dev-some", []string{"custom_a"})
	assertIssued(t, deviceSome, "openid profile custom_a", true)

	deviceDeny := env.postDevice(t, "DENY-CODE", "deny", nil)
	if deviceDeny.code != http.StatusOK || !strings.Contains(deviceDeny.body, "Request denied") {
		t.Fatalf("device deny %d %s", deviceDeny.code, deviceDeny.body)
	}
	rejected := env.token(t, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {"dev-deny"},
		"client_id":   {"cli-device"},
	})
	if rejected.code != http.StatusBadRequest || !strings.Contains(rejected.body, "access_denied") {
		t.Fatalf("denied device token %d %s", rejected.code, rejected.body)
	}
}

type issuedToken struct {
	access  string
	refresh string
	scope   string
}

type consentEnv struct {
	ts       *httptest.Server
	client   *http.Client
	consents *repository.ConsentRepository
	devices  *repository.DeviceCodeRepository
	userID   string
}

func newConsentEnv(t *testing.T) *consentEnv {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "consent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.AccessTokenFormat = "jwt"
	cfg.Security.Issuer = "https://issuer.example"
	cfg.Security.MFA.Required = false
	cfg.OIDC.OptionalScopes = []config.OptionalScopeConfig{
		{Name: "custom_a", Label: "Custom A", Description: "Reads custom records"},
	}
	userRepo := repository.NewUserRepository(db)
	totpSvc := service.NewTOTPService(userRepo, &cfg.Security.MFA)
	users := service.NewUserService(userRepo, totpSvc, &cfg.Security, passhash.Bcrypt(0))
	sessions := service.NewSessionService(repository.NewSessionRepository(db), cfg.Security.SessionLifetime)
	clients := repository.NewClientRepository(db)
	consents := repository.NewConsentRepository(db)
	devices := repository.NewDeviceCodeRepository(db)
	tokens := repository.NewTokenRepository(db)
	oidcH, err := oidc.NewHandler(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	scopes := repository.NewScopeRepository(db)
	if err := scopes.Create(&models.Scope{Name: "reports:read", Label: "Read reports", Optional: true}); err != nil {
		t.Fatal(err)
	}
	oauthH := oauth.NewHandler(clients, userRepo, tokens, repository.NewAuthCodeRepository(db), devices, nil, nil, consents, nil, nil, nil, cfg, queue.NewMemoryQueue(16), oidcH, users, sessions, nil, nil)
	oauthH.SetAccess(service.NewAccessService(repository.NewRoleRepository(db), nil, nil, nil))
	oauthH.SetScopeRepo(scopes)
	web, err := NewWebController(users, totpSvc, nil, cfg, root.TemplateFS, oauthH)
	if err != nil {
		t.Fatal(err)
	}
	oauthH.SetTemplates(web.Templates())
	user, err := users.CreateUser("ada", "Correct-horse-1", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	clientScopes := []string{"openid", "profile", "custom_a", "reports:read"}
	optionalScopes := []string{"custom_a", "reports:read", "openid"}
	for _, id := range []string{"cli-checked", "cli-open", "cli-some", "cli-tamper", "cli-deny", "cli-device"} {
		grants := []string{"authorization_code", "refresh_token"}
		if id == "cli-device" {
			grants = append(grants, "urn:ietf:params:oauth:grant-type:device_code")
		}
		if err := clients.Create(&models.Client{
			ID: id, Name: "Agent", RedirectURIs: []string{consentRedirect},
			GrantTypes: grants, Scopes: clientScopes, OptionalScopes: optionalScopes,
			TokenEndpointAuthMethod: "none", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, dc := range []*models.DeviceCode{
		{DeviceCode: "dev-open", UserCode: "OPEN-CODE", ClientID: "cli-device", Scopes: clientScopes, Status: "pending", ExpiresAt: now.Add(time.Hour), Interval: 5},
		{DeviceCode: "dev-some", UserCode: "SOME-CODE", ClientID: "cli-device", Scopes: clientScopes, Status: "pending", ExpiresAt: now.Add(time.Hour), Interval: 5},
		{DeviceCode: "dev-deny", UserCode: "DENY-CODE", ClientID: "cli-device", Scopes: clientScopes, Status: "pending", ExpiresAt: now.Add(time.Hour), Interval: 5},
	} {
		if err := devices.Save(dc); err != nil {
			t.Fatal(err)
		}
	}

	mux := chi.NewRouter()
	mux.Get("/consent", web.HandleConsentPage)
	mux.Post("/consent", web.HandleConsent)
	mux.Get("/oauth/authorize", oauthH.HandleAuthorize)
	mux.Post("/oauth/token", oauthH.HandleToken)
	mux.Get("/device", oauthH.HandleDeviceVerification)
	mux.Post("/device", oauthH.HandleDeviceVerification)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sign := httptest.NewRecorder()
	if err := oauthH.SetSessionRequest(sign, httptest.NewRequest(http.MethodGet, ts.URL+"/", nil), user.ID, user.Username, true); err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(ts.URL)
	jar.SetCookies(base, sign.Result().Cookies())
	return &consentEnv{ts: ts, client: httpClient, consents: consents, devices: devices, userID: user.ID}
}

func (e *consentEnv) approve(t *testing.T, clientID, state string, optional []string) issuedToken {
	t.Helper()
	resp := e.postConsent(t, clientID, state, "approve", optional)
	if resp.code != http.StatusFound {
		t.Fatalf("approve %s %d %s", clientID, resp.code, resp.body)
	}
	return e.followCode(t, clientID, resp.location)
}

func (e *consentEnv) authorize(t *testing.T, clientID, scope, state string) issuedToken {
	t.Helper()
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {consentRedirect},
		"response_type": {"code"}, "scope": {scope}, "state": {state},
	}
	resp := e.get(t, "/oauth/authorize?"+q.Encode())
	if resp.code != http.StatusFound {
		t.Fatalf("authorize %d %s", resp.code, resp.body)
	}
	return e.followCode(t, clientID, resp.location)
}

func (e *consentEnv) followCode(t *testing.T, clientID, location string) issuedToken {
	t.Helper()
	if strings.HasPrefix(location, "/") {
		next := e.get(t, location)
		if next.code != http.StatusFound {
			t.Fatalf("authorize %d %s", next.code, next.body)
		}
		location = next.location
	}
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	code := parsed.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code %s", location)
	}
	tok := e.token(t, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {consentRedirect},
		"client_id":    {clientID},
	})
	return decodeIssued(t, tok)
}

func (e *consentEnv) device(t *testing.T, userCode, deviceCode string, optional []string) issuedToken {
	t.Helper()
	resp := e.postDevice(t, userCode, "approve", optional)
	if resp.code != http.StatusOK || !strings.Contains(resp.body, "Device authorized") {
		t.Fatalf("device approve %d %s", resp.code, resp.body)
	}
	tok := e.token(t, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
		"client_id":   {"cli-device"},
	})
	return decodeIssued(t, tok)
}

func (e *consentEnv) refreshKeepsClaim(t *testing.T, clientID, refresh string) {
	t.Helper()
	tok := decodeIssued(t, e.token(t, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {clientID},
	}))
	before := claimString(t, tok.access, service.ScopeConsentClaim)
	if before != service.ScopeConsentValue {
		t.Fatalf("refresh claim %q", before)
	}
}

func (e *consentEnv) postConsent(t *testing.T, clientID, state, action string, optional []string) pageResult {
	t.Helper()
	page := e.get(t, "/consent?"+consentQuery(clientID, state))
	form := url.Values{
		"csrf_token":    {csrfToken(t, page.body)},
		"client_id":     {clientID},
		"redirect_uri":  {consentRedirect},
		"response_type": {"code"},
		"scope":         {consentScope},
		"state":         {state},
		"action":        {action},
	}
	for _, scope := range optional {
		form.Add("optional_scope", scope)
	}
	return e.post(t, "/consent", form)
}

func (e *consentEnv) postDevice(t *testing.T, userCode, action string, optional []string) pageResult {
	t.Helper()
	page := e.get(t, "/device?user_code="+url.QueryEscape(userCode))
	form := url.Values{
		"csrf_token": {csrfToken(t, page.body)},
		"user_code":  {userCode},
		"action":     {action},
	}
	for _, scope := range optional {
		form.Add("optional_scope", scope)
	}
	return e.post(t, "/device", form)
}

func (e *consentEnv) token(t *testing.T, form url.Values) pageResult {
	t.Helper()
	return e.post(t, "/oauth/token", form)
}

func (e *consentEnv) get(t *testing.T, raw string) pageResult {
	t.Helper()
	resp, err := e.client.Get(e.ts.URL + raw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return pageResult{code: resp.StatusCode, body: string(body), location: resp.Header.Get("Location")}
}

func (e *consentEnv) post(t *testing.T, raw string, form url.Values) pageResult {
	t.Helper()
	resp, err := e.client.PostForm(e.ts.URL+raw, form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return pageResult{code: resp.StatusCode, body: string(body), location: resp.Header.Get("Location")}
}

type pageResult struct {
	code     int
	body     string
	location string
}

func consentQuery(clientID, state string) string {
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {consentRedirect},
		"response_type": {"code"}, "scope": {consentScope}, "state": {state},
	}
	return q.Encode()
}

func decodeIssued(t *testing.T, resp pageResult) issuedToken {
	t.Helper()
	if resp.code != http.StatusOK {
		t.Fatalf("token %d %s", resp.code, resp.body)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(resp.body), &payload); err != nil {
		t.Fatal(err)
	}
	access, _ := payload["access_token"].(string)
	refresh, _ := payload["refresh_token"].(string)
	scope, _ := payload["scope"].(string)
	if access == "" {
		t.Fatalf("no access token %s", resp.body)
	}
	return issuedToken{access: access, refresh: refresh, scope: scope}
}

func assertIssued(t *testing.T, tok issuedToken, want string, consented bool) {
	t.Helper()
	if scopeHas(tok.scope, service.ScopeConsentClaim) {
		t.Fatalf("public scope includes marker %q", tok.scope)
	}
	if tok.scope != want || claimString(t, tok.access, "scope") != want {
		t.Fatalf("scope %q claim %q want %q", tok.scope, claimString(t, tok.access, "scope"), want)
	}
	got := claimString(t, tok.access, service.ScopeConsentClaim)
	if consented && got != service.ScopeConsentValue {
		t.Fatalf("consent claim %q", got)
	}
	if !consented && got != "" {
		t.Fatalf("unexpected consent claim %q", got)
	}
}

func assertOptionalForm(t *testing.T, body string) {
	t.Helper()
	if !strings.Contains(body, "Custom A") || !strings.Contains(body, "Reads custom records") || !strings.Contains(body, "Read reports") {
		t.Fatalf("labels %s", body)
	}
	if strings.Count(body, `class="grant-desc"`) != 1 {
		t.Fatalf("description count %s", body)
	}
	if strings.Count(body, `name="optional_scope"`) != 2 || !strings.Contains(body, `value="custom_a">`) || !strings.Contains(body, `value="reports:read">`) {
		t.Fatalf("checkboxes %s", body)
	}
	if strings.Contains(body, " checked") || strings.Contains(body, `value="openid"`) || strings.Contains(body, `value="profile"`) {
		t.Fatalf("baseline or checked box %s", body)
	}
	if !strings.Contains(body, "Sign you in") {
		t.Fatalf("baseline label %s", body)
	}
}

func claimHas(t *testing.T, access, scope string) bool {
	t.Helper()
	return scopeHas(claimString(t, access, "scope"), scope)
}

func claimString(t *testing.T, access, name string) string {
	t.Helper()
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	parsed, _, err := parser.ParseUnverified(access, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	value, _ := claims[name].(string)
	return value
}

func scopeHas(scope, want string) bool {
	for _, part := range strings.Fields(scope) {
		if part == want {
			return true
		}
	}
	return false
}

func scopeListHas(scopes []string, want string) bool {
	for _, scope := range scopes {
		if scope == want {
			return true
		}
	}
	return false
}
