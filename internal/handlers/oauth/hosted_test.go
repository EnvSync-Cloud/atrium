package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/cache"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
)

func hostedHandler() *Handler {
	cfg := &config.Config{}
	cfg.Security.HostedOAuthUI = config.HostedOAuthUIConfig{
		Enabled:    true,
		URL:        "https://envsync.cloud/auth",
		SigningKey: strings.Repeat("k", 32),
		APISecret:  strings.Repeat("s", 32),
		Lifetime:   10 * time.Minute,
	}
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "google", Type: "google", Name: "Google", Enabled: true, ClientID: "gid", ClientSecret: "gsecret",
	}, {
		ID: "github", Type: "github", Name: "GitHub", Enabled: true, ClientID: "hid", ClientSecret: "hsecret",
	}}
	return &Handler{cfg: cfg, cimd: cache.NewMemory()}
}

func hostedInput() hostedAuthInput {
	return hostedAuthInput{
		Client:       &models.Client{ID: "mcp-client", Name: "Cursor", RedirectURIs: []string{"https://client.example/cb"}},
		RedirectURI:  "https://client.example/cb",
		Allowed:      []string{"https://client.example/cb"},
		ResponseType: "code",
		Scope:        "openid mcp:access.read",
		State:        "state-1",
		Resource:     "https://mcp.envsync.cloud",
	}
}

func TestHostedUIDisabledKeepsBuiltinPages(t *testing.T) {
	h := &Handler{cfg: &config.Config{}, cimd: cache.NewMemory()}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?redirect_uri=https://evil.example/cb", nil)
	if h.redirectToHostedUI(rec, req, hostedInput()) {
		t.Fatal("disabled hosted ui redirected away from the built-in pages")
	}
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Fatalf("builtin path wrote a redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestHostedUIRedirectsOnlyToConfiguredPage(t *testing.T) {
	h := hostedHandler()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?redirect_uri=https://evil.example/steal&ui=https://evil.example/auth", nil)
	in := hostedInput()
	if !h.redirectToHostedUI(rec, req, in) {
		t.Fatal("enabled hosted ui did not redirect")
	}
	if rec.Code != http.StatusFound {
		t.Fatal(rec.Code)
	}
	location := rec.Header().Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "https" || parsed.Host != "envsync.cloud" || parsed.Path != "/auth" {
		t.Fatal(location)
	}
	if parsed.Query().Get("mode") != "oauth" || parsed.Query().Get("flow") == "" {
		t.Fatal(location)
	}
	if strings.Contains(location, "evil.example") || strings.Contains(location, "client.example") {
		t.Fatal(location)
	}
	claims, err := h.parseHostedToken(parsed.Query().Get("flow"))
	if err != nil {
		t.Fatal(err)
	}
	flow, err := h.loadHostedFlow(context.Background(), claims.FlowID)
	if err != nil {
		t.Fatal(err)
	}
	if flow.RedirectURI != "https://client.example/cb" || flow.State != "state-1" || flow.Resource != "https://mcp.envsync.cloud" || flow.ClientID != "mcp-client" {
		t.Fatalf("flow lost the authorization request: %+v", flow)
	}
	if flow.CodeChallenge != "" && strings.Contains(parsed.Query().Get("flow"), flow.CodeChallenge) {
		t.Fatal("pkce challenge leaked into the token payload unexpectedly")
	}
	raw, _ := json.Marshal(claims)
	if strings.Contains(string(raw), "https://client.example") || strings.Contains(string(raw), "gsecret") {
		t.Fatal(string(raw))
	}
}

func TestHostedFlowRejectsBadRedirect(t *testing.T) {
	h := hostedHandler()
	in := hostedInput()
	in.RedirectURI = "https://evil.example/cb"
	if _, _, err := h.createHostedFlow(context.Background(), in); err == nil {
		t.Fatal("unregistered redirect was stored")
	}
}

func TestHostedTokenExpiryAndTamper(t *testing.T) {
	h := hostedHandler()
	token, _, err := h.createHostedFlow(context.Background(), hostedInput())
	if err != nil {
		t.Fatal(err)
	}
	last := token[len(token)-1]
	replacement := byte('a')
	if last == 'a' {
		replacement = 'b'
	}
	flipped := token[:len(token)-1] + string(replacement)
	if _, err := h.parseHostedToken(flipped); err == nil {
		t.Fatal("tampered token was accepted")
	}
	other := hostedHandler()
	other.cfg.Security.HostedOAuthUI.SigningKey = strings.Repeat("z", 32)
	if _, err := other.parseHostedToken(token); err == nil {
		t.Fatal("token signed by another key was accepted")
	}
	expired := &hostedFlow{ID: "flow-old", ExpiresAt: time.Now().Add(-time.Minute), Phase: hostedPhaseStart}
	signed, err := h.signHostedToken(expired, hostedPhaseStart, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.parseHostedToken(signed); err == nil {
		t.Fatal("expired token was accepted")
	}
}

func TestHostedLoginThenApproveAndReplay(t *testing.T) {
	h := hostedHandler()
	h.hostedAuth = func(username, password string) (*models.User, error) {
		if username != "ada@example.com" || password != "correct-horse" {
			return nil, errHostedLogin
		}
		return &models.User{ID: "user-1", Username: "ada"}, nil
	}
	var issued []string
	h.hostedIssue = func(flow *hostedFlow, scopes []string) (string, error) {
		if flow.RedirectURI != "https://client.example/cb" {
			t.Fatal(flow.RedirectURI)
		}
		issued = append(issued, strings.Join(scopes, " "))
		return flow.RedirectURI + "?code=auth-code&state=" + url.QueryEscape(flow.State) + "#_", nil
	}
	token, _, err := h.createHostedFlow(context.Background(), hostedInput())
	if err != nil {
		t.Fatal(err)
	}
	denied := postHosted(t, h, "consent", map[string]any{
		"flow": token, "decision": "approve", "redirect_uri": "https://evil.example/cb",
	})
	if denied.Code != http.StatusBadRequest {
		t.Fatalf("start token consented: %d %s", denied.Code, denied.Body.String())
	}
	logged := postHosted(t, h, "login", map[string]any{
		"flow": token, "username": "ada@example.com", "password": "correct-horse",
	})
	if logged.Code != http.StatusOK {
		t.Fatal(logged.Body.String())
	}
	var login hostedResult
	if err := json.Unmarshal(logged.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	if login.Step != "consent" || login.Flow == "" || login.Flow == token {
		t.Fatalf("login did not rotate the flow token: %+v", login)
	}
	if strings.Contains(logged.Body.String(), "correct-horse") {
		t.Fatal("password leaked in the login response")
	}
	approved := postHosted(t, h, "consent", map[string]any{
		"flow": login.Flow, "decision": "approve", "scopes": []string{"openid", "mcp:access.read"},
		"redirect_uri": "https://evil.example/cb",
	})
	if approved.Code != http.StatusOK {
		t.Fatal(approved.Body.String())
	}
	var done hostedResult
	if err := json.Unmarshal(approved.Body.Bytes(), &done); err != nil {
		t.Fatal(err)
	}
	if done.RedirectTo != "https://client.example/cb?code=auth-code&state=state-1#_" {
		t.Fatal(done.RedirectTo)
	}
	if strings.Contains(done.RedirectTo, "evil.example") {
		t.Fatal(done.RedirectTo)
	}
	if len(issued) != 1 || !strings.Contains(issued[0], "mcp:access.read") {
		t.Fatal(issued)
	}
	replay := postHosted(t, h, "consent", map[string]any{"flow": login.Flow, "decision": "approve"})
	if replay.Code != http.StatusBadRequest {
		t.Fatal(replay.Body.String())
	}
	var replayBody map[string]string
	_ = json.Unmarshal(replay.Body.Bytes(), &replayBody)
	if replayBody["error"] != "invalid_grant" {
		t.Fatal(replayBody)
	}
}

func TestHostedDenyPreservesStateAndRejectsReplay(t *testing.T) {
	h := hostedHandler()
	h.hostedAuth = func(username, password string) (*models.User, error) {
		return &models.User{ID: "user-1", Username: username}, nil
	}
	token, _, err := h.createHostedFlow(context.Background(), hostedInput())
	if err != nil {
		t.Fatal(err)
	}
	logged := postHosted(t, h, "login", map[string]any{"flow": token, "username": "ada", "password": "pw"})
	var login hostedResult
	if err := json.Unmarshal(logged.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	denied := postHosted(t, h, "consent", map[string]any{
		"flow": login.Flow, "decision": "deny", "redirect_uri": "https://evil.example/cb",
	})
	if denied.Code != http.StatusOK {
		t.Fatal(denied.Body.String())
	}
	var body hostedResult
	if err := json.Unmarshal(denied.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(body.RedirectTo)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "https" || parsed.Host != "client.example" || parsed.Path != "/cb" {
		t.Fatal(body.RedirectTo)
	}
	if parsed.Query().Get("error") != "access_denied" || parsed.Query().Get("state") != "state-1" {
		t.Fatal(body.RedirectTo)
	}
	again := postHosted(t, h, "consent", map[string]any{"flow": login.Flow, "decision": "deny"})
	if again.Code != http.StatusBadRequest {
		t.Fatal(again.Body.String())
	}
}

func TestHostedOrganizationSelection(t *testing.T) {
	h := hostedHandler()
	h.hostedAuth = func(username, password string) (*models.User, error) {
		return &models.User{ID: "user-1", Username: "ada"}, nil
	}
	h.hostedOrgStateFn = func(userID, requested, prompt string) (OrgScreen, []*models.Organization, error) {
		if userID != "user-1" {
			t.Fatal(userID)
		}
		if requested != "" && !strings.Contains(prompt, "select_account") {
			return OrgScreen{}, nil, nil
		}
		return OrgScreen{Show: true}, []*models.Organization{{ID: "org-1", Name: "Acme", Slug: "acme"}}, nil
	}
	token, _, err := h.createHostedFlow(context.Background(), hostedInput())
	if err != nil {
		t.Fatal(err)
	}
	logged := postHosted(t, h, "login", map[string]any{"flow": token, "username": "ada", "password": "pw"})
	var login hostedResult
	if err := json.Unmarshal(logged.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	if login.Step != "organization" {
		t.Fatal(login.Step)
	}
	bad := postHosted(t, h, "organization", map[string]any{"flow": login.Flow, "organization": "org-other"})
	if bad.Code != http.StatusBadRequest {
		t.Fatal(bad.Body.String())
	}
	picked := postHosted(t, h, "organization", map[string]any{"flow": login.Flow, "organization": "acme"})
	if picked.Code != http.StatusOK {
		t.Fatal(picked.Body.String())
	}
	viewRec := postHosted(t, h, "context", map[string]any{"flow": login.Flow})
	var view hostedContext
	if err := json.Unmarshal(viewRec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Step != "consent" {
		t.Fatalf("step %s", view.Step)
	}
	flow, err := h.openHostedFlow(context.Background(), login.Flow, hostedPhaseUser)
	if err != nil {
		t.Fatal(err)
	}
	if flow.Organization != "org-1" {
		t.Fatal(flow.Organization)
	}
}

func TestHostedSocialExchangePreservesRequest(t *testing.T) {
	h := hostedHandler()
	token, flowID, err := h.createHostedFlow(context.Background(), hostedInput())
	if err != nil {
		t.Fatal(err)
	}
	params, err := h.HostedSocialParams(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if params["envsync_return_to"] != "https://envsync.cloud/auth" || params["hosted_oauth_flow"] != flowID {
		t.Fatal(params)
	}
	if params["redirect_uri"] != "https://client.example/cb" || params["state"] != "state-1" || params["resource"] != "https://mcp.envsync.cloud" {
		t.Fatal(params)
	}
	code, err := h.RememberHostedSocial(context.Background(), flowID, &models.User{ID: "user-9", Username: "ada"})
	if err != nil {
		t.Fatal(err)
	}
	exchanged := postHosted(t, h, "social", map[string]any{"flow": token, "code": code})
	if exchanged.Code != http.StatusOK {
		t.Fatal(exchanged.Body.String())
	}
	var body hostedResult
	if err := json.Unmarshal(exchanged.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Step != "consent" || body.Flow == "" {
		t.Fatal(body)
	}
	viewRec := postHosted(t, h, "context", map[string]any{"flow": body.Flow})
	var view hostedContext
	if err := json.Unmarshal(viewRec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Username != "ada" || view.ClientID != "mcp-client" {
		t.Fatalf("%+v", view)
	}
	if _, err := h.openHostedFlow(context.Background(), token, hostedPhaseStart); err == nil {
		t.Fatal("start token still opened the flow after social login")
	}
	again := postHosted(t, h, "social", map[string]any{"flow": token, "code": code})
	if again.Code != http.StatusBadRequest {
		t.Fatal(again.Body.String())
	}
	location, err := h.HostedBrowserURL(url.Values{
		"oauth_social": {code},
		"redirect_uri": {"https://evil.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "envsync.cloud" || parsed.Query().Get("redirect_uri") != "" || parsed.Query().Get("mode") != "oauth" {
		t.Fatal(location)
	}
}

func TestHostedAPIRequiresSecret(t *testing.T) {
	h := hostedHandler()
	req := httptest.NewRequest(http.MethodPost, "/oauth/hosted/context", strings.NewReader(`{"flow":"x"}`))
	rec := httptest.NewRecorder()
	h.HandleHostedContext(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
	req.Header.Set("Authorization", "Bearer wrong-secret-value-that-is-long")
	rec = httptest.NewRecorder()
	h.HandleHostedContext(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
}

func postHosted(t *testing.T, h *Handler, kind string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/hosted/"+kind, strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+h.cfg.Security.HostedOAuthUI.APISecret)
	rec := httptest.NewRecorder()
	switch kind {
	case "context":
		h.HandleHostedContext(rec, req)
	case "login":
		h.HandleHostedLogin(rec, req)
	case "organization":
		h.HandleHostedOrganization(rec, req)
	case "consent":
		h.HandleHostedConsent(rec, req)
	case "social":
		h.HandleHostedSocialExchange(rec, req)
	default:
		t.Fatal(kind)
	}
	return rec
}

func TestRedirectBoundRejectsLookalike(t *testing.T) {
	if redirectBound("https://client.example/cb", "https://client.example/cb.evil?code=1") {
		t.Fatal("lookalike redirect matched")
	}
	if !redirectBound("https://client.example/cb", "https://client.example/cb?code=1&state=s#_") {
		t.Fatal("query redirect was rejected")
	}
}

func TestHostedIssuerRejectsUnboundLocation(t *testing.T) {
	h := hostedHandler()
	h.hostedAuth = func(username, password string) (*models.User, error) {
		return &models.User{ID: "user-1", Username: "ada"}, nil
	}
	h.hostedIssue = func(flow *hostedFlow, scopes []string) (string, error) {
		return "https://evil.example/cb?code=1", nil
	}
	token, _, err := h.createHostedFlow(context.Background(), hostedInput())
	if err != nil {
		t.Fatal(err)
	}
	logged := postHosted(t, h, "login", map[string]any{"flow": token, "username": "ada", "password": "pw"})
	var login hostedResult
	if err := json.Unmarshal(logged.Body.Bytes(), &login); err != nil {
		t.Fatal(err)
	}
	approved := postHosted(t, h, "consent", map[string]any{"flow": login.Flow, "decision": "approve"})
	if approved.Code != http.StatusBadRequest {
		t.Fatal(approved.Body.String())
	}
	if strings.Contains(approved.Body.String(), "evil.example") {
		t.Fatal(approved.Body.String())
	}
}
