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
	"sync/atomic"
	"testing"
	"time"

	root "github.com/bravo68web/atrium"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/social"
	"github.com/bravo68web/atrium/pkg/passhash"
	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	socialCancelA = "https://envsync.cloud/auth"
	socialCancelB = "https://envsync.cloud/other"
)

func TestSocialStartSetsFlowCookieAndNoStore(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, "")
	resp := h.start(t, socialCancelA)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d cache %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	var flow *http.Cookie
	for _, cookie := range resp.Cookies() {
		if cookie.Name == service.SocialFlowCookie {
			flow = cookie
		}
	}
	if flow == nil || flow.Value == "" || !flow.HttpOnly || !flow.Secure || flow.SameSite != http.SameSiteLaxMode || flow.Path != "/login/social" || flow.MaxAge != int(service.SocialFlowTTL.Seconds()) {
		t.Fatalf("cookie %+v", flow)
	}
	got, ok := h.svc.OpenFlow(flow.Value, time.Now())
	if !ok || got != socialCancelA {
		t.Fatalf("cookie url %q ok %v", got, ok)
	}
}

func TestSocialCallbackAccessDeniedIsCancellation(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, socialCancelA)
	state := h.state(t, socialCancelA)
	before := h.tokenHits.Load()
	resp := h.callback(t, "error=access_denied&state="+url.QueryEscape(state)+"&code=do-not-exchange&envsync_return_to="+url.QueryEscape("https://evil.example/auth"))
	assertErrorTicket(t, h, resp, socialCancelA, service.SocialErrorCancelled)
	if h.tokenHits.Load() != before {
		t.Fatalf("token endpoint called %d times", h.tokenHits.Load()-before)
	}
}

func TestSocialCallbackOtherUpstreamErrorIsProviderRejected(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, "")
	state := h.state(t, socialCancelA)
	before := h.tokenHits.Load()
	resp := h.callback(t, "error=server_error&state="+url.QueryEscape(state)+"&code=do-not-exchange")
	assertErrorTicket(t, h, resp, socialCancelA, service.SocialErrorProviderRejected)
	if h.tokenHits.Load() != before {
		t.Fatal("upstream error exchanged a code")
	}
}

func TestSocialCallbackMissingStateUsesCookieNotTheCode(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA, socialCancelB}, socialCancelB)
	_ = h.state(t, socialCancelA)
	before := h.tokenHits.Load()
	resp := h.callback(t, "code=would-succeed&envsync_return_to="+url.QueryEscape("https://evil.example/auth"))
	assertErrorTicket(t, h, resp, socialCancelA, service.SocialErrorInvalidState)
	if h.tokenHits.Load() != before {
		t.Fatal("missing state exchanged a code")
	}
}

func TestSocialCallbackCookieBeatsHostedAuthURL(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA, socialCancelB}, socialCancelB)
	_ = h.state(t, socialCancelA)
	resp := h.callback(t, "error=access_denied")
	assertErrorTicket(t, h, resp, socialCancelA, service.SocialErrorCancelled)
}

func TestSocialCallbackStateBeatsCookieAndHostedAuthURL(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA, socialCancelB}, socialCancelB)
	state := h.state(t, socialCancelA)
	h.setFlowCookie(t, socialCancelB)
	resp := h.callback(t, "error=access_denied&state="+url.QueryEscape(state))
	assertErrorTicket(t, h, resp, socialCancelA, service.SocialErrorCancelled)
}

func TestSocialCallbackHostedAuthURLWhenNothingElseIsTrusted(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, socialCancelA)
	resp := h.callback(t, "error=access_denied&envsync_return_to="+url.QueryEscape("https://evil.example/auth"))
	assertErrorTicket(t, h, resp, socialCancelA, service.SocialErrorCancelled)
}

func TestSocialCallbackTamperedCookieFallsThroughToHostedAuthURL(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA, socialCancelB}, socialCancelB)
	h.setFlowCookie(t, socialCancelA)
	h.client.Jar.SetCookies(h.serverURL(t), []*http.Cookie{{
		Name: service.SocialFlowCookie, Value: "https://evil.example/auth", Path: "/login/social", Secure: true,
	}})
	resp := h.callback(t, "")
	assertErrorTicket(t, h, resp, socialCancelB, service.SocialErrorInvalidState)
}

func TestSocialCallbackExpiredAndUnlistedCookiesAreIgnored(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA, socialCancelB}, socialCancelB)
	expired, err := h.svc.SealFlow(socialCancelA, time.Now().Add(-service.SocialFlowTTL-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	h.client.Jar.SetCookies(h.serverURL(t), []*http.Cookie{{
		Name: service.SocialFlowCookie, Value: expired, Path: "/login/social", Secure: true,
	}})
	resp := h.callback(t, "error=temporarily_unavailable")
	assertErrorTicket(t, h, resp, socialCancelB, service.SocialErrorProviderRejected)

	sealed, err := h.svc.SealFlow(socialCancelA, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Social.ReturnAllowlist = []string{socialCancelB}
	h.client.Jar.SetCookies(h.serverURL(t), []*http.Cookie{{
		Name: service.SocialFlowCookie, Value: sealed, Path: "/login/social", Secure: true,
	}})
	resp = h.callback(t, "")
	assertErrorTicket(t, h, resp, socialCancelB, service.SocialErrorInvalidState)
}

func TestSocialCallbackDisabledProviderReturnsStoredURL(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, "")
	state := h.state(t, socialCancelA)
	h.cfg.Social.Providers[0].Enabled = false
	before := h.tokenHits.Load()
	resp := h.callback(t, "code=would-succeed&state="+url.QueryEscape(state)+"&envsync_return_to="+url.QueryEscape("https://evil.example/auth"))
	assertErrorTicket(t, h, resp, socialCancelA, "provider_not_found")
	if h.tokenHits.Load() != before {
		t.Fatal("disabled provider exchanged a code")
	}
}

func TestSocialCallbackUnknownProviderUsesHostedAuthURL(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, socialCancelA)
	resp := h.get(t, "/login/social/nope/callback?error=access_denied&envsync_return_to="+url.QueryEscape("https://evil.example/auth"))
	assertErrorTicket(t, h, resp, socialCancelA, "provider_not_found")
	plain := newSocialCancelHarness(t, nil, "")
	miss := plain.get(t, "/login/social/nope/callback")
	defer func() { _ = miss.Body.Close() }()
	if miss.StatusCode != http.StatusNotFound || miss.Header.Get("Location") != "" {
		t.Fatalf("status %d location %q", miss.StatusCode, miss.Header.Get("Location"))
	}
}

func TestSocialCallbackSuccessIgnoresCookieAndHostedAuthURL(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, socialCancelA)
	state := h.state(t, "")
	h.setFlowCookie(t, socialCancelA)
	before := h.tokenHits.Load()
	resp := h.callback(t, "code=ok&state="+url.QueryEscape(state)+"&envsync_return_to="+url.QueryEscape(socialCancelA))
	defer func() { _ = resp.Body.Close() }()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, "/oauth/authorize") || strings.Contains(loc, "ticket=") || strings.Contains(loc, "envsync.cloud") {
		body := readSocialBody(t, resp)
		t.Fatalf("status %d location %q body %s", resp.StatusCode, loc, body)
	}
	if h.tokenHits.Load() != before+1 {
		t.Fatalf("token hits %d, want one exchange", h.tokenHits.Load()-before)
	}
}

func TestSocialCallbackReplayDoesNotIssueAnotherLogin(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, socialCancelA)
	state := h.state(t, socialCancelA)
	first := h.callback(t, "code=ok&state="+url.QueryEscape(state))
	assertSuccessTicket(t, h, first, socialCancelA)
	if h.tokenHits.Load() != 1 {
		t.Fatalf("token hits %d", h.tokenHits.Load())
	}
	second := h.callback(t, "code=ok-again&state="+url.QueryEscape(state)+"&envsync_return_to="+url.QueryEscape("https://evil.example/auth"))
	assertErrorTicket(t, h, second, socialCancelA, service.SocialErrorInvalidState)
	if h.tokenHits.Load() != 1 {
		t.Fatal("replayed state exchanged another code")
	}
}

func TestSocialCallbackExpiredStateUsesStoredReturn(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, socialCancelB)
	const state = "expired-social-state"
	if err := h.repo.SaveLogin(repository.SocialLogin{
		State: state, Provider: "google", Verifier: "verifier", Nonce: "nonce",
		Params:    map[string]string{service.EnvsyncReturnParam: socialCancelA},
		ExpiresAt: time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	before := h.tokenHits.Load()
	resp := h.callback(t, "code=would-succeed&state="+url.QueryEscape(state))
	assertErrorTicket(t, h, resp, socialCancelA, service.SocialErrorInvalidState)
	if h.tokenHits.Load() != before {
		t.Fatal("expired state exchanged a code")
	}
}

func TestSocialErrorTicketFailureRedirectsWithFixedCode(t *testing.T) {
	h := newSocialCancelHarness(t, []string{socialCancelA}, socialCancelA)
	_ = h.state(t, socialCancelA)
	if err := h.db.Close(); err != nil {
		t.Fatal(err)
	}
	resp := h.callback(t, "error=access_denied&state=whatever&code=do-not-exchange&envsync_return_to="+url.QueryEscape("https://evil.example/auth"))
	defer func() { _ = resp.Body.Close() }()
	body := readSocialBody(t, resp)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d cache %q body %s", resp.StatusCode, resp.Header.Get("Cache-Control"), body)
	}
	if loc != socialCancelA+"?error="+service.SocialErrorReturnFailed || strings.Contains(loc, "ticket=") || strings.Contains(loc, "evil.example") {
		t.Fatalf("location %q", loc)
	}
	if strings.Contains(body, "could not issue ticket") || strings.Contains(body, "Sign In") {
		t.Fatalf("body %s", body)
	}
}

func TestLoginPageIsNotStored(t *testing.T) {
	cfg := config.DefaultConfig()
	web, err := NewWebController(nil, nil, nil, cfg, root.TemplateFS, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	web.HandleLoginPage(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), "Sign In") {
		t.Fatalf("status %d cache %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
}

type socialCancelHarness struct {
	cfg       *config.Config
	svc       *service.SocialService
	repo      *repository.SocialRepository
	db        *database.DB
	base      string
	client    *http.Client
	tokenHits atomic.Int32
}

func newSocialCancelHarness(t *testing.T, allow []string, hosted string) *socialCancelHarness {
	t.Helper()
	h := &socialCancelHarness{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			h.tokenHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub": "person-1", "email": "ada@example.com", "email_verified": true,
				"given_name": "Ada", "family_name": "Lovelace",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	db, err := database.New(filepath.Join(t.TempDir(), "social-cancel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "http://localhost:8080"
	cfg.Security.DataKey = config.TestDataKey
	cfg.Social.ReturnAllowlist = allow
	cfg.Social.HostedAuthURL = hosted
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "google", Type: "oauth2", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		AuthorizationEndpoint: upstream.URL + "/authorize",
		TokenEndpoint:         upstream.URL + "/token",
		UserinfoEndpoint:      upstream.URL + "/userinfo",
	}}
	userRepo := repository.NewUserRepository(db)
	socialRepo := repository.NewSocialRepository(db)
	users := service.NewUserService(userRepo, nil, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	socialSvc := service.NewSocialService(cfg, users, userRepo, socialRepo, nil, social.NewClient(upstream.Client()))
	web := &WebController{cfg: cfg, social: socialSvc}
	mux := chi.NewRouter()
	mux.Get("/login/social/{provider}", web.HandleSocialStart)
	mux.Get("/login/social/{provider}/callback", web.HandleSocialCallback)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = cfg
	h.svc = socialSvc
	h.repo = socialRepo
	h.db = db
	h.base = ts.URL
	h.client = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return h
}

func (h *socialCancelHarness) start(t *testing.T, returnTo string) *http.Response {
	t.Helper()
	path := "/login/social/google"
	if returnTo != "" {
		path += "?envsync_return_to=" + url.QueryEscape(returnTo)
	}
	return h.get(t, path)
}

func (h *socialCancelHarness) state(t *testing.T, returnTo string) string {
	t.Helper()
	resp := h.start(t, returnTo)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("start %d %s", resp.StatusCode, readSocialBody(t, resp))
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatalf("start location %q", resp.Header.Get("Location"))
	}
	return state
}

func (h *socialCancelHarness) callback(t *testing.T, rawQuery string) *http.Response {
	t.Helper()
	path := "/login/social/google/callback"
	if rawQuery != "" {
		path += "?" + rawQuery
	}
	return h.get(t, path)
}

func (h *socialCancelHarness) get(t *testing.T, path string) *http.Response {
	t.Helper()
	resp, err := h.client.Get(h.base + path)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (h *socialCancelHarness) setFlowCookie(t *testing.T, returnTo string) {
	t.Helper()
	sealed, err := h.svc.SealFlow(returnTo, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h.client.Jar.SetCookies(h.serverURL(t), []*http.Cookie{{
		Name: service.SocialFlowCookie, Value: sealed, Path: "/login/social", Secure: true, HttpOnly: true,
	}})
}

func (h *socialCancelHarness) serverURL(t *testing.T) *url.URL {
	t.Helper()
	parsed, err := url.Parse(h.base)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func assertErrorTicket(t *testing.T, h *socialCancelHarness, resp *http.Response, dest, code string) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d cache %q body %s", resp.StatusCode, resp.Header.Get("Cache-Control"), body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.Header.Get("Location"), dest) || loc.Query().Get("error") != "" || strings.Contains(resp.Header.Get("Location"), "evil.example") {
		t.Fatalf("location %q", resp.Header.Get("Location"))
	}
	payload, err := h.svc.ExchangeTicket(loc.Query().Get("ticket"))
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != code || payload.UserID != "" || payload.Email != "" || payload.Subject != "" || payload.EmailVerified {
		t.Fatalf("payload %+v, want %s", payload, code)
	}
	if _, err := h.svc.ExchangeTicket(loc.Query().Get("ticket")); err == nil {
		t.Fatal("error ticket was reused")
	}
}

func assertSuccessTicket(t *testing.T, h *socialCancelHarness, resp *http.Response, dest string) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		body := readSocialBody(t, resp)
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.Header.Get("Location"), dest) {
		t.Fatalf("location %q", resp.Header.Get("Location"))
	}
	payload, err := h.svc.ExchangeTicket(loc.Query().Get("ticket"))
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "" || payload.UserID == "" || payload.Subject != "person-1" || !payload.EmailVerified {
		t.Fatalf("payload %+v", payload)
	}
}
