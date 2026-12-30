package controller

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/social"
	"github.com/bravo68web/atrium/pkg/passhash"
)

// A disabled or unknown provider must not strand an allowlisted consumer app
// on an Atrium 404. The landing /auth page needs the error back in-band so it
// can render helpful copy on the same card.
func TestHandleSocialStartUnknownProviderRedirectsWhenAllowlisted(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "social-start.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "http://localhost:8080"
	cfg.Social.ReturnAllowlist = []string{"https://envsync.cloud/auth"}
	// No providers configured — the start call must hit ErrSocialProviderNotFound.
	userRepo := repository.NewUserRepository(db)
	socialRepo := repository.NewSocialRepository(db)
	users := service.NewUserService(userRepo, nil, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	socialSvc := service.NewSocialService(cfg, users, userRepo, socialRepo, nil, nil)
	web := &WebController{cfg: cfg, social: socialSvc}

	mux := chi.NewRouter()
	mux.Get("/login/social/{provider}", web.HandleSocialStart)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	returnTo := "https://envsync.cloud/auth"
	resp, err := client.Get(ts.URL + "/login/social/github?envsync_return_to=" + url.QueryEscape(returnTo))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 to landing", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	prefix := returnTo + "?ticket="
	if !strings.HasPrefix(loc, prefix) {
		t.Fatalf("Location = %q, want prefix %q", loc, prefix)
	}
	ticket, err := url.QueryUnescape(strings.TrimPrefix(loc, prefix))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := socialSvc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "provider_not_found" {
		t.Fatalf("payload.ErrorCode = %q, want provider_not_found", payload.ErrorCode)
	}
}

// Without a return_to, the old behaviour stands: 404 on the Atrium host.
func TestHandleSocialStartUnknownProviderStays404WithoutReturnTo(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "social-start-404.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "http://localhost:8080"
	userRepo := repository.NewUserRepository(db)
	socialRepo := repository.NewSocialRepository(db)
	users := service.NewUserService(userRepo, nil, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	socialSvc := service.NewSocialService(cfg, users, userRepo, socialRepo, nil, nil)
	web := &WebController{cfg: cfg, social: socialSvc}

	mux := chi.NewRouter()
	mux.Get("/login/social/{provider}", web.HandleSocialStart)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/login/social/github")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

const landingAuth = "https://envsync.cloud/auth"

// Token exchange fails after state is consumed. The browser must land on the
// allowlisted /auth page with an error ticket, not Atrium's login HTML.
func TestHandleSocialCallbackExchangeErrorRedirectsToLanding(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected", http.StatusBadRequest)
	}))
	defer upstream.Close()
	h := newSocialCallbackHarness(t, upstream, githubCallbackProvider(upstream.URL))
	state := h.start(t, landingAuth)
	resp := h.callback(t, state, "nope")
	assertLandingError(t, h.svc, resp, "provider_rejected")
}

// Discovery fails after state is consumed. Same landing redirect as exchange.
func TestHandleSocialCallbackDiscoveryErrorRedirectsToLanding(t *testing.T) {
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/gone/") {
			http.Error(w, "discovery unavailable", http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"authorization_endpoint": upstream.URL + "/authorize",
			"token_endpoint":         upstream.URL + "/token",
			"jwks_uri":               upstream.URL + "/jwks",
		})
	}))
	defer upstream.Close()
	h := newSocialCallbackHarness(t, upstream, config.SocialProvider{
		ID: "google", Type: "google", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		Issuer: upstream.URL,
	})
	state := h.start(t, landingAuth)
	h.cfg.Social.Providers[0].Issuer = upstream.URL + "/gone"
	resp := h.callback(t, state, "nope")
	assertLandingError(t, h.svc, resp, "provider_rejected")
}

// Provider resolution fails after state is consumed. Same landing redirect.
func TestHandleSocialCallbackResolveErrorRedirectsToLanding(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer upstream.Close()
	h := newSocialCallbackHarness(t, upstream, githubCallbackProvider(upstream.URL))
	state := h.start(t, landingAuth)
	h.cfg.Social.Providers[0].Type = "not-a-provider"
	resp := h.callback(t, state, "nope")
	assertLandingError(t, h.svc, resp, "provider_rejected")
}

// A return URL that is not on the allowlist must not be redirected to, on
// start or after a consumed callback error.
func TestHandleSocialCallbackRejectsOpenRedirect(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected", http.StatusBadRequest)
	}))
	defer upstream.Close()
	h := newSocialCallbackHarness(t, upstream, githubCallbackProvider(upstream.URL))

	evil := "https://envsync.cloud/auth.evil.example/auth"
	start := h.get(t, "/login/social/github?envsync_return_to="+url.QueryEscape(evil))
	if start.StatusCode != http.StatusBadRequest {
		t.Fatalf("start status = %d, want 400", start.StatusCode)
	}
	if loc := start.Header.Get("Location"); loc != "" {
		t.Fatalf("start Location = %q", loc)
	}
	body := readSocialBody(t, start)
	if strings.Contains(body, evil) && strings.Contains(strings.ToLower(body), "found") {
		t.Fatalf("start body leaked a redirect: %s", body)
	}

	const state = "callback-open-redirect-state"
	if err := h.repo.SaveLogin(repository.SocialLogin{
		State:     state,
		Provider:  "github",
		Verifier:  "verifier",
		Nonce:     "nonce",
		Params:    map[string]string{service.EnvsyncReturnParam: "https://attacker.example/auth"},
		ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	resp := h.callback(t, state, "nope")
	loc := resp.Header.Get("Location")
	if resp.StatusCode == http.StatusFound || strings.Contains(loc, "attacker.example") {
		t.Fatalf("callback status = %d Location = %q", resp.StatusCode, loc)
	}
	_ = readSocialBody(t, resp)
}

type socialCallbackHarness struct {
	cfg    *config.Config
	svc    *service.SocialService
	repo   *repository.SocialRepository
	base   string
	client *http.Client
}

func newSocialCallbackHarness(t *testing.T, upstream *httptest.Server, provider config.SocialProvider) *socialCallbackHarness {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "social-callback.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "http://localhost:8080"
	cfg.Social.ReturnAllowlist = []string{landingAuth}
	cfg.Social.Providers = []config.SocialProvider{provider}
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
	return &socialCallbackHarness{
		cfg: cfg, svc: socialSvc, repo: socialRepo, base: ts.URL,
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
}

func githubCallbackProvider(upstream string) config.SocialProvider {
	return config.SocialProvider{
		ID: "github", Type: "github", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		AuthorizationEndpoint: upstream + "/authorize",
		TokenEndpoint:         upstream + "/token",
		UserinfoEndpoint:      upstream + "/user",
	}
}

func (h *socialCallbackHarness) start(t *testing.T, returnTo string) string {
	t.Helper()
	resp := h.get(t, "/login/social/"+h.cfg.Social.Providers[0].ID+"?envsync_return_to="+url.QueryEscape(returnTo))
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("start status = %d body = %s", resp.StatusCode, readSocialBody(t, resp))
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatalf("start Location = %q", resp.Header.Get("Location"))
	}
	return state
}

func (h *socialCallbackHarness) callback(t *testing.T, state, code string) *http.Response {
	t.Helper()
	provider := h.cfg.Social.Providers[0].ID
	return h.get(t, "/login/social/"+provider+"/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state))
}

func (h *socialCallbackHarness) get(t *testing.T, path string) *http.Response {
	t.Helper()
	resp, err := h.client.Get(h.base + path)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func assertLandingError(t *testing.T, svc *service.SocialService, resp *http.Response, errorCode string) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	body := readSocialBody(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302; body = %s", resp.StatusCode, body)
	}
	loc := resp.Header.Get("Location")
	prefix := landingAuth + "?ticket="
	if !strings.HasPrefix(loc, prefix) {
		t.Fatalf("Location = %q, want prefix %q", loc, prefix)
	}
	if strings.Contains(body, "Sign In") || strings.Contains(body, "template unavailable") || strings.Contains(body, "identity provider rejected") {
		t.Fatalf("callback rendered Atrium login: %s", body)
	}
	ticket, err := url.QueryUnescape(strings.TrimPrefix(loc, prefix))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != errorCode || payload.UserID != "" || payload.EmailVerified {
		t.Fatalf("payload = %+v, want error %s", payload, errorCode)
	}
}

func readSocialBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
