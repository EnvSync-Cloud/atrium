package controller

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/social"
	"github.com/go-chi/chi/v5"
)

// Stacking keeps a hosted MCP OAuth social callback on the oauth_error handoff
// even though that state also stores envsync_return_to. A callback with no
// state still uses the social hosted-auth URL.
func TestStackedHostedSocialCallbackSkipsTicket(t *testing.T) {
	const landing = "https://envsync.cloud/auth"
	h := newStackedSocialHarness(t, landing)
	authURL, err := h.svc.Begin(context.Background(), "google", map[string]string{
		"hosted_oauth_flow":        "flow-1",
		service.EnvsyncReturnParam: landing,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	if state == "" {
		t.Fatal(authURL)
	}
	resp, err := h.client.Get(h.base + "/login/social/google/callback?error=access_denied&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Scheme != "https" || loc.Host != "envsync.cloud" || loc.Path != "/auth" || loc.Query().Get("mode") != "oauth" || loc.Query().Get("oauth_error") != "invalid_state" || loc.Query().Get("ticket") != "" {
		t.Fatalf("location %q", resp.Header.Get("Location"))
	}
}

func TestStackedLostSocialStateUsesHostedAuthURL(t *testing.T) {
	const landing = "https://envsync.cloud/auth"
	h := newStackedSocialHarness(t, landing)
	resp, err := h.client.Get(h.base + "/login/social/google/callback?error=access_denied")
	if err != nil {
		t.Fatal(err)
	}
	assertErrorTicket(t, h.cancel, resp, landing, service.SocialErrorCancelled)
}

type stackedSocialHarness struct {
	svc    *service.SocialService
	base   string
	client *http.Client
	cancel *socialCancelHarness
}

func newStackedSocialHarness(t *testing.T, landing string) *stackedSocialHarness {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(upstream.Close)
	db, err := database.New(filepath.Join(t.TempDir(), "stacked-social.db"))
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
	cfg.Security.HostedOAuthUI = config.HostedOAuthUIConfig{
		Enabled:    true,
		URL:        landing,
		SigningKey: strings.Repeat("k", 32),
		APISecret:  strings.Repeat("s", 32),
		Lifetime:   10 * time.Minute,
	}
	cfg.Social.ReturnAllowlist = []string{landing}
	cfg.Social.HostedAuthURL = landing
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "google", Type: "oauth2", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		AuthorizationEndpoint: upstream.URL + "/authorize",
		TokenEndpoint:         upstream.URL + "/token",
		UserinfoEndpoint:      upstream.URL + "/userinfo",
	}}
	socialRepo := repository.NewSocialRepository(db)
	socialSvc := service.NewSocialService(cfg, nil, nil, socialRepo, nil, social.NewClient(upstream.Client()))
	web := &WebController{
		cfg:    cfg,
		social: socialSvc,
		oauthHandler: oauth.NewHandler(
			nil, nil, nil, nil, nil, nil, nil, nil,
			nil, nil, nil,
			cfg,
			nil, nil, nil, nil, nil, nil,
		),
	}
	mux := chi.NewRouter()
	mux.Get("/login/social/{provider}/callback", web.HandleSocialCallback)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &stackedSocialHarness{
		svc:  socialSvc,
		base: ts.URL,
		client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		cancel: &socialCancelHarness{svc: socialSvc},
	}
}
