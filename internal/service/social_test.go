package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/social"
	"github.com/bravo68web/atrium/internal/testpg"
	"github.com/bravo68web/atrium/pkg/passhash"
)

func TestSocialLoginCreatesThenReuses(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil || r.Form.Get("code") == "" || r.Form.Get("code_verifier") == "" {
				http.Error(w, "bad code", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer tok" {
				http.Error(w, "no token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub": "user-1", "email": "ada@example.com", "email_verified": true,
				"preferred_username": "ada", "name": "Ada Lovelace",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	svc, users, repo := newSocialTest(t, upstream, config.DefaultConfig())
	first, state := completeSocial(t, svc, "good-code")
	if first.User.Username != "ada" || !first.User.EmailVerified || first.User.GivenName != "Ada" {
		t.Fatalf("user = %+v", first.User)
	}
	if _, err := svc.Complete(context.Background(), "acme", "good-code", state); err == nil {
		t.Fatal("reused state was accepted")
	}
	second, _ := completeSocial(t, svc, "good-code")
	if second.User.ID != first.User.ID {
		t.Fatal("second login created another user")
	}
	list, err := users.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("users = %d", len(list))
	}
	if _, err := repo.FindIdentity("acme", "user-1"); err != nil {
		t.Fatal(err)
	}
}

func TestSocialRegistrationFlags(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	cfg := config.DefaultConfig()
	cfg.Security.DisableSocialRegistration = true
	svc, users, _ := newSocialTest(t, upstream, cfg)
	if _, _, err := beginAndComplete(t, svc, "code-1"); err != ErrSocialRegistrationDisabled {
		t.Fatalf("err = %v", err)
	}
	list, err := users.ListUsers()
	if err != nil || len(list) != 0 {
		t.Fatalf("users=%v err=%v", list, err)
	}

	// `disable_registration` closes password registration but must NOT block
	// social — operators (EnvSync hosted) keep self-serve passwords off while
	// allowing verified GitHub / Google subjects through to the consumer app.
	cfg.Security.DisableSocialRegistration = false
	cfg.Security.DisableRegistration = true
	svc, _, _ = newSocialTest(t, upstream, cfg)
	if _, _, err := beginAndComplete(t, svc, "code-2"); err != nil {
		t.Fatalf("disable_registration must not block social; err = %v", err)
	}

	cfg = config.DefaultConfig()
	cfg.Security.DisableSocialRegistration = true
	svc, users, repo := newSocialTest(t, upstream, cfg)
	existing, err := users.CreateUser("ada", "correct horse", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.InsertIdentity("acme", "user-1", existing.ID, existing.Email, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, _, err := beginAndComplete(t, svc, "code-3")
	if err != nil {
		t.Fatal(err)
	}
	if got.User.ID != existing.ID {
		t.Fatal("linked identity did not sign in")
	}
}

func TestSocialTicketIssueAndExchange(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, _, _ := newSocialTest(t, upstream, config.DefaultConfig())
	result, _, err := beginAndComplete(t, svc, "code-ticket")
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := svc.IssueTicket("acme", result, "", "https://example.com/auth")
	if err != nil || ticket == "" {
		t.Fatalf("issue ticket = %q err = %v", ticket, err)
	}
	payload, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.Email != "ada@example.com" || payload.Subject != "user-1" {
		t.Fatalf("payload = %+v", payload)
	}
	if !payload.EmailVerified {
		t.Fatal("verified email bit was lost")
	}
	// Consumer apps look up EnvSync memberships by directory user id, not the
	// provider-side subject. The exchange payload must surface Atrium's user id.
	if payload.UserID == "" || payload.UserID != result.User.ID {
		t.Fatalf("payload.UserID = %q, want %q", payload.UserID, result.User.ID)
	}
	if _, err := svc.ExchangeTicket(ticket); err == nil {
		t.Fatal("ticket was reusable")
	}
}

// Provider denial (access_denied + state, no code) must preserve the stored
// params — including envsync_return_to — so the callback can 302 back to the
// consumer app instead of rendering Atrium HTML.
func TestSocialCompleteEmptyCodeReturnsParams(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, _, _ := newSocialTest(t, upstream, config.DefaultConfig())
	authURL, err := svc.Begin(context.Background(), "acme", map[string]string{
		EnvsyncReturnParam: "https://envsync.cloud/auth",
		"client_id":        "app",
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	result, err := svc.Complete(context.Background(), "acme", "", state)
	if err != ErrSocialState {
		t.Fatalf("err = %v", err)
	}
	if result.Params[EnvsyncReturnParam] != "https://envsync.cloud/auth" {
		t.Fatalf("params = %+v", result.Params)
	}
}

// An empty or unverified upstream email must not create a directory user.
// Linking (OTP, tenant resolution) has no source of truth without a verified
// address, and silent registration on an unverified one is a takeover vector.
func TestSocialRefusesUnverifiedEmail(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub": "user-1", "email": "ada@example.com", "email_verified": false, "preferred_username": "ada",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	svc, users, _ := newSocialTest(t, upstream, config.DefaultConfig())
	result, _, err := beginAndComplete(t, svc, "code-unverified")
	if err != ErrSocialEmailMissing {
		t.Fatalf("err = %v", err)
	}
	// Profile is still carried so the ticket can surface the email the subject
	// typed on the provider — the landing can retry OTP against it.
	if result.Profile.Email != "ada@example.com" {
		t.Fatalf("profile.Email = %q", result.Profile.Email)
	}
	list, listErr := users.ListUsers()
	if listErr != nil || len(list) != 0 {
		t.Fatalf("users=%v err=%v", list, listErr)
	}
}

func TestSocialRefusesEmptyEmail(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub": "user-1", "preferred_username": "ada",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	svc, users, _ := newSocialTest(t, upstream, config.DefaultConfig())
	if _, _, err := beginAndComplete(t, svc, "code-empty-email"); err != ErrSocialEmailMissing {
		t.Fatalf("err = %v", err)
	}
	list, listErr := users.ListUsers()
	if listErr != nil || len(list) != 0 {
		t.Fatalf("users=%v err=%v", list, listErr)
	}
}

func TestSocialTicketCarriesBenignError(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, users, _ := newSocialTest(t, upstream, config.DefaultConfig())
	if _, err := users.CreateUser("local", "correct horse", "ada@example.com", ""); err != nil {
		t.Fatal(err)
	}
	result, _, err := beginAndComplete(t, svc, "code-benign")
	if err != ErrSocialEmailInUse {
		t.Fatalf("err = %v", err)
	}
	// The profile is still carried through on the result so the ticket can tell
	// the consumer app which verified email the user came from.
	if result.Profile.Email != "ada@example.com" {
		t.Fatalf("profile = %+v", result.Profile)
	}
	ticket, err := svc.IssueTicket("acme", result, "email_in_use", "https://example.com/auth")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "email_in_use" {
		t.Fatalf("payload.ErrorCode = %q", payload.ErrorCode)
	}
	if payload.Email != "ada@example.com" {
		t.Fatalf("payload.Email = %q", payload.Email)
	}
}

func TestSocialReturnToAllowlist(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	cfg := config.DefaultConfig()
	cfg.Social.ReturnAllowlist = []string{"https://envsync.cloud/auth"}
	svc, _, _ := newSocialTest(t, upstream, cfg)
	if !svc.ReturnToAllowed("https://envsync.cloud/auth") {
		t.Fatal("allowlisted URL was rejected")
	}
	if svc.ReturnToAllowed("https://attacker.example/auth") {
		t.Fatal("non-allowlisted URL was accepted")
	}
	if svc.ReturnToAllowed("") {
		t.Fatal("empty URL was accepted")
	}
	// Default config has an empty allowlist — no URL is trusted.
	bare := config.DefaultConfig()
	bareSvc, _, _ := newSocialTest(t, upstream, bare)
	if bareSvc.ReturnToAllowed("https://envsync.cloud/auth") {
		t.Fatal("empty allowlist trusted a URL")
	}
}

func TestSocialEmailDoesNotAttach(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, users, repo := newSocialTest(t, upstream, config.DefaultConfig())
	if _, err := users.CreateUser("local", "correct horse", "ada@example.com", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := beginAndComplete(t, svc, "code"); err != ErrSocialEmailInUse {
		t.Fatalf("err = %v", err)
	}
	if _, err := repo.FindIdentity("acme", "user-1"); err == nil {
		t.Fatal("identity was linked to the existing email")
	}
}

func newSocialTest(t *testing.T, upstream *httptest.Server, cfg *config.Config) (*SocialService, *UserService, *repository.SocialRepository) {
	t.Helper()
	db := testpg.Open(t)
	conn := db
	cfg.Security.Issuer = "http://localhost:8080"
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "acme", Type: "oauth2", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		AuthorizationEndpoint: upstream.URL + "/authorize",
		TokenEndpoint:         upstream.URL + "/token",
		UserinfoEndpoint:      upstream.URL + "/userinfo",
	}}
	users := NewUserService(repository.NewUserRepository(conn), nil, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	repo := repository.NewSocialRepository(conn)
	return NewSocialService(cfg, users, repository.NewUserRepository(conn), repo, nil, social.NewClient(upstream.Client())), users, repo
}

func socialUserInfoServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": "user-1", "email": "ada@example.com", "email_verified": true, "preferred_username": "ada",
		})
	}))
}

func completeSocial(t *testing.T, svc *SocialService, code string) (SocialResult, string) {
	t.Helper()
	result, state, err := beginAndComplete(t, svc, code)
	if err != nil {
		t.Fatal(err)
	}
	if result.User == nil {
		t.Fatal("missing user")
	}
	return result, state
}

func beginAndComplete(t *testing.T, svc *SocialService, code string) (SocialResult, string, error) {
	t.Helper()
	authURL, err := svc.Begin(context.Background(), "acme", map[string]string{"client_id": "app", "next": "/oauth/authorize"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	result, err := svc.Complete(context.Background(), "acme", code, state)
	if err != nil {
		return result, state, err
	}
	if result.Params["client_id"] != "app" || result.Params["next"] != "/oauth/authorize" {
		t.Fatalf("params = %+v", result.Params)
	}
	return result, state, nil
}
