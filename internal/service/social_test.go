package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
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
	cfg := config.DefaultConfig()
	cfg.Security.DisableSocialRegistration = true
	svc, _, _ := newSocialTest(t, upstream, cfg)
	result, _, err := beginAndComplete(t, svc, "code-benign")
	if err != ErrSocialRegistrationDisabled {
		t.Fatalf("err = %v", err)
	}
	// The profile is still carried through on the result so the ticket can tell
	// the consumer app which verified email the user came from.
	if result.Profile.Email != "ada@example.com" || !result.Profile.EmailVerified {
		t.Fatalf("profile = %+v", result.Profile)
	}
	ticket, err := svc.IssueTicket("acme", result, "social_registration_disabled", "https://example.com/auth")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "social_registration_disabled" {
		t.Fatalf("payload.ErrorCode = %q", payload.ErrorCode)
	}
	if payload.Email != "ada@example.com" || !payload.EmailVerified {
		t.Fatalf("payload = %+v", payload)
	}
	if payload.UserID != "" {
		t.Fatalf("payload.UserID = %q, want empty when no directory user was resolved", payload.UserID)
	}
}

// A verified Google/OIDC email that matches an existing password account joins
// that account. EnvSync membership lookup keys on the directory user id, so
// the ticket must carry the existing id with no error code. A second login
// reuses the linked subject and must not insert another identity.
func TestSocialVerifiedEmailLinksExistingPasswordAccount(t *testing.T) {
	email := "ada@example.com"
	var shown string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": "google-user-1", "email": shown, "email_verified": true, "preferred_username": "ada-google",
		})
	}))
	defer upstream.Close()
	svc, users, repo := newSocialTest(t, upstream, config.DefaultConfig())
	existing, err := users.CreateUser("ada", "correct horse", email, "")
	if err != nil {
		t.Fatal(err)
	}
	markEmailVerified(t, users, existing)
	shown = "  Ada@Example.COM "
	result, _, err := beginAndComplete(t, svc, "code-link")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if result.User == nil || result.User.ID != existing.ID || result.User.Username != "ada" {
		t.Fatalf("user = %+v, want existing %s", result.User, existing.ID)
	}
	if _, err := repo.FindIdentity("acme", "google-user-1"); err != nil {
		t.Fatal(err)
	}
	signedIn, err := users.Authenticate("ada", "correct horse")
	if err != nil || signedIn.ID != existing.ID {
		t.Fatalf("password login after link: user=%v err=%v", signedIn, err)
	}
	list, err := users.ListUsers()
	if err != nil || len(list) != 1 {
		t.Fatalf("users=%v err=%v", list, err)
	}
	ticket, err := svc.IssueTicket("acme", result, "", "https://envsync.cloud/auth")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "" || !payload.EmailVerified || payload.UserID != existing.ID || payload.Subject != "google-user-1" {
		t.Fatalf("payload = %+v", payload)
	}

	again, _, err := beginAndComplete(t, svc, "code-return")
	if err != nil {
		t.Fatal(err)
	}
	if again.User == nil || again.User.ID != existing.ID {
		t.Fatalf("second login = %+v", again.User)
	}
	if _, err := users.Authenticate("ada", "correct horse"); err != nil {
		t.Fatal(err)
	}
}

// Social registration being closed must not block a verified email that
// already belongs to a password account. Only brand-new directory users are
// refused.
func TestSocialVerifiedEmailLinksWhenRegistrationDisabled(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	cfg := config.DefaultConfig()
	cfg.Security.DisableSocialRegistration = true
	svc, users, repo := newSocialTest(t, upstream, cfg)
	existing, err := users.CreateUser("ada", "correct horse", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	markEmailVerified(t, users, existing)
	result, _, err := beginAndComplete(t, svc, "code-existing")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if result.User == nil || result.User.ID != existing.ID {
		t.Fatalf("user = %+v", result.User)
	}
	if _, err := repo.FindIdentity("acme", "user-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Authenticate("ada", "correct horse"); err != nil {
		t.Fatal(err)
	}
}

// An unverified provider email must not attach to the password account that
// happens to use the same mailbox, and must not create a second user.
func TestSocialUnverifiedEmailDoesNotLinkExistingAccount(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub": "google-unverified", "email": " Ada@Example.com ", "email_verified": false, "preferred_username": "ada",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	svc, users, repo := newSocialTest(t, upstream, config.DefaultConfig())
	if _, err := users.CreateUser("ada", "correct horse", "ada@example.com", ""); err != nil {
		t.Fatal(err)
	}
	result, _, err := beginAndComplete(t, svc, "code-unverified-existing")
	if err != ErrSocialEmailMissing {
		t.Fatalf("err = %v", err)
	}
	if result.User != nil || result.Profile.EmailVerified {
		t.Fatalf("result = %+v", result)
	}
	if _, err := repo.FindIdentity("acme", "google-unverified"); err == nil {
		t.Fatal("unverified subject was linked")
	}
	list, err := users.ListUsers()
	if err != nil || len(list) != 1 || list[0].Username != "ada" {
		t.Fatalf("users=%v err=%v", list, err)
	}
	if _, err := users.Authenticate("ada", "correct horse"); err != nil {
		t.Fatal(err)
	}
}

func TestSocialDisabledAccountIsNotLinked(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, users, repo := newSocialTest(t, upstream, config.DefaultConfig())
	existing, err := users.CreateUser("ada", "correct horse", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	existing.EmailVerified = true
	existing.Disabled = true
	if err := users.UpdateProfile(existing); err != nil {
		t.Fatal(err)
	}
	if _, _, err := beginAndComplete(t, svc, "code-disabled"); err != ErrSocialAccountDisabled {
		t.Fatalf("err = %v", err)
	}
	if _, err := repo.FindIdentity("acme", "user-1"); err == nil {
		t.Fatal("disabled account was linked")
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

func TestSocialGitHubVerifiedEmailLinksExistingPasswordAccount(t *testing.T) {
	var verified bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1001, "login": "ada-gh", "email": "someone-else@example.com",
			})
		case "/user/emails":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"email": "  Ada@Example.com ", "primary": true, "verified": verified},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	cfg := config.DefaultConfig()
	svc, users, repo := newSocialTest(t, upstream, cfg)
	useGitHubProvider(cfg, upstream)
	existing, err := users.CreateUser("ada", "correct horse", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	markEmailVerified(t, users, existing)

	verified = false
	denied, _, err := beginAndComplete(t, svc, "code-gh-unverified")
	if err != ErrSocialEmailMissing {
		t.Fatalf("err = %v", err)
	}
	if denied.User != nil || denied.Profile.EmailVerified {
		t.Fatalf("unverified result = %+v", denied)
	}
	if _, err := repo.FindIdentity("acme", "1001"); err == nil {
		t.Fatal("unverified github subject was linked")
	}

	verified = true
	result, _, err := beginAndComplete(t, svc, "code-gh-link")
	if err != nil {
		t.Fatal(err)
	}
	if result.User == nil || result.User.ID != existing.ID || !result.Profile.EmailVerified {
		t.Fatalf("user = %+v profile = %+v", result.User, result.Profile)
	}
	if result.Profile.Email != "Ada@Example.com" {
		t.Fatalf("profile email = %q", result.Profile.Email)
	}
	if _, err := repo.FindIdentity("acme", "1001"); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Authenticate("ada", "correct horse"); err != nil {
		t.Fatal(err)
	}
	list, err := users.ListUsers()
	if err != nil || len(list) != 1 {
		t.Fatalf("users=%v err=%v", list, err)
	}
	ticket, err := svc.IssueTicket("acme", result, "", "https://envsync.cloud/auth")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "" || !payload.EmailVerified || payload.UserID != existing.ID || payload.Subject != "1001" {
		t.Fatalf("payload = %+v", payload)
	}

	again, _, err := beginAndComplete(t, svc, "code-gh-return")
	if err != nil {
		t.Fatal(err)
	}
	if again.User == nil || again.User.ID != existing.ID {
		t.Fatalf("second login = %+v", again.User)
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

// A normal GitHub profile puts the public address on /user and does not send
// email_verified. Sign-in must succeed when /user/emails confirms that address,
// and the ticket must carry the verified bit so the consumer app can continue.
func TestSocialGitHubPublicEmailVerifiedViaEmailsEndpoint(t *testing.T) {
	var emailHits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1001, "login": "ada", "name": "Ada Lovelace", "email": "ada@example.com",
			})
		case "/user/emails":
			emailHits++
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"email": "ada@example.com", "primary": true, "verified": true},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	cfg := config.DefaultConfig()
	svc, _, _ := newSocialTest(t, upstream, cfg)
	useGitHubProvider(cfg, upstream)

	result, _, err := beginAndComplete(t, svc, "code-public")
	if err != nil {
		t.Fatal(err)
	}
	if emailHits == 0 {
		t.Fatal("github /user/emails was not called")
	}
	if result.Profile.Email != "ada@example.com" || !result.Profile.EmailVerified || result.Profile.Subject != "1001" {
		t.Fatalf("profile = %+v", result.Profile)
	}
	if result.User == nil || !result.User.EmailVerified || result.User.Email != "ada@example.com" {
		t.Fatalf("user = %+v", result.User)
	}
	ticket, err := svc.IssueTicket("acme", result, "", "https://envsync.cloud/auth")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if !payload.EmailVerified || payload.ErrorCode != "" || payload.UserID != result.User.ID || payload.Email != "ada@example.com" {
		t.Fatalf("payload = %+v", payload)
	}

	again, _, err := beginAndComplete(t, svc, "code-return")
	if err != nil {
		t.Fatal(err)
	}
	if again.User.ID != result.User.ID || !again.Profile.EmailVerified {
		t.Fatalf("return = user %v profile %+v", again.User, again.Profile)
	}
}

// An unverified GitHub address must not create a directory user or attach to
// an existing one, even when /user claims email_verified.
func TestSocialGitHubUnverifiedPublicEmailDoesNotCreateOrAttach(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1001, "login": "ada", "email": "ada@example.com", "email_verified": true,
			})
		case "/user/emails":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"email": "ada@example.com", "primary": true, "verified": false},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	cfg := config.DefaultConfig()
	svc, users, repo := newSocialTest(t, upstream, cfg)
	useGitHubProvider(cfg, upstream)

	result, _, err := beginAndComplete(t, svc, "code-unproven")
	if err != ErrSocialEmailMissing {
		t.Fatalf("err = %v", err)
	}
	if result.Profile.Email != "ada@example.com" || result.Profile.EmailVerified {
		t.Fatalf("profile = %+v", result.Profile)
	}
	if _, err := users.CreateUser("ada", "correct horse", "ada@example.com", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := beginAndComplete(t, svc, "code-takeover"); err != ErrSocialEmailMissing {
		t.Fatalf("err = %v", err)
	}
	if _, err := repo.FindIdentity("acme", "1001"); err == nil {
		t.Fatal("unverified github subject was linked to the existing email")
	}
	list, err := users.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Email != "ada@example.com" {
		t.Fatalf("users = %+v", list)
	}
}

// Token exchange, discovery, and provider resolution fail after the state row
// is consumed. The stored envsync_return_to has to survive so the callback can
// leave the Atrium host.
func TestSocialCompleteExchangeFailureReturnsParams(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected", http.StatusBadRequest)
	}))
	defer upstream.Close()
	cfg := config.DefaultConfig()
	svc, _, _ := newSocialTest(t, upstream, cfg)
	result, err := completeStoredReturn(t, svc, "bad-code")
	if err == nil || !strings.Contains(err.Error(), "upstream returned") {
		t.Fatalf("err = %v", err)
	}
	assertStoredReturn(t, result)
}

func TestSocialCompleteDiscoveryFailureReturnsParams(t *testing.T) {
	var discoveryCalls int
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			http.NotFound(w, r)
			return
		}
		discoveryCalls++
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
	cfg := config.DefaultConfig()
	svc, _, _ := newSocialTest(t, upstream, cfg)
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "acme", Type: "oidc", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		Issuer: upstream.URL,
	}}
	state := beginStoredReturn(t, svc)
	if discoveryCalls != 1 {
		t.Fatalf("discovery calls after begin = %d", discoveryCalls)
	}
	cfg.Social.Providers[0].Issuer = upstream.URL + "/gone"
	result, err := svc.Complete(context.Background(), "acme", "code", state)
	if err == nil || !strings.Contains(err.Error(), "upstream returned") {
		t.Fatalf("err = %v", err)
	}
	if discoveryCalls != 2 {
		t.Fatalf("discovery calls = %d, want the callback to fetch again", discoveryCalls)
	}
	assertStoredReturn(t, result)
}

func TestSocialCompleteResolveFailureReturnsParams(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer upstream.Close()
	cfg := config.DefaultConfig()
	svc, _, _ := newSocialTest(t, upstream, cfg)
	state := beginStoredReturn(t, svc)
	cfg.Social.Providers[0].Type = "not-a-provider"
	result, err := svc.Complete(context.Background(), "acme", "code", state)
	if err == nil || !strings.Contains(err.Error(), "unknown social provider type") {
		t.Fatalf("err = %v", err)
	}
	assertStoredReturn(t, result)
}

func useGitHubProvider(cfg *config.Config, upstream *httptest.Server) {
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "acme", Type: "github", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		AuthorizationEndpoint: upstream.URL + "/authorize",
		TokenEndpoint:         upstream.URL + "/token",
		UserinfoEndpoint:      upstream.URL + "/user",
	}}
}

func beginStoredReturn(t *testing.T, svc *SocialService) string {
	t.Helper()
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
	if state == "" {
		t.Fatal("missing state")
	}
	return state
}

func completeStoredReturn(t *testing.T, svc *SocialService, code string) (SocialResult, error) {
	t.Helper()
	state := beginStoredReturn(t, svc)
	return svc.Complete(context.Background(), "acme", code, state)
}

func assertStoredReturn(t *testing.T, result SocialResult) {
	t.Helper()
	if result.Params[EnvsyncReturnParam] != "https://envsync.cloud/auth" {
		t.Fatalf("params = %+v", result.Params)
	}
	if result.User != nil {
		t.Fatal("upstream failure created a user")
	}
}

func markEmailVerified(t *testing.T, users *UserService, user *models.User) {
	t.Helper()
	user.EmailVerified = true
	if err := users.UpdateProfile(user); err != nil {
		t.Fatal(err)
	}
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
