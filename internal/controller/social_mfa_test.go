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

	root "github.com/bravo68web/atrium"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/social"
	"github.com/bravo68web/atrium/pkg/passhash"
	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const socialMFAReturn = "https://envsync.cloud/auth"

func TestHeadlessSocialLoginRequiresMFABeforeTicket(t *testing.T) {
	h := newHeadlessSocialServer(t, false, true)
	page := h.callback(t)
	if page.status != http.StatusOK {
		t.Fatalf("status = %d Location = %q body = %s", page.status, page.location, page.body)
	}
	if strings.Contains(page.location, "ticket=") || strings.Contains(page.body, socialMFAReturn+"?ticket=") {
		t.Fatalf("ticket issued before MFA: location %q", page.location)
	}
	if !strings.Contains(page.body, `name="client_id" value="notes-app"`) ||
		!strings.Contains(page.body, `name="state" value="oauth-state-1"`) ||
		!strings.Contains(page.body, `name="scope" value="openid"`) ||
		!strings.Contains(page.body, `name="envsync_return_to" value="`+socialMFAReturn+`"`) {
		t.Fatalf("MFA form dropped the headless return parameters: %s", page.body)
	}
	sessionID := page.sessionID
	if sessionID == "" {
		t.Fatal("MFA challenge did not open a session")
	}
	sess, err := h.sessions.Get(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess.MFAVerified {
		t.Fatal("session was marked MFA-verified before the code")
	}

	wrong := "000000"
	good, err := totp.GenerateCode(h.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if good == wrong {
		wrong = "111111"
	}
	denied := h.postMFA(t, page.token, wrong, "https://attacker.example/phish")
	if denied.status != http.StatusOK || strings.Contains(denied.location, "ticket=") || !strings.Contains(denied.body, "Invalid TOTP code") {
		t.Fatalf("wrong code status %d location %q body %s", denied.status, denied.location, denied.body)
	}
	still, err := h.sessions.Get(sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if still.MFAVerified {
		t.Fatal("wrong code marked the session MFA-verified")
	}

	ok := h.postMFA(t, csrfToken(t, denied.body), good, "https://attacker.example/phish")
	h.assertTicket(t, ok, sessionID)
}

func TestHeadlessSocialLoginRequiredMFAStillWaitsForTheCode(t *testing.T) {
	h := newHeadlessSocialServer(t, true, true)
	page := h.callback(t)
	if page.status != http.StatusOK || strings.Contains(page.location, "ticket=") {
		t.Fatalf("status %d location %q", page.status, page.location)
	}
	sess, err := h.sessions.Get(page.sessionID)
	if err != nil || sess.MFAVerified {
		t.Fatalf("session %+v err %v", sess, err)
	}
	good, err := totp.GenerateCode(h.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ok := h.postMFA(t, page.token, good, socialMFAReturn)
	h.assertTicket(t, ok, page.sessionID)
}

func TestHeadlessSocialLoginRequiredMFAEnrollDoesNotIssueTicket(t *testing.T) {
	h := newHeadlessSocialServer(t, true, false)
	page := h.callback(t)
	if page.status != http.StatusFound {
		t.Fatalf("status = %d body = %s", page.status, page.body)
	}
	loc, err := url.Parse(page.location)
	if err != nil {
		t.Fatal(err)
	}
	if loc.Path != "/mfa/enroll" || loc.Query().Get("ticket") != "" {
		t.Fatalf("location = %q", page.location)
	}
	if loc.Query().Get(service.EnvsyncReturnParam) != socialMFAReturn || loc.Query().Get("client_id") != "notes-app" || loc.Query().Get("state") != "oauth-state-1" {
		t.Fatalf("enroll query = %s", loc.RawQuery)
	}
	sess, err := h.sessions.Get(page.sessionID)
	if err != nil || sess.MFAVerified {
		t.Fatalf("session %+v err %v", sess, err)
	}
}

func TestHeadlessSocialLoginWithoutMFAStillReturnsTicket(t *testing.T) {
	h := newHeadlessSocialServer(t, false, false)
	page := h.callback(t)
	if page.sessionID == "" {
		t.Fatal("missing session")
	}
	sess, err := h.sessions.Get(page.sessionID)
	if err != nil || !sess.MFAVerified {
		t.Fatalf("session %+v err %v", sess, err)
	}
	h.assertTicket(t, page, page.sessionID)
}

type headlessSocial struct {
	base     string
	client   *http.Client
	cfg      *config.Config
	svc      *service.SocialService
	sessions *service.SessionService
	userID   string
	secret   string
}

func newHeadlessSocialServer(t *testing.T, mfaRequired, enroll bool) *headlessSocial {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub": "google-user-1", "email": "Ada@Example.com", "email_verified": true,
				"given_name": "Ada", "family_name": "Lovelace",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	db, err := database.New(filepath.Join(t.TempDir(), "social-mfa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "http://localhost:8080"
	cfg.Security.MFA.Required = mfaRequired
	cfg.Social.ReturnAllowlist = []string{socialMFAReturn}
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "google", Type: "oauth2", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		AuthorizationEndpoint: upstream.URL + "/authorize",
		TokenEndpoint:         upstream.URL + "/token",
		UserinfoEndpoint:      upstream.URL + "/userinfo",
	}}
	userRepo := repository.NewUserRepository(db)
	totpSvc := service.NewTOTPService(userRepo, &cfg.Security.MFA)
	users := service.NewUserService(userRepo, totpSvc, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	sessions := service.NewSessionService(repository.NewSessionRepository(db), cfg.Security.SessionLifetime)
	socialRepo := repository.NewSocialRepository(db)
	socialSvc := service.NewSocialService(cfg, users, userRepo, socialRepo, nil, social.NewClient(upstream.Client()))
	oauthH := oauth.NewHandler(nil, userRepo, nil, nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, users, sessions, nil, nil)
	web, err := NewWebController(users, totpSvc, nil, cfg, root.TemplateFS, oauthH)
	if err != nil {
		t.Fatal(err)
	}
	web.social = socialSvc
	user, err := users.CreateUser("ada", "correct horse", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	user.EmailVerified = true
	if err := users.UpdateProfile(user); err != nil {
		t.Fatal(err)
	}
	secret := ""
	if enroll {
		pending, err := totpSvc.EnableMFA(user.ID, user.Username)
		if err != nil {
			t.Fatal(err)
		}
		secret = pending.Secret
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := totpSvc.ConfirmMFA(user.ID, code); err != nil {
			t.Fatal(err)
		}
	}
	mux := chi.NewRouter()
	mux.Get("/login/social/{provider}", web.HandleSocialStart)
	mux.Get("/login/social/{provider}/callback", web.HandleSocialCallback)
	mux.Post("/login/mfa", web.HandleMFA)
	mux.Get("/mfa/enroll", web.HandleMFAEnrollPage)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &headlessSocial{
		base: ts.URL,
		client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		cfg: cfg, svc: socialSvc, sessions: sessions, userID: user.ID, secret: secret,
	}
}

type socialMFAPage struct {
	status    int
	location  string
	body      string
	token     string
	sessionID string
	cache     string
}

func (h *headlessSocial) callback(t *testing.T) socialMFAPage {
	t.Helper()
	start := h.get(t, "/login/social/google?client_id=notes-app&state=oauth-state-1&scope=openid&envsync_return_to="+url.QueryEscape(socialMFAReturn))
	if start.status != http.StatusFound {
		t.Fatalf("start %d %s", start.status, start.body)
	}
	loc, err := url.Parse(start.location)
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")
	if state == "" {
		t.Fatalf("start location %q", start.location)
	}
	return h.get(t, "/login/social/google/callback?code=ok&state="+url.QueryEscape(state))
}

func TestHostedMFACancelRevokesTheSession(t *testing.T) {
	h := newHeadlessSocialServer(t, false, true)
	h.cfg.Social.HostedAuthURL = socialMFAReturn
	page := h.callback(t)
	if page.status != http.StatusOK || page.cache != "no-store" {
		t.Fatalf("status %d cache %q", page.status, page.cache)
	}
	if !strings.Contains(page.body, `name="action" value="cancel"`) {
		t.Fatal("hosted MFA challenge did not render cancel")
	}
	if page.sessionID == "" {
		t.Fatal("missing session")
	}
	forged := h.postCancel(t, "not-the-token")
	if forged.status != http.StatusForbidden {
		t.Fatalf("csrf status %d body %s", forged.status, forged.body)
	}
	if _, err := h.sessions.Get(page.sessionID); err != nil {
		t.Fatal("rejected cancel revoked the session")
	}
	cancelled := h.postCancel(t, page.token)
	if cancelled.status != http.StatusFound || cancelled.cache != "no-store" {
		t.Fatalf("cancel status %d cache %q location %q", cancelled.status, cancelled.cache, cancelled.location)
	}
	loc, err := url.Parse(cancelled.location)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cancelled.location, socialMFAReturn) || loc.Host != "envsync.cloud" {
		t.Fatalf("location %q", cancelled.location)
	}
	payload, err := h.svc.ExchangeTicket(loc.Query().Get("ticket"))
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != service.SocialErrorCancelled || payload.UserID != "" || payload.Email != "" || payload.Subject != "" || payload.Provider != "google" {
		t.Fatalf("payload %+v", payload)
	}
	if _, err := h.sessions.Get(page.sessionID); err == nil {
		t.Fatal("cancelled session is still active")
	}
	good, err := totp.GenerateCode(h.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	late := h.postMFA(t, page.token, good, "https://attacker.example/phish")
	if strings.Contains(late.location, "ticket=") || strings.HasPrefix(late.location, "https://attacker.example") {
		t.Fatalf("late code location %q", late.location)
	}
}

func TestMFACancelWithoutHostedAuthURLKeepsTheSession(t *testing.T) {
	h := newHeadlessSocialServer(t, false, true)
	page := h.callback(t)
	if page.cache != "no-store" {
		t.Fatalf("cache %q", page.cache)
	}
	if strings.Contains(page.body, `value="cancel"`) {
		t.Fatal("self-host MFA rendered a cancel action")
	}
	kept := h.postCancel(t, page.token)
	if kept.status != http.StatusOK || kept.location != "" || !strings.Contains(kept.body, "Enter the code") {
		t.Fatalf("status %d location %q body %s", kept.status, kept.location, kept.body)
	}
	sess, err := h.sessions.Get(page.sessionID)
	if err != nil || sess.MFAVerified || sess.UserID != h.userID {
		t.Fatalf("session %+v err %v", sess, err)
	}
	good, err := totp.GenerateCode(h.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ok := h.postMFA(t, csrfToken(t, kept.body), good, "https://attacker.example/phish")
	h.assertTicket(t, ok, page.sessionID)
}

func TestMFAEnrollRedirectIsNotStored(t *testing.T) {
	h := newHeadlessSocialServer(t, false, false)
	page := h.get(t, "/mfa/enroll")
	if page.status != http.StatusFound || page.cache != "no-store" || !strings.HasPrefix(page.location, "/login") {
		t.Fatalf("status %d cache %q location %q", page.status, page.cache, page.location)
	}
}

func (h *headlessSocial) postCancel(t *testing.T, token string) socialMFAPage {
	t.Helper()
	form := url.Values{}
	form.Set("csrf_token", token)
	form.Set("action", "cancel")
	form.Set("client_id", "notes-app")
	form.Set("state", "oauth-state-1")
	form.Set(service.EnvsyncReturnParam, "https://attacker.example/phish")
	resp, err := h.client.PostForm(h.base+"/login/mfa", form)
	if err != nil {
		t.Fatal(err)
	}
	return readSocialMFA(t, resp)
}

func (h *headlessSocial) postMFA(t *testing.T, token, code, returnTo string) socialMFAPage {
	t.Helper()
	form := url.Values{}
	form.Set("csrf_token", token)
	form.Set("code", code)
	form.Set("client_id", "notes-app")
	form.Set("state", "oauth-state-1")
	form.Set("scope", "openid")
	form.Set(service.EnvsyncReturnParam, returnTo)
	resp, err := h.client.PostForm(h.base+"/login/mfa", form)
	if err != nil {
		t.Fatal(err)
	}
	return readSocialMFA(t, resp)
}

func (h *headlessSocial) get(t *testing.T, path string) socialMFAPage {
	t.Helper()
	resp, err := h.client.Get(h.base + path)
	if err != nil {
		t.Fatal(err)
	}
	return readSocialMFA(t, resp)
}

func readSocialMFA(t *testing.T, resp *http.Response) socialMFAPage {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	page := socialMFAPage{status: resp.StatusCode, location: resp.Header.Get("Location"), body: string(raw), cache: resp.Header.Get("Cache-Control")}
	if strings.Contains(page.body, `name="csrf_token" value="`) {
		page.token = csrfToken(t, page.body)
	}
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "session_id" && cookie.Value != "" {
			page.sessionID = cookie.Value
		}
	}
	return page
}

func (h *headlessSocial) assertTicket(t *testing.T, page socialMFAPage, challengedSession string) {
	t.Helper()
	if page.status != http.StatusFound {
		t.Fatalf("status = %d body = %s", page.status, page.body)
	}
	loc, err := url.Parse(page.location)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(page.location, socialMFAReturn) || loc.Host == "attacker.example" {
		t.Fatalf("location = %q", page.location)
	}
	ticket := loc.Query().Get("ticket")
	if ticket == "" {
		t.Fatalf("location = %q", page.location)
	}
	payload, err := h.svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "" || payload.UserID != h.userID || payload.Subject != "google-user-1" || !payload.EmailVerified {
		t.Fatalf("payload = %+v", payload)
	}
	if _, err := h.svc.ExchangeTicket(ticket); err == nil {
		t.Fatal("ticket was reused")
	}
	if page.sessionID == "" {
		t.Fatal("success response did not set a session")
	}
	sess, err := h.sessions.Get(page.sessionID)
	if err != nil || !sess.MFAVerified || sess.UserID != h.userID {
		t.Fatalf("session %+v err %v", sess, err)
	}
	if challengedSession != "" && challengedSession != page.sessionID {
		prior, err := h.sessions.Get(challengedSession)
		if err != nil || !prior.MFAVerified {
			t.Fatalf("challenged session %+v err %v", prior, err)
		}
	}
}
