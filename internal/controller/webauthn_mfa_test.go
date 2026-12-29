package controller

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/bravo68web/atrium/internal/auth"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/pkg/passhash"
)

func TestMFABlocksPasskeys(t *testing.T) {
	required := config.DefaultConfig()
	required.Security.MFA.Required = true
	optional := config.DefaultConfig()
	optional.Security.MFA.Required = false

	cases := []struct {
		name    string
		ctrl    *AccountController
		session *oauth.Session
		userID  string
		block   bool
	}{
		{name: "nil controller", userID: "u1"},
		{name: "mfa optional without session", ctrl: &AccountController{cfg: optional}, userID: "u1"},
		{
			name:   "mfa required without session",
			ctrl:   &AccountController{cfg: required},
			userID: "u1",
			block:  true,
		},
		{
			name: "mfa required unverified session",
			ctrl: &AccountController{cfg: required},
			session: &oauth.Session{
				UserID:        "u1",
				Authenticated: true,
				MFAVerified:   false,
			},
			userID: "u1",
			block:  true,
		},
		{
			name: "mfa required verified session for another user",
			ctrl: &AccountController{cfg: required},
			session: &oauth.Session{
				UserID:        "other",
				Authenticated: true,
				MFAVerified:   true,
			},
			userID: "u1",
			block:  true,
		},
		{
			name: "mfa required verified session for caller",
			ctrl: &AccountController{cfg: required},
			session: &oauth.Session{
				UserID:        "u1",
				Authenticated: true,
				MFAVerified:   true,
			},
			userID: "u1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ctrl.mfaBlocksPasskeys(tc.session, tc.userID); got != tc.block {
				t.Fatalf("block=%v want %v", got, tc.block)
			}
		})
	}
}

func TestAccountPasskeyRegisterRequiresMFAProofForBearer(t *testing.T) {
	env := newPasskeyAccountEnv(t, true)

	assertForbidden := func(t *testing.T, cookies []*http.Cookie) {
		t.Helper()
		for _, path := range []string{
			"/api/me/passkeys/register/begin",
			"/api/me/passkeys/register/finish",
		} {
			resp := env.post(t, path, env.token, cookies, map[string]any{
				"challenge_id": "ch",
				"credential":   map[string]any{"id": "x"},
			})
			raw := readResp(t, resp)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s status %d %s", path, resp.StatusCode, raw)
			}
			var body map[string]string
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			if body["error"] != "mfa_required" {
				t.Fatalf("%s error %v", path, body)
			}
		}
	}

	assertForbidden(t, nil)
	assertForbidden(t, env.sessionCookies(t, env.user.ID, env.user.Username, false))
	assertForbidden(t, env.sessionCookies(t, env.other.ID, env.other.Username, true))

	begin := env.post(t, "/api/me/passkeys/register/begin", env.token, env.sessionCookies(t, env.user.ID, env.user.Username, true), map[string]any{})
	raw := readResp(t, begin)
	if begin.StatusCode != http.StatusOK {
		t.Fatalf("begin with MFA session %d %s", begin.StatusCode, raw)
	}
}

func TestAccountPasskeyRegisterAllowsBearerWhenMFAOptional(t *testing.T) {
	env := newPasskeyAccountEnv(t, false)
	begin := env.post(t, "/api/me/passkeys/register/begin", env.token, nil, map[string]any{})
	raw := readResp(t, begin)
	if begin.StatusCode != http.StatusOK {
		t.Fatalf("begin without session %d %s", begin.StatusCode, raw)
	}
}

func readResp(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type passkeyAccountEnv struct {
	ts    *httptest.Server
	oauth *oauth.Handler
	user  *models.User
	other *models.User
	token string
}

func newPasskeyAccountEnv(t *testing.T, mfaRequired bool) *passkeyAccountEnv {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "passkey-mfa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.MFA.Required = mfaRequired
	cfg.Normalize()
	userRepo := repository.NewUserRepository(db)
	totpSvc := service.NewTOTPService(userRepo, &cfg.Security.MFA)
	users := service.NewUserService(userRepo, totpSvc, &cfg.Security, passhash.Bcrypt(0))
	sessions := service.NewSessionService(repository.NewSessionRepository(db), cfg.Security.SessionLifetime)
	tokens := repository.NewTokenRepository(db)
	account := service.NewAccountService(users, userRepo, repository.NewEmailTokenRepository(db), repository.NewLoginEventRepository(db), sessions, tokens, nil, nil, cfg)
	oauthH := oauth.NewHandler(nil, userRepo, tokens, nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, users, sessions, nil, account)
	ctrl := NewAccountController(account, users, sessions, tokens, totpSvc, oauthH, nil, cfg)
	wa, err := service.NewWebAuthnService(repository.NewWebAuthnRepository(db), users, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.SetWebAuthn(wa)

	user, err := users.CreateUser("ada", "Correct-horse-1", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := users.CreateUser("other", "Correct-horse-1", "other@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.NewClientRepository(db).Create(&models.Client{ID: "app", Secret: "secret", Name: "App"}); err != nil {
		t.Fatal(err)
	}
	raw := "user-access-token"
	if err := tokens.SaveAccessToken(&models.AccessToken{
		Token:     raw,
		ClientID:  "app",
		UserID:    user.ID,
		Scopes:    []string{"openid"},
		TokenType: "Bearer",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	mw := auth.NewMiddleware(tokens, nil, userRepo, nil)
	mux := chi.NewRouter()
	mux.Group(func(r chi.Router) {
		r.Use(mw.RequireUser)
		r.Post("/api/me/passkeys/register/begin", ctrl.HandleMyPasskeyRegisterBegin)
		r.Post("/api/me/passkeys/register/finish", ctrl.HandleMyPasskeyRegisterFinish)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return &passkeyAccountEnv{ts: ts, oauth: oauthH, user: user, other: other, token: raw}
}

func (e *passkeyAccountEnv) sessionCookies(t *testing.T, userID, username string, mfaVerified bool) []*http.Cookie {
	t.Helper()
	sign := httptest.NewRecorder()
	if err := e.oauth.SetSessionRequest(sign, httptest.NewRequest(http.MethodGet, e.ts.URL+"/", nil), userID, username, mfaVerified); err != nil {
		t.Fatal(err)
	}
	return sign.Result().Cookies()
}

func (e *passkeyAccountEnv) post(t *testing.T, path, token string, cookies []*http.Cookie, payload map[string]any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}
