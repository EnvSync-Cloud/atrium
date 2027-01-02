package oauth

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/queue"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/pkg/passhash"
)

type deviceApproveEnv struct {
	h        *Handler
	db       *database.DB
	users    *service.UserService
	user     *models.User
	devices  *repository.DeviceCodeRepository
	userRepo *repository.UserRepository
	cfg      *config.Config
	clients  *repository.ClientRepository
	tokens   *repository.TokenRepository
	codes    *repository.AuthCodeRepository
	sessions *service.SessionService
}

func newDeviceApproveEnv(t *testing.T) *deviceApproveEnv {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "device-approve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.MFA.Required = false
	userRepo := repository.NewUserRepository(db)
	users := service.NewUserService(userRepo, service.NewTOTPService(userRepo, &cfg.Security.MFA), &cfg.Security, passhash.Bcrypt(0))
	devices := repository.NewDeviceCodeRepository(db)
	clients := repository.NewClientRepository(db)
	tokens := repository.NewTokenRepository(db)
	codes := repository.NewAuthCodeRepository(db)
	sessions := service.NewSessionService(repository.NewSessionRepository(db), cfg.Security.SessionLifetime)
	now := time.Now()
	if err := clients.Create(&models.Client{
		ID: "cli-device", Name: "CLI", RedirectURIs: []string{"https://cli.example/cb"},
		GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
		Scopes:     []string{"openid", "profile"}, TokenEndpointAuthMethod: "none",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(clients, userRepo, tokens, codes, devices, nil, nil, nil, nil, nil, nil, cfg, queue.NewMemoryQueue(16), nil, users, sessions, nil, nil)
	user, err := users.CreateUser("ada", "Correct-horse-1", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	return &deviceApproveEnv{h: h, db: db, users: users, user: user, devices: devices, userRepo: userRepo, cfg: cfg, clients: clients, tokens: tokens, codes: codes, sessions: sessions}
}

type errRow struct{ err error }

func (e errRow) Scan(dest ...any) error { return e.err }

type queryFailSQL struct {
	inner database.SQL
	match string
	err   error
}

func (q queryFailSQL) Exec(query string, args ...any) (sql.Result, error) {
	return q.inner.Exec(query, args...)
}

func (q queryFailSQL) Query(query string, args ...any) (*sql.Rows, error) {
	return q.inner.Query(query, args...)
}

func (q queryFailSQL) QueryRow(query string, args ...any) database.Row {
	if strings.Contains(strings.ToLower(query), strings.ToLower(q.match)) {
		return errRow{err: q.err}
	}
	return q.inner.QueryRow(query, args...)
}

func (q queryFailSQL) Dialect() string { return q.inner.Dialect() }

func (e *deviceApproveEnv) save(t *testing.T, dc *models.DeviceCode) {
	t.Helper()
	if err := e.devices.Save(dc); err != nil {
		t.Fatal(err)
	}
}

func postDeviceApprove(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/devices/approve", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHandleDeviceApproveRequiresUserCodeAndUserID(t *testing.T) {
	env := newDeviceApproveEnv(t)
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":""}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "invalid_request") {
		t.Fatalf("body %s", rec.Body.String())
	}
}

func TestHandleDeviceApproveUnknownCode(t *testing.T) {
	env := newDeviceApproveEnv(t)
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"MISS-CODE","user_id":"`+env.user.ID+`"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not_found") {
		t.Fatalf("body %s", rec.Body.String())
	}
}

func TestHandleDeviceApproveUnknownUser(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-pending", UserCode: "PEND-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"PEND-CODE","user_id":"missing-user"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestHandleDeviceApproveExpired(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-expired", UserCode: "EXPI-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(-time.Minute), Interval: 5,
	})
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"EXPI-CODE","user_id":"`+env.user.ID+`"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "expired_token") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestHandleDeviceApproveDenied(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-denied", UserCode: "DENY-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "denied", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"DENY-CODE","user_id":"`+env.user.ID+`"}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "access_denied") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestHandleDeviceApproveMarksPendingGrant(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-open", UserCode: "OPEN-CODE", ClientID: "cli-device",
		Scopes: []string{"openid", "profile"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"open-code","user_id":"`+env.user.ID+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "approved" || body["user_id"] != env.user.ID {
		t.Fatalf("body %v", body)
	}
	stored, err := env.devices.GetByDeviceCode("dev-open")
	if err != nil || stored.Status != "approved" || stored.UserID != env.user.ID {
		t.Fatalf("stored %+v err=%v", stored, err)
	}

	again := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"OPEN-CODE","user_id":"`+env.user.ID+`"}`)
	if again.Code != http.StatusOK {
		t.Fatalf("idempotent %d %s", again.Code, again.Body.String())
	}
}

func TestHandleDeviceApproveRejectsOtherUser(t *testing.T) {
	env := newDeviceApproveEnv(t)
	other, err := env.users.CreateUser("sam", "Correct-horse-1", "sam@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-taken", UserCode: "TAKE-CODE", ClientID: "cli-device",
		UserID: env.user.ID, Scopes: []string{"openid"}, Status: "approved", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"TAKE-CODE","user_id":"`+other.ID+`"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestHandleDeviceApproveConcurrentConflict(t *testing.T) {
	env := newDeviceApproveEnv(t)
	other, err := env.users.CreateUser("sam", "Correct-horse-1", "sam@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-race", UserCode: "RACE-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	ids := []string{env.user.ID, other.ID}
	recs := make([]*httptest.ResponseRecorder, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	for i := range ids {
		go func(i int) {
			defer wg.Done()
			recs[i] = postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"RACE-CODE","user_id":"`+ids[i]+`"}`)
		}(i)
	}
	wg.Wait()

	ok, conflict := 0, 0
	var winner string
	for i, rec := range recs {
		switch rec.Code {
		case http.StatusOK:
			ok++
			winner = ids[i]
		case http.StatusConflict:
			conflict++
			if !strings.Contains(rec.Body.String(), "invalid_grant") && !strings.Contains(rec.Body.String(), "access_denied") {
				t.Fatalf("conflict body %s", rec.Body.String())
			}
		default:
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("ok=%d conflict=%d a=%d b=%d", ok, conflict, recs[0].Code, recs[1].Code)
	}
	stored, err := env.devices.GetByDeviceCode("dev-race")
	if err != nil || stored.Status != "approved" || stored.UserID != winner {
		t.Fatalf("stored %+v err=%v winner=%s", stored, err, winner)
	}
}

func TestHandleDeviceApproveDeniedAfterPendingRace(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-flip", UserCode: "FLIP-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	if err := env.devices.UpdateStatus("dev-flip", "denied"); err != nil {
		t.Fatal(err)
	}
	rec := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"FLIP-CODE","user_id":"`+env.user.ID+`"}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "access_denied") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	stored, err := env.devices.GetByDeviceCode("dev-flip")
	if err != nil || stored.Status != "denied" || stored.UserID != "" {
		t.Fatalf("stored %+v err=%v", stored, err)
	}
}

func TestHandleDeviceApproveGrantLookupDatabaseError(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-db", UserCode: "DBER-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	failing := queryFailSQL{inner: env.db, match: "from device_codes", err: errors.New("device lookup failed")}
	h := NewHandler(env.clients, env.userRepo, repository.NewTokenRepository(env.db), nil, repository.NewDeviceCodeRepository(failing), nil, nil, nil, nil, nil, nil, env.cfg, queue.NewMemoryQueue(16), nil, env.users, nil, nil, nil)
	rec := postDeviceApprove(h.HandleDeviceApprove, `{"user_code":"DBER-CODE","user_id":"`+env.user.ID+`"}`)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "server_error") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "not_found") {
		t.Fatalf("mapped db error as missing: %s", rec.Body.String())
	}
}

func TestHandleDeviceApproveUserLookupDatabaseError(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-userdb", UserCode: "UDBE-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	failing := queryFailSQL{inner: env.db, match: "from users", err: errors.New("user lookup failed")}
	h := NewHandler(env.clients, repository.NewUserRepository(failing), repository.NewTokenRepository(env.db), nil, env.devices, nil, nil, nil, nil, nil, nil, env.cfg, queue.NewMemoryQueue(16), nil, env.users, nil, nil, nil)
	rec := postDeviceApprove(h.HandleDeviceApprove, `{"user_code":"UDBE-CODE","user_id":"`+env.user.ID+`"}`)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "server_error") {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "not_found") {
		t.Fatalf("mapped db error as missing: %s", rec.Body.String())
	}
}

func copyCookies(from *httptest.ResponseRecorder, to *http.Request) {
	for _, c := range from.Result().Cookies() {
		to.AddCookie(c)
	}
}

func csrfFrom(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == "csrf_token" && c.Value != "" {
			return c.Value
		}
	}
	body := rec.Body.String()
	const marker = `name="csrf_token" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		return ""
	}
	rest := body[i+len(marker):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func TestHandleDeviceVerificationDenyDoesNotOverwriteApproved(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-keep", UserCode: "KEEP-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	approved := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"KEEP-CODE","user_id":"`+env.user.ID+`"}`)
	if approved.Code != http.StatusOK {
		t.Fatalf("approve %d %s", approved.Code, approved.Body.String())
	}

	sign := httptest.NewRecorder()
	if err := env.h.SetSessionRequest(sign, httptest.NewRequest(http.MethodGet, "/", nil), env.user.ID, env.user.Username, true); err != nil {
		t.Fatal(err)
	}
	pageReq := httptest.NewRequest(http.MethodGet, "/device?user_code=KEEP-CODE", nil)
	copyCookies(sign, pageReq)
	page := httptest.NewRecorder()
	env.h.HandleDeviceVerification(page, pageReq)
	if page.Code != http.StatusOK {
		t.Fatalf("page %d %s", page.Code, page.Body.String())
	}

	form := url.Values{}
	form.Set("user_code", "KEEP-CODE")
	form.Set("action", "deny")
	form.Set("csrf_token", csrfFrom(page))
	denyReq := httptest.NewRequest(http.MethodPost, "/device", strings.NewReader(form.Encode()))
	denyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	copyCookies(sign, denyReq)
	copyCookies(page, denyReq)
	denied := httptest.NewRecorder()
	env.h.HandleDeviceVerification(denied, denyReq)
	if denied.Code != http.StatusOK || !strings.Contains(denied.Body.String(), "no longer pending") {
		t.Fatalf("deny %d %s", denied.Code, denied.Body.String())
	}
	stored, err := env.devices.GetByDeviceCode("dev-keep")
	if err != nil || stored.Status != "approved" || stored.UserID != env.user.ID {
		t.Fatalf("stored %+v err=%v", stored, err)
	}
}

func TestHandleDeviceVerificationApproveIsIdempotentForSameUser(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.save(t, &models.DeviceCode{
		DeviceCode: "dev-same", UserCode: "SAME-CODE", ClientID: "cli-device",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	})
	approved := postDeviceApprove(env.h.HandleDeviceApprove, `{"user_code":"SAME-CODE","user_id":"`+env.user.ID+`"}`)
	if approved.Code != http.StatusOK {
		t.Fatalf("approve %d %s", approved.Code, approved.Body.String())
	}

	sign := httptest.NewRecorder()
	if err := env.h.SetSessionRequest(sign, httptest.NewRequest(http.MethodGet, "/", nil), env.user.ID, env.user.Username, true); err != nil {
		t.Fatal(err)
	}
	pageReq := httptest.NewRequest(http.MethodGet, "/device?user_code=SAME-CODE", nil)
	copyCookies(sign, pageReq)
	page := httptest.NewRecorder()
	env.h.HandleDeviceVerification(page, pageReq)

	form := url.Values{}
	form.Set("user_code", "SAME-CODE")
	form.Set("action", "approve")
	form.Set("csrf_token", csrfFrom(page))
	req := httptest.NewRequest(http.MethodPost, "/device", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	copyCookies(sign, req)
	copyCookies(page, req)
	again := httptest.NewRecorder()
	env.h.HandleDeviceVerification(again, req)
	if again.Code != http.StatusOK || !strings.Contains(again.Body.String(), "Authorization approved") {
		t.Fatalf("idempotent approve %d %s", again.Code, again.Body.String())
	}
}
