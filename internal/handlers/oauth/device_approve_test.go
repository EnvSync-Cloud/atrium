package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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
	h       *Handler
	users   *service.UserService
	user    *models.User
	devices *repository.DeviceCodeRepository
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
	userRepo := repository.NewUserRepository(db)
	users := service.NewUserService(userRepo, service.NewTOTPService(userRepo, &cfg.Security.MFA), &cfg.Security, passhash.Bcrypt(0))
	devices := repository.NewDeviceCodeRepository(db)
	clients := repository.NewClientRepository(db)
	now := time.Now()
	if err := clients.Create(&models.Client{
		ID: "cli-device", Name: "CLI", RedirectURIs: []string{"https://cli.example/cb"},
		GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
		Scopes:     []string{"openid", "profile"}, TokenEndpointAuthMethod: "none",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(clients, userRepo, repository.NewTokenRepository(db), nil, devices, nil, nil, nil, nil, nil, nil, cfg, queue.NewMemoryQueue(16), nil, users, nil, nil, nil)
	user, err := users.CreateUser("ada", "Correct-horse-1", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	return &deviceApproveEnv{h: h, users: users, user: user, devices: devices}
}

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
