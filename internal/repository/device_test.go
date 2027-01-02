package repository

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
)

func newDeviceRepo(t *testing.T) *DeviceCodeRepository {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "device.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := NewClientRepository(db).Create(&models.Client{
		ID: "cli", Name: "CLI", RedirectURIs: []string{"https://cli.example/cb"},
		GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"},
		Scopes:     []string{"openid"}, TokenEndpointAuthMethod: "none",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	return NewDeviceCodeRepository(db)
}

func savePendingDevice(t *testing.T, repo *DeviceCodeRepository, code string) {
	t.Helper()
	if err := repo.Save(&models.DeviceCode{
		DeviceCode: code, UserCode: code + "-user", ClientID: "cli",
		Scopes: []string{"openid"}, Status: "pending", ExpiresAt: time.Now().Add(time.Hour), Interval: 5,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceApproveIsPendingOnly(t *testing.T) {
	repo := newDeviceRepo(t)
	savePendingDevice(t, repo, "dev-a")
	if err := repo.Approve("dev-a", "user-a", "sess-a", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.Approve("dev-a", "user-b", "sess-b", time.Now()); !errors.Is(err, ErrDeviceGrantNotPending) {
		t.Fatalf("second approve err=%v", err)
	}
	stored, err := repo.GetByDeviceCode("dev-a")
	if err != nil || stored.Status != "approved" || stored.UserID != "user-a" {
		t.Fatalf("stored %+v err=%v", stored, err)
	}
}

func TestDeviceDenyDoesNotOverwriteApproved(t *testing.T) {
	repo := newDeviceRepo(t)
	savePendingDevice(t, repo, "dev-b")
	if err := repo.Approve("dev-b", "user-a", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateStatus("dev-b", "denied"); !errors.Is(err, ErrDeviceGrantNotPending) {
		t.Fatalf("deny err=%v", err)
	}
	stored, err := repo.GetByDeviceCode("dev-b")
	if err != nil || stored.Status != "approved" || stored.UserID != "user-a" {
		t.Fatalf("stored %+v err=%v", stored, err)
	}
}

func TestDeviceApprovePendingIsAtomic(t *testing.T) {
	repo := newDeviceRepo(t)
	savePendingDevice(t, repo, "dev-atom")
	when := time.Now().UTC().Truncate(time.Second)
	if err := repo.ApprovePending("dev-atom", "user-a", "sess-a", when, []string{"openid", "profile"}); err != nil {
		t.Fatal(err)
	}
	if err := repo.ApprovePending("dev-atom", "user-b", "sess-b", when, []string{"admin"}); !errors.Is(err, ErrDeviceGrantNotPending) {
		t.Fatalf("second approve err=%v", err)
	}
	if err := repo.UpdateStatus("dev-atom", "denied"); !errors.Is(err, ErrDeviceGrantNotPending) {
		t.Fatalf("deny err=%v", err)
	}
	stored, err := repo.GetByDeviceCode("dev-atom")
	if err != nil || stored.Status != "approved" || stored.UserID != "user-a" || stored.SessionID != "sess-a" {
		t.Fatalf("stored %+v err=%v", stored, err)
	}
	if strings.Join(stored.Scopes, " ") != "openid profile" {
		t.Fatalf("scopes %v", stored.Scopes)
	}
	if stored.AuthTime.Unix() != when.Unix() {
		t.Fatalf("auth time %s", stored.AuthTime)
	}
}

func TestDeviceSetScopesDoesNotOverwriteApproved(t *testing.T) {
	repo := newDeviceRepo(t)
	savePendingDevice(t, repo, "dev-c")
	if err := repo.Approve("dev-c", "user-a", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetScopes("dev-c", []string{"admin"}); !errors.Is(err, ErrDeviceGrantNotPending) {
		t.Fatalf("set scopes err=%v", err)
	}
	stored, err := repo.GetByDeviceCode("dev-c")
	if err != nil || stored.Status != "approved" || len(stored.Scopes) != 1 || stored.Scopes[0] != "openid" {
		t.Fatalf("stored %+v err=%v", stored, err)
	}
}
