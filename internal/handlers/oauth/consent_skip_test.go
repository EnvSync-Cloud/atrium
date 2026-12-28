package oauth

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
)

func TestSkipConsentCountsAsConsented(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "consent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	clients := repository.NewClientRepository(db)
	now := time.Now()
	if err := clients.Create(&models.Client{
		ID: "envsync-web", Secret: "s", Name: "Web",
		RedirectURIs: []string{}, GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		SkipConsent: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	h := &Handler{clientRepo: clients}
	if !h.hasConsented("user-1", "envsync-web", "openid") {
		t.Fatal("skip_consent did not count as consent")
	}
	if h.hasConsented("user-1", "missing", "openid") {
		t.Fatal("missing client counted as consented")
	}
	if err := clients.Create(&models.Client{
		ID: "dcr-web", Secret: "s", Name: "DCR",
		RedirectURIs: []string{"http://127.0.0.1/cb"}, GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		SkipConsent: true, RegistrationSource: "dcr", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if h.hasConsented("user-1", "dcr-web", "openid") {
		t.Fatal("dynamically registered skip_consent counted as consent")
	}
	if err := clients.Create(&models.Client{
		ID: "cimd-web", Name: "CIMD",
		RedirectURIs: []string{"https://app.example/cb"}, GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		SkipConsent: true, RegistrationSource: "cimd", CIMDEnabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if h.hasConsented("user-1", "cimd-web", "openid") {
		t.Fatal("cimd skip_consent counted as consent")
	}
}
