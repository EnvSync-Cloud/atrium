package repository

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
)

func testDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "hot.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestStaticClientCacheInvalidatesOnWrite(t *testing.T) {
	db := testDB(t)
	repo := NewClientRepository(db)
	now := time.Now().UTC()
	client := &models.Client{
		ID: "app", Secret: "secret", Name: "App", RedirectURIs: []string{"https://app.example/cb"},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		RegistrationSource: "management", CreatedAt: now, UpdatedAt: now,
	}
	if err := repo.Create(client); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByID("app")
	if err != nil || got.Name != "App" || len(got.RedirectURIs) != 1 {
		t.Fatalf("got %+v %v", got, err)
	}
	got.Name = "mutated"
	got.RedirectURIs[0] = "https://evil.example/cb"
	again, err := repo.GetByID("app")
	if err != nil || again.Name != "App" || again.RedirectURIs[0] != "https://app.example/cb" {
		t.Fatalf("cache shared the pointer: %+v %v", again, err)
	}
	if _, err := db.Exec(`UPDATE clients SET name = 'raw' WHERE id = 'app'`); err != nil {
		t.Fatal(err)
	}
	cached, err := repo.GetByID("app")
	if err != nil || cached.Name != "App" {
		t.Fatalf("static client was not served from cache: %+v %v", cached, err)
	}
	cached.Name = "Renamed"
	if err := repo.Update(cached); err != nil {
		t.Fatal(err)
	}
	updated, err := repo.GetByID("app")
	if err != nil || updated.Name != "Renamed" {
		t.Fatalf("update did not drop the cache: %+v %v", updated, err)
	}
	if err := repo.ResetSecret("app", "next-secret"); err != nil {
		t.Fatal(err)
	}
	rotated, err := repo.GetByID("app")
	if err != nil || rotated.Secret != "next-secret" {
		t.Fatalf("secret %q %v", rotated.Secret, err)
	}
	if err := repo.Delete("app"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetByID("app"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted client err = %v", err)
	}
}

func TestCIMDClientIsNotCached(t *testing.T) {
	db := testDB(t)
	repo := NewClientRepository(db)
	now := time.Now().UTC()
	if err := repo.Create(&models.Client{
		ID: "https://app.example/client.json", Secret: "secret", Name: "CIMD",
		RegistrationSource: "cimd", CIMDEnabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.GetByID("https://app.example/client.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE clients SET cimd_enabled = 0, name = 'off' WHERE id = ?`, "https://app.example/client.json"); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByID("https://app.example/client.json")
	if err != nil || got.CIMDEnabled || got.Name != "off" {
		t.Fatalf("cimd row was cached: %+v %v", got, err)
	}
}

func TestOrgDomainsAndMembershipOneQuery(t *testing.T) {
	db := testDB(t)
	repo := NewOrgRepository(db)
	now := time.Now().UTC()
	if err := repo.Create(&models.Organization{ID: "org-1", Slug: "acme", Name: "Acme", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"z.example", "a.example"} {
		if err := repo.AddDomain("org-1", domain); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.AddMember("org-1", "user-1", "admin", now); err != nil {
		t.Fatal(err)
	}
	got, err := repo.Get("org-1")
	if err != nil || len(got.Domains) != 2 || got.Domains[0] != "a.example" || got.Domains[1] != "z.example" {
		t.Fatalf("domains %+v %v", got, err)
	}
	listed, err := repo.ListForUser("user-1")
	if err != nil || len(listed) != 1 || len(listed[0].Domains) != 2 || listed[0].Domains[0] != "a.example" {
		t.Fatalf("list %+v %v", listed, err)
	}
	grant, err := repo.VisibleMembership("org-1", "user-1")
	if err != nil || !grant.Exists || !grant.Member || grant.Role != "admin" || grant.Slug != "acme" {
		t.Fatalf("grant %+v %v", grant, err)
	}
	outsider, err := repo.VisibleMembership("org-1", "user-2")
	if err != nil || !outsider.Exists || outsider.Member {
		t.Fatalf("outsider %+v %v", outsider, err)
	}
	member, err := repo.IsMember("org-1", "user-2")
	if err != nil || member {
		t.Fatalf("member %v %v", member, err)
	}
}

func TestRevokeFamilyAndOtherFamilies(t *testing.T) {
	db := testDB(t)
	now := time.Now().UTC()
	if err := NewClientRepository(db).Create(&models.Client{
		ID: "app", Secret: "secret", Name: "App", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	tokens := NewTokenRepository(db)
	exp := time.Now().Add(time.Hour)
	if err := tokens.SaveAccessToken(&models.AccessToken{
		Token: "keep-access", ClientID: "app", UserID: "user-1", Scopes: []string{"openid"}, ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tokens.SaveAccessToken(&models.AccessToken{
		Token: "drop-access", ClientID: "app", UserID: "user-1", Scopes: []string{"openid"}, ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tokens.SaveRefreshToken(&models.RefreshToken{
		Token: "keep-refresh", AccessToken: "keep-access", ClientID: "app", UserID: "user-1", FamilyID: "fam-keep",
		Scopes: []string{"openid"}, ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tokens.SaveRefreshToken(&models.RefreshToken{
		Token: "drop-refresh", AccessToken: "drop-access", ClientID: "app", UserID: "user-1", FamilyID: "fam-drop",
		Scopes: []string{"openid"}, ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tokens.RevokeOtherFamilies("user-1", "keep-access"); err != nil {
		t.Fatal(err)
	}
	kept, err := tokens.GetAccessToken("keep-access")
	if err != nil || kept.Revoked {
		t.Fatalf("kept %+v %v", kept, err)
	}
	dropped, err := tokens.GetAccessToken("drop-access")
	if err != nil || !dropped.Revoked {
		t.Fatalf("dropped %+v %v", dropped, err)
	}
	keepRefresh, err := tokens.GetRefreshToken("keep-refresh")
	if err != nil || keepRefresh.Revoked {
		t.Fatalf("keep refresh %+v %v", keepRefresh, err)
	}
	dropRefresh, err := tokens.GetRefreshToken("drop-refresh")
	if err != nil || !dropRefresh.Revoked {
		t.Fatalf("drop refresh %+v %v", dropRefresh, err)
	}
	if err := tokens.RevokeFamily("fam-keep"); err != nil {
		t.Fatal(err)
	}
	kept, err = tokens.GetAccessToken("keep-access")
	if err != nil || !kept.Revoked {
		t.Fatalf("family revoke %+v %v", kept, err)
	}
}

func TestRevokeAllSessionsExcept(t *testing.T) {
	db := testDB(t)
	repo := NewSessionRepository(db)
	now := time.Now().UTC()
	for _, id := range []string{"keep", "drop"} {
		if err := repo.Create(&models.BrowserSession{
			ID: id, UserID: "user-1", Username: "ada", AuthTime: now, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := repo.RevokeAllExcept("user-1", "keep")
	if err != nil || len(ids) != 1 || ids[0] != "drop" {
		t.Fatalf("revoked %v %v", ids, err)
	}
	kept, err := repo.Get("keep")
	if err != nil || kept.Revoked {
		t.Fatalf("kept %+v %v", kept, err)
	}
	dropped, err := repo.Get("drop")
	if err != nil || !dropped.Revoked {
		t.Fatalf("dropped %+v %v", dropped, err)
	}
}
