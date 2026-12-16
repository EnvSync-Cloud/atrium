package service

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/oidc"
	"github.com/bravo68web/atrium/internal/repository"
)

func TestBackupAllowsEmptyHashOnlyWhenMigrationIsPending(t *testing.T) {
	pending := emptyBackup()
	pending.Users = []BackupUser{{ID: "u1", Username: "ada", MigrationPending: true}}
	if err := validateBackup(pending); err != nil {
		t.Fatal(err)
	}
	plain := emptyBackup()
	plain.Users = []BackupUser{{ID: "u1", Username: "ada"}}
	if err := validateBackup(plain); err == nil || !strings.Contains(err.Error(), "password_hash") {
		t.Fatalf("empty hash: %v", err)
	}
	both := emptyBackup()
	both.Users = []BackupUser{{ID: "u1", Username: "ada", PasswordHash: "$2a$10$x", MigrationPending: true}}
	if err := validateBackup(both); err == nil || !strings.Contains(err.Error(), "migration_pending") {
		t.Fatalf("hash plus flag: %v", err)
	}
}

func TestBackupRestoresUsersClientsConsentsAndKeys(t *testing.T) {
	src := newBackupDB(t)
	users := repository.NewUserRepository(src.db)
	if err := users.Create(&models.User{
		ID: "user-ada", Username: "ada", PasswordHash: "stored-hash",
		Email: "ada@example.com", EmailVerified: true, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	clients := repository.NewClientRepository(src.db)
	if err := clients.Create(&models.Client{
		ID: "app", Secret: "app-secret", Name: "App",
		RedirectURIs: []string{"https://app.example/cb"},
		GrantTypes:   []string{"authorization_code", "password"},
		Scopes:       []string{"openid"},
		CreatedAt:    time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := repository.NewConsentRepository(src.db).Save("user-ada", "app", []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	doc, err := src.backup.Export()
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Users) != 1 || doc.Users[0].PasswordHash != "stored-hash" || doc.Users[0].ID != "user-ada" {
		t.Fatalf("users %+v", doc.Users)
	}
	if len(doc.SigningKeys) < 2 {
		t.Fatalf("keys %d", len(doc.SigningKeys))
	}
	var wantKid string
	for _, key := range doc.SigningKeys {
		if key.Alg == "RS256" && key.Status == "active" {
			wantKid = key.Kid
		}
	}
	if wantKid == "" {
		t.Fatal("missing active RS256 key")
	}

	dst := newBackupDB(t)
	dry, err := dst.backup.Restore(doc, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !dry.DryRun || dry.Users != 1 {
		t.Fatalf("dry %+v", dry)
	}
	if _, err := repository.NewUserRepository(dst.db).GetByUsername("ada"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("dry run wrote the user: %v", err)
	}
	restored, err := dst.backup.Restore(doc, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Users != 1 || restored.Clients < 1 || restored.Consents != 1 || restored.SigningKeys < 2 {
		t.Fatalf("restore %+v", restored)
	}
	got, err := repository.NewUserRepository(dst.db).GetByUsername("ada")
	if err != nil || got.ID != "user-ada" || got.PasswordHash != "stored-hash" {
		t.Fatalf("user %+v %v", got, err)
	}
	consent, err := repository.NewConsentRepository(dst.db).Get("user-ada", "app")
	if err != nil || len(consent.Scopes) != 1 {
		t.Fatalf("consent %+v %v", consent, err)
	}
	found := false
	for _, key := range dst.keys.ToJWKS().Keys {
		if key.Kid == wantKid {
			found = true
		}
	}
	if !found {
		t.Fatalf("jwks missing %s in %+v", wantKid, dst.keys.ToJWKS().Keys)
	}
	if _, err := dst.backup.Restore(doc, false, false); !errors.Is(err, ErrRestoreConflict) {
		t.Fatalf("second restore %v", err)
	}
}

type backupFixture struct {
	db     *database.DB
	backup *Backup
	keys   *oidc.KeySet
}

func newBackupDB(t *testing.T) backupFixture {
	t.Helper()
	db, err := database.New(t.TempDir() + "/backup.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	keys, err := oidc.LoadKeySet(db)
	if err != nil {
		t.Fatal(err)
	}
	users := repository.NewUserRepository(db)
	clients := repository.NewClientRepository(db)
	orgs := repository.NewOrgRepository(db)
	scopes := repository.NewScopeRepository(db)
	resources := repository.NewResourceRepository(db)
	hooks := repository.NewWebhookRepository(db)
	return backupFixture{
		db: db, keys: keys,
		backup: NewBackup(db, users, clients, orgs, scopes, resources, hooks, "mgmt", keys),
	}
}

func TestRestoreKeepsSoftDeletedOrg(t *testing.T) {
	src := newBackupDB(t)
	users := repository.NewUserRepository(src.db)
	if err := users.Create(&models.User{
		ID: "user-ada", Username: "ada", PasswordHash: "stored-hash",
		Email: "ada@example.com", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	orgs := repository.NewOrgRepository(src.db)
	now := time.Now().UTC()
	live := &models.Organization{
		ID: "org-live", Slug: "live", Name: "Live", LogoURL: "https://cdn.example/live.png", CreatedAt: now,
	}
	gone := &models.Organization{
		ID: "org-gone", Slug: "gone", Name: "Gone", LogoURL: "https://cdn.example/gone.png", CreatedAt: now,
	}
	if err := orgs.Create(live); err != nil {
		t.Fatal(err)
	}
	if err := orgs.Create(gone); err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddDomain(live.ID, "live.example"); err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddDomain(gone.ID, "gone.example"); err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMember(live.ID, "user-ada", "admin", now); err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMember(gone.ID, "user-ada", "member", now); err != nil {
		t.Fatal(err)
	}

	doc, err := src.backup.Export()
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Organizations) != 2 {
		t.Fatalf("export organizations %+v", doc.Organizations)
	}

	if _, err := src.db.Exec(`UPDATE organizations SET name = ?, slug = ?, logo_url = ? WHERE id = ?`,
		"Renamed", "renamed", "", live.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := src.db.Exec(`UPDATE org_memberships SET role = ? WHERE org_id = ? AND user_id = ?`,
		"member", live.ID, "user-ada"); err != nil {
		t.Fatal(err)
	}
	if _, err := src.db.Exec(`DELETE FROM organization_domains WHERE org_id = ?`, live.ID); err != nil {
		t.Fatal(err)
	}
	retiredAt := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	if err := orgs.Retire(gone.ID, retiredAt); err != nil {
		t.Fatal(err)
	}
	if _, err := src.db.Exec(`UPDATE organizations SET name = ?, logo_url = ? WHERE id = ?`,
		"Tombstone", "kept", gone.ID); err != nil {
		t.Fatal(err)
	}
	before := orgSnapshot(t, src.db, gone.ID)
	if before.Slug == "gone" || before.Deleted == "" {
		t.Fatalf("retire did not stick: %+v", before)
	}
	next := &models.Organization{ID: "org-next", Slug: "gone", Name: "Next", CreatedAt: now}
	if err := orgs.Create(next); err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddDomain(next.ID, "gone.example"); err != nil {
		t.Fatal(err)
	}

	if _, err := src.backup.Restore(doc, false, true); err != nil {
		t.Fatal(err)
	}
	after := orgSnapshot(t, src.db, gone.ID)
	if after != before {
		t.Fatalf("tombstone changed from %+v to %+v", before, after)
	}
	if _, err := orgs.Get(gone.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted org loads: %v", err)
	}
	if countWhere(t, src.db, `SELECT COUNT(*) FROM org_memberships WHERE org_id = ?`, gone.ID) != 0 {
		t.Fatal("memberships restored onto deleted org")
	}
	if countWhere(t, src.db, `SELECT COUNT(*) FROM organization_domains WHERE org_id = ?`, gone.ID) != 0 {
		t.Fatal("domains restored onto deleted org")
	}
	kept, err := orgs.GetBySlug("gone")
	if err != nil || kept.ID != next.ID {
		t.Fatalf("released slug %+v %v", kept, err)
	}
	byDomain, err := orgs.GetByDomain("gone.example")
	if err != nil || byDomain.ID != next.ID {
		t.Fatalf("released domain %+v %v", byDomain, err)
	}

	got, err := orgs.Get(live.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Live" || got.Slug != "live" || got.LogoURL != "https://cdn.example/live.png" {
		t.Fatalf("live org %+v", got)
	}
	if len(got.Domains) != 1 || got.Domains[0] != "live.example" {
		t.Fatalf("live domains %+v", got.Domains)
	}
	if countWhere(t, src.db, `SELECT COUNT(*) FROM organizations WHERE id = ? AND deleted_at IS NULL`, live.ID) != 1 {
		t.Fatal("live org deleted_at was set")
	}
	role, err := orgs.MemberRole(live.ID, "user-ada")
	if err != nil || role != "admin" {
		t.Fatalf("live member %s %v", role, err)
	}

	dst := newBackupDB(t)
	if _, err := dst.backup.Restore(doc, false, false); err != nil {
		t.Fatal(err)
	}
	dstOrgs := repository.NewOrgRepository(dst.db)
	for _, want := range []models.Organization{*live, *gone} {
		org, err := dstOrgs.Get(want.ID)
		if err != nil {
			t.Fatal(err)
		}
		if org.Slug != want.Slug || org.Name != want.Name || org.LogoURL != want.LogoURL {
			t.Fatalf("fresh restore %+v", org)
		}
		if countWhere(t, dst.db, `SELECT COUNT(*) FROM organizations WHERE id = ? AND deleted_at IS NULL`, want.ID) != 1 {
			t.Fatalf("fresh restore deleted %s", want.ID)
		}
	}
	if role, err := dstOrgs.MemberRole(live.ID, "user-ada"); err != nil || role != "admin" {
		t.Fatalf("fresh live member %s %v", role, err)
	}
	if role, err := dstOrgs.MemberRole(gone.ID, "user-ada"); err != nil || role != "member" {
		t.Fatalf("fresh gone member %s %v", role, err)
	}
	freshGone, err := dstOrgs.Get(gone.ID)
	if err != nil || len(freshGone.Domains) != 1 || freshGone.Domains[0] != "gone.example" {
		t.Fatalf("fresh gone domains %+v %v", freshGone, err)
	}
}

type orgRow struct {
	Slug    string
	Name    string
	LogoURL string
	Deleted string
}

func orgSnapshot(t *testing.T, db *database.DB, id string) orgRow {
	t.Helper()
	var row orgRow
	var deleted any
	if err := db.QueryRow(`SELECT slug, name, logo_url, deleted_at FROM organizations WHERE id = ?`, id).Scan(
		&row.Slug, &row.Name, &row.LogoURL, &deleted); err != nil {
		t.Fatal(err)
	}
	switch v := deleted.(type) {
	case nil:
	case string:
		row.Deleted = v
	case []byte:
		row.Deleted = string(v)
	case time.Time:
		row.Deleted = v.UTC().Format(time.RFC3339Nano)
	default:
		t.Fatalf("deleted_at type %T", deleted)
	}
	return row
}
