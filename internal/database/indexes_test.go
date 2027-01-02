package database

import (
	"path/filepath"
	"testing"
)

func TestPostgresPoolLimits(t *testing.T) {
	maxOpen, maxIdle := postgresPoolLimits()
	if maxOpen < 16 || maxOpen > 32 || maxIdle < 1 || maxIdle > maxOpen {
		t.Fatalf("pool limits open=%d idle=%d", maxOpen, maxIdle)
	}
}

func TestHotPathIndexes(t *testing.T) {
	db, err := New(filepath.Join(t.TempDir(), "indexes.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	names := []string{
		"idx_refresh_tokens_id",
		"idx_refresh_tokens_access",
		"idx_refresh_tokens_family",
		"idx_refresh_tokens_user",
		"idx_refresh_tokens_org_user",
		"idx_access_tokens_org_user",
		"idx_authorization_codes_user",
		"idx_authorization_codes_org_user",
		"idx_org_memberships_user",
		"idx_organization_domains_org",
		"idx_device_codes_user_code",
		"idx_device_codes_user",
		"idx_sessions_user_active",
		"idx_user_roles_org",
		"idx_user_scopes_org",
		"idx_pairwise_subjects_user",
	}
	for _, name := range names {
		var found string
		err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?`, name).Scan(&found)
		if err != nil || found != name {
			t.Fatalf("index %s: %v", name, err)
		}
	}
	if err := db.Migrate(); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}
