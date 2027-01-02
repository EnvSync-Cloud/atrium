package service

import (
	"path/filepath"
	"testing"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/repository"
)

func TestConsentScopesStayOnTheToken(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "access.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	access := NewAccessService(repository.NewRoleRepository(db), nil, nil, nil)
	requested := []string{"openid", "custom_a", ScopeConsentClaim, "projects:read"}
	got, err := access.Narrow("user-1", "", requested, "custom_a")
	if err != nil {
		t.Fatal(err)
	}
	if joinScopes(got) != "openid custom_a scope_consent" {
		t.Fatalf("narrow %v", got)
	}
	dropped, err := access.Narrow("user-1", "", requested)
	if err != nil {
		t.Fatal(err)
	}
	if joinScopes(dropped) != "openid scope_consent" {
		t.Fatalf("dropped %v", dropped)
	}
}
