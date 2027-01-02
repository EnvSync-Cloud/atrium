package service

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
)

func TestOrgLifecycle(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "org.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO clients (id, secret, name) VALUES ('app', 'secret', 'App')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users (id, username, password_hash) VALUES ('user-1', 'ada', 'x'), ('user-2', 'bea', 'x')`); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Org.Enabled = true
	repo := repository.NewOrgRepository(db)
	svc := NewOrgService(repo, cfg)
	tokens := repository.NewTokenRepository(db)
	codes := repository.NewAuthCodeRepository(db)

	alpha, err := svc.Create("Alpha", "alpha", []string{"alpha.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := svc.Create("Beta", "beta", []string{"beta.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	gamma, err := svc.Create("Gamma", "gamma", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AddMember(alpha.ID, "user-1", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddMember(alpha.ID, "user-2", ""); err != nil {
		t.Fatal(err)
	}
	if role, err := repo.MemberRole(alpha.ID, "user-2"); err != nil || role != "member" {
		t.Fatalf("default role %s %v", role, err)
	}
	if err := svc.AddMember(beta.ID, "user-1", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddMember(gamma.ID, "user-1", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddMember(gamma.ID, "user-2", "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE clients SET org_id = ? WHERE id = 'app'`, beta.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ('user-1', 'role-1', ''), ('user-1', 'role-1', ?)`, beta.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO user_scopes (user_id, resource_uri, scope, org_id) VALUES ('user-1', 'https://api.example', 'read', ?), ('user-1', 'https://api.example', 'read', ?)`, beta.ID, gamma.ID); err != nil {
		t.Fatal(err)
	}
	saveGrant(t, tokens, codes, beta.ID, "user-1", "beta")
	saveGrant(t, tokens, codes, alpha.ID, "user-1", "alpha")
	saveGrant(t, tokens, codes, gamma.ID, "user-1", "gamma-ada")
	saveGrant(t, tokens, codes, gamma.ID, "user-2", "gamma-bea")

	role, err := svc.SetMemberRole(alpha.ID, "user-2", "admin")
	if err != nil || role != "admin" {
		t.Fatalf("promote %s %v", role, err)
	}
	role, err = svc.SetMemberRole("alpha", "user-2", "member")
	if err != nil || role != "member" {
		t.Fatalf("demote %s %v", role, err)
	}
	role, err = svc.SetMemberRole(alpha.ID, "user-2", "member")
	if err != nil || role != "member" {
		t.Fatalf("same role %s %v", role, err)
	}
	if _, err := svc.SetMemberRole(alpha.ID, "user-2", "owner"); !errors.Is(err, ErrOrgRole) {
		t.Fatalf("bad role %v", err)
	}
	if _, err := svc.SetMemberRole(alpha.ID, "user-2", ""); !errors.Is(err, ErrOrgRole) {
		t.Fatalf("empty role %v", err)
	}
	if _, err := svc.SetMemberRole(alpha.ID, "missing", "admin"); !errors.Is(err, ErrOrgMember) {
		t.Fatalf("missing member %v", err)
	}
	if _, err := svc.SetMemberRole("missing", "user-2", "admin"); !errors.Is(err, ErrOrgInvalid) {
		t.Fatalf("missing org role %v", err)
	}

	if err := svc.Delete(beta.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(beta.ID); err != nil {
		t.Fatalf("repeat delete %v", err)
	}
	if _, err := svc.Get(beta.ID); err == nil {
		t.Fatal("deleted org still loads by id")
	}
	if _, err := svc.Get("beta"); err == nil {
		t.Fatal("released slug still loads the tombstone")
	}
	retired, err := svc.IsRetired(beta.ID)
	if err != nil || !retired {
		t.Fatalf("retired %v %v", retired, err)
	}
	if err := svc.Delete("missing-org"); !errors.Is(err, ErrOrgInvalid) {
		t.Fatalf("unknown delete %v", err)
	}
	for _, row := range svc.mustList(t) {
		if row.ID == beta.ID || row.Slug == "beta" {
			t.Fatalf("list still has beta %+v", row)
		}
	}
	for _, row := range mustUserOrgs(t, svc, "user-1") {
		if row.ID == beta.ID {
			t.Fatal("selector still has beta")
		}
	}
	if countWhere(t, db, `SELECT COUNT(*) FROM organizations WHERE id = ? AND deleted_at IS NOT NULL`, beta.ID) != 1 {
		t.Fatal("tombstone missing")
	}
	var tombstone string
	if err := db.QueryRow(`SELECT slug FROM organizations WHERE id = ?`, beta.ID).Scan(&tombstone); err != nil {
		t.Fatal(err)
	}
	if tombstone == "beta" || tombstone == "" {
		t.Fatalf("slug not released: %s", tombstone)
	}
	if countWhere(t, db, `SELECT COUNT(*) FROM org_memberships WHERE org_id = ?`, beta.ID) != 0 {
		t.Fatal("memberships remain")
	}
	if countWhere(t, db, `SELECT COUNT(*) FROM organization_domains WHERE org_id = ?`, beta.ID) != 0 {
		t.Fatal("domains remain")
	}
	if _, err := repo.GetByDomain("beta.example"); err == nil {
		t.Fatal("deleted domain still resolves")
	}
	if countWhere(t, db, `SELECT COUNT(*) FROM user_roles WHERE org_id = ?`, beta.ID) != 0 {
		t.Fatal("org roles remain")
	}
	if countWhere(t, db, `SELECT COUNT(*) FROM user_roles WHERE user_id = 'user-1' AND org_id = ''`) != 1 {
		t.Fatal("global role was removed")
	}
	if countWhere(t, db, `SELECT COUNT(*) FROM user_scopes WHERE org_id = ?`, beta.ID) != 0 {
		t.Fatal("org scopes remain")
	}
	var bound string
	if err := db.QueryRow(`SELECT org_id FROM clients WHERE id = 'app'`).Scan(&bound); err != nil || bound != beta.ID {
		t.Fatalf("bound client org %s %v", bound, err)
	}
	if _, err := svc.Resolve(&models.Client{ID: "app", OrgID: beta.ID}, &models.User{ID: "user-1"}, ""); !errors.Is(err, ErrOrgInvalid) {
		t.Fatalf("bound client resolve %v", err)
	}
	assertRevoked(t, db, beta.ID, "user-1", true)
	assertRevoked(t, db, alpha.ID, "user-1", false)
	if countWhere(t, db, `SELECT COUNT(*) FROM authorization_codes WHERE org_id = ? AND used = 1`, beta.ID) != 1 {
		t.Fatal("beta code was not consumed")
	}
	if countWhere(t, db, `SELECT COUNT(*) FROM authorization_codes WHERE org_id = ? AND used = 0`, alpha.ID) != 1 {
		t.Fatal("alpha code was consumed")
	}
	if err := svc.AcceptIssuance(beta.ID, "user-1"); !errors.Is(err, ErrOrgInvalid) {
		t.Fatalf("issue deleted %v", err)
	}
	if err := svc.AcceptIssuance("", "user-1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AcceptIssuance(alpha.ID, ""); err != nil {
		t.Fatal(err)
	}

	again, err := svc.Create("Beta Two", "beta", []string{"beta.example"}, "")
	if err != nil || again.ID == beta.ID {
		t.Fatalf("slug reuse %+v %v", again, err)
	}
	if got, err := svc.Get("beta"); err != nil || got.ID != again.ID {
		t.Fatalf("slug now %v %v", got, err)
	}
	if _, err := svc.Get(beta.ID); err == nil {
		t.Fatal("old id came back")
	}
	if err := svc.Delete(beta.ID); err != nil {
		t.Fatalf("repeat by id after reuse %v", err)
	}
	if got, err := svc.Get(again.ID); err != nil || got.Slug != "beta" {
		t.Fatalf("recreated org damaged %+v %v", got, err)
	}

	removed, err := svc.RemoveMember(gamma.ID, "user-1")
	if err != nil || !removed {
		t.Fatalf("remove %v %v", removed, err)
	}
	removed, err = svc.RemoveMember("gamma", "user-1")
	if err != nil || removed {
		t.Fatalf("repeat remove %v %v", removed, err)
	}
	removed, err = svc.RemoveMember(gamma.ID, "not-a-member")
	if err != nil || removed {
		t.Fatalf("non-member %v %v", removed, err)
	}
	if _, err := svc.RemoveMember("missing", "user-1"); !errors.Is(err, ErrOrgInvalid) {
		t.Fatalf("remove missing org %v", err)
	}
	if _, err := svc.RemoveMember(beta.ID, "user-1"); !errors.Is(err, ErrOrgInvalid) {
		t.Fatalf("remove on deleted org %v", err)
	}
	seen := map[string]bool{}
	for _, row := range mustUserOrgs(t, svc, "user-1") {
		seen[row.ID] = true
	}
	if seen[gamma.ID] || seen[beta.ID] || !seen[alpha.ID] {
		t.Fatalf("ada orgs %v", seen)
	}
	if err := svc.AcceptIssuance(gamma.ID, "user-1"); !errors.Is(err, ErrOrgDenied) {
		t.Fatalf("removed member issue %v", err)
	}
	if err := svc.AcceptIssuance(gamma.ID, "user-2"); err != nil {
		t.Fatalf("remaining member issue %v", err)
	}
	assertRevoked(t, db, gamma.ID, "user-1", true)
	assertRevoked(t, db, gamma.ID, "user-2", false)
	if countWhere(t, db, `SELECT COUNT(*) FROM user_scopes WHERE org_id = ?`, gamma.ID) != 1 {
		t.Fatal("member removal deleted scope grants")
	}

	removed, err = svc.RemoveMember(gamma.ID, "user-2")
	if err != nil || !removed {
		t.Fatalf("last member %v %v", removed, err)
	}
	members, err := svc.Members(gamma.ID)
	if err != nil || len(members) != 0 {
		t.Fatalf("members left %+v %v", members, err)
	}

	cfg.Org.Enabled = false
	if err := svc.Delete(alpha.ID); !errors.Is(err, ErrOrgDisabled) {
		t.Fatalf("disabled delete %v", err)
	}
	if err := svc.AcceptIssuance(alpha.ID, "user-1"); !errors.Is(err, ErrOrgDisabled) {
		t.Fatalf("disabled issue %v", err)
	}
}

func saveGrant(t *testing.T, tokens *repository.TokenRepository, codes *repository.AuthCodeRepository, orgID, userID, marker string) {
	t.Helper()
	exp := time.Now().Add(time.Hour)
	if err := tokens.SaveAccessToken(&models.AccessToken{
		Token: marker + "-access", ClientID: "app", UserID: userID, Scopes: []string{"openid"}, ExpiresAt: exp, OrgID: orgID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tokens.SaveRefreshToken(&models.RefreshToken{
		Token: marker + "-refresh", ClientID: "app", UserID: userID, Scopes: []string{"openid"}, ExpiresAt: exp, OrgID: orgID,
	}); err != nil {
		t.Fatal(err)
	}
	if err := codes.Save(&models.AuthorizationCode{
		Code: marker + "-code", ClientID: "app", UserID: userID, RedirectURI: "https://app.example/cb", Scopes: []string{"openid"}, ExpiresAt: exp, OrgID: orgID,
	}); err != nil {
		t.Fatal(err)
	}
}

func (s *OrgService) mustList(t *testing.T) []*models.Organization {
	t.Helper()
	rows, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func mustUserOrgs(t *testing.T, svc *OrgService, userID string) []*models.Organization {
	t.Helper()
	rows, err := svc.ListForUser(userID)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func countWhere(t *testing.T, db *database.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func assertRevoked(t *testing.T, db *database.DB, orgID, userID string, want bool) {
	t.Helper()
	wantN := 0
	if want {
		wantN = 1
	}
	if got := countWhere(t, db, `SELECT COUNT(*) FROM refresh_tokens WHERE org_id = ? AND user_id = ? AND revoked = 1`, orgID, userID); got != wantN {
		t.Fatalf("refresh revoked org %s user %s got %d want %d", orgID, userID, got, wantN)
	}
	if got := countWhere(t, db, `SELECT COUNT(*) FROM access_tokens WHERE org_id = ? AND user_id = ? AND revoked = 1`, orgID, userID); got != wantN {
		t.Fatalf("access revoked org %s user %s got %d want %d", orgID, userID, got, wantN)
	}
}
