package repository

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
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

type queryFailDB struct {
	database.SQL
	match string
	err   error
}

func (q queryFailDB) Query(query string, args ...any) (*sql.Rows, error) {
	if strings.Contains(query, q.match) {
		return nil, q.err
	}
	return q.SQL.Query(query, args...)
}

func TestRevokeOtherFamiliesContinuesAfterFamilySelectError(t *testing.T) {
	db := testDB(t)
	now := time.Now().UTC()
	if err := NewClientRepository(db).Create(&models.Client{
		ID: "app", Secret: "secret", Name: "App", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	base := NewTokenRepository(db)
	for _, token := range []string{"keep-access", "orphan-access", "drop-access"} {
		if err := base.SaveAccessToken(&models.AccessToken{
			Token: token, ClientID: "app", UserID: "user-1", Scopes: []string{"openid"}, ExpiresAt: exp,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := base.SaveRefreshToken(&models.RefreshToken{
		Token: "keep-refresh", AccessToken: "keep-access", ClientID: "app", UserID: "user-1", FamilyID: "fam-keep",
		Scopes: []string{"openid"}, ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	if err := base.SaveRefreshToken(&models.RefreshToken{
		Token: "drop-refresh", AccessToken: "drop-access", ClientID: "app", UserID: "user-1", FamilyID: "fam-drop",
		Scopes: []string{"openid"}, ExpiresAt: exp,
	}); err != nil {
		t.Fatal(err)
	}
	selectErr := errors.New("family select failed")
	tokens := NewTokenRepository(queryFailDB{SQL: db, match: "SELECT DISTINCT family_id", err: selectErr})
	if err := tokens.RevokeOtherFamilies("user-1", "keep-access"); !errors.Is(err, selectErr) {
		t.Fatalf("err = %v", err)
	}
	kept, err := base.GetAccessToken("keep-access")
	if err != nil || kept.Revoked {
		t.Fatalf("kept %+v %v", kept, err)
	}
	orphan, err := base.GetAccessToken("orphan-access")
	if err != nil || !orphan.Revoked {
		t.Fatalf("user-wide sweep did not run %+v %v", orphan, err)
	}
	dropped, err := base.GetRefreshToken("drop-refresh")
	if err != nil || dropped.Revoked {
		t.Fatalf("family loop ran after the select failed %+v %v", dropped, err)
	}
}

func TestCloneClientKeepsNilAndEmptySlices(t *testing.T) {
	empty := cloneClient(&models.Client{
		RedirectURIs: []string{}, GrantTypes: []string{}, Scopes: []string{},
	})
	if empty.RedirectURIs == nil || empty.GrantTypes == nil || empty.Scopes == nil {
		t.Fatalf("empty slices became nil: uris %#v grants %#v scopes %#v", empty.RedirectURIs, empty.GrantTypes, empty.Scopes)
	}
	absent := cloneClient(&models.Client{})
	if absent.RedirectURIs != nil || absent.GrantTypes != nil || absent.Scopes != nil {
		t.Fatalf("nil slices became empty: uris %#v grants %#v scopes %#v", absent.RedirectURIs, absent.GrantTypes, absent.Scopes)
	}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"redirect_uris":[]`, `"grant_types":[]`, `"scopes":[]`} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("marshal %s missing %s", raw, field)
		}
	}
}

func TestClientCachePreservesEmptySlices(t *testing.T) {
	db := testDB(t)
	repo := NewClientRepository(db)
	now := time.Now().UTC()
	if err := repo.Create(&models.Client{
		ID: "empty", Secret: "secret", Name: "Empty",
		RedirectURIs: []string{}, GrantTypes: []string{}, Scopes: []string{},
		RegistrationSource: "management", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"miss", "hit"} {
		got, err := repo.GetByID("empty")
		if err != nil {
			t.Fatal(err)
		}
		if got.RedirectURIs == nil || got.GrantTypes == nil || got.Scopes == nil {
			t.Fatalf("%s emptied slices: uris %#v grants %#v scopes %#v", path, got.RedirectURIs, got.GrantTypes, got.Scopes)
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{`"redirect_uris":[]`, `"grant_types":[]`, `"scopes":[]`} {
			if !strings.Contains(string(raw), field) {
				t.Fatalf("%s marshal %s missing %s", path, raw, field)
			}
		}
	}
}

type holdClientRead struct {
	database.SQL
	once    sync.Once
	started chan struct{}
	release chan struct{}
}

func (h *holdClientRead) QueryRow(query string, args ...any) database.Row {
	row := h.SQL.QueryRow(query, args...)
	if !strings.Contains(query, "FROM clients") || !strings.Contains(query, "WHERE id = ?") {
		return row
	}
	hold := false
	h.once.Do(func() { hold = true })
	if !hold {
		return row
	}
	return holdScanRow{inner: row, started: h.started, release: h.release}
}

type holdScanRow struct {
	inner   database.Row
	started chan struct{}
	release chan struct{}
}

func (r holdScanRow) Scan(dest ...any) error {
	err := r.inner.Scan(dest...)
	close(r.started)
	<-r.release
	return err
}

func TestClientLookupAfterForgetAllSkipsEarlierFlight(t *testing.T) {
	db := testDB(t)
	release := make(chan struct{})
	var closeRelease sync.Once
	unlock := func() { closeRelease.Do(func() { close(release) }) }
	t.Cleanup(unlock)
	gate := &holdClientRead{SQL: db, started: make(chan struct{}), release: release}
	repo := NewClientRepository(gate)
	now := time.Now().UTC()
	if err := repo.Create(&models.Client{
		ID: "app", Secret: "secret", Name: "App", RedirectURIs: []string{"https://app.example/cb"},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		RegistrationSource: "management", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		_, _ = repo.GetByID("app")
	}()
	select {
	case <-gate.started:
	case <-time.After(5 * time.Second):
		t.Fatal("first lookup did not reach the client read")
	}
	if _, err := db.Exec(`UPDATE clients SET name = 'restored' WHERE id = 'app'`); err != nil {
		t.Fatal(err)
	}
	repo.ForgetAll()
	secondDone := make(chan *models.Client, 1)
	secondErr := make(chan error, 1)
	go func() {
		got, err := repo.GetByID("app")
		if err != nil {
			secondErr <- err
			return
		}
		secondDone <- got
	}()
	select {
	case err := <-secondErr:
		t.Fatal(err)
	case got := <-secondDone:
		if got.Name != "restored" {
			t.Fatalf("lookup after ForgetAll joined the earlier flight: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lookup after ForgetAll joined the in-flight load from before ForgetAll")
	}
	unlock()
	select {
	case <-firstDone:
	case <-time.After(5 * time.Second):
		t.Fatal("first lookup did not finish")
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
