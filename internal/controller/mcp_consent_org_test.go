package controller

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	root "github.com/bravo68web/atrium"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/oidc"
	"github.com/bravo68web/atrium/internal/queue"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/pkg/passhash"
)

const (
	mcpRedirect = "http://localhost/cb"
	mcpResource = "https://mcp.example/mcp"
	mcpScope    = "openid profile token_vault custom_a reports:read"
)

func TestMCPConsentAndOrgSelector(t *testing.T) {
	env := newMCPEnv(t)

	t.Run("dcr skip consent still shows consent", func(t *testing.T) {
		env.signIn(t, "ada")
		resp := env.authorize(t, "dcr-skip", "ada-skip", mcpScope, "", "")
		if resp.code != http.StatusFound || !strings.Contains(resp.location, "/consent") || strings.Contains(resp.location, "/organization") {
			t.Fatalf("skip consent %d %s", resp.code, resp.location)
		}
	})

	t.Run("step 1 shows access levels and unverified client", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		resp := env.authorize(t, "dcr", "ada-required", mcpScope, "", "")
		if resp.code != http.StatusFound || !strings.Contains(resp.location, "/consent") {
			t.Fatalf("authorize %d %s", resp.code, resp.location)
		}
		page := env.get(t, resp.location)
		if page.code != http.StatusOK {
			t.Fatalf("consent %d", page.code)
		}
		assertMCPWizardStep1(t, page.body)
		if strings.Contains(page.body, "scope_consent") {
			t.Fatal("scope_consent displayed")
		}
	})

	t.Run("decline returns access_denied", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		denied := env.postConsent(t, "dcr", "ada-deny", "cancel", nil)
		loc := denied.location
		if denied.code != http.StatusFound {
			t.Fatalf("deny %d %s", denied.code, denied.body)
		}
		q := mustParseQuery(t, loc)
		if q.Get("error") != "access_denied" || q.Get("error_description") != "User denied the request" || q.Get("state") != "ada-deny" {
			t.Fatalf("deny redirect %s", loc)
		}
		if q.Get("code") != "" {
			t.Fatal("deny issued a code")
		}
	})

	t.Run("unticked token_vault is absent", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		tok := env.issue(t, "dcr", "ada-off", mcpScope, "", "", nil, env.orgs["Field Notes"])
		assertIssued(t, tok, "openid profile", true)
		assertOrgClaim(t, tok.access, env.orgs["Field Notes"], "field-notes")
		if scopeHas(tok.scope, "token_vault") || scopeHas(tok.scope, "custom_a") || scopeHas(tok.scope, "reports:read") {
			t.Fatalf("unticked scopes %q", tok.scope)
		}
	})

	t.Run("ticked token_vault is present", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		tok := env.issue(t, "dcr", "ada-on", mcpScope, "", "", []string{"token_vault"}, env.orgs["Archive"])
		assertIssued(t, tok, "openid profile token_vault", true)
		assertOrgClaim(t, tok.access, env.orgs["Archive"], "archive")
		if claimString(t, tok.access, "org_id") == env.orgs["Field Notes"] {
			t.Fatal("token kept the other organization")
		}
	})

	t.Run("selector lists active memberships only", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		page := env.consentThenOrg(t, "dcr", "ada-list", mcpScope, "", "", nil)
		body := page.body
		if !strings.Contains(body, `id="org-filter"`) || strings.Contains(body, "All Tenants") {
			t.Fatalf("org search %s", body)
		}
		for _, name := range []string{"Field Notes", "Archive"} {
			if !strings.Contains(body, name) || !strings.Contains(body, `value="`+env.orgs[name]+`"`) {
				t.Fatalf("missing %s in %s", name, body)
			}
		}
		for _, name := range []string{"Outside Co", "Removed Co", "Retired Co"} {
			if strings.Contains(body, name) || strings.Contains(body, `value="`+env.orgs[name]+`"`) {
				t.Fatalf("listed %s", name)
			}
		}
		rejected := env.postWizard(t, body, "review", url.Values{"organization": {env.orgs["Outside Co"]}})
		if rejected.code != http.StatusOK || !strings.Contains(rejected.body, "Choose an organization you belong to") {
			t.Fatalf("non member %d %s", rejected.code, rejected.body)
		}
	})

	t.Run("single organization is shown selected", func(t *testing.T) {
		env.signIn(t, "bea")
		env.forget(t, "bea", "dcr")
		page := env.consentThenOrg(t, "dcr", "bea-one", mcpScope, "", "", nil)
		id := env.orgs["Field Notes"]
		if !strings.Contains(page.body, "Choose an organization") || !strings.Contains(page.body, `value="`+id+`"`) || !strings.Contains(page.body, " checked") {
			t.Fatalf("single org %s", page.body)
		}
		if strings.Contains(page.body, "Archive") {
			t.Fatal("single org page listed another organization")
		}
		tok := env.finishWizard(t, page.body, "bea-one", id, nil)
		assertOrgClaim(t, tok.access, id, "field-notes")
	})

	t.Run("empty membership explains and cannot continue", func(t *testing.T) {
		env.signIn(t, "cara")
		env.forget(t, "cara", "dcr")
		page := env.consentThenOrg(t, "dcr", "cara-empty", "openid profile", "", "", nil)
		if !strings.Contains(page.body, service.OrgEmptyDescription) || !strings.Contains(page.body, service.OrgEmptyHelp) {
			t.Fatalf("empty page %s", page.body)
		}
		if strings.Contains(page.body, `type="radio"`) {
			t.Fatal("empty page offered a radio")
		}
		if !strings.Contains(page.body, `disabled`) {
			t.Fatal("review was enabled")
		}
		denied := env.postWizard(t, page.body, "cancel", nil)
		q := mustParseQuery(t, denied.location)
		if denied.code != http.StatusFound || q.Get("error") != "access_denied" || q.Get("error_description") != "User denied the request" || q.Get("state") != "cara-empty" {
			t.Fatalf("empty redirect %d %s", denied.code, denied.location)
		}
	})

	t.Run("cancel from the list returns access_denied", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		page := env.consentThenOrg(t, "dcr", "ada-cancel", "openid profile", "", "", nil)
		denied := env.postWizard(t, page.body, "cancel", nil)
		q := mustParseQuery(t, denied.location)
		if denied.code != http.StatusFound || q.Get("error") != "access_denied" || q.Get("error_description") != "User denied the request" || q.Get("state") != "ada-cancel" {
			t.Fatalf("cancel %d %s", denied.code, denied.location)
		}
	})

	t.Run("named organization is preselected on step 2", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		start := env.authorize(t, "dcr", "ada-named", "openid profile", "", env.orgs["Archive"])
		if !strings.Contains(start.location, "/consent") || strings.Contains(start.location, "/organization") {
			t.Fatalf("named authorize %s", start.location)
		}
		step1 := env.get(t, start.location)
		step2 := env.postWizard(t, step1.body, "continue", url.Values{"preset": {"minimal"}})
		if step2.code != http.StatusOK || !strings.Contains(step2.body, env.orgs["Archive"]) || !strings.Contains(step2.body, " checked") {
			t.Fatalf("named step 2 %d %s", step2.code, step2.body)
		}
		tok := env.finishWizard(t, step2.body, "ada-named", env.orgs["Archive"], nil)
		assertIssued(t, tok, "openid profile", false)
		assertOrgClaim(t, tok.access, env.orgs["Archive"], "archive")
	})

	t.Run("select_account shows the selector again", func(t *testing.T) {
		env.signIn(t, "ada")
		if err := env.consents.Save(env.users["ada"], "dcr", []string{"openid", "profile"}); err != nil {
			t.Fatal(err)
		}
		start := env.authorize(t, "dcr", "ada-switch", "openid profile", "select_account", env.orgs["Field Notes"])
		if start.code != http.StatusFound || !strings.Contains(start.location, "/organization") {
			t.Fatalf("select_account %d %s", start.code, start.location)
		}
		page := env.get(t, start.location)
		if !strings.Contains(page.body, "Archive") || !strings.Contains(page.body, "Field Notes") {
			t.Fatalf("switch page %s", page.body)
		}
		tok := env.finishOrg(t, page.body, "ada-switch", env.orgs["Archive"])
		assertOrgClaim(t, tok.access, env.orgs["Archive"], "archive")
	})

	t.Run("prompt none asks for the selector or denies an empty list", func(t *testing.T) {
		env.signIn(t, "ada")
		if err := env.consents.Save(env.users["ada"], "dcr", []string{"openid", "profile"}); err != nil {
			t.Fatal(err)
		}
		none := env.authorize(t, "dcr", "ada-none", "openid profile", "none", "")
		q := mustParseQuery(t, none.location)
		if none.code != http.StatusFound || q.Get("error") != "interaction_required" || q.Get("state") != "ada-none" {
			t.Fatalf("prompt none %d %s", none.code, none.location)
		}
		env.signIn(t, "cara")
		if err := env.consents.Save(env.users["cara"], "dcr", []string{"openid", "profile"}); err != nil {
			t.Fatal(err)
		}
		empty := env.authorize(t, "dcr", "cara-none", "openid profile", "none", "")
		eq := mustParseQuery(t, empty.location)
		if empty.code != http.StatusFound || eq.Get("error") != "access_denied" || eq.Get("error_description") != service.OrgEmptyDescription || eq.Get("state") != "cara-none" {
			t.Fatalf("prompt none empty %d %s", empty.code, empty.location)
		}
	})

	t.Run("first party order is unchanged", func(t *testing.T) {
		env.signIn(t, "ada")
		two := env.authorize(t, "app", "app-two", "openid", "", "")
		if two.code != http.StatusFound || !strings.Contains(two.location, "/organization") || strings.Contains(two.location, "/consent") {
			t.Fatalf("first party two %d %s", two.code, two.location)
		}
		env.signIn(t, "bea")
		one := env.authorize(t, "app", "app-one", "openid", "", "")
		if one.code != http.StatusFound || !strings.Contains(one.location, "/consent") || strings.Contains(one.location, "/organization") {
			t.Fatalf("first party one %d %s", one.code, one.location)
		}
	})

	t.Run("csrf token is required", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		start := env.authorize(t, "dcr", "ada-csrf", mcpScope, "", "")
		page := env.get(t, start.location)
		form := url.Values{}
		form.Set("csrf_token", "not-the-token")
		form.Set("client_id", "dcr")
		form.Set("redirect_uri", mcpRedirect)
		form.Set("response_type", "code")
		form.Set("scope", mcpScope)
		form.Set("state", "ada-csrf")
		form.Set("action", "approve")
		rejected := env.post(t, "/consent", form)
		if rejected.code != http.StatusForbidden || !strings.Contains(rejected.body, "csrf_failed") {
			t.Fatalf("csrf %d %s", rejected.code, rejected.body)
		}
		if page.code != http.StatusOK {
			t.Fatal(page.code)
		}
	})

	t.Run("prompt login is not sent back to authorize", func(t *testing.T) {
		page := env.get(t, "/login?"+env.query("dcr", "ada-login", "openid profile", "login", ""))
		form := url.Values{}
		form.Set("csrf_token", csrfToken(t, page.body))
		form.Set("username", "ada")
		form.Set("password", "Correct-horse-1")
		form.Set("client_id", "dcr")
		form.Set("redirect_uri", mcpRedirect)
		form.Set("response_type", "code")
		form.Set("scope", "openid profile")
		form.Set("state", "ada-login")
		form.Set("prompt", "login")
		form.Set("code_challenge", inputValue(t, page.body, "code_challenge"))
		form.Set("code_challenge_method", "S256")
		form.Set("resource", mcpResource)
		logged := env.post(t, "/login", form)
		if logged.code != http.StatusFound || !strings.Contains(logged.location, "/oauth/authorize") {
			t.Fatalf("login %d %s", logged.code, logged.location)
		}
		q := mustParseQuery(t, logged.location)
		if q.Get("prompt") != "" || q.Get("state") != "ada-login" || q.Get("resource") != mcpResource {
			t.Fatalf("login return %s", logged.location)
		}
	})

	t.Run("raw scopes reject unknown and keep required identity", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		start := env.authorize(t, "dcr", "ada-raw", "openid profile", "", "")
		page := env.get(t, start.location)
		bad := env.postWizard(t, page.body, "continue", url.Values{
			"preset": {"minimal"}, "use_raw": {"1"}, "raw_scopes": {"admin openid"},
		})
		if bad.code != http.StatusOK || !strings.Contains(bad.body, "not available") {
			t.Fatalf("unknown scope %d %s", bad.code, bad.body)
		}
		missing := env.postWizard(t, page.body, "continue", url.Values{
			"preset": {"minimal"}, "use_raw": {"1"}, "raw_scopes": {"profile"},
		})
		if missing.code != http.StatusOK || !strings.Contains(missing.body, "required") {
			t.Fatalf("removed identity %d %s", missing.code, missing.body)
		}
	})

	t.Run("foreign named org is not preselected", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		start := env.authorize(t, "dcr", "ada-foreign", "openid profile", "", env.orgs["Outside Co"])
		page := env.get(t, start.location)
		if strings.Contains(page.body, "You are not a member of the requested organization.") {
			return
		}
		step2 := env.postWizard(t, page.body, "continue", url.Values{"preset": {"minimal"}})
		if !strings.Contains(step2.body, "You are not a member of the requested organization.") {
			t.Fatalf("foreign org %s", step2.body)
		}
		if strings.Contains(step2.body, `value="`+env.orgs["Outside Co"]+`" checked`) {
			t.Fatal("foreign org preselected")
		}
	})

	t.Run("step 3 keeps sensitive off and profile footer", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "dcr")
		step2 := env.consentThenOrg(t, "dcr", "ada-review", mcpScope, "", "", nil)
		step3 := env.postWizard(t, step2.body, "review", url.Values{"organization": {env.orgs["Field Notes"]}})
		assertMCPWizardStep3(t, step3.body, "Field Notes")
		if strings.Contains(step3.body, `name="sensitive_scope" value="token_vault"`) && strings.Contains(step3.body, `name="sensitive_scope" value="token_vault" checked`) {
			t.Fatal("token_vault started on")
		}
		tampered := env.postWizard(t, step3.body, "authorize", url.Values{
			"organization": {env.orgs["Field Notes"]},
			"grant_scope":  {"admin"},
		})
		if tampered.code != http.StatusOK || !strings.Contains(tampered.body, "not available") {
			t.Fatalf("tamper %d %s", tampered.code, tampered.body)
		}
	})

	t.Run("mcp presets grant catalog scopes beyond the request", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "mcp")
		step2 := env.consentThenOrg(t, "mcp", "ada-preset", "openid mcp:access.read", "", "", nil)
		step3 := env.postWizard(t, step2.body, "review", url.Values{
			"organization": {env.orgs["Field Notes"]},
			"preset":       {"readonly"},
			"base_scopes":  {"openid mcp:access.read mcp:guide.read mcp:projects.read mcp:environments.read mcp:secrets.read mcp:variables.read mcp:changes.read mcp:members.read mcp:audit.read mcp:agents.read"},
		})
		if !strings.Contains(step3.body, "View projects") || !strings.Contains(step3.body, "mcp:projects.read") || !strings.Contains(step3.body, "mcp:guide.read") {
			t.Fatalf("groups %s", step3.body)
		}
		approved := env.postWizard(t, step3.body, "authorize", url.Values{
			"organization": {env.orgs["Field Notes"]},
			"grant_scope":  {"mcp:access.read", "mcp:guide.read", "mcp:projects.read"},
		})
		if approved.code != http.StatusFound {
			t.Fatalf("authorize %d %s", approved.code, approved.body)
		}
		tok := env.exchangeLocation(t, "mcp", approved.location, "")
		if !scopeHas(tok.scope, "openid") || !scopeHas(tok.scope, "mcp:projects.read") || scopeHas(tok.scope, "mcp:projects.delete") {
			t.Fatalf("preset grant %q", tok.scope)
		}
	})

	t.Run("client supplied html is escaped", func(t *testing.T) {
		env.signIn(t, "ada")
		start := env.authorize(t, "xss", "ada-xss", "openid", "", "")
		page := env.get(t, start.location)
		if strings.Contains(page.body, "<script>alert(1)</script>") {
			t.Fatal("unescaped script")
		}
		if !strings.Contains(page.body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Fatalf("name not escaped %s", page.body)
		}
	})

	t.Run("cimd client uses the wizard", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "cimd")
		start := env.authorize(t, "cimd", "ada-cimd", "openid profile", "", "")
		page := env.get(t, start.location)
		assertMCPWizardStep1(t, page.body)
		if !strings.Contains(page.body, "Metadata Notes") {
			t.Fatalf("cimd name %s", page.body)
		}
	})

	t.Run("prompt none cannot skip a new cimd grant", func(t *testing.T) {
		env.signIn(t, "ada")
		env.forget(t, "ada", "cimd")
		none := env.authorize(t, "cimd", "ada-cimd-none", "openid", "none", env.orgs["Field Notes"])
		q := mustParseQuery(t, none.location)
		if none.code != http.StatusFound || q.Get("error") != "consent_required" {
			t.Fatalf("prompt none cimd %d %s", none.code, none.location)
		}
	})
}

type mcpEnv struct {
	ts       *httptest.Server
	client   *http.Client
	oauth    *oauth.Handler
	clients  *repository.ClientRepository
	consents *repository.ConsentRepository
	users    map[string]string
	orgs     map[string]string
	verifier string
}

func newMCPEnv(t *testing.T) *mcpEnv {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "mcp-consent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.AccessTokenFormat = "jwt"
	cfg.Security.Issuer = "https://issuer.example"
	cfg.Security.MFA.Required = false
	cfg.Security.IdentifierFirst = false
	cfg.Org.Enabled = true
	cfg.Security.AllowInsecureFetch = true
	cfg.Security.FetchAllowIPs = []string{"127.0.0.1", "::1"}
	cfg.OIDC.OptionalScopes = []config.OptionalScopeConfig{
		{Name: "token_vault", Label: "token_vault"},
		{Name: "custom_a", Label: "Custom A", Description: "Reads custom records"},
	}
	userRepo := repository.NewUserRepository(db)
	totpSvc := service.NewTOTPService(userRepo, &cfg.Security.MFA)
	users := service.NewUserService(userRepo, totpSvc, &cfg.Security, passhash.Bcrypt(0))
	sessions := service.NewSessionService(repository.NewSessionRepository(db), cfg.Security.SessionLifetime)
	clients := repository.NewClientRepository(db)
	consents := repository.NewConsentRepository(db)
	devices := repository.NewDeviceCodeRepository(db)
	tokens := repository.NewTokenRepository(db)
	oidcH, err := oidc.NewHandler(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	scopes := repository.NewScopeRepository(db)
	if err := scopes.Create(&models.Scope{Name: "reports:read", Label: "Read reports", Optional: true}); err != nil {
		t.Fatal(err)
	}
	oauthH := oauth.NewHandler(clients, userRepo, tokens, repository.NewAuthCodeRepository(db), devices, nil, nil, consents, nil, nil, nil, cfg, queue.NewMemoryQueue(16), oidcH, users, sessions, nil, nil)
	oauthH.SetAccess(service.NewAccessService(repository.NewRoleRepository(db), nil, nil, nil))
	oauthH.SetScopeRepo(scopes)
	orgSvc := service.NewOrgService(repository.NewOrgRepository(db), cfg)
	oauthH.SetOrgs(orgSvc)
	web, err := NewWebController(users, totpSvc, nil, cfg, root.TemplateFS, oauthH)
	if err != nil {
		t.Fatal(err)
	}
	oauthH.SetTemplates(web.Templates())

	env := &mcpEnv{oauth: oauthH, clients: clients, consents: consents, users: map[string]string{}, orgs: map[string]string{}}
	for _, name := range []string{"ada", "bea", "cara"} {
		user, err := users.CreateUser(name, "Correct-horse-1", name+"@example.com", "")
		if err != nil {
			t.Fatal(err)
		}
		env.users[name] = user.ID
	}
	for _, item := range []struct{ name, slug string }{
		{"Field Notes", "field-notes"},
		{"Archive", "archive"},
		{"Outside Co", "outside-co"},
		{"Removed Co", "removed-co"},
		{"Retired Co", "retired-co"},
	} {
		org, err := orgSvc.Create(item.name, item.slug, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		env.orgs[item.name] = org.ID
	}
	for _, name := range []string{"Field Notes", "Archive", "Removed Co", "Retired Co"} {
		if err := orgSvc.AddMember(env.orgs[name], env.users["ada"], "member"); err != nil {
			t.Fatal(err)
		}
	}
	if err := orgSvc.AddMember(env.orgs["Field Notes"], env.users["bea"], "member"); err != nil {
		t.Fatal(err)
	}
	if _, err := orgSvc.RemoveMember(env.orgs["Removed Co"], env.users["ada"]); err != nil {
		t.Fatal(err)
	}
	if err := orgSvc.Delete(env.orgs["Retired Co"]); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	clientScopes := []string{"openid", "profile", "token_vault", "custom_a", "reports:read"}
	for _, item := range []struct {
		id, source string
		skip       bool
	}{
		{"dcr", "dcr", false},
		{"dcr-skip", "dcr", true},
		{"app", "management", false},
	} {
		if err := clients.Create(&models.Client{
			ID: item.id, Name: "Agent", RedirectURIs: []string{mcpRedirect},
			GrantTypes: []string{"authorization_code"}, Scopes: clientScopes,
			TokenEndpointAuthMethod: "none", RegistrationSource: item.source,
			DCREnabled: item.source == "dcr", SkipConsent: item.skip, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	mcpScopes := append(append([]string{"openid", "profile"}, service.MCPCatalogNames()...), "token_vault")
	if err := clients.Create(&models.Client{
		ID: "mcp", Name: "MCP Agent", RedirectURIs: []string{mcpRedirect},
		GrantTypes: []string{"authorization_code"}, Scopes: mcpScopes,
		TokenEndpointAuthMethod: "none", RegistrationSource: "dcr",
		DCREnabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := clients.Create(&models.Client{
		ID: "xss", Name: "<script>alert(1)</script>", RedirectURIs: []string{mcpRedirect},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		TokenEndpointAuthMethod: "none", RegistrationSource: "dcr",
		DCREnabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := clients.Create(&models.Client{
		ID: "cimd", Name: "Metadata Notes", RedirectURIs: []string{mcpRedirect},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid", "profile"},
		TokenEndpointAuthMethod: "none", RegistrationSource: "cimd",
		CIMDEnabled: true, ClientURI: "https://app.example", TOSURI: "https://app.example/tos",
		PolicyURI: "https://app.example/privacy", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	mux := chi.NewRouter()
	mux.Get("/login", web.HandleLoginPage)
	mux.Post("/login", web.HandleLogin)
	mux.Get("/consent", web.HandleConsentPage)
	mux.Post("/consent", web.HandleConsent)
	mux.Get("/consent/logo", web.HandleClientLogo)
	mux.Get("/organization", web.HandleOrgSelectPage)
	mux.Post("/organization", web.HandleOrgSelect)
	mux.Get("/oauth/authorize", oauthH.HandleAuthorize)
	mux.Get("/oauth/client-logo", web.HandleClientLogo)
	mux.Post("/oauth/token", oauthH.HandleToken)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	env.ts = ts
	env.client = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	env.signIn(t, "ada")
	return env
}

func (e *mcpEnv) signIn(t *testing.T, username string) {
	t.Helper()
	sign := httptest.NewRecorder()
	if err := e.oauth.SetSessionRequest(sign, httptest.NewRequest(http.MethodGet, e.ts.URL+"/", nil), e.users[username], username, true); err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(e.ts.URL)
	e.client.Jar.SetCookies(base, sign.Result().Cookies())
}

func (e *mcpEnv) createClient(t *testing.T, client *models.Client) error {
	t.Helper()
	return e.clients.Create(client)
}

func (e *mcpEnv) forget(t *testing.T, username, clientID string) {
	t.Helper()
	_ = e.consents.Delete(e.users[username], clientID)
}

func (e *mcpEnv) query(clientID, state, scope, prompt, organization string) string {
	verifier, challenge := pkcePair()
	e.verifier = verifier
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {mcpRedirect},
		"response_type": {"code"}, "scope": {scope}, "state": {state},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"resource": {mcpResource},
	}
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	if organization != "" {
		q.Set("organization", organization)
	}
	return q.Encode()
}

func (e *mcpEnv) authorize(t *testing.T, clientID, state, scope, prompt, organization string) pageResult {
	t.Helper()
	return e.get(t, "/oauth/authorize?"+e.query(clientID, state, scope, prompt, organization))
}

func (e *mcpEnv) postConsent(t *testing.T, clientID, state, action string, optional []string) pageResult {
	t.Helper()
	page := e.get(t, "/consent?"+e.query(clientID, state, mcpScope, "", ""))
	form := fieldsFrom(page.body)
	form.Set("action", action)
	for _, scope := range optional {
		form.Add("sensitive_scope", scope)
	}
	return e.post(t, "/consent", form)
}

func (e *mcpEnv) postWizard(t *testing.T, body, action string, extra url.Values) pageResult {
	t.Helper()
	form := fieldsFrom(body)
	form.Set("action", action)
	for key, values := range extra {
		form.Del(key)
		for _, value := range values {
			form.Add(key, value)
		}
	}
	return e.post(t, "/consent", form)
}

func (e *mcpEnv) consentThenOrg(t *testing.T, clientID, state, scope, prompt, organization string, optional []string) pageResult {
	t.Helper()
	start := e.authorize(t, clientID, state, scope, prompt, organization)
	if start.code != http.StatusFound || !strings.Contains(start.location, "/consent") {
		t.Fatalf("expected consent %d %s", start.code, start.location)
	}
	page := e.get(t, start.location)
	assertMCPWizardStep1(t, page.body)
	if !strings.Contains(page.body, `name="state" value="`+state+`"`) || !strings.Contains(page.body, `name="resource" value="`+mcpResource+`"`) || !strings.Contains(page.body, `name="code_challenge" value="`) {
		t.Fatalf("consent dropped oauth fields %s", page.body)
	}
	continued := e.postWizard(t, page.body, "continue", url.Values{"preset": {"minimal"}})
	if continued.code != http.StatusOK {
		t.Fatalf("continue %d %s", continued.code, continued.body)
	}
	if !strings.Contains(continued.body, `name="state" value="`+state+`"`) || !strings.Contains(continued.body, `name="resource" value="`+mcpResource+`"`) || !strings.Contains(continued.body, `name="code_challenge" value="`) {
		t.Fatalf("step 2 dropped oauth fields %s", continued.body)
	}
	_ = optional
	return continued
}

func (e *mcpEnv) finishWizard(t *testing.T, step2Body, state, orgID string, sensitive []string) issuedToken {
	t.Helper()
	step3 := e.postWizard(t, step2Body, "review", url.Values{"organization": {orgID}})
	if step3.code != http.StatusOK {
		t.Fatalf("review %d %s", step3.code, step3.body)
	}
	if !strings.Contains(step3.body, "Review and authorize") && !strings.Contains(step3.body, "Requested permissions") {
		t.Fatalf("step 3 %s", step3.body)
	}
	extra := url.Values{"organization": {orgID}}
	for _, scope := range sensitive {
		extra.Add("sensitive_scope", scope)
	}
	approved := e.postWizard(t, step3.body, "authorize", extra)
	if approved.code != http.StatusFound || !strings.Contains(approved.location, "organization=") {
		t.Fatalf("authorize %d %s", approved.code, approved.location)
	}
	q := mustParseQuery(t, approved.location)
	if q.Get("state") != state || q.Get("resource") != mcpResource || q.Get("code_challenge") == "" {
		t.Fatalf("authorize query %s", approved.location)
	}
	return e.exchangeLocation(t, q.Get("client_id"), approved.location, e.verifier)
}

func (e *mcpEnv) postOrg(t *testing.T, body, action, orgID string) pageResult {
	t.Helper()
	form := fieldsFrom(body)
	form.Set("action", action)
	form.Add("organization", "")
	if orgID != "" {
		form.Add("organization", orgID)
	}
	return e.post(t, "/organization", form)
}

func (e *mcpEnv) finishOrg(t *testing.T, body, state, orgID string) issuedToken {
	t.Helper()
	chosen := e.postOrg(t, body, "continue", orgID)
	if chosen.code != http.StatusFound || !strings.Contains(chosen.location, "organization=") {
		t.Fatalf("choose %d %s", chosen.code, chosen.location)
	}
	if !strings.Contains(chosen.location, url.QueryEscape(orgID)) && !strings.Contains(chosen.location, orgID) {
		t.Fatalf("organization id missing %s", chosen.location)
	}
	q := mustParseQuery(t, chosen.location)
	if q.Get("state") != state || q.Get("resource") != mcpResource || q.Get("code_challenge") == "" || q.Get("prompt") == "select_account" {
		t.Fatalf("authorize query %s", chosen.location)
	}
	return e.exchangeLocation(t, q.Get("client_id"), chosen.location, e.verifier)
}

func (e *mcpEnv) issue(t *testing.T, clientID, state, scope, prompt, organization string, optional []string, orgID string) issuedToken {
	t.Helper()
	page := e.consentThenOrg(t, clientID, state, scope, prompt, organization, optional)
	return e.finishWizard(t, page.body, state, orgID, optional)
}

func (e *mcpEnv) exchangeLocation(t *testing.T, clientID, location, verifier string) issuedToken {
	t.Helper()
	if strings.HasPrefix(location, "/") {
		next := e.get(t, location)
		if next.code != http.StatusFound {
			t.Fatalf("authorize %d %s", next.code, next.body)
		}
		location = next.location
	}
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("resource") != "" {
		t.Fatalf("resource leaked onto the redirect %s", location)
	}
	code := parsed.Query().Get("code")
	if code == "" || parsed.Query().Get("state") == "" {
		t.Fatalf("code redirect %s", location)
	}
	if verifier == "" {
		verifier = e.verifier
	}
	bad := e.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {mcpRedirect}, "client_id": {clientID},
		"code_verifier": {"not-the-verifier-not-the-verifier-not-the-verifier"},
	})
	if bad.code == http.StatusOK {
		t.Fatalf("bad verifier was accepted %s", bad.body)
	}
	tok := e.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {mcpRedirect}, "client_id": {clientID},
		"code_verifier": {verifier},
	})
	issued := decodeIssued(t, tok)
	if claimString(t, issued.access, "aud") != mcpResource {
		t.Fatalf("aud %q", claimString(t, issued.access, "aud"))
	}
	return issued
}

func (e *mcpEnv) token(t *testing.T, form url.Values) pageResult {
	t.Helper()
	return e.post(t, "/oauth/token", form)
}

func (e *mcpEnv) get(t *testing.T, raw string) pageResult {
	t.Helper()
	raw = strings.TrimPrefix(raw, e.ts.URL)
	resp, err := e.client.Get(e.ts.URL + raw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := readAll(t, resp)
	return pageResult{code: resp.StatusCode, body: body, location: resp.Header.Get("Location")}
}

func (e *mcpEnv) post(t *testing.T, raw string, form url.Values) pageResult {
	t.Helper()
	resp, err := e.client.PostForm(e.ts.URL+raw, form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return pageResult{code: resp.StatusCode, body: readAll(t, resp), location: resp.Header.Get("Location")}
}

func assertMCPWizardStep1(t *testing.T, body string) {
	t.Helper()
	for _, want := range []string{
		"Unverified client",
		"The name and logo were supplied by the client and are not verified by EnvSync.",
		"Client ID",
		"Redirect destination",
		"Redirect URI",
		"Local redirect",
		"Minimal",
		"Read only",
		"Full access",
		"Advanced",
		"You can narrow scopes further, later in the authorization flow.",
		`value="continue"`,
		`value="cancel"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, "scope_consent") || strings.Contains(body, "All Tenants") {
		t.Fatalf("forbidden copy %s", body)
	}
}

func assertMCPWizardStep3(t *testing.T, body, orgName string) {
	t.Helper()
	for _, want := range []string{
		"Requested permissions",
		"Edit Permissions",
		"Access to " + orgName,
		"Sensitive scopes",
		"Required",
		"Access limited to " + orgName,
		`href="/profile"`,
		"Atrium → Profile → Applications → Remove",
		`value="authorize"`,
		`name="sensitive_scope" value="token_vault"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
}

func assertOrgClaim(t *testing.T, access, orgID, slug string) {
	t.Helper()
	if claimString(t, access, "org_id") != orgID || claimString(t, access, "org_slug") != slug {
		t.Fatalf("org claim %q %q", claimString(t, access, "org_id"), claimString(t, access, "org_slug"))
	}
}

func fieldsFrom(body string) url.Values {
	form := url.Values{}
	for _, name := range []string{
		"csrf_token", "client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
		"code_challenge", "code_challenge_method", "prompt", "resource", "response_mode",
		"request", "request_uri", "organization", "requested_actor", "login_hint", "next",
		"wizard_step", "preset", "base_scopes", "use_raw",
	} {
		if value, ok := findInput(body, name); ok {
			form.Set(name, value)
		}
	}
	addCheckedInputs(form, body, "grant_scope")
	addCheckedInputs(form, body, "sensitive_scope")
	return form
}

func addCheckedInputs(form url.Values, body, name string) {
	needle := `name="` + name + `" value="`
	rest := body
	for {
		i := strings.Index(rest, needle)
		if i < 0 {
			return
		}
		rest = rest[i+len(needle):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			return
		}
		value := rest[:j]
		window := rest[j:]
		if k := strings.Index(window, ">"); k >= 0 {
			window = window[:k]
		}
		if strings.Contains(window, "checked") {
			form.Add(name, value)
		}
		rest = rest[j+1:]
	}
}

func inputValue(t *testing.T, body, name string) string {
	t.Helper()
	value, ok := findInput(body, name)
	if !ok {
		t.Fatalf("missing %s", name)
	}
	return value
}

func findInput(body, name string) (string, bool) {
	needle := `name="` + name + `" value="`
	i := strings.Index(body, needle)
	if i < 0 {
		return "", false
	}
	rest := body[i+len(needle):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return "", false
	}
	return rest[:j], true
}

func mustParseQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query()
}

func pkcePair() (verifier, challenge string) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		verifier = strings.Repeat("a", 43)
	} else {
		verifier = base64.RawURLEncoding.EncodeToString(raw)
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	buf := make([]byte, 0)
	tmp := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return string(buf)
}
