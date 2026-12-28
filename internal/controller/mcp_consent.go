package controller

import (
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

const mcpStepUpCallout = "You can narrow scopes further, later in the authorization flow. Clients that support step-up auth can request more scopes when calling tools."

const mcpTrustFooter = "Only authorize access if you trust this application. You can manage or revoke this app's access anytime in Atrium → Profile → Applications → Remove."

type mcpWizardState struct {
	Step       int
	Preset     string
	BaseScopes []string
	OrgID      string
	Error      string
}

type logoCacheEntry struct {
	body    []byte
	ctype   string
	until   time.Time
	missing bool
}

var (
	logoCache   = map[string]logoCacheEntry{}
	logoCacheMu sync.Mutex
)

func (c *WebController) renderMCPConsent(w http.ResponseWriter, r *http.Request, params map[string]string, sessionUser, sessionEmail string, client *models.Client, state mcpWizardState) {
	defer telemetry.Step("controller.WebController.renderMCPConsent")()
	if client == nil {
		http.Error(w, "Client not found", http.StatusBadRequest)
		return
	}
	if state.Step < 1 || state.Step > 3 {
		state.Step = 1
	}
	if state.Preset == "" {
		state.Preset = service.MCPPresetMinimal
	}
	catalog := map[string]service.OptionalDef{}
	if c.oauthHandler != nil {
		catalog = c.oauthHandler.OptionalCatalog()
	}
	requested := strings.Fields(params["scope"])
	eligible := service.EligibleMCPScopes(client, requested, catalog)
	if len(state.BaseScopes) == 0 {
		state.BaseScopes = service.PresetMCPScopes(state.Preset, eligible, requested)
	}
	displayName := service.SanitizeDisplayText(client.Name)
	if displayName == "" {
		displayName = service.SanitizeDisplayText(client.ID)
	}
	userDisplay := sessionUser
	if sessionEmail != "" && sessionEmail != sessionUser {
		userDisplay = sessionUser + " · " + sessionEmail
	}
	orgs := []*models.Organization{}
	if c.oauthHandler != nil {
		if sess := c.getSession(r); sess != nil {
			listed, err := c.oauthHandler.UserOrgs(sess.UserID)
			if err == nil {
				orgs = listed
			}
		}
	}
	named := strings.TrimSpace(params["organization"])
	if state.OrgID == "" {
		state.OrgID = named
	}
	memberIDs := map[string]struct{}{}
	for _, org := range orgs {
		memberIDs[org.ID] = struct{}{}
		memberIDs[org.Slug] = struct{}{}
	}
	if state.OrgID != "" {
		if _, ok := memberIDs[state.OrgID]; !ok {
			if state.Error == "" && named != "" && named == state.OrgID {
				state.Error = "You are not a member of the requested organization."
			}
			if named == state.OrgID {
				params["organization"] = ""
			}
			state.OrgID = ""
		}
	}
	if state.OrgID == "" && len(orgs) == 1 {
		state.OrgID = orgs[0].ID
	}
	orgName := ""
	for _, org := range orgs {
		if org.ID == state.OrgID || org.Slug == state.OrgID {
			orgName = org.Name
			state.OrgID = org.ID
			break
		}
	}
	selected := service.FilterScopesToEligible(state.BaseScopes, eligible)
	if state.Step == 3 && state.OrgID != "" {
		selected = c.narrowWizardScopes(r, state.OrgID, client.ID, selected)
	}
	required := service.IdentityConsentScopes(requested, eligible)
	sensitive := service.SensitiveConsentScopes(eligible)
	groups := service.GroupMCPScopes(selected, catalog)
	permCount := len(required)
	for _, name := range selected {
		if !service.IsIdentityScope(name) && !service.SensitiveMCPScope(name) {
			permCount++
		}
	}
	extra := map[string]any{
		"Step":            state.Step,
		"DisplayName":     displayName,
		"Initials":        service.ClientInitials(displayName),
		"LogoURL":         "",
		"HasLogo":         client.LogoURI != "",
		"ClientID":        client.ID,
		"RedirectHost":    service.RedirectDestination(params["redirect_uri"]),
		"RedirectURI":     params["redirect_uri"],
		"LocalRedirect":   service.IsLocalRedirect(params["redirect_uri"]),
		"ClientURI":       service.SafeHTTPSLink(client.ClientURI),
		"TOSURI":          service.SafeHTTPSLink(client.TOSURI),
		"PolicyURI":       service.SafeHTTPSLink(client.PolicyURI),
		"Preset":          state.Preset,
		"BaseScopes":      strings.Join(selected, "\n"),
		"BaseScopeList":   selected,
		"ScopeError":      state.Error,
		"Callout":         mcpStepUpCallout,
		"Orgs":            orgs,
		"SelectedOrgID":   state.OrgID,
		"OrgEmpty":        len(orgs) == 0,
		"Username":        sessionUser,
		"UserDisplay":     userDisplay,
		"OrgName":         orgName,
		"Required":        required,
		"Sensitive":       sensitive,
		"Groups":          groups,
		"PermissionCount": permCount,
		"TrustFooter":     mcpTrustFooter,
		"EmptyMessage":    service.OrgEmptyDescription,
		"EmptyHelp":       service.OrgEmptyHelp,
		"ReviewDisabled":  state.OrgID == "" || len(orgs) == 0,
		"SelectedSet":     selectedSet(selected),
	}
	if client.LogoURI != "" {
		extra["LogoURL"] = "/oauth/client-logo?client_id=" + url.QueryEscape(client.ID)
	}
	title := "Authorize"
	heading := "Authorize access"
	switch state.Step {
	case 2:
		heading = "Choose an organization"
	case 3:
		heading = "Review and authorize"
	}
	c.renderPage(w, r, "mcp_consent.html", title, heading, params, extra)
}

func selectedSet(names []string) map[string]bool {
	out := map[string]bool{}
	for _, name := range names {
		out[name] = true
	}
	return out
}

func (c *WebController) narrowWizardScopes(r *http.Request, orgID, clientID string, scopes []string) []string {
	defer telemetry.Step("controller.WebController.narrowWizardScopes")()
	if c == nil || c.oauthHandler == nil {
		return scopes
	}
	session := c.getSession(r)
	if session == nil {
		return scopes
	}
	out, err := c.oauthHandler.NarrowConsentScopes(session.UserID, orgID, clientID, scopes)
	if err != nil {
		return scopes
	}
	return out
}

func (c *WebController) handleMCPWizard(w http.ResponseWriter, r *http.Request, params map[string]string, client *models.Client) {
	defer telemetry.Step("controller.WebController.handleMCPWizard")()
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?"+r.Form.Encode(), http.StatusFound)
		return
	}
	if client == nil || client.ID != params["client_id"] {
		http.Error(w, "Client not found", http.StatusBadRequest)
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	if action == "cancel" || action == "deny" {
		c.redirectAccessDenied(w, r, params, "User denied the request")
		return
	}
	userDisplay := session.Username
	email := ""
	if c.userSvc != nil {
		if user, err := c.userSvc.GetUser(session.UserID); err == nil && user != nil {
			email = user.Email
			if user.Username != "" {
				userDisplay = user.Username
			}
		}
	}
	catalog := map[string]service.OptionalDef{}
	if c.oauthHandler != nil {
		catalog = c.oauthHandler.OptionalCatalog()
	}
	requested := strings.Fields(params["scope"])
	eligible := service.EligibleMCPScopes(client, requested, catalog)
	state := mcpWizardState{
		Preset: strings.TrimSpace(r.FormValue("preset")),
		OrgID:  postedOrganization(r),
	}
	if state.Preset == "" {
		state.Preset = service.MCPPresetMinimal
	}
	switch {
	case r.FormValue("use_raw") == "1":
		state.BaseScopes = service.ParseRawScopes(r.FormValue("raw_scopes"))
	case action == "continue":
		state.BaseScopes = service.PresetMCPScopes(state.Preset, eligible, requested)
	default:
		state.BaseScopes = service.ParseRawScopes(r.FormValue("base_scopes"))
		if len(state.BaseScopes) == 0 {
			state.BaseScopes = service.PresetMCPScopes(state.Preset, eligible, requested)
		}
	}

	switch action {
	case "continue":
		if err := service.ValidateMCPBaseScopes(state.BaseScopes, eligible, requested); err != nil {
			state.Step = 1
			state.Error = err.Error()
			c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
			return
		}
		if c.oauthHandler != nil && !c.oauthHandler.OrgsEnabled() {
			state.Step = 3
			c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
			return
		}
		state.Step = 2
		c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
		return
	case "review":
		if err := service.ValidateMCPBaseScopes(state.BaseScopes, eligible, requested); err != nil {
			state.Step = 1
			state.Error = err.Error()
			c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
			return
		}
		if c.oauthHandler != nil && c.oauthHandler.OrgsEnabled() {
			orgs, _ := c.oauthHandler.UserOrgs(session.UserID)
			if !orgMember(orgs, state.OrgID) {
				state.Step = 2
				state.Error = "Choose an organization you belong to"
				if len(orgs) == 0 {
					state.Error = service.OrgEmptyDescription
				}
				c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
				return
			}
		}
		state.Step = 3
		c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
		return
	case "edit_scopes":
		state.Step = 1
		c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
		return
	case "edit_org":
		state.Step = 2
		c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
		return
	case "authorize":
		c.finishMCPWizard(w, r, params, client, session.UserID, session.ID, eligible, requested, state)
		return
	default:
		state.Step = 1
		c.renderMCPConsent(w, r, params, userDisplay, email, client, state)
	}
}

func orgMember(orgs []*models.Organization, id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	for _, org := range orgs {
		if org.ID == id || org.Slug == id {
			return true
		}
	}
	return false
}

func (c *WebController) finishMCPWizard(w http.ResponseWriter, r *http.Request, params map[string]string, client *models.Client, userID, sessionID string, eligible, requested []string, state mcpWizardState) {
	defer telemetry.Step("controller.WebController.finishMCPWizard")()
	if c.oauthHandler != nil && c.oauthHandler.OrgsEnabled() {
		orgs, err := c.oauthHandler.UserOrgs(userID)
		if err != nil || !orgMember(orgs, state.OrgID) {
			state.Step = 2
			state.Error = "Choose an organization you belong to"
			c.renderMCPConsent(w, r, params, "", "", client, state)
			return
		}
		for _, org := range orgs {
			if org.ID == state.OrgID || org.Slug == state.OrgID {
				state.OrgID = org.ID
				break
			}
		}
	}
	selected := append([]string{}, r.PostForm["grant_scope"]...)
	selected = append(selected, r.PostForm["sensitive_scope"]...)
	selected = append(selected, service.MCPIdentityScopes(requested, eligible)...)
	sensitive := r.PostForm["sensitive_scope"]
	granted, err := service.FinalizeMCPGrant(selected, sensitive, eligible, requested)
	if err != nil {
		state.Step = 3
		state.Error = err.Error()
		c.renderMCPConsent(w, r, params, "", "", client, state)
		return
	}
	granted = c.narrowWizardScopes(r, state.OrgID, client.ID, granted)
	mark := service.IncludesOptional(requested, eligible)
	saved := append([]string{}, granted...)
	if mark {
		saved = service.WithScopeConsent(saved)
	}
	if c.oauthHandler != nil {
		_ = c.oauthHandler.SaveConsent(userID, client.ID, saved)
		if params["requested_actor"] != "" {
			c.oauthHandler.GrantActorConsent(sessionID, client.ID, params["requested_actor"])
		}
	}
	params["scope"] = strings.Join(granted, " ")
	params["organization"] = state.OrgID
	params["prompt"] = stripPromptValue(params["prompt"], "consent")
	http.Redirect(w, r, c.buildAuthorizeURL(params), http.StatusFound)
}

// HandleClientLogo serves a same-origin PNG, JPEG, or WebP client logo.
func (c *WebController) HandleClientLogo(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleClientLogo")()
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if clientID == "" || c.oauthHandler == nil {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	client := c.oauthHandler.ConsentClient(clientID)
	if client == nil || client.LogoURI == "" {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	key := logoCacheKey(client.ID, client.LogoURI)
	logoCacheMu.Lock()
	entry, ok := logoCache[key]
	logoCacheMu.Unlock()
	if ok && time.Now().Before(entry.until) {
		if entry.missing {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		writeLogo(w, entry.body, entry.ctype)
		return
	}
	body, ctype, err := service.FetchLogo(r.Context(), c.cfg, client.LogoURI)
	logoCacheMu.Lock()
	if err != nil {
		logoCache[key] = logoCacheEntry{missing: true, until: time.Now().Add(30 * time.Second)}
		logoCacheMu.Unlock()
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	logoCache[key] = logoCacheEntry{body: body, ctype: ctype, until: time.Now().Add(5 * time.Minute)}
	logoCacheMu.Unlock()
	writeLogo(w, body, ctype)
}

func writeLogo(w http.ResponseWriter, body []byte, ctype string) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func logoCacheKey(clientID, logoURI string) string {
	sum := sha256.Sum256([]byte(clientID + "\n" + logoURI))
	return string(sum[:])
}
