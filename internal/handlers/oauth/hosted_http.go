package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

type hostedScopeView struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Optional    bool   `json:"optional"`
	Sensitive   bool   `json:"sensitive"`
}

type hostedOrgView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type hostedContext struct {
	Step          string            `json:"step"`
	ClientID      string            `json:"client_id"`
	ClientName    string            `json:"client_name"`
	Username      string            `json:"username,omitempty"`
	LoginHint     string            `json:"login_hint,omitempty"`
	Password      bool              `json:"password"`
	Providers     []string          `json:"providers"`
	Scopes        []hostedScopeView `json:"scopes"`
	Organizations []hostedOrgView   `json:"organizations,omitempty"`
	EmptyOrgs     bool              `json:"empty_orgs,omitempty"`
	MCP           bool              `json:"mcp"`
}

type hostedResult struct {
	Step       string `json:"step,omitempty"`
	Flow       string `json:"flow,omitempty"`
	RedirectTo string `json:"redirect_to,omitempty"`
}

func (h *Handler) HandleHostedContext(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleHostedContext")()
	if !h.hostedAuthorized(r) {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Flow string `json:"flow"`
	}
	if !readHostedBody(w, r, &body) {
		return
	}
	flow, err := h.openHostedFlow(r.Context(), body.Flow, "")
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	view, err := h.hostedView(r.Context(), flow)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	writeHostedJSON(w, http.StatusOK, view)
}

func (h *Handler) HandleHostedLogin(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleHostedLogin")()
	if !h.hostedAuthorized(r) {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Flow     string `json:"flow"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readHostedBody(w, r, &body) {
		return
	}
	h.hostedMu.Lock()
	defer h.hostedMu.Unlock()
	flow, err := h.openHostedFlow(r.Context(), body.Flow, hostedPhaseStart)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if flow.Failures >= hostedLoginFailures {
		writeHostedErr(w, errHostedFlow)
		return
	}
	username := strings.TrimSpace(body.Username)
	if username == "" || body.Password == "" || len(username) > 320 || len(body.Password) > 1024 {
		h.noteHostedFailure(r, flow, nil)
		writeHostedErr(w, errHostedLogin)
		return
	}
	user, err := h.authenticateHosted(username, body.Password)
	if err != nil || user == nil || user.Disabled {
		h.noteHostedFailure(r, flow, user)
		writeHostedErr(w, errHostedLogin)
		return
	}
	if h.logins != nil {
		h.logins.Record(user, r, true, false)
	}
	token, step, err := h.bindHostedUser(r.Context(), flow, user)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if step != "mfa" {
		step, err = h.hostedNextStep(r.Context(), flow)
		if err != nil {
			writeHostedErr(w, err)
			return
		}
	}
	writeHostedJSON(w, http.StatusOK, hostedResult{Step: step, Flow: token})
}

func (h *Handler) HandleHostedMFA(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleHostedMFA")()
	if !h.hostedAuthorized(r) {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Flow string `json:"flow"`
		Code string `json:"code"`
	}
	if !readHostedBody(w, r, &body) {
		return
	}
	h.hostedMu.Lock()
	defer h.hostedMu.Unlock()
	flow, err := h.openHostedFlow(r.Context(), body.Flow, hostedPhaseMFA)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if h.hostedVerify == nil {
		writeHostedErr(w, errHostedLogin)
		return
	}
	ok, err := h.hostedVerify(flow.UserID, strings.TrimSpace(body.Code))
	if err != nil || !ok {
		writeHostedErr(w, errHostedLogin)
		return
	}
	nonce, err := randomHex(32)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	flow.Phase = hostedPhaseUser
	flow.UserNonce = nonce
	if err := h.saveHostedFlow(r.Context(), flow); err != nil {
		writeHostedErr(w, err)
		return
	}
	token, err := h.signHostedToken(flow, hostedPhaseUser, nonce)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	step, err := h.hostedNextStep(r.Context(), flow)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	writeHostedJSON(w, http.StatusOK, hostedResult{Step: step, Flow: token})
}

func (h *Handler) HandleHostedOrganization(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleHostedOrganization")()
	if !h.hostedAuthorized(r) {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Flow         string `json:"flow"`
		Organization string `json:"organization"`
		Decision     string `json:"decision"`
	}
	if !readHostedBody(w, r, &body) {
		return
	}
	h.hostedMu.Lock()
	defer h.hostedMu.Unlock()
	flow, err := h.openHostedFlow(r.Context(), body.Flow, hostedPhaseUser)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if strings.EqualFold(body.Decision, "deny") {
		h.finishHostedDeny(w, r, flow, "User denied the request")
		return
	}
	client := h.ConsentClient(flow.ClientID)
	screen, orgs, err := h.hostedOrgState(client, flow.UserID, flow.Organization, flow.Prompt)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if screen.Empty || len(orgs) == 0 {
		h.finishHostedDeny(w, r, flow, service.OrgEmptyDescription)
		return
	}
	chosen := strings.TrimSpace(body.Organization)
	var match *models.Organization
	for _, org := range orgs {
		if org != nil && (org.ID == chosen || org.Slug == chosen) {
			match = org
			break
		}
	}
	if match == nil {
		writeHostedErr(w, errHostedOrg)
		return
	}
	flow.Organization = match.ID
	flow.Prompt = dropPromptToken(flow.Prompt, "select_account")
	if err := h.saveHostedFlow(r.Context(), flow); err != nil {
		writeHostedErr(w, err)
		return
	}
	writeHostedJSON(w, http.StatusOK, hostedResult{Step: "consent", Flow: body.Flow})
}

func (h *Handler) HandleHostedConsent(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleHostedConsent")()
	if !h.hostedAuthorized(r) {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Flow         string   `json:"flow"`
		Decision     string   `json:"decision"`
		Scopes       []string `json:"scopes"`
		Organization string   `json:"organization"`
		RedirectURI  string   `json:"redirect_uri"`
	}
	if !readHostedBody(w, r, &body) {
		return
	}
	// redirect_uri in the body is ignored. The stored request is the only target.
	_ = body.RedirectURI
	h.hostedMu.Lock()
	defer h.hostedMu.Unlock()
	flow, err := h.openHostedFlow(r.Context(), body.Flow, hostedPhaseUser)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if strings.EqualFold(strings.TrimSpace(body.Decision), "deny") {
		h.finishHostedDeny(w, r, flow, "User denied the request")
		return
	}
	if strings.TrimSpace(body.Organization) != "" && flow.Organization == "" {
		client := h.ConsentClient(flow.ClientID)
		_, orgs, err := h.hostedOrgState(client, flow.UserID, "", flow.Prompt)
		if err != nil {
			writeHostedErr(w, err)
			return
		}
		chosen := strings.TrimSpace(body.Organization)
		for _, org := range orgs {
			if org != nil && (org.ID == chosen || org.Slug == chosen) {
				flow.Organization = org.ID
				break
			}
		}
		if flow.Organization == "" {
			writeHostedErr(w, errHostedOrg)
			return
		}
	}
	client := h.ConsentClient(flow.ClientID)
	screen, _, err := h.hostedOrgState(client, flow.UserID, flow.Organization, flow.Prompt)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if screen.Show {
		writeHostedErr(w, errHostedOrg)
		return
	}
	if !isValidRedirectURI(flow.RedirectURI, flow.AllowedRedirects) {
		writeHostedErr(w, errHostedRedirect)
		return
	}
	granted, mark, err := h.hostedGrant(client, flow, body.Scopes)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if h.consentRepo != nil && flow.UserID != "" && flow.ClientID != "" {
		saved := append([]string{}, granted...)
		if mark {
			saved = service.WithScopeConsent(saved)
		}
		if err := h.SaveConsent(flow.UserID, flow.ClientID, saved); err != nil {
			writeHostedErr(w, err)
			return
		}
	}
	if err := h.consumeHostedFlow(r.Context(), flow); err != nil {
		writeHostedErr(w, err)
		return
	}
	location, err := h.issueHostedCode(r.Context(), r, flow, granted)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if !redirectBound(flow.RedirectURI, location) {
		writeHostedErr(w, errHostedRedirect)
		return
	}
	writeHostedJSON(w, http.StatusOK, hostedResult{RedirectTo: location})
}

func (h *Handler) HandleHostedSocialExchange(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleHostedSocialExchange")()
	if !h.hostedAuthorized(r) {
		http.NotFound(w, r)
		return
	}
	var body struct {
		Flow string `json:"flow"`
		Code string `json:"code"`
	}
	if !readHostedBody(w, r, &body) {
		return
	}
	h.hostedMu.Lock()
	defer h.hostedMu.Unlock()
	flow, err := h.openHostedFlow(r.Context(), body.Flow, hostedPhaseStart)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(body.Code)))
	if body.Code == "" || flow.SocialCodeHash == "" || !hmacEqual(flow.SocialCodeHash, hex.EncodeToString(sum[:])) || time.Now().After(flow.SocialExpires) {
		writeHostedErr(w, errHostedSocial)
		return
	}
	user := &models.User{ID: flow.SocialUserID, Username: flow.SocialUsername}
	flow.SocialCodeHash = ""
	token, step, err := h.bindHostedUser(r.Context(), flow, user)
	if err != nil {
		writeHostedErr(w, err)
		return
	}
	if step != "mfa" {
		step, err = h.hostedNextStep(r.Context(), flow)
		if err != nil {
			writeHostedErr(w, err)
			return
		}
	}
	writeHostedJSON(w, http.StatusOK, hostedResult{Step: step, Flow: token})
}

// HostedSocialParams binds a start token to the upstream social round trip.
// The return URL is the configured hosted page. A caller-supplied return URL
// is not read here.
func (h *Handler) HostedSocialParams(ctx context.Context, flowToken string) (map[string]string, error) {
	defer telemetry.Step("oauth.Handler.HostedSocialParams")()
	if !h.hostedEnabled() {
		return nil, errHostedFlow
	}
	flow, err := h.openHostedFlow(ctx, flowToken, hostedPhaseStart)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"hosted_oauth_flow":     flow.ID,
		"client_id":             flow.ClientID,
		"redirect_uri":          flow.RedirectURI,
		"state":                 flow.State,
		"scope":                 flow.Scope,
		"nonce":                 flow.Nonce,
		"code_challenge":        flow.CodeChallenge,
		"code_challenge_method": flow.CodeChallengeMethod,
		"response_type":         flow.ResponseType,
		"response_mode":         flow.ResponseMode,
		"resource":              flow.Resource,
		"organization":          flow.Organization,
		"prompt":                flow.Prompt,
		"login_hint":            flow.LoginHint,
		"envsync_return_to":     strings.TrimSpace(h.cfg.Security.HostedOAuthUI.URL),
	}, nil
}

// RememberHostedSocial stores a one-time code for a completed upstream login.
// The code is exchanged by the confidential API. It is not a session token.
func (h *Handler) RememberHostedSocial(ctx context.Context, flowID string, user *models.User) (string, error) {
	defer telemetry.Step("oauth.Handler.RememberHostedSocial")()
	if !h.hostedEnabled() || user == nil || user.ID == "" || user.Disabled {
		return "", errHostedSocial
	}
	h.hostedMu.Lock()
	defer h.hostedMu.Unlock()
	flow, err := h.loadHostedFlow(ctx, flowID)
	if err != nil || flow.Phase != hostedPhaseStart {
		return "", errHostedSocial
	}
	code, err := randomHex(32)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(code))
	flow.SocialCodeHash = hex.EncodeToString(sum[:])
	flow.SocialExpires = time.Now().Add(hostedSocialTTL)
	if flow.SocialExpires.After(flow.ExpiresAt) {
		flow.SocialExpires = flow.ExpiresAt
	}
	flow.SocialUserID = user.ID
	flow.SocialUsername = user.Username
	if err := h.saveHostedFlow(ctx, flow); err != nil {
		return "", err
	}
	return code, nil
}

func (h *Handler) authenticateHosted(username, password string) (*models.User, error) {
	defer telemetry.Step("oauth.Handler.authenticateHosted")()
	if h != nil && h.hostedAuth != nil {
		return h.hostedAuth(username, password)
	}
	if h == nil || h.userSvc == nil {
		return nil, errHostedLogin
	}
	return h.userSvc.Authenticate(username, password)
}

func (h *Handler) noteHostedFailure(r *http.Request, flow *hostedFlow, user *models.User) {
	defer telemetry.Step("oauth.Handler.noteHostedFailure")()
	if flow != nil {
		flow.Failures++
		_ = h.saveHostedFlow(r.Context(), flow)
	}
	if h != nil && h.logins != nil && user != nil {
		h.logins.Record(user, r, false, false)
	}
}

func (h *Handler) hostedOrgState(client *models.Client, userID, requested, prompt string) (OrgScreen, []*models.Organization, error) {
	defer telemetry.Step("oauth.Handler.hostedOrgState")()
	if h != nil && h.hostedOrgStateFn != nil {
		return h.hostedOrgStateFn(userID, requested, prompt)
	}
	screen, err := h.orgScreen(client, userID, requested, prompt)
	if err != nil || !screen.Show {
		return screen, nil, err
	}
	orgs, err := h.UserOrgs(userID)
	return screen, orgs, err
}

func (h *Handler) hostedNextStep(ctx context.Context, flow *hostedFlow) (string, error) {
	defer telemetry.Step("oauth.Handler.hostedNextStep")()
	_ = ctx
	client := h.ConsentClient(flow.ClientID)
	screen, _, err := h.hostedOrgState(client, flow.UserID, flow.Organization, flow.Prompt)
	if err != nil {
		return "", err
	}
	if screen.Show {
		return "organization", nil
	}
	return "consent", nil
}

func (h *Handler) hostedView(ctx context.Context, flow *hostedFlow) (*hostedContext, error) {
	defer telemetry.Step("oauth.Handler.hostedView")()
	_ = ctx
	client := h.ConsentClient(flow.ClientID)
	view := &hostedContext{
		ClientID:   flow.ClientID,
		ClientName: h.ClientName(flow.ClientID),
		Password:   h.cfg == nil || !h.cfg.Security.DisablePasswords,
		Providers:  h.hostedProviders(),
		Scopes:     []hostedScopeView{},
		MCP:        service.UsesMCPConsentWizard(client),
	}
	switch flow.Phase {
	case hostedPhaseStart:
		view.Step = "login"
		view.LoginHint = flow.LoginHint
		return view, nil
	case hostedPhaseMFA:
		view.Step = "mfa"
		view.Username = flow.Username
		return view, nil
	}
	view.Username = flow.Username
	step, err := h.hostedNextStep(ctx, flow)
	if err != nil {
		return nil, err
	}
	view.Step = step
	if step == "organization" {
		_, orgs, err := h.hostedOrgState(client, flow.UserID, flow.Organization, flow.Prompt)
		if err != nil {
			return nil, err
		}
		if len(orgs) == 0 {
			view.EmptyOrgs = true
		}
		for _, org := range orgs {
			if org == nil {
				continue
			}
			view.Organizations = append(view.Organizations, hostedOrgView{ID: org.ID, Name: org.Name, Slug: org.Slug})
		}
		return view, nil
	}
	view.Scopes = h.hostedScopeViews(client, flow)
	return view, nil
}

func (h *Handler) hostedProviders() []string {
	defer telemetry.Step("oauth.Handler.hostedProviders")()
	if h == nil || h.cfg == nil {
		return []string{}
	}
	var out []string
	for _, provider := range h.cfg.Social.Providers {
		if provider.Enabled && provider.ClientID != "" && provider.ClientSecret != "" && (provider.ID == "google" || provider.ID == "github") {
			out = append(out, provider.ID)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func (h *Handler) hostedScopeViews(client *models.Client, flow *hostedFlow) []hostedScopeView {
	defer telemetry.Step("oauth.Handler.hostedScopeViews")()
	requested := strings.Fields(flow.Scope)
	if service.UsesMCPConsentWizard(client) {
		eligible := service.EligibleMCPScopes(client, requested, h.optionalCatalog())
		identity := map[string]struct{}{}
		for _, name := range service.MCPIdentityScopes(requested, eligible) {
			identity[name] = struct{}{}
		}
		rows := make([]hostedScopeView, 0, len(eligible))
		for _, name := range eligible {
			_, required := identity[name]
			sensitive := service.SensitiveMCPScope(name)
			rows = append(rows, hostedScopeView{
				Name:      name,
				Label:     service.DisplayMCPScopeLabel(name, h.optionalCatalog()),
				Optional:  !required,
				Sensitive: sensitive,
			})
		}
		return rows
	}
	rows := h.PresentScopes(flow.ClientID, requested)
	out := make([]hostedScopeView, 0, len(rows))
	for _, row := range rows {
		out = append(out, hostedScopeView{
			Name:        row.Name,
			Label:       row.Label,
			Description: row.Description,
			Optional:    row.Optional,
		})
	}
	return out
}

func (h *Handler) hostedGrant(client *models.Client, flow *hostedFlow, submitted []string) ([]string, bool, error) {
	defer telemetry.Step("oauth.Handler.hostedGrant")()
	requested := strings.Fields(flow.Scope)
	if service.UsesMCPConsentWizard(client) {
		eligible := service.EligibleMCPScopes(client, requested, h.optionalCatalog())
		var sensitive []string
		for _, name := range submitted {
			if service.SensitiveMCPScope(name) {
				sensitive = append(sensitive, name)
			}
		}
		granted, err := service.FinalizeMCPGrant(submitted, sensitive, eligible, requested)
		if err != nil {
			return nil, false, errHostedScope
		}
		return granted, service.IncludesOptional(requested, eligible), nil
	}
	granted, mark := h.ChooseScopes(flow.ClientID, requested, submitted)
	return granted, mark, nil
}

func (h *Handler) finishHostedDeny(w http.ResponseWriter, r *http.Request, flow *hostedFlow, description string) {
	defer telemetry.Step("oauth.Handler.finishHostedDeny")()
	if !isValidRedirectURI(flow.RedirectURI, flow.AllowedRedirects) {
		writeHostedErr(w, errHostedRedirect)
		return
	}
	location := oauthErrorLocation(flow.RedirectURI, flow.ResponseType, flow.ResponseMode, "access_denied", description, flow.State)
	if !redirectBound(flow.RedirectURI, location) {
		writeHostedErr(w, errHostedRedirect)
		return
	}
	if err := h.consumeHostedFlow(r.Context(), flow); err != nil {
		writeHostedErr(w, err)
		return
	}
	writeHostedJSON(w, http.StatusOK, hostedResult{RedirectTo: location})
}

func (h *Handler) issueHostedCode(ctx context.Context, r *http.Request, flow *hostedFlow, scopes []string) (string, error) {
	defer telemetry.Step("oauth.Handler.issueHostedCode")()
	if h != nil && h.hostedIssue != nil {
		return h.hostedIssue(flow, scopes)
	}
	client, code, desc := h.resolveClient(ctx, flow.ClientID, flow.RedirectURI)
	if code != "" || client == nil {
		if desc == "" {
			desc = "Client not found"
		}
		return "", errHostedRedirect
	}
	if !isValidRedirectURI(flow.RedirectURI, flow.AllowedRedirects) {
		return "", errHostedRedirect
	}
	session := &Session{
		UserID:        flow.UserID,
		Username:      flow.Username,
		Authenticated: true,
		MFAVerified:   true,
		AuthTime:      flow.AuthTime,
	}
	if h.sessions != nil {
		ua, ip := "", ""
		if r != nil {
			ua = r.UserAgent()
			trusted := []string(nil)
			if h.cfg != nil {
				trusted = h.cfg.Security.TrustedProxies
			}
			ip = service.ClientIP(r, trusted)
		}
		stored, err := h.sessions.Start(flow.UserID, flow.Username, ua, ip, true)
		if err != nil || stored == nil {
			return "", errHostedFlow
		}
		session.ID = stored.ID
		session.AuthTime = stored.AuthTime
	}
	if session.AuthTime.IsZero() {
		session.AuthTime = time.Now()
	}
	req := r
	if req == nil {
		req = httptest.NewRequest(http.MethodPost, "/oauth/hosted/consent", nil)
	}
	rec := httptest.NewRecorder()
	h.issueAuthorizationResponse(rec, req, client, session, flow.ResponseType, flow.ResponseMode, flow.RedirectURI, strings.Join(scopes, " "), flow.State, flow.Nonce, flow.CodeChallenge, flow.CodeChallengeMethod, flow.Resource, flow.Organization, flow.RequestedActor, flow.RequestURI)
	location := rec.Header().Get("Location")
	if location == "" || !redirectBound(flow.RedirectURI, location) {
		return "", errHostedRedirect
	}
	return location, nil
}

func readHostedBody(w http.ResponseWriter, r *http.Request, dest any) bool {
	defer telemetry.Step("oauth.readHostedBody")()
	if r == nil || r.Body == nil {
		writeHostedErr(w, errHostedFlow)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dest); err != nil {
		writeHostedErr(w, errHostedFlow)
		return false
	}
	return true
}

func writeHostedErr(w http.ResponseWriter, err error) {
	defer telemetry.Step("oauth.writeHostedErr")()
	status, code, description := hostedErrorStatus(err)
	writeHostedJSON(w, status, map[string]string{
		"error":             code,
		"error_description": description,
	})
}

func writeHostedJSON(w http.ResponseWriter, status int, body any) {
	defer telemetry.Step("oauth.writeHostedJSON")()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, status, body)
}
