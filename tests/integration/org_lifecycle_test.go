package integration

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bravo68web/atrium/internal/config"
)

func TestOrgLifecycleManagement(t *testing.T) {
	ts := setupConfigured(t, func(cfg *config.Config) {
		cfg.Org.Enabled = true
	})
	base := ts.URL
	mgmt := managementToken(t, base)
	ada := createAPIUser(t, base, mgmt, "ada", "ada@example.com", true)
	bea := createAPIUser(t, base, mgmt, "bea", "bea@example.com", true)
	adaID := ada["id"].(string)
	beaID := bea["id"].(string)

	alpha := createOrg(t, base, mgmt, "Alpha", "alpha")
	beta := createOrg(t, base, mgmt, "Beta", "beta")
	gamma := createOrg(t, base, mgmt, "Gamma", "gamma")
	delta := createOrg(t, base, mgmt, "Delta", "delta")
	alphaID := alpha["id"].(string)
	betaID := beta["id"].(string)
	gammaID := gamma["id"].(string)
	deltaID := delta["id"].(string)

	renamed := apiObject(t, http.MethodPatch, base+"/api/orgs/"+alphaID, mgmt, map[string]any{"name": "Alpha North"}, http.StatusOK)
	if renamed["name"] != "Alpha North" || renamed["slug"] != "alpha" || renamed["id"] != alphaID {
		t.Fatalf("patch %v", renamed)
	}
	apiObject(t, http.MethodPatch, base+"/api/orgs/alpha", mgmt, map[string]any{"name": "Alpha"}, http.StatusOK)
	withDomain := apiObject(t, http.MethodPost, base+"/api/orgs/"+alphaID+"/domains", mgmt, map[string]any{"domain": "alpha.example"}, http.StatusOK)
	domains, _ := withDomain["domains"].([]any)
	if len(domains) != 1 || domains[0] != "alpha.example" {
		t.Fatalf("domain %v", withDomain)
	}
	if apiObject(t, http.MethodGet, base+"/api/orgs/alpha", mgmt, nil, http.StatusOK)["id"] != alphaID {
		t.Fatal("get by slug")
	}
	for _, orgID := range []string{alphaID, betaID, gammaID, deltaID} {
		added := apiObject(t, http.MethodPost, base+"/api/orgs/"+orgID+"/members", mgmt, map[string]any{
			"user_id": adaID, "role": "admin",
		}, http.StatusCreated)
		if added["user_id"] != adaID || added["role"] != "admin" {
			t.Fatalf("add ada %v", added)
		}
	}
	apiObject(t, http.MethodPost, base+"/api/orgs/"+alphaID+"/members", mgmt, map[string]any{
		"user_id": beaID, "role": "member",
	}, http.StatusCreated)
	if len(apiList(t, http.MethodGet, base+"/api/orgs", mgmt, nil)) < 4 {
		t.Fatal("list orgs")
	}

	member := apiObject(t, http.MethodPatch, base+"/api/orgs/"+alphaID+"/members/"+adaID, mgmt, map[string]any{"role": "member"}, http.StatusOK)
	if member["org_id"] != alphaID || member["user_id"] != adaID || member["role"] != "member" {
		t.Fatalf("demote %v", member)
	}
	member = apiObject(t, http.MethodPatch, base+"/api/orgs/alpha/members/"+adaID, mgmt, map[string]any{"role": "admin"}, http.StatusOK)
	if member["role"] != "admin" {
		t.Fatalf("promote %v", member)
	}
	member = apiObject(t, http.MethodPatch, base+"/api/orgs/"+alphaID+"/members/"+adaID, mgmt, map[string]any{"role": "admin"}, http.StatusOK)
	if member["role"] != "admin" {
		t.Fatalf("same role %v", member)
	}
	assertAPIError(t, http.MethodPatch, base+"/api/orgs/"+alphaID+"/members/"+adaID, mgmt, map[string]any{"role": "owner"}, http.StatusBadRequest, "invalid_request")
	assertAPIError(t, http.MethodPatch, base+"/api/orgs/"+alphaID+"/members/"+adaID, mgmt, map[string]any{}, http.StatusBadRequest, "invalid_request")
	assertAPIError(t, http.MethodPatch, base+"/api/orgs/"+alphaID+"/members/"+adaID, mgmt, "nope", http.StatusBadRequest, "invalid_request")
	assertAPIError(t, http.MethodPatch, base+"/api/orgs/"+alphaID+"/members/not-a-user", mgmt, map[string]any{"role": "member"}, http.StatusNotFound, "not_found")
	assertAPIError(t, http.MethodPatch, base+"/api/orgs/missing-org/members/"+adaID, mgmt, map[string]any{"role": "member"}, http.StatusNotFound, "not_found")
	if !memberRole(t, base, mgmt, alphaID, adaID, "admin") {
		t.Fatal("ada role did not stick")
	}

	client := createAPIClient(t, base, mgmt, map[string]any{
		"name":                       "Notes",
		"redirect_uris":              []string{"https://app.example/cb"},
		"grant_types":                []string{"authorization_code", "password", "refresh_token"},
		"scopes":                     []string{"openid"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	betaTok := passwordOrg(t, base, client, "ada", "correct-horse", betaID)
	alphaTok := passwordOrg(t, base, client, "ada", "correct-horse", "alpha")
	beaTok := passwordOrg(t, base, client, "bea", "correct-horse", alphaID)
	if userinfo(t, base, betaTok["access_token"].(string))["org_id"] != betaID {
		t.Fatal("userinfo org")
	}
	if introspectAs(t, base, client, betaTok["access_token"].(string))["active"] != true {
		t.Fatal("introspect before delete")
	}

	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+betaID, mgmt, nil)
	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+betaID, mgmt, nil)
	assertAPIError(t, http.MethodGet, base+"/api/orgs/"+betaID, mgmt, nil, http.StatusNotFound, "not_found")
	assertAPIError(t, http.MethodDelete, base+"/api/orgs/missing-org", mgmt, nil, http.StatusNotFound, "not_found")
	betaTwo := apiObject(t, http.MethodPost, base+"/api/orgs", mgmt, map[string]any{"name": "Beta Two", "slug": "beta"}, http.StatusCreated)
	if betaTwo["id"] == betaID {
		t.Fatal("slug reuse kept the old id")
	}
	if apiObject(t, http.MethodGet, base+"/api/orgs/beta", mgmt, nil, http.StatusOK)["id"] != betaTwo["id"] {
		t.Fatal("slug lookup did not return the new org")
	}
	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+betaID, mgmt, nil)
	if apiObject(t, http.MethodGet, base+"/api/orgs/"+betaTwo["id"].(string), mgmt, nil, http.StatusOK)["slug"] != "beta" {
		t.Fatal("repeat delete by id removed the new org")
	}
	listed := orgIDs(t, apiList(t, http.MethodGet, base+"/api/orgs", mgmt, nil))
	if listed[betaID] || !listed[alphaID] || !listed[gammaID] || !listed[deltaID] || !listed[betaTwo["id"].(string)] {
		t.Fatalf("list after delete %v", listed)
	}

	refreshed, refreshBody := postForm(t, base+"/oauth/token", client["id"].(string), client["secret"].(string), url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {betaTok["refresh_token"].(string)},
	})
	if refreshed != http.StatusBadRequest || refreshBody["error"] != "invalid_grant" || refreshBody["error_description"] != "Refresh token revoked" {
		t.Fatalf("refresh %d %v", refreshed, refreshBody)
	}
	infoStatus, infoBody := bearerUserInfo(t, base, betaTok["access_token"].(string))
	if infoStatus != http.StatusUnauthorized || infoBody["error"] != "invalid_token" {
		t.Fatalf("userinfo %d %v", infoStatus, infoBody)
	}
	if introspectAs(t, base, client, betaTok["access_token"].(string))["active"] != false {
		t.Fatal("introspect after delete")
	}
	deniedStatus, deniedBody := passwordOrgStatus(t, base, client, "ada", "correct-horse", betaID)
	if deniedStatus != http.StatusBadRequest || deniedBody["error"] != "invalid_request" {
		t.Fatalf("password deleted id %d %v", deniedStatus, deniedBody)
	}
	slugStatus, slugBody := passwordOrgStatus(t, base, client, "ada", "correct-horse", "beta")
	if slugStatus != http.StatusBadRequest || slugBody["error"] != "access_denied" {
		t.Fatalf("password reused slug %d %v", slugStatus, slugBody)
	}
	page := organizationPage(t, base, client["id"].(string), "ada")
	for _, name := range []string{"Alpha", "Gamma", "Delta"} {
		if !strings.Contains(page, "<strong>"+name+"</strong>") {
			t.Fatalf("picker missing %s: %s", name, page)
		}
	}
	if strings.Contains(page, "<strong>Beta</strong>") || strings.Contains(page, "<strong>Beta Two</strong>") || strings.Contains(page, "<span>beta</span>") {
		t.Fatalf("picker still shows beta: %s", page)
	}

	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+gammaID+"/members/"+adaID, mgmt, nil)
	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+gammaID+"/members/"+adaID, mgmt, nil)
	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+gammaID+"/members/"+beaID, mgmt, nil)
	assertAPIError(t, http.MethodDelete, base+"/api/orgs/missing-org/members/"+adaID, mgmt, nil, http.StatusNotFound, "not_found")
	assertAPIError(t, http.MethodDelete, base+"/api/orgs/"+betaID+"/members/"+adaID, mgmt, nil, http.StatusNotFound, "not_found")
	assertAPIError(t, http.MethodPatch, base+"/api/orgs/"+betaID+"/members/"+adaID, mgmt, map[string]any{"role": "member"}, http.StatusNotFound, "not_found")
	page = organizationPage(t, base, client["id"].(string), "ada")
	if !strings.Contains(page, "<strong>Alpha</strong>") || !strings.Contains(page, "<strong>Delta</strong>") || strings.Contains(page, "<strong>Gamma</strong>") {
		t.Fatalf("picker after removal: %s", page)
	}
	goneStatus, goneBody := passwordOrgStatus(t, base, client, "ada", "correct-horse", gammaID)
	if goneStatus != http.StatusBadRequest || goneBody["error"] != "access_denied" {
		t.Fatalf("removed member grant %d %v", goneStatus, goneBody)
	}
	if passwordOrg(t, base, client, "ada", "correct-horse", alphaID)["access_token"] == "" {
		t.Fatal("alpha grant failed")
	}
	keptStatus, keptBody := postForm(t, base+"/oauth/token", client["id"].(string), client["secret"].(string), url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {beaTok["refresh_token"].(string)},
	})
	if keptStatus != http.StatusOK || keptBody["access_token"] == "" {
		t.Fatalf("bea refresh %d %v", keptStatus, keptBody)
	}
	if userinfo(t, base, alphaTok["access_token"].(string))["org_id"] != alphaID {
		t.Fatal("alpha userinfo was revoked")
	}

	temp := createOrg(t, base, mgmt, "Temp", "temp-org")
	tempID := temp["id"].(string)
	assertNoContent(t, http.MethodDelete, base+"/api/orgs/temp-org", mgmt, nil)
	assertAPIError(t, http.MethodDelete, base+"/api/orgs/temp-org", mgmt, nil, http.StatusNotFound, "not_found")
	assertAPIError(t, http.MethodGet, base+"/api/orgs/"+tempID, mgmt, nil, http.StatusNotFound, "not_found")
	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+tempID, mgmt, nil)
	reused := apiObject(t, http.MethodPost, base+"/api/orgs", mgmt, map[string]any{"name": "Temp Again", "slug": "temp-org"}, http.StatusCreated)
	if reused["id"] == tempID {
		t.Fatal("temp slug kept the old id")
	}

	assertNoContent(t, http.MethodDelete, base+"/api/orgs/"+deltaID+"/members/"+adaID, mgmt, nil)
	members := apiList(t, http.MethodGet, base+"/api/orgs/"+deltaID+"/members", mgmt, nil)
	if len(members) != 0 {
		t.Fatalf("last admin remains %v", members)
	}
}

func TestOrgLifecycleAuth(t *testing.T) {
	disabled, cleanup := setupTestServer(t)
	defer cleanup()
	off := managementAccessToken(t, disabled.URL)
	for _, call := range orgLifecycleCalls(disabled.URL, "user-1") {
		assertAPIError(t, call.method, call.rawURL, "", call.payload, http.StatusUnauthorized, "invalid_token")
		assertAPIError(t, call.method, call.rawURL, off, call.payload, http.StatusForbidden, "org_disabled")
	}

	ts := setupConfigured(t, func(cfg *config.Config) {
		cfg.Org.Enabled = true
	})
	base := ts.URL
	mgmt := managementToken(t, base)
	org := createOrg(t, base, mgmt, "Field", "field")
	user := createAPIUser(t, base, mgmt, "ada", "ada@example.com", true)
	passwordClient := createAPIClient(t, base, mgmt, map[string]any{
		"name":                       "Password",
		"redirect_uris":              []string{"https://app.example/cb"},
		"grant_types":                []string{"password"},
		"scopes":                     []string{"openid"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	userTok := passwordOrg(t, base, passwordClient, "ada", user["password"].(string), "")
	narrow := createAPIClient(t, base, mgmt, map[string]any{
		"name":                       "Narrow",
		"grant_types":                []string{"client_credentials"},
		"scopes":                     []string{"openid"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	narrowStatus, narrowBody := postForm(t, base+"/oauth/token", narrow["id"].(string), narrow["secret"].(string), url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"openid"},
	})
	if narrowStatus != http.StatusOK {
		t.Fatalf("narrow token %d %v", narrowStatus, narrowBody)
	}
	for _, call := range orgLifecycleCalls(base, org["id"].(string)) {
		call.rawURL = strings.Replace(call.rawURL, "/members/user-1", "/members/"+user["id"].(string), 1)
		assertAPIError(t, call.method, call.rawURL, "", call.payload, http.StatusUnauthorized, "invalid_token")
		assertAPIError(t, call.method, call.rawURL, userTok["access_token"].(string), call.payload, http.StatusForbidden, "insufficient_scope")
		assertAPIError(t, call.method, call.rawURL, narrowBody["access_token"].(string), call.payload, http.StatusForbidden, "insufficient_scope")
	}
}

type orgCall struct {
	method  string
	rawURL  string
	payload any
}

func orgLifecycleCalls(base, orgID string) []orgCall {
	return []orgCall{
		{http.MethodDelete, base + "/api/orgs/" + orgID, nil},
		{http.MethodDelete, base + "/api/orgs/" + orgID + "/members/user-1", nil},
		{http.MethodPatch, base + "/api/orgs/" + orgID + "/members/user-1", map[string]any{"role": "admin"}},
	}
}

func createOrg(t *testing.T, base, token, name, slug string) map[string]any {
	t.Helper()
	return apiObject(t, http.MethodPost, base+"/api/orgs", token, map[string]any{"name": name, "slug": slug}, http.StatusCreated)
}

func assertNoContent(t *testing.T, method, rawURL, token string, payload any) {
	t.Helper()
	status, raw := apiCall(t, method, rawURL, token, payload)
	if status != http.StatusNoContent || strings.TrimSpace(string(raw)) != "" {
		t.Fatalf("%s %s status %d body %s", method, rawURL, status, raw)
	}
}

func assertAPIError(t *testing.T, method, rawURL, token string, payload any, want int, code string) {
	t.Helper()
	status, raw := apiCall(t, method, rawURL, token, payload)
	body := decodeObject(t, status, raw, want)
	if body["error"] != code || body["error_description"] == "" {
		t.Fatalf("%s %s status %d error %v", method, rawURL, status, body)
	}
}

func memberRole(t *testing.T, base, token, orgID, userID, role string) bool {
	t.Helper()
	for _, row := range apiList(t, http.MethodGet, base+"/api/orgs/"+orgID+"/members", token, nil) {
		item, _ := row.(map[string]any)
		if item["user_id"] == userID && item["role"] == role {
			return true
		}
	}
	return false
}

func orgIDs(t *testing.T, rows []any) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, row := range rows {
		item, _ := row.(map[string]any)
		id, _ := item["id"].(string)
		if id == "" {
			t.Fatalf("org row %v", row)
		}
		out[id] = true
	}
	return out
}

func passwordOrg(t *testing.T, base string, client map[string]any, username, password, organization string) map[string]any {
	t.Helper()
	status, body := passwordOrgStatus(t, base, client, username, password, organization)
	if status != http.StatusOK || body["access_token"] == "" || body["refresh_token"] == "" {
		t.Fatalf("password %s %d %v", organization, status, body)
	}
	return body
}

func passwordOrgStatus(t *testing.T, base string, client map[string]any, username, password, organization string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type": {"password"},
		"username":   {username},
		"password":   {password},
		"scope":      {"openid"},
	}
	if organization != "" {
		form.Set("organization", organization)
	}
	return postForm(t, base+"/oauth/token", client["id"].(string), client["secret"].(string), form)
}

func userinfo(t *testing.T, base, access string) map[string]any {
	t.Helper()
	status, body := bearerUserInfo(t, base, access)
	if status != http.StatusOK {
		t.Fatalf("userinfo %d %v", status, body)
	}
	return body
}

func bearerUserInfo(t *testing.T, base, access string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/oidc/userinfo", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return decodeBody(t, resp)
}

func organizationPage(t *testing.T, base, clientID, username string) string {
	t.Helper()
	browser := browserClient()
	login := url.Values{}
	login.Set("username", username)
	login.Set("password", "correct-horse")
	login.Set("csrf_token", csrfToken(t, browser, base+"/login"))
	loginResp, err := browser.PostForm(base+"/login", login)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()

	query := url.Values{}
	query.Set("response_type", "code")
	query.Set("client_id", clientID)
	query.Set("redirect_uri", "https://app.example/cb")
	query.Set("scope", "openid")
	query.Set("state", "org-state")
	authResp, err := browser.Get(base + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	loc := authResp.Header.Get("Location")
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusFound || !strings.Contains(loc, "/organization") {
		t.Fatalf("authorize %d %s", authResp.StatusCode, loc)
	}
	if strings.HasPrefix(loc, "/") {
		loc = base + loc
	}
	page, err := browser.Get(loc)
	if err != nil {
		t.Fatal(err)
	}
	if page.StatusCode != http.StatusOK {
		t.Fatalf("organization page %d", page.StatusCode)
	}
	return readBody(t, page)
}
