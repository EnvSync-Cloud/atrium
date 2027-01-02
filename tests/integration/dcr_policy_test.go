package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/pkg/crypto"
)

func postRegister(t *testing.T, base, body string, headers map[string]string) (int, map[string]any, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/oauth/register", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	if decoded == nil {
		decoded = map[string]any{"raw": string(raw)}
	}
	return resp.StatusCode, decoded, resp.Header.Clone()
}

func TestRegistrationPolicyHTTP(t *testing.T) {
	ts := setupConfigured(t, func(cfg *config.Config) {
		cfg.Registration.DCRRateLimitMax = 100
		cfg.Registration.DCRRedirectAllowlist = []string{"https://app.example/cb"}
	})
	valid := `{"client_name":"Loopback","redirect_uris":["http://LOCALHOST/cb"],"token_endpoint_auth_method":"none","code_challenge_method":"plain"}`
	status, body, _ := postRegister(t, ts.URL, valid, nil)
	if status != http.StatusCreated {
		t.Fatalf("register %d %v", status, body)
	}
	uris, _ := body["redirect_uris"].([]any)
	if body["client_id"] == "" || len(uris) != 1 || uris[0] != "http://localhost/cb" {
		t.Fatalf("created %v", body)
	}
	if _, ok := body["client_secret"]; ok {
		t.Fatal("public registration returned a secret")
	}
	if body["token_endpoint_auth_method"] != "none" {
		t.Fatalf("auth %v", body["token_endpoint_auth_method"])
	}

	allowed, allowedBody, _ := postRegister(t, ts.URL, `{"client_name":"Listed","redirect_uris":["https://APP.example:443/cb"],"token_endpoint_auth_method":"none"}`, nil)
	allowedURIs, _ := allowedBody["redirect_uris"].([]any)
	if allowed != http.StatusCreated || len(allowedURIs) != 1 || allowedURIs[0] != "https://app.example/cb" {
		t.Fatalf("allow list %d %v", allowed, allowedBody)
	}

	cases := []struct {
		body    string
		code    string
		message string
	}{
		{`{"client_name":"Bad","redirect_uris":["http://app.example/cb"],"token_endpoint_auth_method":"none"}`, "invalid_redirect_uri", "loopback"},
		{`{"client_name":"Bad","redirect_uris":["https://other.example/cb"],"token_endpoint_auth_method":"none"}`, "invalid_redirect_uri", "allowed callback list"},
		{`{"client_name":"Bad","redirect_uris":["http://127.0.0.1/cb#x"],"token_endpoint_auth_method":"none"}`, "invalid_redirect_uri", "fragment"},
		{`{"client_name":"Bad","redirect_uris":["https://*.example.com/cb"],"token_endpoint_auth_method":"none"}`, "invalid_redirect_uri", "wildcard"},
		{`{"client_name":"Bad","redirect_uris":["javascript:alert(1)"],"token_endpoint_auth_method":"none"}`, "invalid_redirect_uri", "loopback"},
		{`{"client_name":"Bad","redirect_uris":["http://127.0.0.1/cb"],"token_endpoint_auth_method":"client_secret_basic"}`, "invalid_client_metadata", "must be none"},
		{`{"client_name":"Bad","redirect_uris":["http://127.0.0.1/cb"]}`, "invalid_client_metadata", "required and must be none"},
		{`{"client_name":"Bad","redirect_uris":["http://127.0.0.1/cb"],"token_endpoint_auth_method":"none","skip_consent":true}`, "invalid_client_metadata", "cannot be skipped"},
		{`[]`, "invalid_client_metadata", "JSON object"},
		{`{`, "invalid_request", "Invalid request body"},
	}
	for _, tc := range cases {
		got, decoded, _ := postRegister(t, ts.URL, tc.body, nil)
		description, _ := decoded["error_description"].(string)
		if got != http.StatusBadRequest || decoded["error"] != tc.code || !strings.Contains(description, tc.message) {
			t.Fatalf("%s -> %d %v", tc.body, got, decoded)
		}
	}
}

func TestRegistrationRateLimit(t *testing.T) {
	ts := setupConfigured(t, func(cfg *config.Config) {
		cfg.Registration.DCRRateLimitMax = 2
		cfg.Security.TrustedProxies = []string{"127.0.0.0/8"}
	})
	body := `{"client_name":"Loop","redirect_uris":["http://127.0.0.1/cb"],"token_endpoint_auth_method":"none"}`
	first, _, _ := postRegister(t, ts.URL, body, map[string]string{"X-Forwarded-For": "203.0.113.8"})
	second, _, _ := postRegister(t, ts.URL, body, map[string]string{"X-Forwarded-For": "203.0.113.8"})
	third, decoded, header := postRegister(t, ts.URL, body, map[string]string{"X-Forwarded-For": "203.0.113.8"})
	if first != http.StatusCreated || second != http.StatusCreated {
		t.Fatalf("window %d %d", first, second)
	}
	if third != http.StatusTooManyRequests || decoded["error"] != "too_many_requests" || header.Get("Retry-After") == "" {
		t.Fatalf("limited %d %v retry %q", third, decoded, header.Get("Retry-After"))
	}
	other, _, _ := postRegister(t, ts.URL, body, map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if other != http.StatusCreated {
		t.Fatalf("other address %d", other)
	}

	off := setupConfigured(t, func(cfg *config.Config) {
		cfg.Registration.DCREnabled = false
		cfg.Registration.DCRRateLimitMax = 1
	})
	for i := 0; i < 3; i++ {
		status, decoded, header := postRegister(t, off.URL, `{`, nil)
		if status != http.StatusForbidden || decoded["error"] != "registration_disabled" || header.Get("Retry-After") != "" {
			t.Fatalf("disabled %d %v", status, decoded)
		}
	}
}

func TestDiscoveryOmitsRegistrationWhenDisabled(t *testing.T) {
	on := setupConfigured(t, nil)
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		doc := getJSONMap(t, on.URL+path)
		if doc["registration_endpoint"] == nil {
			t.Fatalf("%s missing registration_endpoint", path)
		}
		methods, _ := doc["code_challenge_methods_supported"].([]any)
		joined := ""
		for _, method := range methods {
			joined += method.(string) + " "
		}
		if !strings.Contains(joined, "S256") || !strings.Contains(joined, "plain") {
			t.Fatalf("%s methods %v", path, methods)
		}
	}
	off := setupConfigured(t, func(cfg *config.Config) {
		cfg.Registration.DCREnabled = false
	})
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		doc := getJSONMap(t, off.URL+path)
		if _, present := doc["registration_endpoint"]; present {
			t.Fatalf("%s still lists registration_endpoint", path)
		}
		methods, _ := doc["code_challenge_methods_supported"].([]any)
		seen := false
		for _, method := range methods {
			if method == "S256" {
				seen = true
			}
		}
		if !seen {
			t.Fatalf("%s methods %v", path, methods)
		}
	}
}

func TestDynamicClientsRequireS256AndConsent(t *testing.T) {
	ts := setupConfigured(t, nil)
	mgmt := managementAccessToken(t, ts.URL)
	createUser(t, ts.URL, mgmt)
	status, created, _ := postRegister(t, ts.URL, `{"client_name":"Dynamic","redirect_uris":["http://127.0.0.1:9/cb"],"grant_types":["authorization_code"],"scope":"openid","token_endpoint_auth_method":"none"}`, nil)
	if status != http.StatusCreated {
		t.Fatalf("register %d %v", status, created)
	}
	clientID, _ := created["client_id"].(string)
	redirectURI := "http://127.0.0.1:9/cb"
	verifier, err := crypto.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	challenge := crypto.GenerateCodeChallenge(verifier)

	direct := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	missingResp, err := direct.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(clientID, redirectURI, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	missingLoc := missingResp.Header.Get("Location")
	_ = missingResp.Body.Close()
	if missingResp.StatusCode != http.StatusFound || !strings.Contains(missingLoc, "invalid_request") || !strings.Contains(missingLoc, "S256") {
		t.Fatalf("missing pkce %d %s", missingResp.StatusCode, missingLoc)
	}
	plainResp, err := direct.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(clientID, redirectURI, challenge, "plain"))
	if err != nil {
		t.Fatal(err)
	}
	plainLoc := plainResp.Header.Get("Location")
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusFound || !strings.Contains(plainLoc, "plain") {
		t.Fatalf("plain pkce %d %s", plainResp.StatusCode, plainLoc)
	}

	browser := signedInBrowser(t, ts.URL)
	s256, err := browser.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(clientID, redirectURI, challenge, "S256"))
	if err != nil {
		t.Fatal(err)
	}
	_ = s256.Body.Close()
	if s256.StatusCode != http.StatusFound || !strings.Contains(s256.Header.Get("Location"), "/consent") {
		t.Fatalf("s256 %d %s", s256.StatusCode, s256.Header.Get("Location"))
	}

	update, err := http.NewRequest(http.MethodPut, ts.URL+"/api/clients/"+clientID, strings.NewReader(`{"skip_consent":true}`))
	if err != nil {
		t.Fatal(err)
	}
	update.Header.Set("Content-Type", "application/json")
	update.Header.Set("Authorization", "Bearer "+mgmt)
	updated, err := http.DefaultClient.Do(update)
	if err != nil {
		t.Fatal(err)
	}
	updatedBody, _ := io.ReadAll(updated.Body)
	_ = updated.Body.Close()
	if updated.StatusCode != http.StatusOK {
		t.Fatalf("update %d %s", updated.StatusCode, updatedBody)
	}
	again, err := browser.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(clientID, redirectURI, challenge, "S256"))
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Body.Close()
	if again.StatusCode != http.StatusFound || !strings.Contains(again.Header.Get("Location"), "/consent") {
		t.Fatalf("skip_consent still applied %d %s", again.StatusCode, again.Header.Get("Location"))
	}
	quiet, err := browser.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(clientID, redirectURI, challenge, "S256") + "&prompt=none")
	if err != nil {
		t.Fatal(err)
	}
	quietLoc := quiet.Header.Get("Location")
	_ = quiet.Body.Close()
	if quiet.StatusCode != http.StatusFound || !strings.Contains(quietLoc, "consent_required") {
		t.Fatalf("prompt none %d %s", quiet.StatusCode, quietLoc)
	}

	parPlain := url.Values{}
	parPlain.Set("client_id", clientID)
	parPlain.Set("response_type", "code")
	parPlain.Set("redirect_uri", redirectURI)
	parPlain.Set("code_challenge", challenge)
	parPlain.Set("code_challenge_method", "plain")
	parResp, err := http.PostForm(ts.URL+"/oauth/par", parPlain)
	if err != nil {
		t.Fatal(err)
	}
	parBody, _ := io.ReadAll(parResp.Body)
	_ = parResp.Body.Close()
	if parResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(parBody), "plain") {
		t.Fatalf("par plain %d %s", parResp.StatusCode, parBody)
	}
}

func TestAdminClientsKeepPreviousRegistrationBehavior(t *testing.T) {
	ts := setupConfigured(t, nil)
	mgmt := managementAccessToken(t, ts.URL)
	createUser(t, ts.URL, mgmt)
	admin := registerClient(t, ts.URL, `{"client_name":"Admin","redirect_uris":["https://app.example/cb"],"grant_types":["authorization_code"],"scope":"openid","token_endpoint_auth_method":"client_secret_basic","skip_consent":true}`)
	browser := signedInBrowser(t, ts.URL)
	redirectURI := "https://app.example/cb"
	noPKCE, err := browser.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(admin.ID, redirectURI, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	noPKCELoc := noPKCE.Header.Get("Location")
	_ = noPKCE.Body.Close()
	if noPKCE.StatusCode != http.StatusFound || !strings.Contains(noPKCELoc, "code=") || strings.Contains(noPKCELoc, "/consent") {
		t.Fatalf("admin without pkce %d %s", noPKCE.StatusCode, noPKCELoc)
	}
	verifier, err := crypto.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	plain, err := browser.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(admin.ID, redirectURI, crypto.GenerateCodeChallenge(verifier), "plain"))
	if err != nil {
		t.Fatal(err)
	}
	plainLoc := plain.Header.Get("Location")
	_ = plain.Body.Close()
	if plain.StatusCode != http.StatusFound || !strings.Contains(plainLoc, "code=") {
		t.Fatalf("admin plain %d %s", plain.StatusCode, plainLoc)
	}
	quiet, err := browser.Get(ts.URL + "/oauth/authorize?" + authorizeQuery(admin.ID, redirectURI, "", "") + "&prompt=none")
	if err != nil {
		t.Fatal(err)
	}
	quietLoc := quiet.Header.Get("Location")
	_ = quiet.Body.Close()
	if quiet.StatusCode != http.StatusFound || !strings.Contains(quietLoc, "code=") || strings.Contains(quietLoc, "consent_required") {
		t.Fatalf("admin prompt none %d %s", quiet.StatusCode, quietLoc)
	}

	par := url.Values{}
	par.Set("client_id", admin.ID)
	par.Set("client_secret", admin.Secret)
	par.Set("response_type", "code")
	par.Set("redirect_uri", redirectURI)
	par.Set("code_challenge", crypto.GenerateCodeChallenge(verifier))
	par.Set("code_challenge_method", "plain")
	parResp, err := http.PostForm(ts.URL+"/oauth/par", par)
	if err != nil {
		t.Fatal(err)
	}
	parBody, _ := io.ReadAll(parResp.Body)
	_ = parResp.Body.Close()
	if parResp.StatusCode != http.StatusCreated || !strings.Contains(string(parBody), "request_uri") {
		t.Fatalf("admin par %d %s", parResp.StatusCode, parBody)
	}
}

func signedInBrowser(t *testing.T, base string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	form := url.Values{}
	form.Set("username", "ada")
	form.Set("password", "correct horse")
	form.Set("csrf_token", csrfToken(t, browser, base+"/login"))
	resp, err := browser.PostForm(base+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %d %s", resp.StatusCode, raw)
	}
	return browser
}
