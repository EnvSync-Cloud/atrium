package integration

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/pkg/crypto"
)

func TestPasswordCodeMintsAPKCEBoundCode(t *testing.T) {
	ts, cleanup := setupTestServer(t)
	defer cleanup()
	mgmt := managementAccessToken(t, ts.URL)
	createUser(t, ts.URL, mgmt)
	client := registerClient(t, ts.URL, `{
		"name":"Web",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code","refresh_token"],
		"scopes":["openid","profile","email","step_up"],
		"token_endpoint_auth_method":"client_secret_basic",
		"dpop_bound_access_tokens":true,
		"skip_consent":true
	}`)
	publicClient := registerClient(t, ts.URL, `{
		"name":"Public",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code"],
		"scopes":["openid"],
		"token_endpoint_auth_method":"none",
		"skip_consent":true
	}`)
	other := registerClient(t, ts.URL, `{
		"name":"Other",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code"],
		"scopes":["openid"],
		"skip_consent":true
	}`)
	consent := registerClient(t, ts.URL, `{
		"name":"Consent",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code"],
		"scopes":["openid"],
		"skip_consent":false
	}`)
	bearer := registerClient(t, ts.URL, `{
		"name":"Bearer",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code"],
		"scopes":["openid"],
		"token_endpoint_auth_method":"client_secret_basic",
		"dpop_bound_access_tokens":false,
		"skip_consent":true
	}`)

	verifier, challenge := s256Pair(t)
	okBody := passwordCodeBody(client.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid email profile")
	minted := postPasswordCode(t, ts.URL, client.ID, client.Secret, okBody)
	if minted.status != http.StatusOK {
		t.Fatalf("mint %d %s", minted.status, minted.raw)
	}
	if _, token := minted.body["access_token"]; token {
		t.Fatalf("access token returned %s", minted.raw)
	}
	if _, token := minted.body["refresh_token"]; token {
		t.Fatalf("refresh token returned %s", minted.raw)
	}
	code, _ := minted.body["code"].(string)
	if code == "" || len(minted.body) != 1 {
		t.Fatalf("body %s", minted.raw)
	}

	plainReq := passwordCodeBody(client.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid")
	plainReq["code_challenge_method"] = "plain"
	plain := postPasswordCode(t, ts.URL, client.ID, client.Secret, plainReq)
	if plain.status != http.StatusBadRequest || plain.body["error"] != "invalid_request" {
		t.Fatalf("plain %d %s", plain.status, plain.raw)
	}
	missing := passwordCodeBody(client.ID, "ada", "correct horse", "https://app.example/cb", "", "openid")
	missing["code_challenge_method"] = "S256"
	noPKCE := postPasswordCode(t, ts.URL, client.ID, client.Secret, missing)
	if noPKCE.status != http.StatusBadRequest || noPKCE.body["code"] != nil {
		t.Fatalf("missing pkce %d %s", noPKCE.status, noPKCE.raw)
	}
	evil := postPasswordCode(t, ts.URL, client.ID, client.Secret, passwordCodeBody(client.ID, "ada", "correct horse", "https://evil.example/cb", challenge, "openid"))
	if evil.status != http.StatusBadRequest || evil.body["error"] != "invalid_request" {
		t.Fatalf("redirect %d %s", evil.status, evil.raw)
	}
	mismatch := postPasswordCode(t, ts.URL, client.ID, client.Secret, passwordCodeBody(other.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid"))
	if mismatch.status != http.StatusUnauthorized || mismatch.body["error"] != "invalid_client" {
		t.Fatalf("mismatch %d %s", mismatch.status, mismatch.raw)
	}
	pub := postPasswordCode(t, ts.URL, publicClient.ID, publicClient.Secret, passwordCodeBody(publicClient.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid"))
	if pub.status != http.StatusUnauthorized || pub.body["error"] != "invalid_client" || pub.body["code"] != nil {
		t.Fatalf("public %d %s", pub.status, pub.raw)
	}
	badPass := postPasswordCode(t, ts.URL, client.ID, client.Secret, passwordCodeBody(client.ID, "ada", "wrong-password", "https://app.example/cb", challenge, "openid"))
	if badPass.status != http.StatusBadRequest || badPass.body["error"] != "invalid_grant" || badPass.body["code"] != nil || badPass.body["access_token"] != nil {
		t.Fatalf("password %d %s", badPass.status, badPass.raw)
	}
	elevated := postPasswordCode(t, ts.URL, client.ID, client.Secret, passwordCodeBody(client.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid step_up"))
	if elevated.status != http.StatusForbidden || elevated.body["error"] != "interaction_required" || elevated.body["code"] != nil {
		t.Fatalf("step_up %d %s", elevated.status, elevated.raw)
	}
	needsConsent := postPasswordCode(t, ts.URL, consent.ID, consent.Secret, passwordCodeBody(consent.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid"))
	if needsConsent.status != http.StatusForbidden || needsConsent.body["error"] != "interaction_required" {
		t.Fatalf("consent %d %s", needsConsent.status, needsConsent.raw)
	}
	noDPoP := postPasswordCode(t, ts.URL, bearer.ID, bearer.Secret, passwordCodeBody(bearer.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid"))
	if noDPoP.status != http.StatusBadRequest || noDPoP.body["error"] != "unauthorized_client" || noDPoP.body["code"] != nil {
		t.Fatalf("dpop %d %s", noDPoP.status, noDPoP.raw)
	}

	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("username", "ada")
	form.Set("password", "correct horse")
	form.Set("scope", "openid")
	ropc, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/token", strings.NewReader(form.Encode()))
	ropc.SetBasicAuth(client.ID, client.Secret)
	ropc.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ropcResp, err := http.DefaultClient.Do(ropc)
	if err != nil {
		t.Fatal(err)
	}
	ropcRaw := readBody(t, ropcResp)
	if ropcResp.StatusCode == http.StatusOK || strings.Contains(ropcRaw, `"access_token"`) {
		t.Fatalf("password grant was a fallback %d %s", ropcResp.StatusCode, ropcRaw)
	}

	dpop := service.NewDPoPService()
	key, err := dpop.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	noProof := redeemCode(t, ts.URL, client.ID, client.Secret, code, "https://app.example/cb", verifier, "")
	if noProof.status != http.StatusBadRequest || noProof.body["error"] != "invalid_dpop_proof" {
		t.Fatalf("redeem without dpop %d %s", noProof.status, noProof.raw)
	}
	missingProof, err := dpop.CreateDPoPProof(key, http.MethodPost, ts.URL+"/oauth/token", "")
	if err != nil {
		t.Fatal(err)
	}
	noVerifier := redeemCode(t, ts.URL, client.ID, client.Secret, code, "https://app.example/cb", "", missingProof)
	if noVerifier.status != http.StatusBadRequest || noVerifier.body["error"] != "invalid_grant" {
		t.Fatalf("redeem without verifier %d %s", noVerifier.status, noVerifier.raw)
	}
	proof, err := dpop.CreateDPoPProof(key, http.MethodPost, ts.URL+"/oauth/token", "")
	if err != nil {
		t.Fatal(err)
	}
	redeemed := redeemCode(t, ts.URL, client.ID, client.Secret, code, "https://app.example/cb", verifier, proof)
	accessToken, accessOK := redeemed.body["access_token"].(string)
	refreshToken, refreshOK := redeemed.body["refresh_token"].(string)
	if redeemed.status != http.StatusOK || redeemed.body["token_type"] != "DPoP" || !accessOK || accessToken == "" || !refreshOK || refreshToken == "" {
		t.Fatalf("redeem %d %s", redeemed.status, redeemed.raw)
	}
	againProof, err := dpop.CreateDPoPProof(key, http.MethodPost, ts.URL+"/oauth/token", "")
	if err != nil {
		t.Fatal(err)
	}
	again := redeemCode(t, ts.URL, client.ID, client.Secret, code, "https://app.example/cb", verifier, againProof)
	if again.status != http.StatusBadRequest || again.body["error"] != "invalid_grant" {
		t.Fatalf("reuse %d %s", again.status, again.raw)
	}
}

func TestPasswordCodeRefusesMFAAndDisabledPasswords(t *testing.T) {
	mfa := setupConfigured(t, func(cfg *config.Config) {
		cfg.Security.MFA.Required = true
	})
	mgmt := managementAccessToken(t, mfa.URL)
	createUser(t, mfa.URL, mgmt)
	client := registerClient(t, mfa.URL, `{
		"name":"Web",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code"],
		"scopes":["openid"],
		"skip_consent":true
	}`)
	_, challenge := s256Pair(t)
	good := postPasswordCode(t, mfa.URL, client.ID, client.Secret, passwordCodeBody(client.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid"))
	if good.status != http.StatusForbidden || good.body["error"] != "mfa_required" || good.body["code"] != nil || good.body["access_token"] != nil {
		t.Fatalf("mfa %d %s", good.status, good.raw)
	}
	bad := postPasswordCode(t, mfa.URL, client.ID, client.Secret, passwordCodeBody(client.ID, "ada", "wrong-password", "https://app.example/cb", challenge, "openid"))
	if bad.status != http.StatusBadRequest || bad.body["error"] != "invalid_grant" {
		t.Fatalf("wrong password under mfa %d %s", bad.status, bad.raw)
	}

	off := setupConfigured(t, func(cfg *config.Config) {
		cfg.Security.DisablePasswords = true
		cfg.SMTP.Enabled = true
		cfg.SMTP.Host = "127.0.0.1"
		cfg.SMTP.From = "atrium@example.com"
	})
	mgmt = managementAccessToken(t, off.URL)
	createUser(t, off.URL, mgmt)
	offClient := registerClient(t, off.URL, `{
		"name":"Web",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code","password"],
		"scopes":["openid"],
		"skip_consent":true
	}`)
	blocked := postPasswordCode(t, off.URL, offClient.ID, offClient.Secret, passwordCodeBody(offClient.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid"))
	if blocked.status != http.StatusForbidden || blocked.body["error"] != "interaction_required" || blocked.body["code"] != nil || blocked.body["access_token"] != nil {
		t.Fatalf("disabled passwords %d %s", blocked.status, blocked.raw)
	}
}

func TestAuthorizeCodeFragmentAndQuery(t *testing.T) {
	ts, cleanup := setupTestServer(t)
	defer cleanup()
	mgmt := managementAccessToken(t, ts.URL)
	createUser(t, ts.URL, mgmt)
	client := registerClient(t, ts.URL, `{
		"name":"Web",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code"],
		"scopes":["openid"],
		"token_endpoint_auth_method":"none",
		"skip_consent":true
	}`)
	browser := browserClient()
	login := url.Values{}
	login.Set("username", "ada")
	login.Set("password", "correct horse")
	login.Set("csrf_token", csrfToken(t, browser, ts.URL+"/login"))
	signedIn, err := browser.PostForm(ts.URL+"/login", login)
	if err != nil {
		t.Fatal(err)
	}
	_ = signedIn.Body.Close()
	if signedIn.StatusCode != http.StatusFound {
		t.Fatalf("login %d", signedIn.StatusCode)
	}

	query := url.Values{}
	query.Set("response_type", "code")
	query.Set("client_id", client.ID)
	query.Set("redirect_uri", "https://app.example/cb")
	query.Set("scope", "openid")
	query.Set("state", "social")
	query.Set("response_mode", "fragment")
	fragment, err := browser.Get(ts.URL + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = fragment.Body.Close()
	loc := fragment.Header.Get("Location")
	base, frag, ok := strings.Cut(loc, "#")
	if fragment.StatusCode != http.StatusFound || !ok || strings.Contains(base, "code=") || !strings.Contains(frag, "code=") || !strings.Contains(frag, "state=social") {
		t.Fatalf("fragment %d %s", fragment.StatusCode, loc)
	}

	query.Del("response_mode")
	query.Set("state", "plain")
	normal, err := browser.Get(ts.URL + "/oauth/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = normal.Body.Close()
	loc = normal.Header.Get("Location")
	base, frag, ok = strings.Cut(loc, "#")
	if normal.StatusCode != http.StatusFound || !ok || frag != "_" || !strings.Contains(base, "code=") || !strings.Contains(base, "state=plain") {
		t.Fatalf("query %d %s", normal.StatusCode, loc)
	}
}

type tokenCall struct {
	status int
	body   map[string]any
	raw    string
}

func s256Pair(t *testing.T) (string, string) {
	t.Helper()
	verifier, err := crypto.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	return verifier, crypto.GenerateCodeChallenge(verifier)
}

func passwordCodeBody(clientID, username, password, redirect, challenge, scope string) map[string]any {
	return map[string]any{
		"username":              username,
		"password":              password,
		"client_id":             clientID,
		"redirect_uri":          redirect,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
		"scope":                 scope,
	}
}

func postPasswordCode(t *testing.T, base, id, secret string, payload map[string]any) tokenCall {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, base+"/oauth/password-code", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(id, secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return decodeTokenCall(t, resp)
}

func redeemCode(t *testing.T, base, id, secret, code, redirect, verifier, proof string) tokenCall {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirect)
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	req, err := http.NewRequest(http.MethodPost, base+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(id, secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if proof != "" && proof != "present" {
		req.Header.Set("DPoP", proof)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return decodeTokenCall(t, resp)
}

func decodeTokenCall(t *testing.T, resp *http.Response) tokenCall {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &body)
	}
	return tokenCall{status: resp.StatusCode, body: body, raw: string(raw)}
}
