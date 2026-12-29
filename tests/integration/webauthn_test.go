package integration

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"

	"github.com/bravo68web/atrium/internal/config"
)

type passkeyBegin struct {
	ChallengeID string          `json:"challenge_id"`
	PublicKey   json.RawMessage `json:"publicKey"`
}

func TestWebAuthnRegisterLoginReplaySignCountAndDelete(t *testing.T) {
	ts := setupBound(t, nil)
	base := ts.URL
	mgmt := managementAccessToken(t, base)
	user := apiObject(t, http.MethodPost, base+"/api/users", mgmt, map[string]any{
		"username": "passkey-ada",
		"password": "correct horse",
		"email":    "passkey-ada@example.com",
	}, http.StatusCreated)
	userID, _ := user["id"].(string)
	if userID == "" {
		t.Fatalf("user %v", user)
	}

	loginPage, err := http.Get(base + "/login")
	if err != nil {
		t.Fatal(err)
	}
	loginHTML := readBody(t, loginPage)
	if !strings.Contains(loginHTML, "Sign in with a passkey") {
		t.Fatalf("login page missing passkey button: %s", loginHTML)
	}

	rp := virtualwebauthn.RelyingParty{Name: "Atrium", ID: "localhost", Origin: base}
	authenticator := virtualwebauthn.NewAuthenticator()
	authenticator.Options.UserHandle = []byte(userID)
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	beginRaw := apiObject(t, http.MethodPost, base+"/api/users/"+userID+"/passkeys/register/begin", mgmt, map[string]any{}, http.StatusOK)
	begin := decodeBegin(t, beginRaw)
	attestationOpts, err := virtualwebauthn.ParseAttestationOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatalf("attestation options: %v %s", err, begin.PublicKey)
	}
	if attestationOpts.RelyingPartyID != "localhost" {
		t.Fatalf("rp id %q", attestationOpts.RelyingPartyID)
	}
	if attestationOpts.UserID != userID {
		t.Fatalf("user handle %q want %q", attestationOpts.UserID, userID)
	}
	assertRegistrationCeremony(t, begin.PublicKey)
	attestation := virtualwebauthn.CreateAttestationResponse(rp, authenticator, cred, *attestationOpts)
	created := apiObject(t, http.MethodPost, base+"/api/users/"+userID+"/passkeys/register/finish", mgmt, map[string]any{
		"challenge_id": begin.ChallengeID,
		"name":         "Laptop",
		"credential":   asJSON(t, attestation),
	}, http.StatusCreated)
	passkeyID, _ := created["id"].(string)
	if passkeyID == "" || created["name"] != "Laptop" {
		t.Fatalf("created %v", created)
	}
	if _, ok := created["public_key"]; ok {
		t.Fatalf("public_key leaked %v", created)
	}
	authenticator.AddCredential(cred)

	listed := apiList(t, http.MethodGet, base+"/api/users/"+userID+"/passkeys", mgmt, nil)
	if len(listed) != 1 {
		t.Fatalf("list %v", listed)
	}
	if apiObject(t, http.MethodPatch, base+"/api/users/"+userID+"/passkeys/"+passkeyID, mgmt, map[string]any{"name": "Work laptop"}, http.StatusOK)["status"] != "ok" {
		t.Fatal("rename")
	}

	// Challenge replay: finish registration again with the consumed challenge.
	replayStatus, replayRaw := apiCall(t, http.MethodPost, base+"/api/users/"+userID+"/passkeys/register/finish", mgmt, map[string]any{
		"challenge_id": begin.ChallengeID,
		"name":         "Replay",
		"credential":   asJSON(t, attestation),
	})
	if replayStatus != http.StatusBadRequest {
		t.Fatalf("replay status %d %s", replayStatus, replayRaw)
	}

	browser := passkeyBrowser()
	csrf := csrfToken(t, browser, base+"/login")

	cred.Counter = 1
	assertBegin := postPasskeyJSON(t, browser, base+"/login/passkey/begin", csrf, map[string]any{"username": "passkey-ada"})
	if assertBegin.Status != http.StatusOK {
		t.Fatalf("login begin %d %s", assertBegin.Status, assertBegin.Raw)
	}
	loginBegin := decodeBeginBytes(t, assertBegin.Raw)
	var loginPK map[string]any
	if err := json.Unmarshal(loginBegin.PublicKey, &loginPK); err != nil {
		t.Fatal(err)
	}
	if creds, ok := loginPK["allowCredentials"]; ok {
		list, _ := creds.([]any)
		if len(list) != 0 {
			t.Fatalf("login options leaked credentials: %s", loginBegin.PublicKey)
		}
	}
	assertionOpts, err := virtualwebauthn.ParseAssertionOptions(string(loginBegin.PublicKey))
	if err != nil {
		t.Fatalf("assertion options: %v %s", err, loginBegin.PublicKey)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(rp, authenticator, cred, *assertionOpts)
	loginFinish := postPasskeyJSON(t, browser, base+"/login/passkey/finish", csrf, map[string]any{
		"challenge_id": loginBegin.ChallengeID,
		"credential":   asJSON(t, assertion),
	})
	if loginFinish.Status != http.StatusOK {
		t.Fatalf("login finish %d %s", loginFinish.Status, loginFinish.Raw)
	}
	var finished map[string]any
	if err := json.Unmarshal(loginFinish.Raw, &finished); err != nil {
		t.Fatal(err)
	}
	redirectTo, ok := finished["redirect_to"].(string)
	if finished["status"] != "ok" || !ok || redirectTo == "" {
		t.Fatalf("login finish body %v", finished)
	}
	if !hasCookie(browser, base, "session_id") {
		t.Fatal("session cookie missing after passkey login")
	}

	replayLogin := postPasskeyJSON(t, browser, base+"/login/passkey/finish", csrf, map[string]any{
		"challenge_id": loginBegin.ChallengeID,
		"credential":   asJSON(t, assertion),
	})
	if replayLogin.Status != http.StatusBadRequest {
		t.Fatalf("login replay %d %s", replayLogin.Status, replayLogin.Raw)
	}

	// Discoverable (usernameless) sign-in with an increased sign count.
	cred.Counter = 2
	discoBegin := postPasskeyJSON(t, browser, base+"/login/passkey/begin", csrf, map[string]any{})
	if discoBegin.Status != http.StatusOK {
		t.Fatalf("discoverable begin %d %s", discoBegin.Status, discoBegin.Raw)
	}
	disco := decodeBeginBytes(t, discoBegin.Raw)
	discoOpts, err := virtualwebauthn.ParseAssertionOptions(string(disco.PublicKey))
	if err != nil {
		t.Fatalf("discoverable options: %v %s", err, disco.PublicKey)
	}
	discoAssertion := virtualwebauthn.CreateAssertionResponse(rp, authenticator, cred, *discoOpts)
	discoFinish := postPasskeyJSON(t, browser, base+"/login/passkey/finish", csrf, map[string]any{
		"challenge_id": disco.ChallengeID,
		"credential":   asJSON(t, discoAssertion),
	})
	if discoFinish.Status != http.StatusOK {
		t.Fatalf("discoverable finish %d %s", discoFinish.Status, discoFinish.Raw)
	}

	// Sign-count clone: same non-zero counter on a fresh challenge.
	cloneBegin := postPasskeyJSON(t, browser, base+"/login/passkey/begin", csrf, map[string]any{"username": "passkey-ada"})
	if cloneBegin.Status != http.StatusOK {
		t.Fatalf("clone begin %d %s", cloneBegin.Status, cloneBegin.Raw)
	}
	clone := decodeBeginBytes(t, cloneBegin.Raw)
	cloneOpts, err := virtualwebauthn.ParseAssertionOptions(string(clone.PublicKey))
	if err != nil {
		t.Fatalf("clone options: %v", err)
	}
	cloneAssertion := virtualwebauthn.CreateAssertionResponse(rp, authenticator, cred, *cloneOpts)
	cloneFinish := postPasskeyJSON(t, browser, base+"/login/passkey/finish", csrf, map[string]any{
		"challenge_id": clone.ChallengeID,
		"credential":   asJSON(t, cloneAssertion),
	})
	if cloneFinish.Status != http.StatusBadRequest {
		t.Fatalf("clone finish %d %s", cloneFinish.Status, cloneFinish.Raw)
	}

	if apiObject(t, http.MethodDelete, base+"/api/users/"+userID+"/passkeys/"+passkeyID, mgmt, nil, http.StatusOK)["status"] != "deleted" {
		t.Fatal("delete")
	}
	if len(apiList(t, http.MethodGet, base+"/api/users/"+userID+"/passkeys", mgmt, nil)) != 0 {
		t.Fatal("passkey remained")
	}
}

func TestWebAuthnDisabled(t *testing.T) {
	ts := setupBound(t, func(cfg *config.Config) {
		cfg.Security.WebAuthn.Enabled = false
	})
	base := ts.URL
	mgmt := managementAccessToken(t, base)
	user := apiObject(t, http.MethodPost, base+"/api/users", mgmt, map[string]any{
		"username": "passkey-off",
		"password": "correct horse",
	}, http.StatusCreated)
	userID, _ := user["id"].(string)
	listed := apiList(t, http.MethodGet, base+"/api/users/"+userID+"/passkeys", mgmt, nil)
	if listed == nil || len(listed) != 0 {
		t.Fatalf("disabled list %v", listed)
	}
	status, raw := apiCall(t, http.MethodPost, base+"/api/users/"+userID+"/passkeys/register/begin", mgmt, map[string]any{})
	if status != http.StatusNotFound {
		t.Fatalf("disabled begin %d %s", status, raw)
	}
	page, err := http.Get(base + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, page)
	if strings.Contains(body, "Sign in with a passkey") {
		t.Fatal("passkey button shown while disabled")
	}
}

func TestWebAuthnRegistrationRejectsMissingUserVerification(t *testing.T) {
	ts := setupBound(t, nil)
	base := ts.URL
	mgmt := managementAccessToken(t, base)
	user := apiObject(t, http.MethodPost, base+"/api/users", mgmt, map[string]any{
		"username": "passkey-uv",
		"password": "correct horse",
	}, http.StatusCreated)
	userID, _ := user["id"].(string)
	rp := virtualwebauthn.RelyingParty{Name: "Atrium", ID: "localhost", Origin: base}
	authenticator := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
		UserHandle:      []byte(userID),
		UserNotVerified: true,
	})
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	beginRaw := apiObject(t, http.MethodPost, base+"/api/users/"+userID+"/passkeys/register/begin", mgmt, map[string]any{}, http.StatusOK)
	begin := decodeBegin(t, beginRaw)
	opts, err := virtualwebauthn.ParseAttestationOptions(string(begin.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	attestation := virtualwebauthn.CreateAttestationResponse(rp, authenticator, cred, *opts)
	status, raw := apiCall(t, http.MethodPost, base+"/api/users/"+userID+"/passkeys/register/finish", mgmt, map[string]any{
		"challenge_id": begin.ChallengeID,
		"name":         "Touch only",
		"credential":   asJSON(t, attestation),
	})
	if status != http.StatusBadRequest {
		t.Fatalf("unverified enroll %d %s", status, raw)
	}
}

func TestWebAuthnAccountRegisterRequiresMFAWhenRequired(t *testing.T) {
	ts := setupBound(t, func(cfg *config.Config) {
		cfg.Security.MFA.Required = true
	})
	base := ts.URL
	mgmt := managementAccessToken(t, base)
	if apiObject(t, http.MethodPost, base+"/api/users", mgmt, map[string]any{
		"username": "passkey-mfa",
		"password": "correct horse",
		"email":    "passkey-mfa@example.com",
	}, http.StatusCreated)["id"] == "" {
		t.Fatal("user")
	}
	client := createAPIClient(t, base, mgmt, map[string]any{
		"name":                       "Notes",
		"redirect_uris":              []string{"https://app.example/cb"},
		"grant_types":                []string{"password", "refresh_token"},
		"scopes":                     []string{"openid"},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	granted, grantBody := postForm(t, base+"/oauth/token", client["id"].(string), client["secret"].(string), url.Values{
		"grant_type": {"password"},
		"username":   {"passkey-mfa"},
		"password":   {"correct horse"},
		"scope":      {"openid"},
	})
	if granted != http.StatusOK {
		t.Fatalf("grant %d %v", granted, grantBody)
	}
	userToken := grantBody["access_token"].(string)
	status, raw := apiCall(t, http.MethodPost, base+"/api/me/passkeys/register/begin", userToken, map[string]any{})
	if status != http.StatusForbidden {
		t.Fatalf("bearer begin %d %s", status, raw)
	}
	if !strings.Contains(string(raw), "mfa_required") {
		t.Fatalf("bearer begin body %s", raw)
	}
}

func TestWebAuthnCSRFRequired(t *testing.T) {
	ts := setupBound(t, nil)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/login/passkey/begin", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("csrf %d", resp.StatusCode)
	}
}

func asJSON(t *testing.T, raw string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func assertRegistrationCeremony(t *testing.T, publicKey json.RawMessage) {
	t.Helper()
	var pk map[string]any
	if err := json.Unmarshal(publicKey, &pk); err != nil {
		t.Fatal(err)
	}
	sel, _ := pk["authenticatorSelection"].(map[string]any)
	if sel["residentKey"] != "required" {
		t.Fatalf("residentKey %v", sel["residentKey"])
	}
	if sel["userVerification"] != "required" {
		t.Fatalf("userVerification %v", sel["userVerification"])
	}
}

func decodeBegin(t *testing.T, body map[string]any) passkeyBegin {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return decodeBeginBytes(t, raw)
}

func decodeBeginBytes(t *testing.T, raw []byte) passkeyBegin {
	t.Helper()
	var begin passkeyBegin
	if err := json.Unmarshal(raw, &begin); err != nil {
		t.Fatal(err)
	}
	if begin.ChallengeID == "" || len(begin.PublicKey) == 0 {
		t.Fatalf("begin %s", raw)
	}
	return begin
}

type passkeyHTTP struct {
	Status int
	Raw    []byte
}

func postPasskeyJSON(t *testing.T, browser *http.Client, rawURL, csrf string, payload any) passkeyHTTP {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return passkeyHTTP{Status: resp.StatusCode, Raw: body}
}

func passkeyBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func hasCookie(browser *http.Client, base, name string) bool {
	u, err := http.NewRequest(http.MethodGet, base+"/", nil)
	if err != nil {
		return false
	}
	for _, c := range browser.Jar.Cookies(u.URL) {
		if c.Name == name && c.Value != "" {
			return true
		}
	}
	return false
}
