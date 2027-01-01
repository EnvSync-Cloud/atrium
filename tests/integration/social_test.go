package integration

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
)

func TestSocialLoginCreatesAndRejectsAccounts(t *testing.T) {
	idp := startSocialIDP(t)

	created := setupBound(t, func(cfg *config.Config) {
		cfg.Social.Providers = []config.SocialProvider{socialProvider(idp.URL)}
	})
	missing, err := http.Get(created.URL + "/login/social/missing")
	if err != nil {
		t.Fatal(err)
	}
	_ = missing.Body.Close()
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown provider %d", missing.StatusCode)
	}
	idp.Email = "ada-social@fieldnotes.example"
	idp.Username = "ada-social"
	idp.Subject = "social-subject-1"
	profile := finishSocialLogin(t, created.URL, idp)
	if profile.StatusCode != http.StatusOK || !strings.Contains(profile.Body, "ada-social") || !strings.Contains(profile.Body, "ada-social@fieldnotes.example") {
		t.Fatalf("profile %d %s", profile.StatusCode, profile.Body)
	}

	blocked := setupBound(t, func(cfg *config.Config) {
		cfg.Security.DisableSocialRegistration = true
		cfg.Social.Providers = []config.SocialProvider{socialProvider(idp.URL)}
	})
	idp.Email = "new-social@fieldnotes.example"
	idp.Username = "new-social"
	idp.Subject = "social-subject-2"
	denied := finishSocialLogin(t, blocked.URL, idp)
	if denied.StatusCode != http.StatusForbidden || !strings.Contains(denied.Body, "Social registration is disabled") {
		t.Fatalf("disabled %d %s", denied.StatusCode, denied.Body)
	}

	taken := setupBound(t, func(cfg *config.Config) {
		cfg.Social.Providers = []config.SocialProvider{socialProvider(idp.URL)}
	})
	mgmt := managementAccessToken(t, taken.URL)
	createAPIUser(t, taken.URL, mgmt, "ada", "ada@example.com", true)
	idp.Email = "ada@example.com"
	idp.Username = "ada-upstream"
	idp.Subject = "social-subject-3"
	linked := finishSocialLogin(t, taken.URL, idp)
	if linked.StatusCode != http.StatusOK || !strings.Contains(linked.Body, `class="who">ada</p>`) || !strings.Contains(linked.Body, "ada@example.com") || strings.Contains(linked.Body, "already exists") || strings.Contains(linked.Body, "ada-upstream") {
		t.Fatalf("linked profile %d %s", linked.StatusCode, htmlSnippet(linked.Body, "who"))
	}
}

// Google-shaped OIDC: a verified mailbox, including different casing and
// surrounding spaces, signs into the existing password account. EnvSync reads
// the headless ticket's user_id to find that account's organizations. An
// unverified claim for the same mailbox does not attach. The password still
// works afterwards, and a second social login reuses the linked subject.
func TestSocialOIDCLinksVerifiedEmailAndRejectsUnverified(t *testing.T) {
	idp := startSocialIDP(t)
	const returnTo = "https://envsync.cloud/auth"
	srv := setupBound(t, func(cfg *config.Config) {
		cfg.Social.ReturnAllowlist = []string{returnTo}
		cfg.Social.Providers = []config.SocialProvider{socialProvider(idp.URL)}
	})
	mgmt := managementAccessToken(t, srv.URL)
	created := createAPIUser(t, srv.URL, mgmt, "ada", "ada@example.com", true)

	idp.Email = "  Ada@Example.COM "
	idp.Username = "ada-upstream"
	idp.Subject = "google-subject-1"
	first := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "local", returnTo))
	if first["error_code"] != "" || first["email_verified"] != true || first["user_id"] != created["id"] || first["subject"] != "google-subject-1" {
		t.Fatalf("ticket = %#v", first)
	}

	second := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "local", returnTo))
	if second["error_code"] != "" || second["user_id"] != created["id"] {
		t.Fatalf("second ticket = %#v", second)
	}

	idp.Unverified = true
	idp.Subject = "google-subject-unverified"
	idp.Email = "ada@example.com"
	denied := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "local", returnTo))
	if denied["error_code"] != "email_missing" || denied["user_id"] != "" || denied["email_verified"] == true {
		t.Fatalf("unverified ticket = %#v", denied)
	}
	users := apiList(t, http.MethodGet, srv.URL+"/api/users", mgmt, nil)
	if len(users) != 1 {
		t.Fatalf("users = %#v", users)
	}

	browser := browserClient()
	login := url.Values{}
	login.Set("username", "ada")
	login.Set("password", "correct-horse")
	login.Set("csrf_token", csrfToken(t, browser, srv.URL+"/login"))
	loginResp, err := browser.PostForm(srv.URL+"/login", login)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("password login %d", loginResp.StatusCode)
	}
}

func TestSocialGitHubLinksVerifiedPrimaryEmail(t *testing.T) {
	gh := startGitHubIDP(t)
	const returnTo = "https://envsync.cloud/auth"
	srv := setupBound(t, func(cfg *config.Config) {
		cfg.Social.ReturnAllowlist = []string{returnTo}
		cfg.Social.Providers = []config.SocialProvider{{
			ID:                    "github",
			Type:                  "github",
			Enabled:               true,
			ClientID:              "gh-client",
			ClientSecret:          "gh-secret",
			AuthorizationEndpoint: gh.URL + "/authorize",
			TokenEndpoint:         gh.URL + "/token",
			UserinfoEndpoint:      gh.URL + "/user",
		}}
	})
	mgmt := managementAccessToken(t, srv.URL)
	created := createAPIUser(t, srv.URL, mgmt, "ada", "ada@example.com", true)

	gh.Verified = false
	gh.Email = "Ada@Example.com"
	denied := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "github", returnTo))
	if denied["error_code"] != "email_missing" || denied["email_verified"] == true || denied["user_id"] != "" {
		t.Fatalf("unverified github ticket = %#v", denied)
	}
	usersBefore := apiList(t, http.MethodGet, srv.URL+"/api/users", mgmt, nil)
	if len(usersBefore) != 1 {
		t.Fatalf("users = %#v", usersBefore)
	}

	gh.Verified = true
	gh.Email = "  Ada@Example.com "
	linked := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "github", returnTo))
	if linked["error_code"] != "" || linked["email_verified"] != true || linked["user_id"] != created["id"] || linked["subject"] != "1001" {
		t.Fatalf("github ticket = %#v", linked)
	}
	again := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "github", returnTo))
	if again["error_code"] != "" || again["user_id"] != created["id"] {
		t.Fatalf("second github ticket = %#v", again)
	}
	users := apiList(t, http.MethodGet, srv.URL+"/api/users", mgmt, nil)
	if len(users) != 1 {
		t.Fatalf("users = %#v", users)
	}

	browser := browserClient()
	login := url.Values{}
	login.Set("username", "ada")
	login.Set("password", "correct-horse")
	login.Set("csrf_token", csrfToken(t, browser, srv.URL+"/login"))
	loginResp, err := browser.PostForm(srv.URL+"/login", login)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("password login %d", loginResp.StatusCode)
	}
}

func TestSocialUnverifiedLocalPasswordIsNotLinked(t *testing.T) {
	idp := startSocialIDP(t)
	const returnTo = "https://envsync.cloud/auth"
	srv := setupBound(t, func(cfg *config.Config) {
		cfg.Social.ReturnAllowlist = []string{returnTo}
		cfg.Social.Providers = []config.SocialProvider{socialProvider(idp.URL)}
	})
	mgmt := managementAccessToken(t, srv.URL)
	created := createAPIUser(t, srv.URL, mgmt, "ada", "ada@example.com", false)
	if created["email_verified"] == true {
		t.Fatalf("user = %#v", created)
	}

	idp.Email = "Ada@Example.com"
	idp.Username = "ada-upstream"
	idp.Subject = "pre-hijack-subject"
	denied := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "local", returnTo))
	if denied["error_code"] != "email_in_use" || denied["user_id"] != "" {
		t.Fatalf("ticket = %#v", denied)
	}
	idp.Subject = "pre-hijack-subject-2"
	again := exchangeSocialTicket(t, srv.URL, finishSocialReturn(t, srv.URL, "local", returnTo))
	if again["error_code"] != "email_in_use" || again["user_id"] != "" {
		t.Fatalf("second ticket = %#v", again)
	}
	users := apiList(t, http.MethodGet, srv.URL+"/api/users", mgmt, nil)
	if len(users) != 1 {
		t.Fatalf("users = %#v", users)
	}
	browser := browserClient()
	login := url.Values{}
	login.Set("username", "ada")
	login.Set("password", "correct-horse")
	login.Set("csrf_token", csrfToken(t, browser, srv.URL+"/login"))
	loginResp, err := browser.PostForm(srv.URL+"/login", login)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("password login %d", loginResp.StatusCode)
	}
}

func TestSocialHeadlessMFABeforeReturnTicket(t *testing.T) {
	idp := startSocialIDP(t)
	const returnTo = "https://envsync.cloud/auth"
	srv := setupBound(t, func(cfg *config.Config) {
		cfg.Security.MFA.Required = false
		cfg.Social.ReturnAllowlist = []string{returnTo}
		cfg.Social.Providers = []config.SocialProvider{socialProvider(idp.URL)}
	})
	mgmt := managementAccessToken(t, srv.URL)
	created := createAPIUser(t, srv.URL, mgmt, "ada", "ada@example.com", true)
	userID, _ := created["id"].(string)
	enroll := apiObject(t, http.MethodPost, srv.URL+"/api/users/"+userID+"/mfa/enable", mgmt, map[string]any{})
	secret, _ := enroll["secret"].(string)
	if secret == "" {
		t.Fatalf("enroll = %#v", enroll)
	}
	confirm, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if apiObject(t, http.MethodPost, srv.URL+"/api/users/"+userID+"/mfa/verify", mgmt, map[string]any{"code": confirm})["status"] != "mfa_enabled" {
		t.Fatal("confirm mfa")
	}

	idp.Email = "ada@example.com"
	idp.Username = "ada-upstream"
	idp.Subject = "mfa-subject"
	browser, page := socialHeadlessCallback(t, srv.URL, "local", returnTo, "notes-app")
	if page.StatusCode != http.StatusOK || strings.Contains(page.Location, "ticket=") {
		t.Fatalf("callback %d location %q body %s", page.StatusCode, page.Location, htmlSnippet(page.Body, "ticket"))
	}
	if !strings.Contains(page.Body, `name="client_id" value="notes-app"`) || !strings.Contains(page.Body, `name="envsync_return_to" value="`+returnTo+`"`) {
		t.Fatalf("MFA form dropped return parameters: %s", htmlSnippet(page.Body, "client_id"))
	}
	good, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{}
	form.Set("csrf_token", socialCSRF(t, page.Body))
	form.Set("code", good)
	form.Set("client_id", "notes-app")
	form.Set("envsync_return_to", "https://attacker.example/phish")
	resp, err := browser.PostForm(srv.URL+"/login/mfa", form)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("mfa %d %s", resp.StatusCode, body)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, returnTo) || strings.Contains(loc, "attacker.example") {
		t.Fatalf("location = %q", loc)
	}
	ticketURL, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	payload := exchangeSocialTicket(t, srv.URL, ticketURL.Query().Get("ticket"))
	if payload["error_code"] != "" || payload["user_id"] != userID || payload["subject"] != "mfa-subject" || payload["email_verified"] != true {
		t.Fatalf("ticket = %#v", payload)
	}

	loginBrowser := browserClient()
	login := url.Values{}
	login.Set("username", "ada")
	login.Set("password", "correct-horse")
	login.Set("csrf_token", csrfToken(t, loginBrowser, srv.URL+"/login"))
	loginResp, err := loginBrowser.PostForm(srv.URL+"/login", login)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("password login %d", loginResp.StatusCode)
	}
}

func socialCSRF(t *testing.T, body string) string {
	t.Helper()
	const needle = `name="csrf_token" value="`
	i := strings.Index(body, needle)
	if i < 0 {
		t.Fatalf("csrf missing: %s", htmlSnippet(body, "form"))
	}
	rest := body[i+len(needle):]
	j := strings.Index(rest, `"`)
	return rest[:j]
}

func socialHeadlessCallback(t *testing.T, base, provider, returnTo, clientID string) (*http.Client, socialPage) {
	t.Helper()
	browser := browserClient()
	startURL := base + "/login/social/" + provider + "?client_id=" + url.QueryEscape(clientID) + "&state=oauth-state-1"
	if returnTo != "" {
		startURL += "&envsync_return_to=" + url.QueryEscape(returnTo)
	}
	start, err := browser.Get(startURL)
	if err != nil {
		t.Fatal(err)
	}
	startBody := readBody(t, start)
	if start.StatusCode != http.StatusFound {
		t.Fatalf("start %d %s", start.StatusCode, startBody)
	}
	upstream, err := browser.Get(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = upstream.Body.Close()
	if upstream.StatusCode != http.StatusFound {
		t.Fatalf("idp %d", upstream.StatusCode)
	}
	callback, err := browser.Get(upstream.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return browser, socialPage{StatusCode: callback.StatusCode, Body: readBody(t, callback), Location: callback.Header.Get("Location")}
}

func socialProvider(issuer string) config.SocialProvider {
	return config.SocialProvider{
		ID:           "local",
		Type:         "oidc",
		Name:         "Local",
		Enabled:      true,
		ClientID:     "notes-social",
		ClientSecret: "notes-social-secret",
		Issuer:       issuer,
	}
}

type socialPage struct {
	StatusCode int
	Body       string
	Location   string
}

type socialIDP struct {
	URL        string
	Email      string
	Username   string
	Subject    string
	Unverified bool
}

func startSocialIDP(t *testing.T) *socialIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &socialIDP{}
	var codes sync.Map
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	idp.URL = srv.URL
	jwk := map[string]string{
		"kty": "RSA",
		"kid": "social-1",
		"alg": "RS256",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeSocialJSON(w, map[string]string{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"userinfo_endpoint":      srv.URL + "/userinfo",
			"jwks_uri":               srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeSocialJSON(w, map[string]any{"keys": []map[string]string{jwk}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		code := uuid.NewString()
		codes.Store(code, r.URL.Query().Get("nonce"))
		back, err := url.Parse(r.URL.Query().Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect", http.StatusBadRequest)
			return
		}
		q := back.Query()
		q.Set("code", code)
		q.Set("state", r.URL.Query().Get("state"))
		back.RawQuery = q.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		nonce, _ := codes.Load(r.Form.Get("code"))
		nonceText, _ := nonce.(string)
		claims := jwt.MapClaims{
			"iss":                srv.URL,
			"sub":                idp.Subject,
			"aud":                r.Form.Get("client_id"),
			"exp":                time.Now().Add(5 * time.Minute).Unix(),
			"iat":                time.Now().Unix(),
			"nonce":              nonceText,
			"email":              idp.Email,
			"email_verified":     !idp.Unverified,
			"preferred_username": idp.Username,
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = "social-1"
		signed, err := token.SignedString(key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeSocialJSON(w, map[string]string{
			"access_token": "upstream-access",
			"id_token":     signed,
			"token_type":   "Bearer",
		})
	})
	return idp
}

func finishSocialLogin(t *testing.T, base string, idp *socialIDP) socialPage {
	t.Helper()
	if idp == nil {
		t.Fatal("missing idp")
	}
	return finishSocialAt(t, base, "local", "")
}

// finishSocialReturn runs the headless provider round-trip and returns the
// one-shot ticket Atrium appends to the allowlisted return URL.
func finishSocialReturn(t *testing.T, base, provider, returnTo string) string {
	t.Helper()
	page := finishSocialAt(t, base, provider, returnTo)
	if page.StatusCode != http.StatusFound {
		t.Fatalf("social return %d %s", page.StatusCode, page.Body)
	}
	loc, err := url.Parse(page.Location)
	if err != nil {
		t.Fatal(err)
	}
	ticket := loc.Query().Get("ticket")
	if ticket == "" || !strings.HasPrefix(page.Location, returnTo) {
		t.Fatalf("location = %q", page.Location)
	}
	return ticket
}

func exchangeSocialTicket(t *testing.T, base, ticket string) map[string]any {
	t.Helper()
	status, body := postJSON(t, base+"/login/social/ticket/exchange", "", map[string]string{"ticket": ticket})
	if status != http.StatusOK {
		t.Fatalf("ticket exchange %d %v", status, body)
	}
	return body
}

func finishSocialAt(t *testing.T, base, provider, returnTo string) socialPage {
	t.Helper()
	browser := browserClient()
	startURL := base + "/login/social/" + provider + "?next=/profile"
	if returnTo != "" {
		startURL += "&envsync_return_to=" + url.QueryEscape(returnTo)
	}
	start, err := browser.Get(startURL)
	if err != nil {
		t.Fatal(err)
	}
	startBody := readBody(t, start)
	if start.StatusCode != http.StatusFound {
		t.Fatalf("start %d %s", start.StatusCode, startBody)
	}
	upstream, err := browser.Get(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = upstream.Body.Close()
	if upstream.StatusCode != http.StatusFound {
		t.Fatalf("idp %d", upstream.StatusCode)
	}
	callback, err := browser.Get(upstream.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, callback)
	if callback.StatusCode == http.StatusFound && strings.HasPrefix(callback.Header.Get("Location"), "/") {
		page, err := browser.Get(base + callback.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return socialPage{StatusCode: page.StatusCode, Body: readBody(t, page), Location: callback.Header.Get("Location")}
	}
	return socialPage{StatusCode: callback.StatusCode, Body: body, Location: callback.Header.Get("Location")}
}

func htmlSnippet(body, needle string) string {
	i := strings.Index(body, needle)
	if i < 0 {
		if len(body) > 240 {
			return body[:240]
		}
		return body
	}
	start := i - 80
	if start < 0 {
		start = 0
	}
	end := i + 180
	if end > len(body) {
		end = len(body)
	}
	return body[start:end]
}

type gitHubIDP struct {
	URL      string
	Email    string
	Verified bool
}

func startGitHubIDP(t *testing.T) *gitHubIDP {
	t.Helper()
	idp := &gitHubIDP{}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	idp.URL = srv.URL
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		back, err := url.Parse(r.URL.Query().Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect", http.StatusBadRequest)
			return
		}
		q := back.Query()
		q.Set("code", uuid.NewString())
		q.Set("state", r.URL.Query().Get("state"))
		back.RawQuery = q.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		writeSocialJSON(w, map[string]string{"access_token": "gh-token", "token_type": "bearer"})
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		writeSocialJSON(w, map[string]any{"id": 1001, "login": "ada-gh", "name": "Ada Lovelace"})
	})
	mux.HandleFunc("/user/emails", func(w http.ResponseWriter, r *http.Request) {
		writeSocialJSON(w, []map[string]any{
			{"email": idp.Email, "primary": true, "verified": idp.Verified},
		})
	})
	return idp
}

func writeSocialJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}
