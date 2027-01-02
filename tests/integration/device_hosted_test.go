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
)

func TestHostedDeviceVerificationAndManagementConsent(t *testing.T) {
	const hosted = "https://envsync.cloud/auth?mode=device"
	ts := setupConfigured(t, func(cfg *config.Config) {
		cfg.Device.VerificationURI = hosted
		cfg.Security.Issuer = "https://idp.example"
	})
	mgmt := managementToken(t, ts.URL)
	user := createAPIUser(t, ts.URL, mgmt, "ada", "ada@example.com", true)
	client := createAPIClient(t, ts.URL, mgmt, map[string]any{
		"name":                       "CLI",
		"redirect_uris":              []string{"https://cli.example/cb"},
		"grant_types":                []string{"urn:ietf:params:oauth:grant-type:device_code", "password"},
		"scopes":                     []string{"openid", "profile", "email"},
		"token_endpoint_auth_method": "client_secret_basic",
	})

	devStatus, device := postForm(t, ts.URL+"/oauth/device", client["id"].(string), client["secret"].(string), url.Values{
		"scope": {"openid"},
	})
	if devStatus != http.StatusOK {
		t.Fatalf("device %d %v", devStatus, device)
	}
	userCode, _ := device["user_code"].(string)
	deviceCode, _ := device["device_code"].(string)
	if device["verification_uri"] != hosted {
		t.Fatalf("verification_uri %v", device["verification_uri"])
	}
	if device["verification_uri_complete"] != hosted+"&user_code="+url.QueryEscape(userCode) {
		t.Fatalf("complete %v", device["verification_uri_complete"])
	}

	discovery := getJSONMap(t, ts.URL+"/.well-known/openid-configuration")
	if discovery["device_verification_uri"] != hosted {
		t.Fatalf("discovery %v", discovery["device_verification_uri"])
	}

	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	redirectReq, err := http.NewRequest(http.MethodGet, ts.URL+"/device?user_code="+url.QueryEscape(userCode)+"&next=https://evil.example/phish", nil)
	if err != nil {
		t.Fatal(err)
	}
	redirectResp, err := noFollow.Do(redirectReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, redirectResp.Body)
	_ = redirectResp.Body.Close()
	if redirectResp.StatusCode != http.StatusFound || redirectResp.Header.Get("Location") != hosted+"&user_code="+url.QueryEscape(userCode) {
		t.Fatalf("redirect %d %s", redirectResp.StatusCode, redirectResp.Header.Get("Location"))
	}
	if redirectResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache %s", redirectResp.Header.Get("Cache-Control"))
	}

	unauth, raw := apiCall(t, http.MethodPost, ts.URL+"/api/devices/lookup", "", map[string]string{"user_code": userCode})
	if unauth != http.StatusUnauthorized {
		t.Fatalf("unauth %d %s", unauth, raw)
	}
	userToken := passwordGrant(t, ts.URL, client, user)["access_token"].(string)
	forbidden, raw := apiCall(t, http.MethodPost, ts.URL+"/api/devices/lookup", userToken, map[string]string{"user_code": userCode})
	if forbidden != http.StatusForbidden || strings.Contains(string(raw), deviceCode) {
		t.Fatalf("user token %d %s", forbidden, raw)
	}

	lookup := apiObject(t, http.MethodPost, ts.URL+"/api/devices/lookup", mgmt, map[string]string{"user_code": userCode}, http.StatusOK)
	if lookup["status"] != "pending" || lookup["client_id"] != client["id"] || lookup["client_name"] != "CLI" {
		t.Fatalf("lookup %v", lookup)
	}
	encoded, err := json.Marshal(lookup)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), deviceCode) || strings.Contains(string(encoded), "device_code") {
		t.Fatalf("lookup disclosed %s", encoded)
	}

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	form := url.Values{}
	form.Set("username", "ada")
	form.Set("password", "correct-horse")
	form.Set("csrf_token", csrfToken(t, browser, ts.URL+"/login"))
	loginResp, err := browser.PostForm(ts.URL+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	base, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	var sessionID string
	for _, cookie := range jar.Cookies(base) {
		if cookie.Name == "session_id" {
			sessionID = cookie.Value
		}
	}
	if sessionID == "" {
		t.Fatal("missing session cookie")
	}

	approved := apiObject(t, http.MethodPost, ts.URL+"/api/devices/consent/approve", mgmt, map[string]any{
		"user_code":  userCode,
		"user_id":    user["id"],
		"session_id": sessionID,
	}, http.StatusOK)
	approvedRaw, err := json.Marshal(approved)
	if err != nil {
		t.Fatal(err)
	}
	if approved["status"] != "approved" || strings.Contains(string(approvedRaw), deviceCode) {
		t.Fatalf("approve %v", approved)
	}
	conflict, raw := apiCall(t, http.MethodPost, ts.URL+"/api/devices/consent/approve", mgmt, map[string]any{
		"user_code":  userCode,
		"user_id":    user["id"],
		"session_id": sessionID,
	})
	if conflict != http.StatusConflict || strings.Contains(string(raw), deviceCode) {
		t.Fatalf("repeat %d %s", conflict, raw)
	}

	granted, grantBody := postForm(t, ts.URL+"/oauth/token", client["id"].(string), client["secret"].(string), url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	})
	if granted != http.StatusOK || grantBody["access_token"] == "" {
		t.Fatalf("token %d %v", granted, grantBody)
	}
}
