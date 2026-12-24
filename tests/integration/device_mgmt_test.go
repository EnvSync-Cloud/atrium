package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestManagementDeviceApproveIssuesTokens(t *testing.T) {
	ts, cleanup := setupTestServer(t)
	defer cleanup()
	mgmt := managementToken(t, ts.URL)
	user := createAPIUser(t, ts.URL, mgmt, "ada", "ada@example.com", true)
	client := createAPIClient(t, ts.URL, mgmt, map[string]any{
		"name":                       "CLI",
		"redirect_uris":              []string{"https://cli.example/cb"},
		"grant_types":                []string{"urn:ietf:params:oauth:grant-type:device_code"},
		"scopes":                     []string{"openid", "profile"},
		"token_endpoint_auth_method": "client_secret_basic",
	})

	devReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/oauth/device", strings.NewReader("scope=openid"))
	devReq.SetBasicAuth(client["id"].(string), client["secret"].(string))
	devReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	devResp, err := http.DefaultClient.Do(devReq)
	if err != nil {
		t.Fatal(err)
	}
	var device map[string]any
	if err := json.NewDecoder(devResp.Body).Decode(&device); err != nil {
		t.Fatal(err)
	}
	_ = devResp.Body.Close()
	userCode, _ := device["user_code"].(string)
	deviceCode, _ := device["device_code"].(string)
	if userCode == "" || deviceCode == "" {
		t.Fatalf("device %v", device)
	}

	unauth, raw := apiCall(t, http.MethodPost, ts.URL+"/api/devices/approve", "", map[string]string{
		"user_code": userCode,
		"user_id":   user["id"].(string),
	})
	if unauth != http.StatusUnauthorized {
		t.Fatalf("unauthenticated %d %s", unauth, raw)
	}

	missingPath, missingRaw := apiCall(t, http.MethodPost, ts.URL+"/api/device", mgmt, map[string]string{
		"user_code": userCode,
		"user_id":   user["id"].(string),
	})
	if missingPath != http.StatusNotFound {
		t.Fatalf("legacy path %d %s", missingPath, missingRaw)
	}

	ok := apiObject(t, http.MethodPost, ts.URL+"/api/devices/approve", mgmt, map[string]string{
		"user_code": userCode,
		"user_id":   user["id"].(string),
	}, http.StatusOK)
	if ok["status"] != "approved" || ok["user_id"] != user["id"] {
		t.Fatalf("approve %v", ok)
	}

	again := apiObject(t, http.MethodPost, ts.URL+"/api/devices/approve", mgmt, map[string]string{
		"user_code": userCode,
		"user_id":   user["id"].(string),
	}, http.StatusOK)
	if again["status"] != "approved" {
		t.Fatalf("idempotent %v", again)
	}

	granted, grantBody := postForm(t, ts.URL+"/oauth/token", client["id"].(string), client["secret"].(string), url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	})
	if granted != http.StatusOK || grantBody["access_token"] == "" {
		t.Fatalf("device token %d %v", granted, grantBody)
	}

	me, err := http.NewRequest(http.MethodGet, ts.URL+"/api/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	me.Header.Set("Authorization", "Bearer "+grantBody["access_token"].(string))
	meResp, err := http.DefaultClient.Do(me)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = meResp.Body.Close() }()
	profile, _ := io.ReadAll(meResp.Body)
	if meResp.StatusCode != http.StatusOK || !strings.Contains(string(profile), `"username":"ada"`) {
		t.Fatalf("me %d %s", meResp.StatusCode, profile)
	}
}
