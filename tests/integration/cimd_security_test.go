package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
)

func TestDiscoveryAdvertisesCIMDOnlyWhenEnabled(t *testing.T) {
	off := setupConfigured(t, nil)
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		doc := getJSONMap(t, off.URL+path)
		if _, present := doc["client_id_metadata_document_supported"]; present {
			t.Fatalf("%s advertised CIMD while disabled: %v", path, doc["client_id_metadata_document_supported"])
		}
	}
	on := setupConfigured(t, func(cfg *config.Config) {
		cfg.Registration.CIMDEnabled = true
	})
	for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		doc := getJSONMap(t, on.URL+path)
		if doc["client_id_metadata_document_supported"] != true {
			t.Fatalf("%s missing CIMD flag %v", path, doc["client_id_metadata_document_supported"])
		}
	}
}

func TestCIMDRejectsInvalidDocumentsAndOverwrites(t *testing.T) {
	var meta *httptest.Server
	var payload any
	meta = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(payload)
	}))
	t.Cleanup(meta.Close)
	clientID := meta.URL + "/client.json"
	ts, cleanup := setupPlatformServer(t, func(cfg *config.Config) {
		cfg.Registration.CIMDEnabled = true
	})
	t.Cleanup(cleanup)

	authorize := func() (int, string) {
		t.Helper()
		raw := ts.URL + "/oauth/authorize?client_id=" + url.QueryEscape(clientID) +
			"&redirect_uri=" + url.QueryEscape("https://app.example/cb") +
			"&response_type=code&scope=openid"
		resp, err := http.Get(raw)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	payload = []any{"not", "an", "object"}
	if code, body := authorize(); code != http.StatusBadRequest || !strings.Contains(body, "invalid_client") {
		t.Fatalf("array %d %s", code, body)
	}

	payload = map[string]any{
		"client_id":     clientID,
		"client_secret": "s3cret",
		"redirect_uris": []string{"https://app.example/cb"},
	}
	if code, body := authorize(); code != http.StatusBadRequest || !strings.Contains(body, "invalid_client") {
		t.Fatalf("secret %d %s", code, body)
	}

	payload = map[string]any{
		"client_id":                  clientID,
		"token_endpoint_auth_method": "client_secret_basic",
		"redirect_uris":              []string{"https://app.example/cb"},
	}
	if code, body := authorize(); code != http.StatusBadRequest || !strings.Contains(body, "invalid_client") {
		t.Fatalf("basic %d %s", code, body)
	}

	payload = map[string]any{
		"client_id":     "https://other.example/client.json",
		"redirect_uris": []string{"https://app.example/cb"},
	}
	if code, body := authorize(); code != http.StatusBadRequest || !strings.Contains(body, "invalid_client") {
		t.Fatalf("mismatch %d %s", code, body)
	}

	now := time.Now()
	if err := repository.NewClientRepository(platformDB).Create(&models.Client{
		ID: clientID, Name: "Static", Secret: "locked",
		RedirectURIs: []string{"https://app.example/cb"}, GrantTypes: []string{"authorization_code"},
		Scopes: []string{"openid"}, RegistrationSource: "management", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	payload = map[string]any{
		"client_id":     clientID,
		"client_name":   "Hijack",
		"redirect_uris": []string{"https://app.example/cb"},
	}
	if code, body := authorize(); code != http.StatusBadRequest || !strings.Contains(body, "invalid_client") {
		t.Fatalf("overwrite %d %s", code, body)
	}
	stored, err := repository.NewClientRepository(platformDB).GetByID(clientID)
	if err != nil || stored.Name != "Static" || stored.RegistrationSource != "management" {
		t.Fatalf("static client mutated %+v %v", stored, err)
	}
}

func TestCIMDDisabledTenantRejectsStoredClient(t *testing.T) {
	off, cleanup := setupPlatformServer(t, func(c *config.Config) {
		c.Registration.CIMDEnabled = false
	})
	t.Cleanup(cleanup)
	clientID := "https://app.example/client.json"
	now := time.Now()
	if err := repository.NewClientRepository(platformDB).Create(&models.Client{
		ID: clientID, Name: "Cached", RedirectURIs: []string{"https://app.example/cb"},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		RegistrationSource: "cimd", CIMDEnabled: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	raw := off.URL + "/oauth/authorize?client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape("https://app.example/cb") +
		"&response_type=code&scope=openid"
	resp, err := http.Get(raw)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_client") {
		t.Fatalf("disabled tenant %d %s", resp.StatusCode, body)
	}
}

func TestCIMDRequiresPKCE(t *testing.T) {
	var meta *httptest.Server
	meta = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":     meta.URL + "/client.json",
			"redirect_uris": []string{"https://app.example/cb"},
		})
	}))
	t.Cleanup(meta.Close)
	ts, cleanup := setupPlatformServer(t, func(cfg *config.Config) {
		cfg.Registration.CIMDEnabled = true
		cfg.Security.RequirePKCE = false
	})
	t.Cleanup(cleanup)
	clientID := meta.URL + "/client.json"
	raw := ts.URL + "/oauth/authorize?client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape("https://app.example/cb") +
		"&response_type=code&scope=openid"
	resp, err := noFollowClient().Get(raw)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc+string(body), "code_challenge") && !strings.Contains(loc+string(body), "invalid_request") {
		t.Fatalf("pkce not required %d %s %s", resp.StatusCode, loc, body)
	}
}

func noFollowClient() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}
