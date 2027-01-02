package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
)

func TestDiscoveryAdvertisesDeviceVerificationURI(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "device-doc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "https://idp.example"
	handler, err := NewHandler(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	first := httptest.NewRecorder()
	handler.HandleDiscovery(first, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	var doc map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["device_verification_uri"] != "https://idp.example/device" {
		t.Fatalf("default verification %v", doc["device_verification_uri"])
	}
	cfg.Device.VerificationURI = "https://envsync.cloud/auth?mode=device"
	second := httptest.NewRecorder()
	handler.HandleDiscovery(second, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if err := json.Unmarshal(second.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["device_verification_uri"] != "https://envsync.cloud/auth?mode=device" {
		t.Fatalf("custom verification %v body %s", doc["device_verification_uri"], second.Body.String())
	}
}

func TestDiscoveryAndJWKSCache(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "docs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "https://idp.example"
	cfg.Registration.DCREnabled = true
	handler, err := NewHandler(db, cfg)
	if err != nil {
		t.Fatal(err)
	}

	first := httptest.NewRecorder()
	handler.HandleDiscovery(first, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	second := httptest.NewRecorder()
	handler.HandleDiscovery(second, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if first.Code != http.StatusOK || first.Body.String() != second.Body.String() || !strings.Contains(first.Body.String(), "https://idp.example/oauth/token") {
		t.Fatalf("discovery %d %s", first.Code, first.Body.String())
	}
	if first.Body.Len() == 0 || first.Header().Get("Content-Length") == "" || first.Header().Get("Cache-Control") == "" {
		t.Fatalf("headers %v len %d", first.Header(), first.Body.Len())
	}
	var cachedDiscovery map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &cachedDiscovery); err != nil {
		t.Fatal(err)
	}
	if _, ok := cachedDiscovery["registration_endpoint"]; !ok {
		t.Fatalf("cached discovery missing registration_endpoint: %s", first.Body.String())
	}

	cfg.Registration.DCREnabled = false
	third := httptest.NewRecorder()
	handler.HandleDiscovery(third, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if third.Code != http.StatusOK {
		t.Fatalf("regenerated discovery status %d body %s", third.Code, third.Body.String())
	}
	if third.Body.String() == first.Body.String() {
		t.Fatal("discovery cache ignored a config change")
	}
	var regenerated map[string]any
	if err := json.Unmarshal(third.Body.Bytes(), &regenerated); err != nil {
		t.Fatal(err)
	}
	if _, ok := regenerated["registration_endpoint"]; ok {
		t.Fatalf("regenerated discovery still lists registration_endpoint: %s", third.Body.String())
	}

	_, oldRSA := handler.GetKeySet().GetRSAKey()
	_, oldEC := handler.GetKeySet().GetECKey()
	if oldRSA == "" || oldEC == "" {
		t.Fatalf("active kids rsa %q ec %q", oldRSA, oldEC)
	}
	jwks1 := httptest.NewRecorder()
	handler.HandleJWKS(jwks1, httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil))
	jwks2 := httptest.NewRecorder()
	handler.HandleJWKS(jwks2, httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil))
	if jwks1.Code != http.StatusOK || jwks1.Body.String() != jwks2.Body.String() || !strings.Contains(jwks1.Body.String(), `"keys"`) {
		t.Fatalf("jwks %d %s", jwks1.Code, jwks1.Body.String())
	}
	var cachedJWKS struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks1.Body.Bytes(), &cachedJWKS); err != nil {
		t.Fatal(err)
	}
	if len(cachedJWKS.Keys) == 0 {
		t.Fatalf("cached jwks decoded no keys: %s", jwks1.Body.String())
	}
	if err := handler.GetKeySet().Rotate(time.Hour); err != nil {
		t.Fatal(err)
	}
	_, newRSA := handler.GetKeySet().GetRSAKey()
	_, newEC := handler.GetKeySet().GetECKey()
	if newRSA == "" || newRSA == oldRSA || newEC == "" || newEC == oldEC {
		t.Fatalf("rotated kids rsa %q -> %q ec %q -> %q", oldRSA, newRSA, oldEC, newEC)
	}
	jwks3 := httptest.NewRecorder()
	handler.HandleJWKS(jwks3, httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil))
	if jwks3.Code != http.StatusOK {
		t.Fatalf("regenerated jwks status %d body %s", jwks3.Code, jwks3.Body.String())
	}
	if jwks3.Body.String() == jwks1.Body.String() {
		t.Fatal("jwks cache ignored key rotation")
	}
	var rotatedJWKS struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks3.Body.Bytes(), &rotatedJWKS); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, key := range rotatedJWKS.Keys {
		if key.Kid != "" {
			seen[key.Kid] = true
		}
	}
	for _, kid := range []string{newRSA, newEC, oldRSA, oldEC} {
		if !seen[kid] {
			t.Fatalf("regenerated jwks missing %s in %v body %s", kid, seen, jwks3.Body.String())
		}
	}
}
