package oidc

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
)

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

	cfg.Registration.DCREnabled = !cfg.Registration.DCREnabled
	third := httptest.NewRecorder()
	handler.HandleDiscovery(third, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if third.Body.String() == first.Body.String() {
		t.Fatal("discovery cache ignored a config change")
	}

	jwks1 := httptest.NewRecorder()
	handler.HandleJWKS(jwks1, httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil))
	jwks2 := httptest.NewRecorder()
	handler.HandleJWKS(jwks2, httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil))
	if jwks1.Code != http.StatusOK || jwks1.Body.String() != jwks2.Body.String() || !strings.Contains(jwks1.Body.String(), `"keys"`) {
		t.Fatalf("jwks %d %s", jwks1.Code, jwks1.Body.String())
	}
	if err := handler.GetKeySet().Rotate(time.Hour); err != nil {
		t.Fatal(err)
	}
	jwks3 := httptest.NewRecorder()
	handler.HandleJWKS(jwks3, httptest.NewRequest(http.MethodGet, "/oidc/jwks", nil))
	if jwks3.Body.String() == jwks1.Body.String() {
		t.Fatal("jwks cache ignored key rotation")
	}
}
