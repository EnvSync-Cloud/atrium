package controller

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/models"
)

func TestClientLogoProxyServesPNGAndRejectsSVG(t *testing.T) {
	env := newMCPEnv(t)
	png := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0, 0, 0, 0, 0}
	svg := []byte("<svg xmlns='http://www.w3.org/2000/svg'></svg>")
	logo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "bad") {
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write(svg)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}))
	t.Cleanup(logo.Close)
	now := time.Now()
	if err := env.createClient(t, &models.Client{
		ID: "logo-png", Name: "PNG App", RedirectURIs: []string{mcpRedirect},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		TokenEndpointAuthMethod: "none", RegistrationSource: "cimd", CIMDEnabled: true,
		LogoURI: logo.URL + "/ok.png", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.createClient(t, &models.Client{
		ID: "logo-svg", Name: "SVG App", RedirectURIs: []string{mcpRedirect},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		TokenEndpointAuthMethod: "none", RegistrationSource: "cimd", CIMDEnabled: true,
		LogoURI: logo.URL + "/bad.svg", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	env.signIn(t, "ada")
	resp, err := env.client.Get(env.ts.URL + "/oauth/client-logo?client_id=logo-png")
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, resp)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, string(png[:8])) {
		t.Fatalf("png %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("headers %v", resp.Header)
	}
	bad := env.get(t, "/consent/logo?client_id=logo-svg")
	if bad.code != http.StatusNotFound {
		t.Fatalf("svg %d %s", bad.code, bad.body)
	}
	resp, err = http.Get(env.ts.URL + "/oauth/client-logo?client_id=logo-png")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("anon %d", resp.StatusCode)
	}
}
