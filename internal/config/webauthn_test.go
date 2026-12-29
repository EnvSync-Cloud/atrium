package config

import (
	"testing"
	"time"
)

func TestDeriveWebAuthnRP(t *testing.T) {
	cases := []struct {
		issuer, origin, rpID string
	}{
		{"http://localhost:8080", "http://localhost:8080", "localhost"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", "localhost"},
		{"http://auth.lvh.me:8080", "http://auth.lvh.me:8080", "lvh.me"},
		{"http://lvh.me:8080", "http://lvh.me:8080", "lvh.me"},
		{"https://id.example.com", "https://id.example.com", "id.example.com"},
		{"https://192.168.1.10:8443", "https://192.168.1.10:8443", ""},
		{"", "", "localhost"},
	}
	for _, tc := range cases {
		origin, rpID := deriveWebAuthnRP(tc.issuer)
		if origin != tc.origin || rpID != tc.rpID {
			t.Fatalf("issuer %q: origin %q rpID %q want %q %q", tc.issuer, origin, rpID, tc.origin, tc.rpID)
		}
	}
}

func TestNormalizeWebAuthnFromIssuer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.Issuer = "http://127.0.0.1:9090"
	cfg.Branding.ProductName = "EnvSync"
	cfg.Normalize()
	w := cfg.Security.WebAuthn
	if !w.Enabled {
		t.Fatal("expected webauthn enabled by default")
	}
	if w.RPID != "localhost" {
		t.Fatalf("rp_id %q", w.RPID)
	}
	if w.RPDisplayName != "EnvSync" {
		t.Fatalf("name %q", w.RPDisplayName)
	}
	if w.ChallengeTTL != 5*time.Minute {
		t.Fatalf("ttl %s", w.ChallengeTTL)
	}
	if len(w.Origins) < 1 || w.Origins[0] != "http://127.0.0.1:9090" {
		t.Fatalf("origins %v", w.Origins)
	}
	foundLocal := false
	for _, o := range w.Origins {
		if o == "http://localhost:9090" {
			foundLocal = true
		}
	}
	if !foundLocal {
		t.Fatalf("missing localhost origin %v", w.Origins)
	}
	if err := ValidateWebAuthn(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeWebAuthnKeepsExplicit(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.Issuer = "https://id.example.com"
	cfg.Security.WebAuthn.RPID = "example.com"
	cfg.Security.WebAuthn.Origins = []string{"https://app.example.com", "https://id.example.com"}
	cfg.Security.WebAuthn.RPDisplayName = "Example"
	cfg.Normalize()
	if cfg.Security.WebAuthn.RPID != "example.com" {
		t.Fatalf("rp_id %q", cfg.Security.WebAuthn.RPID)
	}
	if cfg.Security.WebAuthn.RPDisplayName != "Example" {
		t.Fatalf("name %q", cfg.Security.WebAuthn.RPDisplayName)
	}
	if len(cfg.Security.WebAuthn.Origins) != 2 {
		t.Fatalf("origins %v", cfg.Security.WebAuthn.Origins)
	}
}

func TestParseKeepsWebAuthnEnabledWhenOmitted(t *testing.T) {
	cfg, err := Parse([]byte("security:\n  issuer: http://localhost:8080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Security.WebAuthn.Enabled {
		t.Fatal("omitted webauthn must stay enabled")
	}
	if cfg.Security.WebAuthn.RPID != "localhost" {
		t.Fatalf("rp_id %q", cfg.Security.WebAuthn.RPID)
	}
}

func TestValidateWebAuthnRejectsIPRPID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.WebAuthn.Enabled = true
	cfg.Security.WebAuthn.RPID = "127.0.0.1"
	cfg.Security.WebAuthn.Origins = []string{"http://127.0.0.1:8080"}
	if err := ValidateWebAuthn(cfg); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateWebAuthnRejectsQueryRPID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.WebAuthn.Enabled = true
	cfg.Security.WebAuthn.RPID = "example.com?tenant=1"
	cfg.Security.WebAuthn.Origins = []string{"https://example.com"}
	if err := ValidateWebAuthn(cfg); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseLANIPIssuerDisablesWebAuthn(t *testing.T) {
	cfg, err := Parse([]byte("security:\n  issuer: https://192.168.1.10:8443\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Security.WebAuthn.Enabled {
		t.Fatal("expected webauthn disabled for an unsupported derived RP ID")
	}
}

func TestParseRejectsExplicitIPRPID(t *testing.T) {
	_, err := Parse([]byte(`security:
  issuer: https://192.168.1.10:8443
  webauthn:
    enabled: true
    rp_id: 192.168.1.10
    origins:
      - https://192.168.1.10:8443
`))
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestParseLANIPIssuerKeepsExplicitDomainRPID(t *testing.T) {
	cfg, err := Parse([]byte(`security:
  issuer: https://192.168.1.10:8443
  webauthn:
    rp_id: example.com
    origins:
      - https://app.example.com
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Security.WebAuthn.Enabled {
		t.Fatal("expected webauthn enabled")
	}
	if cfg.Security.WebAuthn.RPID != "example.com" {
		t.Fatalf("rp_id %q", cfg.Security.WebAuthn.RPID)
	}
}
