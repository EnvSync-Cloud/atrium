package config

import (
	"strings"
	"testing"
)

func TestOptionalScopesNormalize(t *testing.T) {
	cfg, err := Parse([]byte(`
oidc:
  optional_scopes:
    - name: " custom_a "
      label: " Custom A "
      description: " Reads custom records "
    - name: custom_a
      label: duplicate
    - name: " "
      label: blank
    - name: reports:read
      label: Read reports
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OIDC.OptionalScopes) != 2 {
		t.Fatalf("scopes %#v", cfg.OIDC.OptionalScopes)
	}
	first := cfg.OIDC.OptionalScopes[0]
	if first.Name != "custom_a" || first.Label != "Custom A" || first.Description != "Reads custom records" {
		t.Fatalf("first %#v", first)
	}
	if cfg.OIDC.OptionalScopes[1].Name != "reports:read" || cfg.OIDC.OptionalScopes[1].Label != "Read reports" {
		t.Fatalf("second %#v", cfg.OIDC.OptionalScopes[1])
	}
	if len(cfg.OIDC.SupportedScopes) == 0 || !strings.Contains(strings.Join(cfg.OIDC.SupportedScopes, " "), "openid") {
		t.Fatalf("supported scopes were replaced: %v", cfg.OIDC.SupportedScopes)
	}
}
