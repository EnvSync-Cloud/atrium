package config

import (
	"strings"
	"testing"
	"time"
)

func TestHostedOAuthUIStaysOffByDefault(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Security.HostedOAuthUI.Enabled {
		t.Fatal("default config enabled the hosted oauth ui")
	}
}

func TestHostedOAuthUIAcceptsHostedURL(t *testing.T) {
	cfg, err := Parse([]byte(`
security:
  hosted_oauth_ui:
    enabled: true
    url: https://envsync.cloud/auth
    signing_key: 0123456789abcdef0123456789abcdef
    api_secret: abcdef0123456789abcdef0123456789
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Security.HostedOAuthUI.Enabled {
		t.Fatal("hosted oauth ui did not enable")
	}
	if cfg.Security.HostedOAuthUI.URL != "https://envsync.cloud/auth" {
		t.Fatal(cfg.Security.HostedOAuthUI.URL)
	}
	if cfg.Security.HostedOAuthUI.Lifetime != 10*time.Minute {
		t.Fatal(cfg.Security.HostedOAuthUI.Lifetime)
	}
}

func TestHostedOAuthUIRejectsOpenRedirectAndPlaceholders(t *testing.T) {
	cases := []string{
		`
security:
  hosted_oauth_ui:
    enabled: true
    url: http://evil.example/auth
    signing_key: 0123456789abcdef0123456789abcdef
    api_secret: abcdef0123456789abcdef0123456789
`,
		`
security:
  hosted_oauth_ui:
    enabled: true
    url: https://envsync.cloud/auth
    signing_key: CHANGE_ME_HOSTED_OAUTH_SIGNING_KEY_VALUE
    api_secret: abcdef0123456789abcdef0123456789
`,
		`
security:
  hosted_oauth_ui:
    enabled: true
    url: https://user:pass@envsync.cloud/auth
    signing_key: 0123456789abcdef0123456789abcdef
    api_secret: abcdef0123456789abcdef0123456789
`,
		`
security:
  hosted_oauth_ui:
    enabled: true
    url: https://envsync.cloud/auth
    signing_key: short
    api_secret: abcdef0123456789abcdef0123456789
`,
	}
	for _, body := range cases {
		_, err := Parse([]byte(body))
		if err == nil {
			t.Fatalf("accepted unsafe hosted oauth ui config:\n%s", body)
		}
		if !strings.Contains(err.Error(), "hosted_oauth_ui") {
			t.Fatal(err)
		}
	}
}

func TestHostedOAuthUIAllowsLoopbackHTTP(t *testing.T) {
	_, err := Parse([]byte(`
security:
  hosted_oauth_ui:
    enabled: true
    url: http://127.0.0.1:8002/auth
    signing_key: 0123456789abcdef0123456789abcdef
    api_secret: abcdef0123456789abcdef0123456789
    lifetime: 2m
`))
	if err != nil {
		t.Fatal(err)
	}
}
