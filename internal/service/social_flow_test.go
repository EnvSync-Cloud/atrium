package service

import (
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
)

func TestSocialFlowCookieRoundTrip(t *testing.T) {
	const landing = "https://envsync.cloud/auth"
	const other = "https://envsync.cloud/other"
	cfg := config.DefaultConfig()
	cfg.Security.DataKey = config.TestDataKey
	cfg.Social.ReturnAllowlist = []string{landing, other}
	cfg.Social.HostedAuthURL = landing
	svc := NewSocialService(cfg, nil, nil, nil, nil, nil)
	if svc.HostedAuthURL() != landing {
		t.Fatalf("hosted %q", svc.HostedAuthURL())
	}

	now := time.Now()
	sealed, err := svc.SealFlow(landing, now)
	if err != nil || sealed == "" {
		t.Fatal(err)
	}
	got, ok := svc.OpenFlow(sealed, now.Add(time.Minute))
	if !ok || got != landing {
		t.Fatalf("open %q ok %v", got, ok)
	}

	cfg.Social.HostedAuthURL = other
	if svc.HostedAuthURL() != "" && svc.HostedAuthURL() != other {
		t.Fatalf("hosted changed to %q", svc.HostedAuthURL())
	}
	cfg.Social.ReturnAllowlist = []string{other}
	cfg.Social.HostedAuthURL = other
	if svc.HostedAuthURL() != other {
		t.Fatal("hosted allowlist match failed")
	}
	if _, ok := svc.OpenFlow(sealed, now); ok {
		t.Fatal("cookie for a URL that left the allowlist was accepted")
	}

	cfg.Social.ReturnAllowlist = []string{landing}
	cfg.Social.HostedAuthURL = landing
	expired, err := svc.SealFlow(landing, now.Add(-SocialFlowTTL-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.OpenFlow(expired, now); ok {
		t.Fatal("expired cookie was accepted")
	}
	tampered := []byte(sealed)
	if tampered[len(tampered)-1] == 'a' {
		tampered[len(tampered)-1] = 'b'
	} else {
		tampered[len(tampered)-1] = 'a'
	}
	if _, ok := svc.OpenFlow(string(tampered), now); ok {
		t.Fatal("tampered cookie was accepted")
	}
	if _, ok := svc.OpenFlow("not-a-cookie", now); ok {
		t.Fatal("garbage cookie was accepted")
	}
	if _, err := svc.SealFlow("https://evil.example/auth", now); err == nil {
		t.Fatal("sealed a URL that is not allowlisted")
	}
	if _, err := svc.SealFlow(landing+"\nhttps://evil.example", now); err == nil {
		t.Fatal("sealed a return URL that contains a newline")
	}

	cfg.Security.DataKey = ""
	if _, err := svc.SealFlow(landing, now); err == nil {
		t.Fatal("sealed a cookie without a data key")
	}
	if _, ok := svc.OpenFlow(sealed, now); ok {
		t.Fatal("opened a cookie without a data key")
	}
	cfg.Security.DataKey = config.TestDataKey
	cfg.Security.DataKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZRY="
	if _, ok := svc.OpenFlow(sealed, now); ok {
		t.Fatal("opened a cookie with a different key")
	}

	bare := NewSocialService(config.DefaultConfig(), nil, nil, nil, nil, nil)
	if bare.HostedAuthURL() != "" {
		t.Fatal("default config returned a hosted auth URL")
	}
	if strings.TrimSpace(config.DefaultConfig().Social.HostedAuthURL) != "" {
		t.Fatal("default hosted_auth_url is set")
	}
}
