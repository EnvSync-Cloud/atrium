package service

import (
	"bytes"
	"encoding/base64"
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
	if _, ok := svc.OpenFlow(tamperFlowSignature(t, sealed), now); ok {
		t.Fatal("tampered cookie was accepted")
	}
	if _, ok := svc.OpenFlow(nonCanonicalFlowSignature(t, sealed), now); ok {
		t.Fatal("non-canonical cookie was accepted")
	}
	if _, ok := svc.OpenFlow(newlineFlowSignature(t, sealed), now); ok {
		t.Fatal("non-canonical cookie with a newline was accepted")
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

func TestSocialFlowCookieTamperAcrossTimestamps(t *testing.T) {
	const landing = "https://envsync.cloud/auth"
	cfg := config.DefaultConfig()
	cfg.Security.DataKey = config.TestDataKey
	cfg.Social.ReturnAllowlist = []string{landing}
	cfg.Social.HostedAuthURL = landing
	svc := NewSocialService(cfg, nil, nil, nil, nil, nil)

	for i := 0; i < 512; i++ {
		now := time.Unix(1_700_000_000+int64(i), 0)
		sealed, err := svc.SealFlow(landing, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := svc.OpenFlow(sealed, now); !ok {
			t.Fatalf("valid cookie at %s was rejected", now)
		}
		if _, ok := svc.OpenFlow(tamperFlowSignature(t, sealed), now); ok {
			t.Fatalf("tampered cookie at %s was accepted", now)
		}
		if _, ok := svc.OpenFlow(nonCanonicalFlowSignature(t, sealed), now); ok {
			t.Fatalf("non-canonical cookie at %s was accepted", now)
		}
	}
}

// tamperFlowSignature flips one decoded HMAC byte and re-encodes it.
// Editing the final base64 character can leave the decoded signature
// unchanged, because that character has two unused bits.
func tamperFlowSignature(t *testing.T, sealed string) string {
	t.Helper()
	encoded, sigText, ok := strings.Cut(sealed, ".")
	if !ok || encoded == "" || sigText == "" {
		t.Fatalf("cookie %q is not payload.signature", sealed)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigText)
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), sig...)
	flipped[len(flipped)-1] ^= 0x01
	if bytes.Equal(flipped, sig) {
		t.Fatal("flipping a signature byte left the decoded signature unchanged")
	}
	tamperedSig := base64.RawURLEncoding.EncodeToString(flipped)
	decoded, err := base64.RawURLEncoding.DecodeString(tamperedSig)
	if err != nil || bytes.Equal(decoded, sig) {
		t.Fatal("tampered signature decoded to the original bytes")
	}
	return encoded + "." + tamperedSig
}

// nonCanonicalFlowSignature keeps the decoded HMAC and changes only the
// unused bits of the final base64 character.
func nonCanonicalFlowSignature(t *testing.T, sealed string) string {
	t.Helper()
	encoded, sigText, ok := strings.Cut(sealed, ".")
	if !ok || sigText == "" {
		t.Fatalf("cookie %q has no signature", sealed)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(sigText)
	if err != nil {
		t.Fatal(err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := sigText[len(sigText)-1]
	for i := 0; i < len(alphabet); i++ {
		if alphabet[i] == last {
			continue
		}
		candidate := sigText[:len(sigText)-1] + alphabet[i:i+1]
		decoded, err := base64.RawURLEncoding.DecodeString(candidate)
		if err != nil || !bytes.Equal(decoded, sig) {
			continue
		}
		if base64.RawURLEncoding.EncodeToString(sig) == candidate {
			t.Fatal("non-canonical candidate matched the canonical encoding")
		}
		return encoded + "." + candidate
	}
	t.Fatal("signature had no non-canonical encoding with the same decoded bytes")
	return ""
}

// newlineFlowSignature inserts a newline that strict base64 still ignores.
func newlineFlowSignature(t *testing.T, sealed string) string {
	t.Helper()
	encoded, sigText, ok := strings.Cut(sealed, ".")
	if !ok || sigText == "" {
		t.Fatalf("cookie %q has no signature", sealed)
	}
	want, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		t.Fatal(err)
	}
	broken := "\n" + sigText
	got, err := base64.RawURLEncoding.Strict().DecodeString(broken)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("newline-bearing signature did not decode to the original bytes")
	}
	if base64.RawURLEncoding.EncodeToString(got) == broken {
		t.Fatal("newline-bearing signature was canonical")
	}
	return encoded + "." + broken
}
