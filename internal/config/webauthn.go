package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
)

// WebAuthnConfig is the WebAuthn / passkey relying party.
// Empty rp_id, rp_display_name, and origins are filled from the issuer in Normalize.
type WebAuthnConfig struct {
	Enabled       bool          `yaml:"enabled"`
	RPID          string        `yaml:"rp_id"`
	RPDisplayName string        `yaml:"rp_display_name"`
	Origins       []string      `yaml:"origins"`
	ChallengeTTL  time.Duration `yaml:"challenge_ttl"`
}

func (c *Config) normalizeWebAuthn() {
	if c == nil {
		return
	}
	w := &c.Security.WebAuthn
	if w.ChallengeTTL <= 0 {
		w.ChallengeTTL = 5 * time.Minute
	}
	if strings.TrimSpace(w.RPDisplayName) == "" {
		name := strings.TrimSpace(c.Branding.ProductName)
		if name == "" {
			name = "Atrium"
		}
		w.RPDisplayName = name
	}
	issuer := strings.TrimRight(strings.TrimSpace(c.Security.Issuer), "/")
	if issuer == "" {
		issuer = strings.TrimRight(strings.TrimSpace(c.OIDC.Issuer), "/")
	}
	origin, rpID := deriveWebAuthnRP(issuer)
	w.RPID = strings.TrimSpace(w.RPID)
	if w.RPID == "" {
		if rpID == "" {
			// Non-loopback IP issuers cannot be an RP ID. Leave passkeys off so
			// legacy issuer-only configs still start; an explicit IP rp_id is rejected later.
			w.Enabled = false
		} else {
			w.RPID = rpID
		}
	}
	if len(w.Origins) == 0 && origin != "" {
		w.Origins = []string{origin}
		if extra := localhostOrigin(origin); extra != "" && extra != origin {
			w.Origins = append(w.Origins, extra)
		}
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(w.Origins))
	for _, raw := range w.Origins {
		item := strings.TrimRight(strings.TrimSpace(raw), "/")
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	w.Origins = out
}

// deriveWebAuthnRP returns the default origin and RP ID for an issuer URL.
// Loopback IP issuers use RP ID localhost. Other IP hosts return an empty RP ID
// because WebAuthn forbids IP addresses as RP IDs.
func deriveWebAuthnRP(issuer string) (origin, rpID string) {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		return "", "localhost"
	}
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" {
		return "", "localhost"
	}
	origin = parsed.Scheme + "://" + parsed.Host
	host := parsed.Hostname()
	switch {
	case host == "localhost" || host == "127.0.0.1" || host == "::1":
		rpID = "localhost"
	case host == "lvh.me" || strings.HasSuffix(host, ".lvh.me"):
		rpID = "lvh.me"
	default:
		if net.ParseIP(host) != nil {
			rpID = ""
		} else {
			rpID = host
		}
	}
	return origin, rpID
}

func localhostOrigin(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	host := parsed.Hostname()
	if host != "127.0.0.1" && host != "::1" {
		return ""
	}
	port := parsed.Port()
	if port == "" {
		parsed.Host = "localhost"
	} else {
		parsed.Host = net.JoinHostPort("localhost", port)
	}
	return parsed.Scheme + "://" + parsed.Host
}

// ValidateWebAuthn checks RP ID and origins when passkeys are on.
func ValidateWebAuthn(c *Config) error {
	if c == nil || !c.Security.WebAuthn.Enabled {
		return nil
	}
	rpID := strings.TrimSpace(c.Security.WebAuthn.RPID)
	if rpID == "" {
		return fmt.Errorf("security.webauthn.rp_id is required")
	}
	if ip := net.ParseIP(rpID); ip != nil {
		return fmt.Errorf("security.webauthn.rp_id must be a domain, not an IP address")
	}
	if err := protocol.ValidateRPID(rpID); err != nil {
		return fmt.Errorf("security.webauthn.rp_id must be a registrable domain")
	}
	if len(c.Security.WebAuthn.Origins) == 0 {
		return fmt.Errorf("security.webauthn.origins must list at least one origin")
	}
	for _, origin := range c.Security.WebAuthn.Origins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return fmt.Errorf("security.webauthn.origins must be absolute http or https URLs")
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("security.webauthn.origins must be http or https")
		}
	}
	return nil
}
