package service

import (
	"net"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bravo68web/atrium/internal/telemetry"
)

const maxDisplayNameRunes = 100

// SanitizeDisplayText strips control characters and bidirectional overrides
// and caps the result at 100 runes for safe rendering.
func SanitizeDisplayText(raw string) string {
	defer telemetry.Step("service.SanitizeDisplayText")()
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	count := 0
	for _, r := range raw {
		if r == utf8.RuneError || shouldStripDisplayRune(r) {
			continue
		}
		if count >= maxDisplayNameRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func shouldStripDisplayRune(r rune) bool {
	if r < 32 || r == 127 {
		return true
	}
	if unicode.IsControl(r) || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
		return true
	}
	switch r {
	case '\u061C', '\u200B', '\u200C', '\u200D', '\u200E', '\u200F',
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2066', '\u2067', '\u2068', '\u2069', '\uFEFF':
		return true
	}
	return false
}

// ClientInitials is a one- or two-letter fallback for a missing logo.
func ClientInitials(name string) string {
	defer telemetry.Step("service.ClientInitials")()
	name = SanitizeDisplayText(name)
	var letters []rune
	for _, word := range strings.Fields(name) {
		for _, r := range word {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				letters = append(letters, unicode.ToUpper(r))
				break
			}
		}
		if len(letters) == 2 {
			break
		}
	}
	if len(letters) == 0 {
		return "?"
	}
	return string(letters)
}

// SafeHTTPSLink returns raw when it is an absolute https URL with a host and
// no userinfo. Anything else is empty and must not be rendered as a link.
func SafeHTTPSLink(raw string) string {
	defer telemetry.Step("service.SafeHTTPSLink")()
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return ""
	}
	if parsed.Fragment != "" || parsed.RawFragment != "" {
		return ""
	}
	return parsed.String()
}

// RedirectDestination is the host (and port when non-default) of a redirect URI.
func RedirectDestination(raw string) string {
	defer telemetry.Step("service.RedirectDestination")()
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw
	}
	return parsed.Host
}

// IsLocalRedirect reports a redirect to 127.0.0.0/8, localhost, or [::1].
func IsLocalRedirect(raw string) bool {
	defer telemetry.Step("service.IsLocalRedirect")()
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.Trim(parsed.Hostname(), "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// IsIdentityScope reports an OIDC identity or offline_access scope.
func IsIdentityScope(scope string) bool {
	defer telemetry.Step("service.IsIdentityScope")()
	return identityScope(scope)
}
