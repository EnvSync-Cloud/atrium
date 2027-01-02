package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// DeviceConfig is the RFC 8628 end-user verification page.
// An empty VerificationURI keeps Atrium's /device page.
// A hosted deployment sets an absolute URL such as https://envsync.cloud/auth?mode=device.
type DeviceConfig struct {
	VerificationURI string `yaml:"verification_uri,omitempty"`
}

// DeviceVerificationURI is the page shown to the user.
// A custom URL is used only when it is a safe absolute URL and is not this server's /device page.
func (c *Config) DeviceVerificationURI() string {
	if c != nil {
		raw := strings.TrimSpace(c.Device.VerificationURI)
		if raw != "" && ValidateDeviceVerificationURI(raw) == nil && !DeviceVerificationLoops(c, raw) {
			return raw
		}
	}
	return BuiltinDeviceVerificationURI(c)
}

// BuiltinDeviceVerificationURI is {issuer}/device.
func BuiltinDeviceVerificationURI(cfg *Config) string {
	return issuerBase(cfg) + "/device"
}

func issuerBase(cfg *Config) string {
	port := 8080
	issuer := ""
	if cfg != nil {
		issuer = strings.TrimRight(strings.TrimSpace(cfg.Security.Issuer), "/")
		if cfg.Server.Port != 0 {
			port = cfg.Server.Port
		}
	}
	if issuer == "" {
		issuer = fmt.Sprintf("http://localhost:%d", port)
	}
	return issuer
}

// VerificationURIComplete appends user_code to a verification URI.
// A base that already has a query keeps those parameters and adds &user_code=.
// Otherwise it uses ?user_code=. The code is query-encoded.
func VerificationURIComplete(verificationURI, userCode string) string {
	verificationURI = strings.TrimSpace(verificationURI)
	if userCode == "" {
		return strings.TrimSuffix(verificationURI, "?")
	}
	encoded := url.QueryEscape(userCode)
	if strings.Contains(verificationURI, "?") {
		if strings.HasSuffix(verificationURI, "?") || strings.HasSuffix(verificationURI, "&") {
			return strings.TrimRight(verificationURI, "?&") + "?user_code=" + encoded
		}
		return verificationURI + "&user_code=" + encoded
	}
	return verificationURI + "?user_code=" + encoded
}

// ValidateDevice checks device.verification_uri.
// An empty value keeps the built-in page.
func ValidateDevice(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	raw := strings.TrimSpace(cfg.Device.VerificationURI)
	if raw == "" {
		return nil
	}
	if err := ValidateDeviceVerificationURI(raw); err != nil {
		return err
	}
	if DeviceVerificationLoops(cfg, raw) {
		return fmt.Errorf("device.verification_uri must not redirect to this server's /device page")
	}
	return nil
}

// ValidateDeviceVerificationURI accepts an absolute https URL.
// http is accepted only for a loopback host. Credentials, fragments, and other schemes are rejected.
func ValidateDeviceVerificationURI(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, " \t\r\n\\") {
		return fmt.Errorf("device.verification_uri must be an absolute https URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" {
		return fmt.Errorf("device.verification_uri must be an absolute https URL")
	}
	switch parsed.Scheme {
	case "https", "http":
	default:
		return fmt.Errorf("device.verification_uri scheme %q is not allowed", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return fmt.Errorf("device.verification_uri must be an absolute https URL")
	}
	if parsed.User != nil {
		return fmt.Errorf("device.verification_uri must not include credentials")
	}
	if parsed.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("device.verification_uri must not include a fragment")
	}
	if parsed.Scheme == "http" && !localDevHost(parsed.Hostname()) {
		return fmt.Errorf("device.verification_uri allows http only for local development")
	}
	return nil
}

// DeviceVerificationLoops reports a custom URL whose path is this server's /device page.
func DeviceVerificationLoops(cfg *Config, raw string) bool {
	dest, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !devicePagePath(dest.Path) {
		return false
	}
	base, err := url.Parse(BuiltinDeviceVerificationURI(cfg))
	if err != nil {
		return false
	}
	return strings.EqualFold(dest.Scheme, base.Scheme) && strings.EqualFold(dest.Host, base.Host)
}

// DevicePagePath reports the built-in verification page path, including a trailing slash.
func DevicePagePath(path string) bool {
	return devicePagePath(path)
}

func devicePagePath(path string) bool {
	if path == "" {
		path = "/"
	}
	return strings.TrimSuffix(path, "/") == "/device"
}

func localDevHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
