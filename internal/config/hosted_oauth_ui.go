package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	hostedOAuthUIMinLifetime = time.Minute
	hostedOAuthUIMaxLifetime = 15 * time.Minute
	hostedOAuthUISecretMin   = 32
)

// ValidateHostedOAuthUI checks the opt-in hosted login page. A disabled block
// keeps the built-in pages and accepts an empty URL and empty secrets.
func ValidateHostedOAuthUI(cfg *Config) error {
	if cfg == nil || !cfg.Security.HostedOAuthUI.Enabled {
		return nil
	}
	ui := cfg.Security.HostedOAuthUI
	if err := validateHostedOAuthUIURL(ui.URL); err != nil {
		return err
	}
	if err := validateHostedOAuthSecret("security.hosted_oauth_ui.signing_key", ui.SigningKey); err != nil {
		return err
	}
	if err := validateHostedOAuthSecret("security.hosted_oauth_ui.api_secret", ui.APISecret); err != nil {
		return err
	}
	if ui.Lifetime < hostedOAuthUIMinLifetime || ui.Lifetime > hostedOAuthUIMaxLifetime {
		return fmt.Errorf("security.hosted_oauth_ui.lifetime must be between 1m and 15m")
	}
	return nil
}

func validateHostedOAuthUIURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("security.hosted_oauth_ui.url must be an absolute https URL")
	}
	switch parsed.Scheme {
	case "https":
		return nil
	case "http":
		if hostedLoopback(parsed.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("security.hosted_oauth_ui.url must be https, or http on localhost")
}

func hostedLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateHostedOAuthSecret(name, value string) error {
	value = strings.TrimSpace(value)
	if len(value) < hostedOAuthUISecretMin {
		return fmt.Errorf("%s must be at least %d characters", name, hostedOAuthUISecretMin)
	}
	if strings.Contains(strings.ToUpper(value), "CHANGE_ME") {
		return fmt.Errorf("%s must be replaced before startup", name)
	}
	return nil
}
