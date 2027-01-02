package service

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/telemetry"
)

const (
	// SocialFlowCookie records the allowlisted return URL for one headless
	// social start. The callback may use it only after the state row is gone.
	SocialFlowCookie = "atrium_social_flow"
	// SocialFlowTTL matches the social state lifetime.
	SocialFlowTTL = 10 * time.Minute

	// SocialErrorCancelled is an upstream error=access_denied, or the person
	// cancelled the Atrium MFA challenge. It is not a successful login.
	SocialErrorCancelled = "social_cancelled"
	// SocialErrorProviderRejected is any other upstream error, or a failed
	// code exchange that is not one of the benign profile outcomes.
	SocialErrorProviderRejected = "provider_rejected"
	// SocialErrorInvalidState is a missing, reused, expired, or mismatched
	// state when the callback did not carry an upstream error.
	SocialErrorInvalidState = "invalid_state"
	// SocialErrorReturnFailed is the query value used when an error ticket
	// cannot be stored. The browser is sent to the trusted URL with
	// ?error=social_return_failed and no ticket.
	SocialErrorReturnFailed = "social_return_failed"
)

// HostedAuthURL returns the configured hosted auth URL when it is still on
// the return allowlist. An empty string means self-host pages stay in use.
func (s *SocialService) HostedAuthURL() string {
	defer telemetry.Step("service.SocialService.HostedAuthURL")()
	if s == nil || s.cfg == nil {
		return ""
	}
	raw := strings.TrimSpace(s.cfg.Social.HostedAuthURL)
	if !s.ReturnToAllowed(raw) {
		return ""
	}
	return raw
}

// SealFlow signs returnTo and an expiry for the social flow cookie.
// returnTo must already be on the allowlist. The value is not an access token.
func (s *SocialService) SealFlow(returnTo string, now time.Time) (string, error) {
	defer telemetry.Step("service.SocialService.SealFlow")()
	returnTo = strings.TrimSpace(returnTo)
	if strings.ContainsAny(returnTo, "\r\n") || !s.ReturnToAllowed(returnTo) {
		return "", fmt.Errorf("return url is not allowlisted")
	}
	key, err := s.flowKey()
	if err != nil {
		return "", err
	}
	payload := strconv.FormatInt(now.Add(SocialFlowTTL).Unix(), 10) + "\n" + returnTo
	return sealFlowPayload(key, payload), nil
}

// OpenFlow verifies a flow cookie. Tampered, non-canonical, expired, and
// non-allowlisted values return false. The returned URL is the one that was
// signed, which the caller must still treat as an error destination only.
func (s *SocialService) OpenFlow(value string, now time.Time) (string, bool) {
	defer telemetry.Step("service.SocialService.OpenFlow")()
	key, err := s.flowKey()
	if err != nil {
		return "", false
	}
	payload, ok := openFlowPayload(key, value)
	if !ok {
		return "", false
	}
	expText, returnTo, found := strings.Cut(payload, "\n")
	if !found {
		return "", false
	}
	exp, err := strconv.ParseInt(expText, 10, 64)
	if err != nil {
		return "", false
	}
	if !now.Before(time.Unix(exp, 0)) {
		return "", false
	}
	returnTo = strings.TrimSpace(returnTo)
	if strings.ContainsAny(returnTo, "\r\n") || !s.ReturnToAllowed(returnTo) {
		return "", false
	}
	return returnTo, true
}

func (s *SocialService) flowKey() ([]byte, error) {
	if s == nil || s.cfg == nil {
		return nil, fmt.Errorf("social flow key is unavailable")
	}
	encoded := strings.TrimSpace(s.cfg.Security.DataKey)
	if encoded == "" {
		return nil, fmt.Errorf("social flow key is unavailable")
	}
	return config.DecodeDataKey(encoded)
}

func sealFlowPayload(key []byte, payload string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func openFlowPayload(key []byte, value string) (string, bool) {
	encoded, sigText, ok := strings.Cut(value, ".")
	if !ok || encoded == "" || sigText == "" || strings.Contains(sigText, ".") {
		return "", false
	}
	payload, ok := decodeFlowPart(encoded)
	if !ok {
		return "", false
	}
	sig, ok := decodeFlowPart(sigText)
	if !ok || len(sig) != sha256.Size {
		return "", false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	if subtle.ConstantTimeCompare(sig, mac.Sum(nil)) != 1 {
		return "", false
	}
	return string(payload), true
}

// flowEncoding rejects a final quantum whose unused bits are not zero.
// A 32-byte HMAC uses 43 raw-base64url characters, and the last of those
// carries only four significant bits.
var flowEncoding = base64.RawURLEncoding.Strict()

// decodeFlowPart accepts only the canonical encoding of its decoded bytes.
// Strict mode rejects non-zero unused bits. Re-encoding also rejects
// characters that strict mode still skips, such as CR and LF.
func decodeFlowPart(encoded string) ([]byte, bool) {
	decoded, err := flowEncoding.DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return nil, false
	}
	return decoded, true
}
