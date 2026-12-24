// Package dcrpolicy is the metadata check for POST /oauth/register.
// Registration stays under registration.dcr_enabled. These rules apply only
// while that flag is on. Admin-created clients do not pass through here.
package dcrpolicy

import (
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	RedirectURIMaxLength = 2048
	MaxRedirects         = 10
	allowlistMaxLength   = 8000
	limiterBucketCap     = 4096

	RateLimitMaxDefault      = 10
	RateLimitWindowMSDefault = 60000
	RateLimitMaxCeiling      = 10000
	RateLimitWindowMSCeiling = 86400000
	RateLimitWindowMSFloor   = 1000

	// RegistrationObjectDescription is the RFC 7591 error for a body that is not an object.
	RegistrationObjectDescription = "Registration request must be a JSON object."
)

// Rejection is an RFC 7591 client registration error.
type Rejection struct {
	Status            int
	Error             string
	Description       string
	RetryAfterSeconds int
}

// Metadata is the registration fields this policy accepts.
type Metadata struct {
	RedirectURIs []string
}

// Decision is one rate-limit check for a client address.
type Decision struct {
	OK                bool
	RetryAfterSeconds int
}

type bucket struct {
	start time.Time
	count int
}

// Limiter is a fixed window keyed by client address.
// It lives in this process. A restart clears it, and it is not shared
// with another process.
type Limiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	buckets map[string]bucket
}

func invalidRedirect(description string) *Rejection {
	return &Rejection{Status: 400, Error: "invalid_redirect_uri", Description: description}
}

func invalidMetadata(description string) *Rejection {
	return &Rejection{Status: 400, Error: "invalid_client_metadata", Description: description}
}

func hasControlOrSpace(value string) bool {
	for _, r := range value {
		if r <= 32 || r == 127 {
			return true
		}
	}
	return false
}

func shapeIssue(raw string) *Rejection {
	if raw == "" || strings.TrimSpace(raw) == "" {
		return invalidRedirect("Redirect URI must be an absolute http or https URL.")
	}
	if len(raw) > RedirectURIMaxLength {
		return invalidRedirect("Redirect URI is too long.")
	}
	if strings.Contains(raw, "#") {
		return invalidRedirect("Redirect URI must not include a fragment.")
	}
	if strings.Contains(raw, "*") {
		return invalidRedirect("Redirect URI must not include a wildcard.")
	}
	if strings.Contains(raw, "\\") || hasControlOrSpace(raw) {
		return invalidRedirect("Redirect URI must be an absolute http or https URL.")
	}
	if !strings.Contains(raw, ":") {
		return invalidRedirect("Redirect URI must be an absolute http or https URL.")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" {
		return invalidRedirect("Redirect URI must be an absolute http or https URL.")
	}
	if parsed.User != nil {
		return invalidRedirect("Redirect URI must not include a username or password.")
	}
	if parsed.Fragment != "" || parsed.RawFragment != "" {
		return invalidRedirect("Redirect URI must not include a fragment.")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return invalidRedirect("Redirect URI must use https, or http on a loopback address (localhost, 127.0.0.1, or [::1]).")
	}
	if parsed.Hostname() == "" {
		return invalidRedirect("Redirect URI must be an absolute http or https URL.")
	}
	if parsed.Port() == "0" {
		return invalidRedirect("Redirect URI port is not allowed.")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || host == "127.0.0.1" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return false
	}
	return ip.Equal(net.IPv6loopback)
}

func formatCanonical(parsed *url.URL) string {
	host := strings.ToLower(parsed.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			host = v4.String()
		} else {
			host = "[" + ip.String() + "]"
		}
	}
	port := parsed.Port()
	if (parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443") {
		port = ""
	}
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	var b strings.Builder
	b.WriteString(parsed.Scheme)
	b.WriteString("://")
	b.WriteString(host)
	if port != "" {
		b.WriteByte(':')
		b.WriteString(port)
	}
	b.WriteString(path)
	if parsed.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(parsed.RawQuery)
	}
	return b.String()
}

func canonicalURL(raw string) (string, *Rejection) {
	if issue := shapeIssue(raw); issue != nil {
		return "", issue
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", invalidRedirect("Redirect URI must be an absolute http or https URL.")
	}
	return formatCanonical(parsed), nil
}

// CanonicalAllowlistEntry returns the stored form of one allow-list entry.
// An entry that is not https, and not loopback http or https, is empty.
func CanonicalAllowlistEntry(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	canon, issue := canonicalURL(raw)
	if issue != nil {
		return ""
	}
	parsed, err := url.Parse(canon)
	if err != nil {
		return ""
	}
	if parsed.Scheme != "https" && !isLoopbackHost(parsed.Hostname()) {
		return ""
	}
	return canon
}

// AllowlistIssue reports a bad registration.dcr_redirect_allowlist.
// An empty list is valid.
func AllowlistIssue(entries []string) string {
	const message = "registration.dcr_redirect_allowlist entries must be exact https callbacks, or http(s) on localhost, 127.0.0.1, or [::1]."
	total := 0
	for _, entry := range entries {
		total += len(entry)
		if strings.TrimSpace(entry) == "" || CanonicalAllowlistEntry(entry) == "" {
			return message
		}
	}
	if total > allowlistMaxLength {
		return "registration.dcr_redirect_allowlist is too long."
	}
	return ""
}

func allowlistSet(entries []string) map[string]struct{} {
	set := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		canon := CanonicalAllowlistEntry(entry)
		if canon != "" {
			set[canon] = struct{}{}
		}
	}
	return set
}

// ValidateRedirect reports why raw is not a registration redirect.
// A nil result means the URI is allowed.
func ValidateRedirect(raw string, allowlist []string) *Rejection {
	canon, issue := canonicalURL(raw)
	if issue != nil {
		return issue
	}
	parsed, err := url.Parse(canon)
	if err != nil {
		return invalidRedirect("Redirect URI must be an absolute http or https URL.")
	}
	if isLoopbackHost(parsed.Hostname()) {
		return nil
	}
	if parsed.Scheme == "https" {
		if _, ok := allowlistSet(allowlist)[canon]; ok {
			return nil
		}
		return invalidRedirect("Redirect URI is not on the allowed callback list.")
	}
	return invalidRedirect("Redirect URI must use https, or http on a loopback address (localhost, 127.0.0.1, or [::1]).")
}

func skipsConsent(record map[string]any) bool {
	if record["skip_consent"] == true {
		return true
	}
	if record["consent_required"] == false {
		return true
	}
	if record["require_consent"] == false {
		return true
	}
	return record["prompt"] == "none"
}

// ReviewMetadata checks consent, redirects, and the token auth method.
// PKCE is enforced later, at the authorization endpoint, for clients stored from this path.
func ReviewMetadata(record map[string]any, allowlist []string) (Metadata, *Rejection) {
	if record == nil {
		return Metadata{}, invalidMetadata(RegistrationObjectDescription)
	}
	if skipsConsent(record) {
		return Metadata{}, invalidMetadata("Consent is required and cannot be skipped.")
	}
	redirects, ok := record["redirect_uris"].([]any)
	if !ok || len(redirects) == 0 {
		return Metadata{}, invalidRedirect("redirect_uris is required and must list at least one callback.")
	}
	if len(redirects) > MaxRedirects {
		return Metadata{}, invalidRedirect("redirect_uris lists too many callbacks.")
	}
	accepted := make([]string, 0, len(redirects))
	seen := map[string]struct{}{}
	for _, entry := range redirects {
		raw, isString := entry.(string)
		if !isString {
			return Metadata{}, invalidRedirect("Each redirect URI must be a string.")
		}
		if issue := ValidateRedirect(raw, allowlist); issue != nil {
			return Metadata{}, issue
		}
		canon, issue := canonicalURL(raw)
		if issue != nil {
			return Metadata{}, issue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		accepted = append(accepted, canon)
	}
	method, present := record["token_endpoint_auth_method"]
	if !present || method == nil || method == "" {
		return Metadata{}, invalidMetadata("token_endpoint_auth_method is required and must be none.")
	}
	if method != "none" {
		return Metadata{}, invalidMetadata("token_endpoint_auth_method must be none. Public clients do not use a client secret.")
	}
	return Metadata{RedirectURIs: accepted}, nil
}

// NewLimiter builds an in-process fixed window.
func NewLimiter(max int, window time.Duration) *Limiter {
	if max < 1 {
		max = 1
	}
	if window <= 0 {
		window = time.Millisecond
	}
	return &Limiter{max: max, window: window, buckets: map[string]bucket{}}
}

// Reset drops every address. Tests use it.
func (l *Limiter) Reset() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buckets = map[string]bucket{}
}

func (l *Limiter) sweep(now time.Time) {
	for key, item := range l.buckets {
		if now.Sub(item.start) >= l.window {
			delete(l.buckets, key)
		}
	}
}

func retrySeconds(wait time.Duration) int {
	if wait < 0 {
		wait = 0
	}
	seconds := int((wait + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return seconds
}

// RateLimited is the rejection for a full window.
func RateLimited(seconds int) *Rejection {
	if seconds < 1 {
		seconds = 1
	}
	return &Rejection{
		Status:            429,
		Error:             "too_many_requests",
		Description:       "Too many registration attempts from this address. Try again later.",
		RetryAfterSeconds: seconds,
	}
}

// Take records one attempt for ip at now.
func (l *Limiter) Take(ip string, now time.Time) Decision {
	if l == nil {
		return Decision{OK: true}
	}
	key := strings.ToLower(strings.TrimSpace(ip))
	if key == "" {
		key = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	current, found := l.buckets[key]
	if !found || now.Sub(current.start) >= l.window {
		if !found && len(l.buckets) >= limiterBucketCap {
			l.sweep(now)
		}
		if _, still := l.buckets[key]; !still && len(l.buckets) >= limiterBucketCap {
			return Decision{RetryAfterSeconds: retrySeconds(l.window)}
		}
		l.buckets[key] = bucket{start: now, count: 1}
		return Decision{OK: true}
	}
	if current.count >= l.max {
		remain := l.window - now.Sub(current.start)
		return Decision{RetryAfterSeconds: retrySeconds(remain)}
	}
	current.count++
	l.buckets[key] = current
	return Decision{OK: true}
}
