package dcrpolicy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRedirectAcceptsLoopback(t *testing.T) {
	for _, uri := range []string{
		"http://127.0.0.1:6274/callback",
		"http://127.0.0.1/callback",
		"http://localhost:1/cb",
		"http://LOCALHOST/cb",
		"http://[::1]:65535/oauth/callback",
		"http://[::1]/cb",
		"http://[0:0:0:0:0:0:0:1]:9/cb",
		"https://localhost:8443/cb",
		"https://127.0.0.1/cb",
		"https://[::1]:443/cb",
	} {
		if issue := ValidateRedirect(uri, nil); issue != nil {
			t.Fatalf("%s: %s", uri, issue.Description)
		}
	}
}

func TestRedirectCanonicalForm(t *testing.T) {
	meta, issue := ReviewMetadata(map[string]any{
		"redirect_uris":              []any{"http://LOCALHOST/cb", "http://[0:0:0:0:0:0:0:1]:9/cb", "https://[::1]:443/cb"},
		"token_endpoint_auth_method": "none",
	}, nil)
	if issue != nil {
		t.Fatal(issue.Description)
	}
	if strings.Join(meta.RedirectURIs, " ") != "http://localhost/cb http://[::1]:9/cb https://[::1]/cb" {
		t.Fatalf("canonical %v", meta.RedirectURIs)
	}
}

func TestRedirectAllowlist(t *testing.T) {
	allow := []string{"https://app.example/cb", "https://client.example/oauth/callback"}
	if issue := ValidateRedirect("https://app.example/cb", allow); issue != nil {
		t.Fatal(issue.Description)
	}
	if issue := ValidateRedirect("https://APP.example/cb", allow); issue != nil {
		t.Fatal(issue.Description)
	}
	if issue := ValidateRedirect("https://app.example:443/cb", allow); issue != nil {
		t.Fatal(issue.Description)
	}
	if issue := ValidateRedirect("https://client.example/oauth/callback", allow); issue != nil {
		t.Fatal(issue.Description)
	}
	slash := ValidateRedirect("https://app.example/cb/", allow)
	if slash == nil || slash.Error != "invalid_redirect_uri" {
		t.Fatalf("trailing slash %+v", slash)
	}
	query := ValidateRedirect("https://app.example/cb?x=1", allow)
	if query == nil || query.Description != "Redirect URI is not on the allowed callback list." {
		t.Fatalf("query %+v", query)
	}
	other := ValidateRedirect("https://other.example/cb", allow)
	if other == nil || other.Description != "Redirect URI is not on the allowed callback list." {
		t.Fatalf("other %+v", other)
	}
	parsed := []string{}
	for _, part := range strings.Split("https://app.example/cb, http://127.0.0.1:6274/callback", ",") {
		parsed = append(parsed, CanonicalAllowlistEntry(strings.TrimSpace(part)))
	}
	if parsed[0] != "https://app.example/cb" || parsed[1] != "http://127.0.0.1:6274/callback" {
		t.Fatalf("parsed %v", parsed)
	}
}

func TestRedirectRejectsPublicHTTPAndUnsafeForms(t *testing.T) {
	allow := []string{"https://app.example/cb"}
	for _, uri := range []string{"http://app.example/cb", "http://10.1.2.3/cb", "http://localhost.example/cb", "http://127.0.0.2/cb"} {
		issue := ValidateRedirect(uri, append(allow, "http://app.example/cb"))
		if issue == nil || issue.Error != "invalid_redirect_uri" {
			t.Fatalf("%s %+v", uri, issue)
		}
		if issue.Description != "Redirect URI must use https, or http on a loopback address (localhost, 127.0.0.1, or [::1])." {
			t.Fatalf("%s %s", uri, issue.Description)
		}
	}
	if CanonicalAllowlistEntry("http://app.example/cb") != "" {
		t.Fatal("public http entered the allow list")
	}
	for _, uri := range []string{"http://127.0.0.1:8080/cb#frag", "https://app.example/cb#x"} {
		issue := ValidateRedirect(uri, allow)
		if issue == nil || issue.Description != "Redirect URI must not include a fragment." {
			t.Fatalf("fragment %s %+v", uri, issue)
		}
	}
	for _, uri := range []string{"https://*.example.com/cb", "http://127.0.0.1:*/cb", "https://app.example/cb/*"} {
		issue := ValidateRedirect(uri, []string{"https://*.example.com/cb", "https://app.example/cb/*"})
		if issue == nil || issue.Description != "Redirect URI must not include a wildcard." {
			t.Fatalf("wildcard %s %+v", uri, issue)
		}
	}
	if got := ValidateRedirect("javascript:alert(1)", allow); got == nil || !strings.Contains(got.Description, "loopback") {
		t.Fatalf("javascript %+v", got)
	}
	if got := ValidateRedirect("not a url", allow); got == nil || !strings.Contains(got.Description, "absolute http or https URL") {
		t.Fatalf("not a url %+v", got)
	}
	for _, uri := range []string{"data:text/html,hi", "file:///tmp/cb", "", "/callback", "http://user:pass@127.0.0.1/cb", "http://127.0.0.1:0/cb", "http://127.0.0.1/a b", "http://127.0.0.1/a\\b"} {
		if ValidateRedirect(uri, allow) == nil {
			t.Fatalf("accepted %q", uri)
		}
	}
	long := "http://127.0.0.1/" + strings.Repeat("a", RedirectURIMaxLength)
	if got := ValidateRedirect(long, nil); got == nil || got.Description != "Redirect URI is too long." {
		t.Fatalf("length %+v", got)
	}
}

func TestReviewMetadataAuthAndConsent(t *testing.T) {
	ok, issue := ReviewMetadata(map[string]any{
		"redirect_uris":              []any{"http://127.0.0.1:6274/callback"},
		"token_endpoint_auth_method": "none",
		"skip_consent":               false,
		"consent_required":           true,
	}, nil)
	if issue != nil || len(ok.RedirectURIs) != 1 {
		t.Fatalf("accepted %+v %+v", ok, issue)
	}
	for _, record := range []map[string]any{
		{"redirect_uris": []any{"http://127.0.0.1/cb"}, "token_endpoint_auth_method": "client_secret_basic"},
		{"redirect_uris": []any{"http://127.0.0.1/cb"}},
		{"redirect_uris": []any{"http://127.0.0.1/cb"}, "token_endpoint_auth_method": ""},
	} {
		_, rej := ReviewMetadata(record, nil)
		if rej == nil || rej.Error != "invalid_client_metadata" || rej.Status != 400 {
			t.Fatalf("auth %+v", rej)
		}
	}
	missing, missingRej := ReviewMetadata(map[string]any{
		"redirect_uris": []any{"http://127.0.0.1/cb"},
	}, nil)
	_ = missing
	if missingRej == nil || missingRej.Description != "token_endpoint_auth_method is required and must be none." {
		t.Fatalf("missing auth %+v", missingRej)
	}
	basic, basicRej := ReviewMetadata(map[string]any{
		"redirect_uris":              []any{"http://127.0.0.1/cb"},
		"token_endpoint_auth_method": "client_secret_basic",
	}, nil)
	_ = basic
	if basicRej == nil || basicRej.Description != "token_endpoint_auth_method must be none. Public clients do not use a client secret." {
		t.Fatalf("basic %+v", basicRej)
	}
	for _, record := range []map[string]any{
		{"redirect_uris": []any{"http://127.0.0.1/cb"}, "token_endpoint_auth_method": "none", "skip_consent": true},
		{"redirect_uris": []any{"http://127.0.0.1/cb"}, "token_endpoint_auth_method": "none", "consent_required": false},
		{"redirect_uris": []any{"http://127.0.0.1/cb"}, "token_endpoint_auth_method": "none", "require_consent": false},
		{"redirect_uris": []any{"http://127.0.0.1/cb"}, "token_endpoint_auth_method": "none", "prompt": "none"},
	} {
		_, rej := ReviewMetadata(record, nil)
		if rej == nil || rej.Description != "Consent is required and cannot be skipped." {
			t.Fatalf("consent %+v", rej)
		}
	}
	_, badList := ReviewMetadata(map[string]any{
		"redirect_uris":              []any{"http://127.0.0.1:1/ok", "http://public.example/cb"},
		"token_endpoint_auth_method": "none",
	}, nil)
	if badList == nil || badList.Error != "invalid_redirect_uri" {
		t.Fatalf("mixed %+v", badList)
	}
	tooMany := make([]any, MaxRedirects+1)
	for i := range tooMany {
		tooMany[i] = "http://127.0.0.1/cb"
	}
	_, tooManyRej := ReviewMetadata(map[string]any{
		"redirect_uris":              tooMany,
		"token_endpoint_auth_method": "none",
	}, nil)
	if tooManyRej == nil || tooManyRej.Description != "redirect_uris lists too many callbacks." {
		t.Fatalf("count %+v", tooManyRej)
	}
}

func TestAllowlistConfig(t *testing.T) {
	if AllowlistIssue(nil) != "" || AllowlistIssue([]string{}) != "" {
		t.Fatal("empty allow list should be valid")
	}
	if AllowlistIssue([]string{"https://app.example/cb", "http://127.0.0.1:6274/callback"}) != "" {
		t.Fatal("valid allow list rejected")
	}
	if !strings.Contains(AllowlistIssue([]string{"javascript:alert(1)"}), "dcr_redirect_allowlist") {
		t.Fatal("scheme")
	}
	if !strings.Contains(AllowlistIssue([]string{"http://public.example/cb"}), "https callbacks") {
		t.Fatal("public http")
	}
}

func TestRateLimitWindow(t *testing.T) {
	limiter := NewLimiter(2, time.Second)
	start := time.Unix(1_000, 0)
	if !limiter.Take("203.0.113.8", start).OK {
		t.Fatal("first")
	}
	if !limiter.Take("203.0.113.8", start.Add(10*time.Millisecond)).OK {
		t.Fatal("second")
	}
	blocked := limiter.Take("203.0.113.8", start.Add(20*time.Millisecond))
	if blocked.OK || blocked.RetryAfterSeconds < 1 {
		t.Fatalf("blocked %+v", blocked)
	}
	if !limiter.Take("203.0.113.9", start.Add(20*time.Millisecond)).OK {
		t.Fatal("other address should have its own window")
	}
	if !limiter.Take("203.0.113.8", start.Add(time.Second)).OK {
		t.Fatal("window did not reset")
	}
	if !limiter.Take("  ", start).OK {
		t.Fatal("blank address")
	}
	full := NewLimiter(1, time.Second)
	for i := 0; i < limiterBucketCap; i++ {
		if !full.Take(fmt.Sprintf("addr-%d", i), start).OK {
			t.Fatalf("fill %d", i)
		}
	}
	closed := full.Take("brand-new-address", start)
	if closed.OK {
		t.Fatal("full table accepted another address")
	}
}
