package social

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bravo68web/atrium/internal/config"
)

func TestGitLabPreset(t *testing.T) {
	p, err := Resolve(config.SocialProvider{ID: "gl", Type: "gitlab"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Issuer != "https://gitlab.com" || p.Authorization != "https://gitlab.com/oauth/authorize" || p.Token != "https://gitlab.com/oauth/token" || p.Userinfo != "https://gitlab.com/oauth/userinfo" {
		t.Fatalf("gitlab endpoints %+v", p)
	}
	if p.SubjectField != "sub" || p.UsernameField != "preferred_username" || len(p.Scopes) != 3 {
		t.Fatalf("gitlab profile %+v", p)
	}
}

func TestDiscoverIssuer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "http://127.0.0.1",
			"authorization_endpoint": "https://idp.example/authorize",
			"token_endpoint":         "https://idp.example/token",
			"userinfo_endpoint":      "https://idp.example/userinfo",
			"jwks_uri":               "https://idp.example/jwks",
		})
	}))
	defer srv.Close()
	doc, err := DiscoverIssuer(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if doc.AuthorizationEndpoint != "https://idp.example/authorize" || doc.TokenEndpoint != "https://idp.example/token" || doc.UserinfoEndpoint != "https://idp.example/userinfo" {
		t.Fatalf("%+v", doc)
	}
	if _, err := DiscoverIssuer(context.Background(), "http://idp.example"); err == nil {
		t.Fatal("expected a non-local http issuer to be rejected")
	}
}

func TestFacebookAuthorizeSkipsPKCE(t *testing.T) {
	p, err := Resolve(config.SocialProvider{ID: "facebook", Type: "facebook", ClientID: "cid"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := AuthorizeURL(p, "https://app.example/cb", "state", "nonce", "challenge")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "code_challenge") {
		t.Fatalf("facebook url has pkce: %s", raw)
	}
	if !strings.Contains(raw, "client_id=cid") || !strings.Contains(raw, "state=state") {
		t.Fatalf("url = %s", raw)
	}
}

func TestIDTokenProfile(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := map[string]any{"keys": []any{rsaJWK(&key.PublicKey, "k1")}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer srv.Close()

	claims := jwt.MapClaims{
		"iss":            "https://issuer.example",
		"aud":            "cid",
		"exp":            time.Now().Add(time.Hour).Unix(),
		"iat":            time.Now().Unix(),
		"sub":            "subject-1",
		"nonce":          "nonce-1",
		"email":          "ada@example.com",
		"email_verified": true,
		"name":           "Ada Lovelace",
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "k1"
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	p := Resolved{
		Type: "oidc", ClientID: "cid", Issuer: "https://issuer.example",
		UseIDToken: true, jwks: srv.URL, SubjectField: "sub", EmailField: "email",
		EmailVerifiedField: "email_verified",
	}
	profile, err := NewClient(srv.Client()).Profile(context.Background(), p, "", tokenResult{IDToken: raw}, "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if profile.Subject != "subject-1" || profile.Email != "ada@example.com" || !profile.EmailVerified {
		t.Fatalf("profile = %+v", profile)
	}
	if profile.GivenName != "Ada" || profile.FamilyName != "Lovelace" {
		t.Fatalf("name = %s %s", profile.GivenName, profile.FamilyName)
	}
	if _, err := NewClient(srv.Client()).Profile(context.Background(), p, "", tokenResult{IDToken: raw}, "other"); err == nil {
		t.Fatal("expected nonce mismatch")
	}
}

func rsaJWK(pub *rsa.PublicKey, kid string) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"kid": kid,
		"alg": "RS256",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// GitHub /user includes a public profile email and never sends email_verified.
// The address is verified only when /user/emails says so, and that call still
// happens when the public email is already present.
func TestGitHubEmailVerifiedOnlyFromEmailsEndpoint(t *testing.T) {
	cases := []struct {
		name         string
		user         map[string]any
		emails       any
		emailsStatus int
		wantEmail    string
		wantVerified bool
	}{
		{
			name: "verified public email",
			user: map[string]any{"id": 42, "login": "ada", "email": "ada@example.com"},
			emails: []map[string]any{
				{"email": "ada@example.com", "primary": true, "verified": true},
			},
			wantEmail: "ada@example.com", wantVerified: true,
		},
		{
			name: "verified public email wins over a different primary",
			user: map[string]any{"id": 42, "login": "ada", "email": "public@example.com"},
			emails: []map[string]any{
				{"email": "primary@example.com", "primary": true, "verified": true},
				{"email": "public@example.com", "primary": false, "verified": true},
			},
			wantEmail: "public@example.com", wantVerified: true,
		},
		{
			name: "public email casing follows the verified emails row",
			user: map[string]any{"id": 42, "login": "ada", "email": "Ada@Example.com"},
			emails: []map[string]any{
				{"email": "ada@example.com", "primary": true, "verified": true},
			},
			wantEmail: "ada@example.com", wantVerified: true,
		},
		{
			name: "private profile uses the verified primary",
			user: map[string]any{"id": 42, "login": "ada", "email": nil},
			emails: []map[string]any{
				{"email": "ada@example.com", "primary": true, "verified": true},
				{"email": "other@example.com", "primary": false, "verified": true},
			},
			wantEmail: "ada@example.com", wantVerified: true,
		},
		{
			name: "unverified public email is not confirmed by a forged user claim",
			user: map[string]any{"id": 42, "login": "ada", "email": "ada@example.com", "email_verified": true},
			emails: []map[string]any{
				{"email": "ada@example.com", "primary": true, "verified": false},
			},
			wantEmail: "ada@example.com", wantVerified: false,
		},
		{
			name: "unverified public email does not replace a different verified address",
			user: map[string]any{"id": 42, "login": "ada", "email": "victim@example.com", "email_verified": true},
			emails: []map[string]any{
				{"email": "victim@example.com", "primary": true, "verified": false},
				{"email": "ada@example.com", "primary": false, "verified": true},
			},
			wantEmail: "ada@example.com", wantVerified: true,
		},
		{
			name:         "emails endpoint failure leaves the public address unverified",
			user:         map[string]any{"id": 42, "login": "ada", "email": "ada@example.com", "email_verified": true},
			emailsStatus: http.StatusBadGateway,
			wantEmail:    "ada@example.com", wantVerified: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var emailHits int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer tok" {
					http.Error(w, "no token", http.StatusUnauthorized)
					return
				}
				switch r.URL.Path {
				case "/user":
					_ = json.NewEncoder(w).Encode(tc.user)
				case "/user/emails":
					emailHits++
					if tc.emailsStatus != 0 {
						http.Error(w, "emails down", tc.emailsStatus)
						return
					}
					_ = json.NewEncoder(w).Encode(tc.emails)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			p, err := Resolve(config.SocialProvider{
				ID: "github", Type: "github", ClientID: "cid", ClientSecret: "sec",
				AuthorizationEndpoint: srv.URL + "/authorize",
				TokenEndpoint:         srv.URL + "/token",
				UserinfoEndpoint:      srv.URL + "/user",
			})
			if err != nil {
				t.Fatal(err)
			}
			if p.Emails != srv.URL+"/user/emails" {
				t.Fatalf("emails endpoint = %s", p.Emails)
			}
			profile, err := NewClient(srv.Client()).Profile(context.Background(), p, "", tokenResult{AccessToken: "tok"}, "")
			if err != nil {
				t.Fatal(err)
			}
			if emailHits != 1 {
				t.Fatalf("/user/emails calls = %d, want 1", emailHits)
			}
			if profile.Subject != "42" || profile.Email != tc.wantEmail || profile.EmailVerified != tc.wantVerified {
				t.Fatalf("profile = %+v, want email %q verified %v", profile, tc.wantEmail, tc.wantVerified)
			}
		})
	}
}
