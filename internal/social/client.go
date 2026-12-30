package social

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bravo68web/atrium/internal/telemetry"
)

const maxBody = 1 << 20

// Profile is the identity returned by an upstream provider.
type Profile struct {
	Subject       string
	Email         string
	EmailVerified bool
	Username      string
	GivenName     string
	FamilyName    string
}

type tokenResult struct {
	AccessToken string
	IDToken     string
}

// Client talks to upstream OAuth providers. Discovery documents are cached for the process.
type Client struct {
	HTTP *http.Client
	mu   sync.Mutex
	docs map[string]discovery
}

type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// DiscoveryDocument is an OpenID provider configuration.
type DiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// DiscoverIssuer loads /.well-known/openid-configuration for an issuer.
// http is accepted only for localhost.
func DiscoverIssuer(ctx context.Context, issuer string) (DiscoveryDocument, error) {
	defer telemetry.Step("social.DiscoverIssuer")()
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.User != nil {
		return DiscoveryDocument{}, fmt.Errorf("issuer must be an absolute URL")
	}
	host := u.Hostname()
	localHTTP := u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1")
	if u.Scheme != "https" && !localHTTP {
		return DiscoveryDocument{}, fmt.Errorf("issuer must use https")
	}
	doc, err := NewClient(nil).discovery(ctx, issuer)
	if err != nil {
		return DiscoveryDocument{}, err
	}
	return DiscoveryDocument(doc), nil
}

// NewClient returns a client that times out at 10 seconds and does not follow redirects.
func NewClient(httpClient *http.Client) *Client {
	defer telemetry.Step("social.NewClient")()
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Client{HTTP: httpClient, docs: map[string]discovery{}}
}

// Prepare fills discovery endpoints onto p.
func (c *Client) Prepare(ctx context.Context, p Resolved) (Resolved, error) {
	defer telemetry.Step("social.Client.Prepare")()
	if !p.Discover {
		return p, nil
	}
	doc, err := c.discovery(ctx, p.Issuer)
	if err != nil {
		return Resolved{}, err
	}
	if p.Authorization == "" {
		p.Authorization = doc.AuthorizationEndpoint
	}
	if p.Token == "" {
		p.Token = doc.TokenEndpoint
	}
	if p.Userinfo == "" {
		p.Userinfo = doc.UserinfoEndpoint
	}
	if doc.Issuer != "" {
		p.Issuer = strings.TrimRight(doc.Issuer, "/")
	}
	p.jwks = doc.JWKSURI
	return p, nil
}

// Exchange trades an authorization code for tokens. Upstream tokens are not stored by the caller.
func (c *Client) Exchange(ctx context.Context, p Resolved, redirectURI, code, verifier string) (tokenResult, error) {
	defer telemetry.Step("social.Client.Exchange")()
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", p.ClientID)
	form.Set("client_secret", p.ClientSecret)
	if p.UsePKCE && verifier != "" {
		form.Set("code_verifier", verifier)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResult{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "atrium")
	res, err := c.do(req)
	if err != nil {
		return tokenResult{}, err
	}
	var body struct {
		AccessToken      string `json:"access_token"`
		IDToken          string `json:"id_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(res, &body); err != nil {
		return tokenResult{}, fmt.Errorf("token response: %w", err)
	}
	if body.Error != "" || body.AccessToken == "" && body.IDToken == "" {
		return tokenResult{}, fmt.Errorf("token endpoint rejected the code")
	}
	return tokenResult{AccessToken: body.AccessToken, IDToken: body.IDToken}, nil
}

// Profile loads the upstream account. ID tokens are verified when the provider uses them.
func (c *Client) Profile(ctx context.Context, p Resolved, redirectURI string, tok tokenResult, nonce string) (Profile, error) {
	defer telemetry.Step("social.Client.Profile")()
	claims := map[string]any{}
	if p.UseIDToken {
		if tok.IDToken == "" {
			return Profile{}, fmt.Errorf("identity provider did not return an id token")
		}
		parsed, err := verifyIDToken(ctx, c, p.jwks, tok.IDToken, p.Issuer, p.ClientID, nonce)
		if err != nil {
			return Profile{}, err
		}
		claims = parsed
	}
	if tok.AccessToken != "" && (p.Userinfo != "" && (!p.UseIDToken || stringClaim(claims, p.EmailField) == "")) {
		info, err := c.userinfo(ctx, p.Userinfo, tok.AccessToken)
		if err != nil {
			return Profile{}, err
		}
		for k, v := range info {
			if _, ok := claims[k]; !ok {
				claims[k] = v
			}
		}
	}
	if p.Type == "github" {
		// /user returns the public profile address and does not send
		// email_verified. Only /user/emails can prove an address, including
		// when the public address is already present. Drop any claim /user
		// sent so an unconfirmed address cannot pass the verified-email gate.
		delete(claims, "email_verified")
		if p.Emails != "" && tok.AccessToken != "" {
			email, verified := c.githubEmail(ctx, p.Emails, tok.AccessToken, stringClaim(claims, p.EmailField))
			if verified && email != "" {
				claims[p.EmailField] = email
				claims["email_verified"] = true
			}
		}
	}
	subject := stringClaim(claims, p.SubjectField)
	if subject == "" {
		subject = stringClaim(claims, "sub")
	}
	if subject == "" {
		subject = stringClaim(claims, "id")
	}
	if subject == "" {
		return Profile{}, fmt.Errorf("identity provider did not return a subject")
	}
	email := stringClaim(claims, p.EmailField)
	given := stringClaim(claims, "given_name")
	family := stringClaim(claims, "family_name")
	if given == "" && family == "" {
		given, family = splitName(stringClaim(claims, "name"))
	}
	verified := false
	if p.Type == "github" {
		verified = boolClaim(claims, "email_verified")
	} else if p.EmailVerifiedField != "" {
		verified = boolClaim(claims, p.EmailVerifiedField)
	}
	if p.Type == "facebook" {
		verified = false
	}
	return Profile{
		Subject:       subject,
		Email:         email,
		EmailVerified: verified && email != "",
		Username:      stringClaim(claims, p.UsernameField),
		GivenName:     given,
		FamilyName:    family,
	}, nil
}

func (c *Client) discovery(ctx context.Context, issuer string) (discovery, error) {
	defer telemetry.Step("social.Client.discovery")()
	issuer = strings.TrimRight(issuer, "/")
	c.mu.Lock()
	if doc, ok := c.docs[issuer]; ok {
		c.mu.Unlock()
		return doc, nil
	}
	c.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return discovery{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "atrium")
	raw, err := c.do(req)
	if err != nil {
		return discovery{}, err
	}
	var doc discovery
	if err := json.Unmarshal(raw, &doc); err != nil {
		return discovery{}, fmt.Errorf("discovery: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return discovery{}, fmt.Errorf("discovery document is missing endpoints")
	}
	c.mu.Lock()
	c.docs[issuer] = doc
	c.mu.Unlock()
	return doc, nil
}

func (c *Client) userinfo(ctx context.Context, endpoint, accessToken string) (map[string]any, error) {
	defer telemetry.Step("social.Client.userinfo")()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "atrium")
	raw, err := c.do(req)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	return out, nil
}

// githubEmail returns an address only when GitHub lists it with verified=true.
// publicEmail is the /user profile address. When GitHub confirms that same
// address, it is the one returned, even if another address is primary.
// Otherwise the verified primary, then any verified address, is used.
// An unverified public address is never returned.
func (c *Client) githubEmail(ctx context.Context, endpoint, accessToken, publicEmail string) (string, bool) {
	defer telemetry.Step("social.Client.githubEmail")()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "atrium")
	raw, err := c.do(req)
	if err != nil {
		return "", false
	}
	var rows []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return "", false
	}
	publicEmail = strings.TrimSpace(publicEmail)
	var confirmedPublic, primary, fallback string
	for _, row := range rows {
		email := strings.TrimSpace(row.Email)
		if email == "" || !row.Verified {
			continue
		}
		if publicEmail != "" && confirmedPublic == "" && strings.EqualFold(email, publicEmail) {
			confirmedPublic = email
		}
		if row.Primary && primary == "" {
			primary = email
		}
		if fallback == "" {
			fallback = email
		}
	}
	switch {
	case confirmedPublic != "":
		return confirmedPublic, true
	case primary != "":
		return primary, true
	case fallback != "":
		return fallback, true
	default:
		return "", false
	}
}

func (c *Client) do(req *http.Request) ([]byte, error) {
	defer telemetry.Step("social.Client.do")()
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("upstream response is too large")
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream returned %d", res.StatusCode)
	}
	return body, nil
}

func stringClaim(claims map[string]any, field string) string {
	defer telemetry.Step("social.stringClaim")()
	if field == "" || claims == nil {
		return ""
	}
	switch v := claims[field].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case float64:
		return fmt.Sprintf("%.0f", v)
	default:
		return ""
	}
}

func boolClaim(claims map[string]any, field string) bool {
	defer telemetry.Step("social.boolClaim")()
	v, ok := claims[field]
	if !ok {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}

func splitName(name string) (string, string) {
	defer telemetry.Step("social.splitName")()
	parts := strings.Fields(strings.TrimSpace(name))
	if len(parts) == 0 {
		return "", ""
	}
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], strings.Join(parts[1:], " ")
}
