package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

// CIMDDocument is a Client ID Metadata Document.
type CIMDDocument struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	Scope                   string   `json:"scope"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	LogoURI                 string   `json:"logo_uri"`
	ClientURI               string   `json:"client_uri"`
	TOSURI                  string   `json:"tos_uri"`
	PolicyURI               string   `json:"policy_uri"`
}

// CIMDURLError is why a client_id is not a metadata document URL.
type CIMDURLError string

func (e CIMDURLError) Error() string { return string(e) }

// ParseCIMDURL reports whether raw is an HTTPS metadata document URL.
func ParseCIMDURL(raw string) (*url.URL, error) {
	defer telemetry.Step("service.ParseCIMDURL")()
	if raw == "" {
		return nil, CIMDURLError("client_id is not a metadata document URL")
	}
	if strings.Contains(raw, "#") {
		return nil, CIMDURLError("metadata document URL must not include a fragment")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, CIMDURLError("client_id is not a metadata document URL")
	}
	if parsed.User != nil {
		return nil, CIMDURLError("metadata document URL must not include a username or password")
	}
	if parsed.Fragment != "" || parsed.RawFragment != "" {
		return nil, CIMDURLError("metadata document URL must not include a fragment")
	}
	path := parsed.EscapedPath()
	if path == "" {
		return nil, CIMDURLError("metadata document URL must include a path")
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return nil, CIMDURLError("metadata document URL must not include dot path segments")
		}
	}
	return parsed, nil
}

// IsCIMDURL reports whether raw is shaped like a Client ID Metadata Document URL.
func IsCIMDURL(raw string) bool {
	defer telemetry.Step("service.IsCIMDURL")()
	_, err := ParseCIMDURL(raw)
	return err == nil
}

// ParseCIMDDocument validates a metadata JSON object for clientID.
func ParseCIMDDocument(raw []byte, clientID string) (*CIMDDocument, error) {
	defer telemetry.Step("service.ParseCIMDDocument")()
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("metadata document must be a JSON object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, fmt.Errorf("metadata document is not json")
	}
	if _, ok := obj["client_secret"]; ok {
		return nil, fmt.Errorf("metadata document must not include client_secret")
	}
	if rawMethod, ok := obj["token_endpoint_auth_method"]; ok {
		var method string
		if err := json.Unmarshal(rawMethod, &method); err != nil {
			return nil, fmt.Errorf("token_endpoint_auth_method must be none")
		}
		if method != "" && method != "none" {
			return nil, fmt.Errorf("token_endpoint_auth_method must be none")
		}
	}
	var doc CIMDDocument
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("metadata document is not json")
	}
	if doc.ClientID != clientID {
		return nil, fmt.Errorf("client_id in the metadata document does not match the URL")
	}
	if len(doc.RedirectURIs) == 0 {
		return nil, fmt.Errorf("redirect_uris is required and must list at least one callback")
	}
	for _, redirect := range doc.RedirectURIs {
		if err := ValidateCIMDRedirect(redirect); err != nil {
			return nil, err
		}
	}
	doc.LogoURI = SafeHTTPSLink(doc.LogoURI)
	doc.ClientURI = SafeHTTPSLink(doc.ClientURI)
	doc.TOSURI = SafeHTTPSLink(doc.TOSURI)
	doc.PolicyURI = SafeHTTPSLink(doc.PolicyURI)
	doc.ClientName = SanitizeDisplayText(doc.ClientName)
	return &doc, nil
}

// ValidateCIMDRedirect allows HTTPS, or HTTP on a loopback address.
func ValidateCIMDRedirect(raw string) error {
	defer telemetry.Step("service.ValidateCIMDRedirect")()
	if raw == "" || strings.TrimSpace(raw) == "" {
		return fmt.Errorf("redirect_uri must be an absolute http or https URL")
	}
	if strings.Contains(raw, "#") {
		return fmt.Errorf("redirect_uri must not include a fragment")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("redirect_uri must be an absolute http or https URL")
	}
	if parsed.User != nil {
		return fmt.Errorf("redirect_uri must not include a username or password")
	}
	if parsed.Fragment != "" || parsed.RawFragment != "" {
		return fmt.Errorf("redirect_uri must not include a fragment")
	}
	host := parsed.Hostname()
	switch parsed.Scheme {
	case "https":
		if host == "" {
			return fmt.Errorf("redirect_uri must be an absolute http or https URL")
		}
		return nil
	case "http":
		if isCIMDLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("redirect_uri must use https, or http on a loopback address")
	default:
		return fmt.Errorf("redirect_uri must use https, or http on a loopback address")
	}
}

func isCIMDLoopbackHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// FetchCIMD loads a metadata document. The caller checks client_id and redirects.
func FetchCIMD(ctx context.Context, cfg *config.Config, rawURL string) (*CIMDDocument, error) {
	defer telemetry.Step("service.FetchCIMD")()
	if _, err := ParseCIMDURL(rawURL); err != nil {
		return nil, err
	}
	body, status, err := FetchSafeLimit(ctx, cfg, http.MethodGet, rawURL, nil, nil, MaxCIMDBytes, true)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("metadata document returned %d", status)
	}
	return ParseCIMDDocument(body, rawURL)
}

// FetchLogo loads a PNG, JPEG, or WebP logo. Invalid bytes return an error.
func FetchLogo(ctx context.Context, cfg *config.Config, rawURL string) ([]byte, string, error) {
	defer telemetry.Step("service.FetchLogo")()
	if SafeHTTPSLink(rawURL) == "" {
		return nil, "", fmt.Errorf("logo_uri must be https")
	}
	body, status, err := FetchSafeLimit(ctx, cfg, http.MethodGet, rawURL, nil, nil, MaxLogoBytes, true)
	if err != nil {
		return nil, "", err
	}
	if status < 200 || status >= 300 {
		return nil, "", fmt.Errorf("logo returned %d", status)
	}
	ctype, ok := DetectSafeImage(body)
	if !ok {
		return nil, "", fmt.Errorf("logo is not a png, jpeg, or webp image")
	}
	return body, ctype, nil
}

// ClientFromCIMD builds a public client from a metadata document.
func ClientFromCIMD(doc *CIMDDocument) *models.Client {
	defer telemetry.Step("service.ClientFromCIMD")()
	grants := doc.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code"}
	}
	redirects := doc.RedirectURIs
	if redirects == nil {
		redirects = []string{}
	}
	name := doc.ClientName
	if name == "" {
		name = SanitizeDisplayText(doc.ClientID)
	}
	if name == "" {
		name = doc.ClientID
	}
	return &models.Client{
		ID:                               doc.ClientID,
		Name:                             name,
		RedirectURIs:                     redirects,
		GrantTypes:                       grants,
		Scopes:                           StripManagement(strings.Fields(doc.Scope)),
		TokenEndpointAuthMethod:          "none",
		RegistrationSource:               "cimd",
		CIMDEnabled:                      true,
		SkipConsent:                      false,
		LogoURI:                          doc.LogoURI,
		ClientURI:                        doc.ClientURI,
		TOSURI:                           doc.TOSURI,
		PolicyURI:                        doc.PolicyURI,
		PostLogoutRedirectURIs:           []string{},
		BackchannelLogoutSessionRequired: true,
	}
}
