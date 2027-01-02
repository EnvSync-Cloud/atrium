package oauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

const (
	hostedTokenAudience = "atrium-hosted-oauth"
	hostedPhaseStart    = "start"
	hostedPhaseMFA      = "mfa"
	hostedPhaseUser     = "user"
	hostedFlowPrefix    = "hosted-oauth:"
	hostedUsedPrefix    = "hosted-oauth-used:"
	hostedLoginFailures = 8
	hostedSocialTTL     = 2 * time.Minute
)

var (
	errHostedFlow     = errors.New("hosted flow is invalid")
	errHostedReplay   = errors.New("hosted flow was already used")
	errHostedRedirect = errors.New("redirect_uri does not match the authorization request")
	errHostedPhase    = errors.New("hosted flow is not at this step")
	errHostedLogin    = errors.New("invalid credentials")
	errHostedOrg      = errors.New("organization is not available")
	errHostedScope    = errors.New("scope is not available")
	errHostedSocial   = errors.New("social sign-in could not be completed")
	errHostedMFA      = errors.New("mfa enrollment required")
)

// hostedFlow is the authorization request captured when Atrium hands the
// browser to the hosted UI. The signed token only names this record.
type hostedFlow struct {
	ID                  string    `json:"id"`
	ClientID            string    `json:"client_id"`
	RedirectURI         string    `json:"redirect_uri"`
	AllowedRedirects    []string  `json:"allowed_redirects"`
	ResponseType        string    `json:"response_type"`
	ResponseMode        string    `json:"response_mode"`
	Scope               string    `json:"scope"`
	State               string    `json:"state"`
	Nonce               string    `json:"nonce"`
	CodeChallenge       string    `json:"code_challenge"`
	CodeChallengeMethod string    `json:"code_challenge_method"`
	Prompt              string    `json:"prompt"`
	Resource            string    `json:"resource"`
	Organization        string    `json:"organization"`
	RequestedActor      string    `json:"requested_actor"`
	RequestURI          string    `json:"request_uri"`
	LoginHint           string    `json:"login_hint,omitempty"`
	ExpiresAt           time.Time `json:"expires_at"`
	UserID              string    `json:"user_id,omitempty"`
	Username            string    `json:"username,omitempty"`
	AuthTime            time.Time `json:"auth_time,omitempty"`
	Phase               string    `json:"phase"`
	UserNonce           string    `json:"user_nonce,omitempty"`
	Failures            int       `json:"failures,omitempty"`
	SocialCodeHash      string    `json:"social_code_hash,omitempty"`
	SocialExpires       time.Time `json:"social_expires,omitempty"`
	SocialUserID        string    `json:"social_user_id,omitempty"`
	SocialUsername      string    `json:"social_username,omitempty"`
}

type hostedClaims struct {
	jwt.RegisteredClaims
	FlowID string `json:"fid"`
	Phase  string `json:"ph"`
	Nonce  string `json:"n,omitempty"`
}

type hostedAuthInput struct {
	Client              *models.Client
	RedirectURI         string
	Allowed             []string
	ResponseType        string
	ResponseMode        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              string
	Resource            string
	Organization        string
	RequestedActor      string
	RequestURI          string
	LoginHint           string
}

func (h *Handler) HostedEnabled() bool {
	defer telemetry.Step("oauth.Handler.HostedEnabled")()
	return h.hostedEnabled()
}

func (h *Handler) hostedEnabled() bool {
	defer telemetry.Step("oauth.Handler.hostedEnabled")()
	if h == nil || h.cfg == nil || !h.cfg.Security.HostedOAuthUI.Enabled {
		return false
	}
	ui := h.cfg.Security.HostedOAuthUI
	return strings.TrimSpace(ui.URL) != "" && strings.TrimSpace(ui.SigningKey) != "" && strings.TrimSpace(ui.APISecret) != ""
}

// SetHostedMFA wires the account MFA check used after a hosted login.
// A nil required function means this process does not challenge MFA.
func (h *Handler) SetHostedMFA(required func(userID string) (bool, error), verify func(userID, code string) (bool, error)) {
	defer telemetry.Step("oauth.Handler.SetHostedMFA")()
	if h == nil {
		return
	}
	h.hostedMFA = required
	h.hostedVerify = verify
}

// redirectToHostedUI sends the browser to the configured hosted page when the
// feature is on. It returns false when the built-in pages should run.
// The Location is only the configured URL. Callers pass the already validated
// authorization request. This method does not read a return URL from the query.
func (h *Handler) redirectToHostedUI(w http.ResponseWriter, r *http.Request, in hostedAuthInput) bool {
	defer telemetry.Step("oauth.Handler.redirectToHostedUI")()
	if !h.hostedEnabled() || in.ResponseMode == "form_post" || IsOutOfBandRedirect(in.RedirectURI) {
		return false
	}
	token, _, err := h.createHostedFlow(r.Context(), in)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to start the hosted sign-in", in.State)
		return true
	}
	location, err := h.hostedBrowserURL(url.Values{"flow": {token}})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to start the hosted sign-in", in.State)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, location, http.StatusFound)
	return true
}

func (h *Handler) createHostedFlow(ctx context.Context, in hostedAuthInput) (string, string, error) {
	defer telemetry.Step("oauth.Handler.createHostedFlow")()
	if in.Client == nil || in.Client.ID == "" || in.RedirectURI == "" {
		return "", "", errHostedFlow
	}
	if !isValidRedirectURI(in.RedirectURI, in.Allowed) {
		return "", "", errHostedRedirect
	}
	lifetime := h.cfg.Security.HostedOAuthUI.Lifetime
	if lifetime <= 0 {
		lifetime = 10 * time.Minute
	}
	now := time.Now()
	flow := &hostedFlow{
		ID:                  uuid.NewString(),
		ClientID:            in.Client.ID,
		RedirectURI:         in.RedirectURI,
		AllowedRedirects:    append([]string(nil), in.Allowed...),
		ResponseType:        in.ResponseType,
		ResponseMode:        in.ResponseMode,
		Scope:               in.Scope,
		State:               in.State,
		Nonce:               in.Nonce,
		CodeChallenge:       in.CodeChallenge,
		CodeChallengeMethod: in.CodeChallengeMethod,
		Prompt:              in.Prompt,
		Resource:            in.Resource,
		Organization:        in.Organization,
		RequestedActor:      in.RequestedActor,
		RequestURI:          in.RequestURI,
		LoginHint:           in.LoginHint,
		ExpiresAt:           now.Add(lifetime),
		Phase:               hostedPhaseStart,
	}
	if err := h.saveHostedFlow(ctx, flow); err != nil {
		return "", "", err
	}
	token, err := h.signHostedToken(flow, hostedPhaseStart, "")
	if err != nil {
		return "", "", err
	}
	return token, flow.ID, nil
}

func (h *Handler) signHostedToken(flow *hostedFlow, phase, nonce string) (string, error) {
	defer telemetry.Step("oauth.Handler.signHostedToken")()
	if flow == nil || h == nil || h.cfg == nil {
		return "", errHostedFlow
	}
	claims := hostedClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   flow.ID,
			Audience:  jwt.ClaimStrings{hostedTokenAudience},
			ExpiresAt: jwt.NewNumericDate(flow.ExpiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ID:        uuid.NewString(),
		},
		FlowID: flow.ID,
		Phase:  phase,
		Nonce:  nonce,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(h.cfg.Security.HostedOAuthUI.SigningKey))
	if err != nil {
		return "", err
	}
	return signed, nil
}

func (h *Handler) parseHostedToken(raw string) (*hostedClaims, error) {
	defer telemetry.Step("oauth.Handler.parseHostedToken")()
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 4096 || h == nil || h.cfg == nil || !canonicalHostedJWT(raw) {
		return nil, errHostedFlow
	}
	claims := &hostedClaims{}
	parsed, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, errHostedFlow
		}
		return []byte(h.cfg.Security.HostedOAuthUI.SigningKey), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithAudience(hostedTokenAudience))
	if err != nil || !parsed.Valid || claims.FlowID == "" || claims.Phase == "" {
		return nil, errHostedFlow
	}
	return claims, nil
}

// canonicalHostedJWT accepts only the canonical raw base64url of each segment.
// An HS256 signature occupies 43 characters, and the last one carries two
// unused bits that a non-strict decoder ignores.
func canonicalHostedJWT(raw string) bool {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return false
	}
	for i, part := range parts {
		if part == "" {
			return false
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != part {
			return false
		}
		if i == 2 && len(decoded) != sha256.Size {
			return false
		}
	}
	return true
}

func (h *Handler) saveHostedFlow(ctx context.Context, flow *hostedFlow) error {
	defer telemetry.Step("oauth.Handler.saveHostedFlow")()
	if h == nil || h.cimd == nil || flow == nil || flow.ID == "" {
		return errHostedFlow
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := json.Marshal(flow)
	if err != nil {
		return err
	}
	ttl := time.Until(flow.ExpiresAt)
	if ttl <= 0 {
		return errHostedFlow
	}
	return h.cimd.Set(ctx, hostedFlowPrefix+flow.ID, raw, ttl)
}

func (h *Handler) loadHostedFlow(ctx context.Context, id string) (*hostedFlow, error) {
	defer telemetry.Step("oauth.Handler.loadHostedFlow")()
	if h == nil || h.cimd == nil || id == "" {
		return nil, errHostedFlow
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, ok, err := h.cimd.Get(ctx, hostedFlowPrefix+id)
	if err != nil || !ok {
		return nil, errHostedFlow
	}
	var flow hostedFlow
	if err := json.Unmarshal(raw, &flow); err != nil || flow.ID != id {
		return nil, errHostedFlow
	}
	if time.Now().After(flow.ExpiresAt) {
		return nil, errHostedFlow
	}
	return &flow, nil
}

// openHostedFlow checks the signature, expiry, phase, and nonce together.
func (h *Handler) openHostedFlow(ctx context.Context, raw, phase string) (*hostedFlow, error) {
	defer telemetry.Step("oauth.Handler.openHostedFlow")()
	claims, err := h.parseHostedToken(raw)
	if err != nil {
		return nil, err
	}
	if phase != "" && claims.Phase != phase {
		return nil, errHostedPhase
	}
	flow, err := h.loadHostedFlow(ctx, claims.FlowID)
	if err != nil {
		return nil, err
	}
	if flow.Phase != claims.Phase {
		return nil, errHostedPhase
	}
	if flow.Phase != hostedPhaseStart && !hmacEqual(flow.UserNonce, claims.Nonce) {
		return nil, errHostedFlow
	}
	if flow.Phase == hostedPhaseStart && claims.Nonce != "" {
		return nil, errHostedFlow
	}
	return flow, nil
}

func (h *Handler) consumeHostedFlow(ctx context.Context, flow *hostedFlow) error {
	defer telemetry.Step("oauth.Handler.consumeHostedFlow")()
	if h == nil || h.cimd == nil || flow == nil {
		return errHostedFlow
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ttl := time.Until(flow.ExpiresAt)
	if ttl <= 0 {
		return errHostedFlow
	}
	ok, err := h.cimd.Add(ctx, hostedUsedPrefix+flow.ID, []byte("1"), ttl)
	if err != nil {
		return err
	}
	if !ok {
		return errHostedReplay
	}
	return nil
}

// HostedBrowserURL is the configured hosted page plus mode=oauth.
// extra cannot change the host. redirect_uri is dropped if a caller passes it.
func (h *Handler) HostedBrowserURL(extra url.Values) (string, error) {
	defer telemetry.Step("oauth.Handler.HostedBrowserURL")()
	return h.hostedBrowserURL(extra)
}

func (h *Handler) hostedBrowserURL(extra url.Values) (string, error) {
	defer telemetry.Step("oauth.Handler.hostedBrowserURL")()
	if !h.hostedEnabled() {
		return "", errHostedFlow
	}
	parsed, err := url.Parse(strings.TrimSpace(h.cfg.Security.HostedOAuthUI.URL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
		return "", errHostedFlow
	}
	query := parsed.Query()
	query.Set("mode", "oauth")
	for key, values := range extra {
		if key == "mode" || strings.EqualFold(key, "redirect_uri") {
			continue
		}
		for _, value := range values {
			query.Set(key, value)
		}
	}
	parsed.RawQuery = query.Encode()
	parsed.Fragment = ""
	return parsed.String(), nil
}

func (h *Handler) bindHostedUser(ctx context.Context, flow *hostedFlow, user *models.User) (string, string, error) {
	defer telemetry.Step("oauth.Handler.bindHostedUser")()
	if flow == nil || flow.Phase != hostedPhaseStart || user == nil || user.ID == "" || user.Disabled {
		return "", "", errHostedLogin
	}
	needed, err := h.hostedMFARequired(user.ID)
	if err != nil {
		return "", "", errHostedMFA
	}
	flow.UserID = user.ID
	flow.Username = user.Username
	flow.AuthTime = time.Now()
	flow.SocialCodeHash = ""
	flow.SocialUserID = ""
	flow.SocialUsername = ""
	phase := hostedPhaseUser
	if needed {
		phase = hostedPhaseMFA
	}
	nonce, err := randomHex(32)
	if err != nil {
		return "", "", err
	}
	flow.Phase = phase
	flow.UserNonce = nonce
	if err := h.saveHostedFlow(ctx, flow); err != nil {
		return "", "", err
	}
	token, err := h.signHostedToken(flow, phase, nonce)
	if err != nil {
		return "", "", err
	}
	step := "consent"
	if phase == hostedPhaseMFA {
		step = "mfa"
	}
	return token, step, nil
}

func (h *Handler) hostedMFARequired(userID string) (bool, error) {
	defer telemetry.Step("oauth.Handler.hostedMFARequired")()
	if h == nil || h.hostedMFA == nil {
		return false, nil
	}
	return h.hostedMFA(userID)
}

func hmacEqual(left, right string) bool {
	defer telemetry.Step("oauth.hmacEqual")()
	sumLeft := sha256.Sum256([]byte(left))
	sumRight := sha256.Sum256([]byte(right))
	return hmac.Equal(sumLeft[:], sumRight[:])
}

func randomHex(n int) (string, error) {
	defer telemetry.Step("oauth.randomHex")()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func secretEqual(left, right string) bool {
	defer telemetry.Step("oauth.secretEqual")()
	return hmacEqual(left, right) && left != ""
}

func dropPromptToken(prompt, drop string) string {
	defer telemetry.Step("oauth.dropPromptToken")()
	kept := make([]string, 0, 2)
	for _, part := range strings.Fields(prompt) {
		if part != drop {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, " ")
}

func hostedErrorStatus(err error) (int, string, string) {
	defer telemetry.Step("oauth.hostedErrorStatus")()
	switch {
	case errors.Is(err, errHostedReplay):
		return http.StatusBadRequest, "invalid_grant", "This sign-in was already completed."
	case errors.Is(err, errHostedPhase):
		return http.StatusBadRequest, "invalid_request", "This sign-in is not at that step."
	case errors.Is(err, errHostedLogin):
		return http.StatusUnauthorized, "invalid_grant", "Email or password is incorrect."
	case errors.Is(err, errHostedOrg):
		return http.StatusBadRequest, "invalid_request", "Choose an organization you belong to."
	case errors.Is(err, errHostedScope):
		return http.StatusBadRequest, "invalid_scope", "That permission is not available for this request."
	case errors.Is(err, errHostedRedirect):
		return http.StatusBadRequest, "invalid_request", "Invalid redirect_uri"
	case errors.Is(err, errHostedSocial):
		return http.StatusBadRequest, "invalid_grant", "Social sign-in could not be completed."
	case errors.Is(err, errHostedMFA):
		return http.StatusBadRequest, "interaction_required", "Set up two-factor authentication, then try again."
	case errors.Is(err, errHostedFlow):
		return http.StatusBadRequest, "invalid_grant", "This sign-in has expired. Start again from the application."
	default:
		if err == nil {
			return http.StatusInternalServerError, "server_error", "The sign-in could not be completed."
		}
		return http.StatusBadRequest, "invalid_grant", "This sign-in has expired. Start again from the application."
	}
}

func (h *Handler) hostedAuthorized(r *http.Request) bool {
	defer telemetry.Step("oauth.Handler.hostedAuthorized")()
	if !h.hostedEnabled() || r == nil {
		return false
	}
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	return secretEqual(strings.TrimSpace(header[len(prefix):]), h.cfg.Security.HostedOAuthUI.APISecret)
}

// oauthErrorLocation is the browser URL for a denied or failed hosted flow.
// It uses the redirect URI stored on the flow, never a value from the caller.
func oauthErrorLocation(redirectURI, responseType, responseMode, code, description, state string) string {
	defer telemetry.Step("oauth.oauthErrorLocation")()
	params := url.Values{}
	params.Set("error", code)
	params.Set("error_description", description)
	if state != "" {
		params.Set("state", state)
	}
	if responseMode == "fragment" || (responseMode == "" && (responseHas(responseType, "token") || responseHas(responseType, "id_token"))) {
		return redirectURI + "#" + params.Encode()
	}
	separator := "?"
	if strings.Contains(redirectURI, "?") {
		separator = "&"
	}
	return withFragmentShield(redirectURI + separator + params.Encode())
}

func redirectBound(registered, location string) bool {
	defer telemetry.Step("oauth.redirectBound")()
	if registered == "" || location == "" {
		return false
	}
	if location == registered {
		return true
	}
	return strings.HasPrefix(location, registered+"?") || strings.HasPrefix(location, registered+"#") || strings.HasPrefix(location, registered+"&")
}
