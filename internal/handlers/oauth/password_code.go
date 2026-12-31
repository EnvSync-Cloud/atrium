package oauth

import (
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
	"github.com/bravo68web/atrium/pkg/crypto"
)

const passwordCodeMaxBytes = 8 << 10

type passwordCodeRequest struct {
	Username            string `json:"username"`
	Password            string `json:"password"`
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Scope               string `json:"scope"`
}

// HandlePasswordCode mints one authorization code for a confidential client
// that requires DPoP-bound access tokens.
// The response is {"code":"..."} and never includes an access or refresh token.
// Callers redeem the code at /oauth/token with the PKCE verifier and a DPoP proof.
func (h *Handler) HandlePasswordCode(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandlePasswordCode")()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r == nil || r.URL == nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "Request body must be JSON")
		return
	}
	if credentialsInURI(r) || queryHas(r, "password", "username") {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "Credentials must not be in the request URI")
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "JSON body is required")
		return
	}

	var body passwordCodeRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, passwordCodeMaxBytes))
	if err := dec.Decode(&body); err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "Request body must be JSON")
		return
	}
	password := body.Password
	body.Password = ""

	clientID, clientSecret, authErr := h.credentials(r)
	if authErr != nil || clientID == "" {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "Client authentication required")
		return
	}
	client, ok := h.requireClient(r.Context(), w, clientID, "", http.StatusUnauthorized)
	if !ok {
		return
	}
	if !confidentialClient(client) {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "A public client cannot mint a password code")
		return
	}
	if authenticateClient(client, clientID, clientSecret, false) != "" {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "Invalid client credentials")
		return
	}
	if strings.TrimSpace(body.ClientID) == "" || body.ClientID != client.ID {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", "client_id does not match the authenticated client")
		return
	}
	if !clientAllowsResponseType(client.GrantTypes, "code") {
		writeTokenError(w, http.StatusBadRequest, "unauthorized_client", "Client is not allowed to receive an authorization code")
		return
	}

	redirectURI := strings.TrimSpace(body.RedirectURI)
	if redirectURI == "" || IsOutOfBandRedirect(redirectURI) || !isValidRedirectURI(redirectURI, client.RedirectURIs) {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is not registered for this client")
		return
	}
	if body.CodeChallengeMethod != "S256" || !validS256Challenge(body.CodeChallenge) {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "S256 PKCE code_challenge is required")
		return
	}
	if h.cfg != nil && h.cfg.Security.DisablePasswords {
		writeTokenError(w, http.StatusForbidden, "interaction_required", "Passwords are disabled. Sign in in the browser.")
		return
	}
	username := strings.TrimSpace(body.Username)
	if username == "" || password == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "username and password are required")
		return
	}
	if h.userSvc == nil || h.authCodeRepo == nil || h.cfg == nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", "Password sign-in is not configured")
		return
	}

	if existing, lookupErr := h.userSvc.FindByLogin(username); lookupErr == nil && existing != nil && existing.NeedsMigration() {
		writeTokenError(w, http.StatusForbidden, "migration_required", "Set a password in the browser before using this grant")
		return
	}

	user, err := h.userSvc.Authenticate(username, password)
	if err != nil {
		if existing, lookupErr := h.userSvc.FindByLogin(username); lookupErr == nil && existing != nil && h.logins != nil {
			h.logins.Record(existing, r, false, false)
		}
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", "Invalid username or password")
		return
	}

	needsMFA, err := h.userSvc.PasswordCodeNeedsMFA(user.ID)
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", "Failed to check MFA")
		return
	}
	if needsMFA {
		writeTokenError(w, http.StatusForbidden, "mfa_required", "Multi-factor authentication is required. Complete sign-in in the browser.")
		return
	}

	scopes, err := service.AllowedScopes(body.Scope, h.allowList(client))
	if err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}
	if containsScope(scopes, "step_up") {
		writeTokenError(w, http.StatusForbidden, "interaction_required", "step_up must be completed in the browser")
		return
	}

	orgID, _, orgCode, orgDesc := h.applyOrg(client, user, "")
	if orgCode != "" {
		status := http.StatusBadRequest
		if orgCode == "server_error" {
			status = http.StatusInternalServerError
		}
		writeTokenError(w, status, orgCode, orgDesc)
		return
	}
	scopes, err = h.narrowScopes(user.ID, orgID, client.ID, scopes)
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", "Failed to resolve scopes")
		return
	}
	if !h.hasConsented(user.ID, client.ID, strings.Join(scopes, " ")) {
		writeTokenError(w, http.StatusForbidden, "interaction_required", "User consent is required. Complete sign-in in the browser.")
		return
	}
	if !client.DPoPBoundAccessTokens {
		writeTokenError(w, http.StatusBadRequest, "unauthorized_client", "Client must require DPoP-bound access tokens")
		return
	}
	scopes = h.rememberScopeConsent(user.ID, client.ID, scopes)

	code, err := crypto.GenerateAuthorizationCode()
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", "Failed to generate authorization code")
		return
	}
	authCode := &models.AuthorizationCode{
		Code:                code,
		ClientID:            client.ID,
		UserID:              user.ID,
		RedirectURI:         redirectURI,
		Scopes:              scopes,
		CodeChallenge:       body.CodeChallenge,
		CodeChallengeMethod: "S256",
		FamilyID:            uuid.New().String(),
		AuthTime:            time.Now().UTC(),
		OrgID:               orgID,
		ExpiresAt:           time.Now().Add(h.cfg.Security.AuthorizationCodeLifetime),
		Used:                false,
	}
	if err := h.authCodeRepo.Save(authCode); err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", "Failed to save authorization code")
		return
	}
	if h.logins != nil {
		h.logins.Record(user, r, true, false)
	}
	writeJSON(w, http.StatusOK, map[string]string{"code": code})
}

func confidentialClient(client *models.Client) bool {
	if client == nil {
		return false
	}
	if client.TokenEndpointAuthMethod == "none" || strings.TrimSpace(client.Secret) == "" {
		return false
	}
	return true
}

func validS256Challenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	for _, c := range challenge {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(raw) == 32
}

func queryHas(r *http.Request, keys ...string) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	for _, key := range keys {
		if q.Get(key) != "" {
			return true
		}
	}
	return false
}
