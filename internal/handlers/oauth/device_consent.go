package oauth

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

const maxDeviceUserCodeLen = 128

type deviceScopeView struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Optional    bool   `json:"optional"`
}

type deviceDecisionRequest struct {
	UserCode       string   `json:"user_code"`
	UserID         string   `json:"user_id"`
	AccessToken    string   `json:"access_token"`
	RefreshToken   string   `json:"refresh_token"`
	SessionID      string   `json:"session_id"`
	OptionalScopes []string `json:"optional_scopes"`
}

type deviceAPIError struct {
	status int
	code   string
	desc   string
}

func (e *deviceAPIError) Error() string {
	if e == nil {
		return ""
	}
	return e.code
}

// HandleDeviceLookup reads a device grant by user code.
// The response never includes device_code or other secrets.
func (h *Handler) HandleDeviceLookup(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleDeviceLookup")()
	w.Header().Set("Cache-Control", "no-store")
	var body struct {
		UserCode string `json:"user_code"`
	}
	if err := decodeDeviceBody(r, &body); err != nil {
		writeDeviceError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")
		return
	}
	userCode := normalizeUserCode(body.UserCode)
	if userCode == "" {
		writeDeviceError(w, http.StatusBadRequest, "invalid_request", "user_code is required")
		return
	}
	dc, ok := h.loadPendingOrFinishedGrant(w, userCode)
	if !ok {
		return
	}
	clientName, ok := h.deviceClientName(w, dc.ClientID)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_code":   dc.UserCode,
		"client_id":   dc.ClientID,
		"client_name": clientName,
		"scopes":      h.deviceScopeViews(dc.ClientID, dc.Scopes),
		"status":      dc.Status,
		"expires_at":  dc.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

// HandleDeviceConsentApprove grants a pending device code for a verified browser session.
// Optional scopes such as token_vault are omitted unless optional_scopes lists them.
func (h *Handler) HandleDeviceConsentApprove(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleDeviceConsentApprove")()
	h.decideDeviceGrant(w, r, true)
}

// HandleDeviceDeny denies a pending device code for a verified browser session.
func (h *Handler) HandleDeviceDeny(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("oauth.Handler.HandleDeviceDeny")()
	h.decideDeviceGrant(w, r, false)
}

func (h *Handler) decideDeviceGrant(w http.ResponseWriter, r *http.Request, approve bool) {
	defer telemetry.Step("oauth.Handler.decideDeviceGrant")()
	w.Header().Set("Cache-Control", "no-store")
	var body deviceDecisionRequest
	if err := decodeDeviceBody(r, &body); err != nil {
		writeDeviceError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")
		return
	}
	userCode := normalizeUserCode(body.UserCode)
	userID := strings.TrimSpace(body.UserID)
	if userCode == "" || userID == "" {
		writeDeviceError(w, http.StatusBadRequest, "invalid_request", "user_code and user_id are required")
		return
	}
	dc, ok := h.loadPendingOrFinishedGrant(w, userCode)
	if !ok {
		return
	}
	if dc.Status != "pending" {
		writeDeviceError(w, http.StatusConflict, "invalid_grant", "Device grant is not pending")
		return
	}
	user, err := h.userRepo.GetByID(userID)
	if err != nil {
		h.writeLookupFailure(w, err, "User not found")
		return
	}
	if user.Disabled {
		writeDeviceError(w, http.StatusForbidden, "access_denied", "User is disabled")
		return
	}
	session, apiErr := h.resolveApprovingSession(userID, body.AccessToken, body.RefreshToken, body.SessionID)
	if apiErr != nil {
		writeDeviceError(w, apiErr.status, apiErr.code, apiErr.desc)
		return
	}
	stored := []string(nil)
	if approve {
		requested := append([]string{}, dc.Scopes...)
		granted, mark := h.ChooseScopes(dc.ClientID, requested, body.OptionalScopes)
		stored = granted
		if mark {
			stored = service.WithScopeConsent(append([]string{}, granted...))
		}
	}
	if err := h.finishDeviceTransition(dc.DeviceCode, userID, session.ID, dc.ClientID, session.AuthTime, stored, approve); err != nil {
		if errors.Is(err, repository.ErrDeviceGrantNotPending) {
			writeDeviceError(w, http.StatusConflict, "invalid_grant", "Device grant is not pending")
			return
		}
		writeDeviceError(w, http.StatusInternalServerError, "server_error", "Failed to update device grant")
		return
	}
	if approve {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "approved",
			"user_code": dc.UserCode,
			"client_id": dc.ClientID,
			"scopes":    service.PublicScopes(stored),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "denied",
		"user_code": dc.UserCode,
		"client_id": dc.ClientID,
	})
}

// finishDeviceTransition applies one pending-only approve or deny.
// The queue is updated only after that update wins.
func (h *Handler) finishDeviceTransition(deviceCode, userID, sessionID, clientID string, authTime time.Time, scopes []string, approve bool) error {
	defer telemetry.Step("oauth.Handler.finishDeviceTransition")()
	var err error
	if approve {
		err = h.deviceRepo.ApprovePending(deviceCode, userID, sessionID, authTime, scopes)
	} else {
		err = h.deviceRepo.UpdateStatus(deviceCode, "denied")
	}
	if err != nil {
		return err
	}
	if h.q != nil {
		if approve {
			_ = h.q.Approve(deviceCode, userID)
		} else {
			_ = h.q.Deny(deviceCode, "User denied the request")
		}
	}
	if approve && sessionID != "" && h.sessions != nil {
		_ = h.sessions.RecordClient(sessionID, clientID)
	}
	return nil
}

func (h *Handler) loadPendingOrFinishedGrant(w http.ResponseWriter, userCode string) (*models.DeviceCode, bool) {
	defer telemetry.Step("oauth.Handler.loadPendingOrFinishedGrant")()
	dc, err := h.deviceRepo.GetByUserCode(userCode)
	if err != nil {
		h.writeLookupFailure(w, err, "Device grant not found")
		return nil, false
	}
	if time.Now().After(dc.ExpiresAt) || dc.Status == "expired" {
		writeDeviceError(w, http.StatusBadRequest, "expired_token", "Device grant expired")
		return nil, false
	}
	return dc, true
}

func (h *Handler) deviceClientName(w http.ResponseWriter, clientID string) (string, bool) {
	defer telemetry.Step("oauth.Handler.deviceClientName")()
	if h.clientRepo == nil || clientID == "" {
		return "", true
	}
	client, err := h.clientRepo.GetByID(clientID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", true
		}
		writeDeviceError(w, http.StatusInternalServerError, "server_error", "Lookup failed")
		return "", false
	}
	if client == nil {
		return "", true
	}
	return client.Name, true
}

func (h *Handler) deviceScopeViews(clientID string, scopes []string) []deviceScopeView {
	defer telemetry.Step("oauth.Handler.deviceScopeViews")()
	rows := h.PresentScopes(clientID, scopes)
	out := make([]deviceScopeView, 0, len(rows))
	for _, row := range rows {
		out = append(out, deviceScopeView{
			Name:        row.Name,
			Label:       row.Label,
			Description: row.Description,
			Optional:    row.Optional,
		})
	}
	return out
}

func (h *Handler) legacyDeviceRedirect(r *http.Request) (string, bool) {
	defer telemetry.Step("oauth.Handler.legacyDeviceRedirect")()
	if h == nil || h.cfg == nil || r == nil {
		return "", false
	}
	raw := strings.TrimSpace(h.cfg.Device.VerificationURI)
	if raw == "" {
		return "", false
	}
	chosen := h.cfg.DeviceVerificationURI()
	if chosen != raw {
		return "", false
	}
	dest, err := url.Parse(raw)
	if err != nil || (config.DevicePagePath(dest.Path) && strings.EqualFold(r.Host, dest.Host)) {
		return "", false
	}
	code := normalizeUserCode(r.URL.Query().Get("user_code"))
	if len(code) > maxDeviceUserCodeLen || strings.ContainsAny(code, "\r\n") {
		code = ""
	}
	return config.VerificationURIComplete(raw, code), true
}

type sessionAttempt struct {
	sess *models.BrowserSession
	hard *deviceAPIError
}

// resolveApprovingSession finds the browser session behind the supplied credentials.
// Order is access_token, then refresh_token, then session_id.
// An expired or unknown token is skipped. A token for another user, or a token whose
// own session fails MFA or password checks, stops the search.
func (h *Handler) resolveApprovingSession(userID, accessToken, refreshToken, sessionID string) (*models.BrowserSession, *deviceAPIError) {
	defer telemetry.Step("oauth.Handler.resolveApprovingSession")()
	accessToken = strings.TrimSpace(accessToken)
	refreshToken = strings.TrimSpace(refreshToken)
	sessionID = strings.TrimSpace(sessionID)
	if accessToken == "" && refreshToken == "" && sessionID == "" {
		return nil, &deviceAPIError{status: http.StatusBadRequest, code: "invalid_request", desc: "access_token, refresh_token, or session_id is required"}
	}
	if accessToken != "" {
		got := h.attemptAccessToken(userID, accessToken)
		if got.hard != nil || got.sess != nil {
			return got.sess, got.hard
		}
	}
	if refreshToken != "" {
		got := h.attemptRefreshToken(userID, refreshToken)
		if got.hard != nil || got.sess != nil {
			return got.sess, got.hard
		}
	}
	if sessionID != "" {
		got := h.attemptSessionID(userID, sessionID)
		return got.sess, got.hard
	}
	return nil, &deviceAPIError{status: http.StatusForbidden, code: "access_denied", desc: "Approving session is invalid"}
}

func (h *Handler) attemptAccessToken(userID, raw string) sessionAttempt {
	defer telemetry.Step("oauth.Handler.attemptAccessToken")()
	if h.tokenRepo == nil {
		return sessionAttempt{}
	}
	tok, err := h.tokenRepo.GetAccessToken(raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sessionAttempt{}
		}
		return sessionAttempt{hard: deviceServerError()}
	}
	if tok == nil || tok.Revoked || tokenExpired(tok.ExpiresAt) {
		return sessionAttempt{}
	}
	if tok.UserID == "" || tok.UserID != userID {
		return sessionAttempt{hard: deviceSessionDenied("Approving session does not match the user")}
	}
	sessionID, err := h.sessionIDForAccess(raw)
	if err != nil {
		return sessionAttempt{hard: deviceServerError()}
	}
	if sessionID == "" {
		return sessionAttempt{}
	}
	return h.attemptSessionID(userID, sessionID)
}

func (h *Handler) attemptRefreshToken(userID, raw string) sessionAttempt {
	defer telemetry.Step("oauth.Handler.attemptRefreshToken")()
	if h.tokenRepo == nil {
		return sessionAttempt{}
	}
	tok, err := h.tokenRepo.GetRefreshToken(raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return sessionAttempt{}
		}
		return sessionAttempt{hard: deviceServerError()}
	}
	if tok == nil || tok.Revoked || tokenExpired(tok.ExpiresAt) {
		return sessionAttempt{}
	}
	if tok.UserID == "" || tok.UserID != userID {
		return sessionAttempt{hard: deviceSessionDenied("Approving session does not match the user")}
	}
	sessionID, err := h.sessionIDForFamily(tok.FamilyID)
	if err != nil {
		return sessionAttempt{hard: deviceServerError()}
	}
	if sessionID == "" {
		return sessionAttempt{}
	}
	return h.attemptSessionID(userID, sessionID)
}

func (h *Handler) attemptSessionID(userID, sessionID string) sessionAttempt {
	defer telemetry.Step("oauth.Handler.attemptSessionID")()
	if h.sessions == nil || sessionID == "" {
		return sessionAttempt{hard: deviceSessionDenied("Approving session is invalid")}
	}
	sess, err := h.sessions.Get(sessionID)
	if err != nil || sess == nil || sess.UserID != userID {
		return sessionAttempt{hard: deviceSessionDenied("Approving session is invalid")}
	}
	if sess.PasswordPending {
		return sessionAttempt{hard: deviceSessionDenied("Approving session must finish password setup")}
	}
	if h.cfg != nil && h.cfg.Security.MFA.Required && !sess.MFAVerified {
		return sessionAttempt{hard: deviceSessionDenied("Approving session must complete MFA")}
	}
	return sessionAttempt{sess: sess}
}

func (h *Handler) sessionIDForAccess(raw string) (string, error) {
	defer telemetry.Step("oauth.Handler.sessionIDForAccess")()
	if h.tokenRepo == nil {
		return "", nil
	}
	rt, err := h.tokenRepo.GetRefreshTokenByAccessToken(raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	if rt == nil || rt.Revoked || tokenExpired(rt.ExpiresAt) || rt.FamilyID == "" {
		return "", nil
	}
	return h.sessionIDForFamily(rt.FamilyID)
}

func (h *Handler) sessionIDForFamily(familyID string) (string, error) {
	defer telemetry.Step("oauth.Handler.sessionIDForFamily")()
	if h.authCodeRepo == nil {
		return "", nil
	}
	return h.authCodeRepo.SessionIDByFamily(familyID)
}

func tokenExpired(expires time.Time) bool {
	return !expires.IsZero() && time.Now().After(expires)
}

func deviceSessionDenied(desc string) *deviceAPIError {
	return &deviceAPIError{status: http.StatusForbidden, code: "access_denied", desc: desc}
}

func deviceServerError() *deviceAPIError {
	return &deviceAPIError{status: http.StatusInternalServerError, code: "server_error", desc: "Lookup failed"}
}

func decodeDeviceBody(r *http.Request, dest any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	err := json.NewDecoder(r.Body).Decode(dest)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeDeviceError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
