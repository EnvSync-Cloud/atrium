package controller

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

type passkeyCeremonyBody struct {
	ChallengeID         string          `json:"challenge_id"`
	Name                string          `json:"name"`
	Username            string          `json:"username"`
	Conditional         bool            `json:"conditional"`
	Credential          json.RawMessage `json:"credential"`
	ClientID            string          `json:"client_id"`
	RedirectURI         string          `json:"redirect_uri"`
	ResponseType        string          `json:"response_type"`
	Scope               string          `json:"scope"`
	State               string          `json:"state"`
	Nonce               string          `json:"nonce"`
	CodeChallenge       string          `json:"code_challenge"`
	CodeChallengeMethod string          `json:"code_challenge_method"`
	RequestURI          string          `json:"request_uri"`
	Prompt              string          `json:"prompt"`
	LoginHint           string          `json:"login_hint"`
	Resource            string          `json:"resource"`
	ResponseMode        string          `json:"response_mode"`
	Request             string          `json:"request"`
	Organization        string          `json:"organization"`
	RequestedActor      string          `json:"requested_actor"`
	Next                string          `json:"next"`
}

func readPasskeyBody(r *http.Request) (passkeyCeremonyBody, error) {
	var body passkeyCeremonyBody
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&body); err != nil {
		return body, err
	}
	return body, nil
}

func (body passkeyCeremonyBody) oauthParams() map[string]string {
	return map[string]string{
		"client_id":             body.ClientID,
		"redirect_uri":          body.RedirectURI,
		"response_type":         body.ResponseType,
		"scope":                 body.Scope,
		"state":                 body.State,
		"nonce":                 body.Nonce,
		"code_challenge":        body.CodeChallenge,
		"code_challenge_method": body.CodeChallengeMethod,
		"request_uri":           body.RequestURI,
		"prompt":                body.Prompt,
		"login_hint":            body.LoginHint,
		"resource":              body.Resource,
		"response_mode":         body.ResponseMode,
		"request":               body.Request,
		"organization":          body.Organization,
		"requested_actor":       body.RequestedActor,
		"next":                  body.Next,
	}
}

func writeWebAuthnError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrWebAuthnDisabled):
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
	case errors.Is(err, service.ErrWebAuthnChallenge):
		writeError(w, http.StatusBadRequest, "invalid_request", "That passkey challenge is invalid or has already been used")
	case errors.Is(err, service.ErrWebAuthnClone):
		writeError(w, http.StatusBadRequest, "invalid_grant", "This passkey could not be verified")
	case errors.Is(err, service.ErrWebAuthnUnknown), errors.Is(err, service.ErrWebAuthnUser), errors.Is(err, service.ErrWebAuthnCredential):
		writeError(w, http.StatusBadRequest, "invalid_grant", "Passkey sign-in could not be completed")
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", "Passkey request failed")
	}
}

func (c *WebController) SetWebAuthn(svc *service.WebAuthnService) {
	defer telemetry.Step("controller.WebController.SetWebAuthn")()
	if c != nil {
		c.webauthn = svc
	}
}

func (c *WebController) passkeysOn() bool {
	return c != nil && c.webauthn != nil && c.webauthn.Enabled()
}

func (c *WebController) HandlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandlePasskeyLoginBegin")()
	if !c.passkeysOn() {
		http.NotFound(w, r)
		return
	}
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	body, _ := readPasskeyBody(r)
	result, err := c.webauthn.BeginLogin(body.Username, body.Conditional)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (c *WebController) HandlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandlePasskeyLoginFinish")()
	if !c.passkeysOn() {
		http.NotFound(w, r)
		return
	}
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	body, err := readPasskeyBody(r)
	if err != nil || body.ChallengeID == "" || len(body.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge_id and credential are required")
		return
	}
	user, err := c.webauthn.FinishLogin(body.ChallengeID, body.Credential)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	params := body.oauthParams()
	if params["login_hint"] == "" {
		params["login_hint"] = user.Username
	}
	c.finishPasskeyLogin(w, r, user, params)
}

func (c *WebController) finishPasskeyLogin(w http.ResponseWriter, r *http.Request, user *models.User, params map[string]string) {
	defer telemetry.Step("controller.WebController.finishPasskeyLogin")()
	if c.oauthHandler != nil {
		if err := c.oauthHandler.SetSessionRequest(w, r, user.ID, user.Username, true); err != nil {
			writeError(w, http.StatusInternalServerError, "server_error", "Could not create a session")
			return
		}
	}
	if c.account != nil {
		c.account.Record(user, r, true, true)
	}
	if params == nil {
		params = map[string]string{}
	}
	params["prompt"] = stripPromptValue(params["prompt"], "login")
	next := SafeNext(params["next"])
	loc := c.buildAuthorizeURL(params)
	if isLocalURL(next) {
		loc = next
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "redirect_to": loc})
}

func (c *AccountController) SetWebAuthn(svc *service.WebAuthnService) {
	defer telemetry.Step("controller.AccountController.SetWebAuthn")()
	if c != nil {
		c.webauthn = svc
	}
}

func (c *AccountController) passkeysOn() bool {
	return c != nil && c.webauthn != nil && c.webauthn.Enabled()
}

func (c *AccountController) mfaBlocksPasskeys(session *oauth.Session, userID string) bool {
	if c == nil || c.cfg == nil || !c.cfg.Security.MFA.Required {
		return false
	}
	return session == nil || !session.MFAVerified || session.UserID != userID
}

func (c *AccountController) rejectPasskeyMFA(w http.ResponseWriter, session *oauth.Session, userID string) bool {
	if !c.mfaBlocksPasskeys(session, userID) {
		return false
	}
	writeError(w, http.StatusForbidden, "mfa_required", "Complete MFA before managing passkeys")
	return true
}

func (c *AccountController) HandleListMyPasskeys(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleListMyPasskeys")()
	user, ok := c.caller(w, r)
	if !ok {
		return
	}
	if !c.passkeysOn() {
		writeJSON(w, http.StatusOK, []service.PasskeyView{})
		return
	}
	list, err := c.webauthn.List(user.ID)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (c *AccountController) HandleMyPasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleMyPasskeyRegisterBegin")()
	user, ok := c.caller(w, r)
	if !ok {
		return
	}
	if c.rejectPasskeyMFA(w, c.browserSession(r), user.ID) {
		return
	}
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	result, err := c.webauthn.BeginRegistration(user)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (c *AccountController) HandleMyPasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleMyPasskeyRegisterFinish")()
	user, ok := c.caller(w, r)
	if !ok {
		return
	}
	if c.rejectPasskeyMFA(w, c.browserSession(r), user.ID) {
		return
	}
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	body, err := readPasskeyBody(r)
	if err != nil || body.ChallengeID == "" || len(body.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge_id and credential are required")
		return
	}
	view, err := c.webauthn.FinishRegistration(user, body.ChallengeID, body.Name, body.Credential)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	if c.audit != nil {
		c.audit.Write("user", user.ID, "passkey.register", "passkey", view.ID, r, nil)
	}
	writeJSON(w, http.StatusCreated, view)
}

func (c *AccountController) HandleRenameMyPasskey(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleRenameMyPasskey")()
	user, ok := c.caller(w, r)
	if !ok {
		return
	}
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	id := chi.URLParam(r, "id")
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")
		return
	}
	if err := c.webauthn.Rename(user.ID, id, req.Name); err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (c *AccountController) HandleDeleteMyPasskey(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleDeleteMyPasskey")()
	user, ok := c.caller(w, r)
	if !ok {
		return
	}
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	id := chi.URLParam(r, "id")
	if err := c.webauthn.Delete(user.ID, id); err != nil {
		writeWebAuthnError(w, err)
		return
	}
	if c.audit != nil {
		c.audit.Write("user", user.ID, "passkey.delete", "passkey", id, r, nil)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (c *AccountController) HandleProfilePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleProfilePasskeyBegin")()
	session := c.browserSession(r)
	if session == nil {
		writeError(w, http.StatusUnauthorized, "login_required", "Sign in required")
		return
	}
	if c.rejectPasskeyMFA(w, session, session.UserID) {
		return
	}
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	user, err := c.users.GetUser(session.UserID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "login_required", "Sign in required")
		return
	}
	result, err := c.webauthn.BeginRegistration(user)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (c *AccountController) HandleProfilePasskeyFinish(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleProfilePasskeyFinish")()
	session := c.browserSession(r)
	if session == nil {
		writeError(w, http.StatusUnauthorized, "login_required", "Sign in required")
		return
	}
	if c.rejectPasskeyMFA(w, session, session.UserID) {
		return
	}
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	user, err := c.users.GetUser(session.UserID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "login_required", "Sign in required")
		return
	}
	body, err := readPasskeyBody(r)
	if err != nil || body.ChallengeID == "" || len(body.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge_id and credential are required")
		return
	}
	view, err := c.webauthn.FinishRegistration(user, body.ChallengeID, body.Name, body.Credential)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (c *AccountController) HandleProfilePasskeyRename(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleProfilePasskeyRename")()
	c.postProfile(w, r, func(session *oauth.Session) (string, string) {
		if c.mfaBlocksPasskeys(session, session.UserID) {
			return "", "Complete MFA before managing passkeys"
		}
		if !c.passkeysOn() {
			return "", "Passkeys are disabled"
		}
		id := strings.TrimSpace(r.Form.Get("passkey_id"))
		name := strings.TrimSpace(r.Form.Get("name"))
		if id == "" {
			return "", "Choose a passkey"
		}
		if err := c.webauthn.Rename(session.UserID, id, name); err != nil {
			return "", "Could not rename that passkey"
		}
		return "/profile?status=passkey", ""
	})
}

func (c *AccountController) HandleProfilePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.AccountController.HandleProfilePasskeyDelete")()
	c.postProfile(w, r, func(session *oauth.Session) (string, string) {
		if c.mfaBlocksPasskeys(session, session.UserID) {
			return "", "Complete MFA before managing passkeys"
		}
		if !c.passkeysOn() {
			return "", "Passkeys are disabled"
		}
		id := strings.TrimSpace(r.Form.Get("passkey_id"))
		if id == "" {
			return "", "Choose a passkey"
		}
		if err := c.webauthn.Delete(session.UserID, id); err != nil {
			return "", "Could not remove that passkey"
		}
		if c.audit != nil {
			c.audit.Write("user", session.UserID, "passkey.delete", "passkey", id, r, nil)
		}
		return "/profile?status=passkey", ""
	})
}

func (c *ManagementController) SetWebAuthn(svc *service.WebAuthnService) {
	defer telemetry.Step("controller.ManagementController.SetWebAuthn")()
	if c != nil {
		c.webauthn = svc
	}
}

func (c *ManagementController) passkeysOn() bool {
	return c != nil && c.webauthn != nil && c.webauthn.Enabled()
}

func (c *ManagementController) HandleListUserPasskeys(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.ManagementController.HandleListUserPasskeys")()
	if !c.passkeysOn() {
		writeJSON(w, http.StatusOK, []service.PasskeyView{})
		return
	}
	userID := chi.URLParam(r, "userID")
	if _, err := c.userSvc.GetUser(userID); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "User not found")
		return
	}
	list, err := c.webauthn.List(userID)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (c *ManagementController) HandleUserPasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.ManagementController.HandleUserPasskeyRegisterBegin")()
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	userID := chi.URLParam(r, "userID")
	user, err := c.userSvc.GetUser(userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "User not found")
		return
	}
	result, err := c.webauthn.BeginRegistration(user)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (c *ManagementController) HandleUserPasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.ManagementController.HandleUserPasskeyRegisterFinish")()
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	userID := chi.URLParam(r, "userID")
	user, err := c.userSvc.GetUser(userID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "User not found")
		return
	}
	body, err := readPasskeyBody(r)
	if err != nil || body.ChallengeID == "" || len(body.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge_id and credential are required")
		return
	}
	view, err := c.webauthn.FinishRegistration(user, body.ChallengeID, body.Name, body.Credential)
	if err != nil {
		writeWebAuthnError(w, err)
		return
	}
	c.writeAudit(r, "passkey.register", "passkey", view.ID, map[string]any{"user_id": userID})
	writeJSON(w, http.StatusCreated, view)
}

func (c *ManagementController) HandleRenameUserPasskey(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.ManagementController.HandleRenameUserPasskey")()
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	userID := chi.URLParam(r, "userID")
	id := chi.URLParam(r, "id")
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request body")
		return
	}
	if err := c.webauthn.Rename(userID, id, req.Name); err != nil {
		writeWebAuthnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (c *ManagementController) HandleDeleteUserPasskey(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.ManagementController.HandleDeleteUserPasskey")()
	if !c.passkeysOn() {
		writeError(w, http.StatusNotFound, "not_found", "Passkeys are disabled")
		return
	}
	userID := chi.URLParam(r, "userID")
	id := chi.URLParam(r, "id")
	if err := c.webauthn.Delete(userID, id); err != nil {
		writeWebAuthnError(w, err)
		return
	}
	c.writeAudit(r, "passkey.delete", "passkey", id, map[string]any{"user_id": userID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
