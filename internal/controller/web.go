package controller

import (
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/bravo68web/atrium/internal/branding"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/mailer"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/push"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

type WebController struct {
	userSvc      *service.UserService
	totpSvc      *service.TOTPService
	account      *service.AccountService
	cfg          *config.Config
	oauthHandler *oauth.Handler
	templates    *template.Template
	theme        branding.Theme
	social       *service.SocialService
	audit        *service.AuditLog
	push         *push.Handler
	webauthn     *service.WebAuthnService
}

func (c *WebController) SetPush(h *push.Handler) {
	defer telemetry.Step("controller.WebController.SetPush")()
	if c != nil {
		c.push = h
	}
}

func (c *WebController) SetAudit(a *service.AuditLog) {
	defer telemetry.Step("controller.WebController.SetAudit")()
	if c != nil {
		c.audit = a
	}
}

func (c *WebController) Templates() *template.Template {
	defer telemetry.Step("controller.WebController.Templates")()
	return c.templates
}

func ParseTemplates(templateFS embed.FS, overlayDir string) (*template.Template, error) {
	defer telemetry.Step("controller.ParseTemplates")()
	funcMap := template.FuncMap{
		"split": strings.Split,
	}
	tmpl, err := template.New("").Funcs(funcMap).ParseFS(templateFS, "internal/templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("failed to parse templates: %w", err)
	}
	if overlayDir == "" {
		return tmpl, nil
	}
	info, err := os.Stat(overlayDir)
	if err != nil {
		return nil, fmt.Errorf("branding templates: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("branding templates: %s is not a directory", overlayDir)
	}
	matches, err := filepath.Glob(filepath.Join(overlayDir, "*.html"))
	if err != nil {
		return nil, fmt.Errorf("branding templates: %w", err)
	}
	for _, name := range matches {
		body, err := os.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("branding templates: %w", err)
		}
		if strings.TrimSpace(string(body)) == "" {
			return nil, fmt.Errorf("branding templates: %s is empty", name)
		}
	}
	if len(matches) == 0 {
		return tmpl, nil
	}
	if _, err := tmpl.ParseFiles(matches...); err != nil {
		return nil, fmt.Errorf("branding templates: %w", err)
	}
	return tmpl, nil
}

func NewWebController(userSvc *service.UserService, totpSvc *service.TOTPService, account *service.AccountService, cfg *config.Config, templateFS embed.FS, oauthHandler *oauth.Handler) (*WebController, error) {
	defer telemetry.Step("controller.NewWebController")()
	overlay := ""
	if cfg != nil {
		overlay = cfg.Branding.Templates
	}
	tmpl, err := ParseTemplates(templateFS, overlay)
	if err != nil {
		return nil, err
	}

	return &WebController{
		userSvc:      userSvc,
		totpSvc:      totpSvc,
		account:      account,
		cfg:          cfg,
		oauthHandler: oauthHandler,
		templates:    tmpl,
		theme:        branding.Prepare(cfg),
	}, nil
}

func (c *WebController) SetSocial(s *service.SocialService) {
	defer telemetry.Step("controller.WebController.SetSocial")()
	if c != nil {
		c.social = s
	}
}

func (c *WebController) ServeBrandAsset(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.ServeBrandAsset")()
	branding.AssetHandler(c.cfg).ServeHTTP(w, r)
}

func (c *WebController) renderPage(w http.ResponseWriter, r *http.Request, page, pageTitle, heading string, params map[string]string, extra map[string]any) {
	defer telemetry.Step("controller.WebController.renderPage")()
	if extra == nil {
		extra = map[string]any{}
	}
	secure := c != nil && c.cfg != nil && c.cfg.Server.TLS.Enabled
	extra["CSRFToken"] = issueCSRF(w, r, secure)
	switch page {
	case "login.html", "mfa.html", "mfa_enroll.html":
		setNoStore(w)
	}
	if page == "mfa.html" {
		if _, ok := extra["ShowHostedCancel"]; !ok {
			extra["ShowHostedCancel"] = c.hostedAuthURL() != ""
		}
	}
	if c != nil && c.cfg != nil {
		extra["BotProvider"] = c.cfg.Security.BotProtection.Provider
		extra["BotSiteKey"] = c.cfg.Security.BotProtection.SiteKey
	}
	if page == "login.html" {
		heading = c.theme.LoginTitle()
		first := c != nil && c.cfg != nil && c.cfg.Security.IdentifierFirst
		if _, ok := extra["IdentifierFirst"]; !ok {
			extra["IdentifierFirst"] = first
		}
		if _, ok := extra["AskPassword"]; !ok {
			extra["AskPassword"] = !first
		}
		if c.cfg != nil && c.cfg.Security.DisablePasswords {
			extra["AskPassword"] = false
			extra["Passwordless"] = true
			extra["PasswordlessMode"] = c.cfg.Security.PasswordlessMode
			if extra["PasswordlessMode"] == "" {
				extra["PasswordlessMode"] = "otp"
			}
		}
		if _, ok := extra["PasskeyEnabled"]; !ok {
			extra["PasskeyEnabled"] = c.passkeysOn()
		}
		if _, ok := extra["AutoPasskey"]; !ok && r != nil {
			extra["AutoPasskey"] = r.URL.Query().Get("passkey") == "1"
		}
	}
	data := oauthTemplateData(params, extra)
	clientName := ""
	if c.oauthHandler != nil {
		clientName = c.oauthHandler.ClientName(params["client_id"])
	}
	c.theme.Apply(data, pageTitle, heading, clientName)
	if c.social != nil {
		data["Providers"] = c.social.Buttons()
	}
	q := url.Values{}
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	// Already encoded. Mark it safe so href="...?{{.OAuthQuery}}" does not
	// percent-encode "&" and "=" a second time and drop client_id.
	data["OAuthQuery"] = template.URL(q.Encode())
	if c.templates == nil {
		http.Error(w, "template unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := c.templates.ExecuteTemplate(w, page, data); err != nil {
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
	}
}

func (c *WebController) getSession(r *http.Request) *oauth.Session {
	defer telemetry.Step("controller.WebController.getSession")(

	// buildAuthorizeURL constructs /oauth/authorize URL with all OAuth params
	)
	return c.oauthHandler.GetSession(r)
}

func (c *WebController) redirectAfterLogin(w http.ResponseWriter, r *http.Request, params map[string]string) {
	defer telemetry.Step("controller.WebController.redirectAfterLogin")()
	// prompt=login forced a fresh sign-in. Leaving it on the authorize URL
	// sends the browser back to /login.
	if params == nil {
		params = map[string]string{}
	}
	params["prompt"] = stripPromptValue(params["prompt"], "login")
	next := SafeNext(params["next"])
	if isLocalURL(next) {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	http.Redirect(w, r, c.buildAuthorizeURL(params), http.StatusFound)
}

func (c *WebController) clientRedirects(clientID string) []string {
	defer telemetry.Step("controller.WebController.clientRedirects")()
	if c == nil || c.oauthHandler == nil {
		return nil
	}
	return c.oauthHandler.ClientRedirectURIs(clientID)
}

// isValidRedirectURL reports whether a redirect target is https, or http on localhost.
func isValidRedirectURL(raw string) bool {
	defer telemetry.Step("controller.isValidRedirectURL")()
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	switch parsed.Scheme {
	case "https":
		return parsed.Hostname() != ""
	case "http":
		host := parsed.Hostname()
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	default:
		return false
	}
}

// isValidRedirectURI reports whether uri is one of the client's registered redirect URIs.
func isValidRedirectURI(uri string, allowed []string) bool {
	defer telemetry.Step("controller.isValidRedirectURI")()
	if uri == "" || strings.ContainsAny(uri, "\r\n\\") {
		return false
	}
	for _, item := range allowed {
		if item == uri {
			return true
		}
	}
	return false
}

// isLocalURL allows only the same-origin paths SafeNext returns.
func isLocalURL(raw string) bool {
	defer telemetry.Step("controller.isLocalURL")()
	if raw == "" || strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return false
	}
	return parsed.Path == "/device" || parsed.Path == "/oauth/authorize" || parsed.Path == "/push/enroll" || parsed.Path == "/push/approve" || parsed.Path == "/profile"
}

func (c *WebController) buildAuthorizeURL(params map[string]string) string {
	defer telemetry.Step("controller.WebController.buildAuthorizeURL")()
	parts := []string{}
	for k, v := range params {
		if v != "" && k != "next" && k != service.EnvsyncReturnParam {
			parts = append(parts, k+"="+url.QueryEscape(v))
		}
	}
	return "/oauth/authorize?" + strings.Join(parts, "&")
}

// extractOAuthParams extracts OAuth params from request
func extractOAuthParams(r *http.Request) map[string]string {
	defer telemetry.Step("controller.extractOAuthParams")()
	return map[string]string{
		"client_id":                r.URL.Query().Get("client_id"),
		"redirect_uri":             r.URL.Query().Get("redirect_uri"),
		"response_type":            r.URL.Query().Get("response_type"),
		"scope":                    r.URL.Query().Get("scope"),
		"state":                    r.URL.Query().Get("state"),
		"nonce":                    r.URL.Query().Get("nonce"),
		"code_challenge":           r.URL.Query().Get("code_challenge"),
		"code_challenge_method":    r.URL.Query().Get("code_challenge_method"),
		"request_uri":              r.URL.Query().Get("request_uri"),
		"prompt":                   r.URL.Query().Get("prompt"),
		"login_hint":               r.URL.Query().Get("login_hint"),
		"resource":                 r.URL.Query().Get("resource"),
		"response_mode":            r.URL.Query().Get("response_mode"),
		"request":                  r.URL.Query().Get("request"),
		"organization":             r.URL.Query().Get("organization"),
		"requested_actor":          r.URL.Query().Get("requested_actor"),
		"next":                     r.URL.Query().Get("next"),
		service.EnvsyncReturnParam: r.URL.Query().Get(service.EnvsyncReturnParam),
	}
}

// extractOAuthParamsFromForm extracts OAuth params from POST form
func extractOAuthParamsFromForm(r *http.Request) map[string]string {
	defer telemetry.Step("controller.extractOAuthParamsFromForm")()
	return map[string]string{
		"client_id":                r.FormValue("client_id"),
		"redirect_uri":             r.FormValue("redirect_uri"),
		"response_type":            r.FormValue("response_type"),
		"scope":                    r.FormValue("scope"),
		"state":                    r.FormValue("state"),
		"nonce":                    r.FormValue("nonce"),
		"code_challenge":           r.FormValue("code_challenge"),
		"code_challenge_method":    r.FormValue("code_challenge_method"),
		"request_uri":              r.FormValue("request_uri"),
		"prompt":                   r.FormValue("prompt"),
		"login_hint":               r.FormValue("login_hint"),
		"resource":                 r.FormValue("resource"),
		"response_mode":            r.FormValue("response_mode"),
		"request":                  r.FormValue("request"),
		"organization":             r.FormValue("organization"),
		"requested_actor":          r.FormValue("requested_actor"),
		"next":                     r.FormValue("next"),
		service.EnvsyncReturnParam: r.FormValue(service.EnvsyncReturnParam),
	}
}

// oauthTemplateData creates template data with OAuth params
func oauthTemplateData(params map[string]string, extra map[string]interface{}) map[string]interface{} {
	defer telemetry.Step("controller.oauthTemplateData")()
	data := map[string]interface{}{
		"ClientID":            params["client_id"],
		"RedirectURI":         params["redirect_uri"],
		"ResponseType":        params["response_type"],
		"Scope":               params["scope"],
		"State":               params["state"],
		"Nonce":               params["nonce"],
		"CodeChallenge":       params["code_challenge"],
		"CodeChallengeMethod": params["code_challenge_method"],
		"RequestURI":          params["request_uri"],
		"Prompt":              params["prompt"],
		"LoginHint":           params["login_hint"],
		"Resource":            params["resource"],
		"ResponseMode":        params["response_mode"],
		"Request":             params["request"],
		"Organization":        params["organization"],
		"RequestedActor":      params["requested_actor"],
		"Next":                params["next"],
		"EnvsyncReturnTo":     params[service.EnvsyncReturnParam],
	}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

// ──────────────────────────────────────────────
// Login Flow
// ──────────────────────────────────────────────

func (c *WebController) HandlePushEnroll(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandlePushEnroll")()
	if c == nil || c.push == nil {
		http.NotFound(w, r)
		return
	}
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		next := "/push/enroll"
		if r.URL.RawQuery != "" {
			next += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusFound)
		return
	}
	item, ok := c.push.Enroll(w, r)
	if !ok {
		return
	}
	c.renderPage(w, r, "push_enroll.html", "Register a device", "Register a device", map[string]string{}, map[string]any{
		"QRCodeBase64":      item.QR,
		"EnrollURL":         item.URL,
		"RegistrationToken": item.Token,
	})
}

func (c *WebController) HandlePushApprove(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandlePushApprove")()
	if c == nil || c.push == nil {
		http.NotFound(w, r)
		return
	}
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?next="+url.QueryEscape("/push/approve"), http.StatusFound)
		return
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		if !csrfOK(r) {
			rejectCSRF(w)
			return
		}
		approve := r.Form.Get("action") != "deny"
		status := "denied"
		if approve {
			status = "approved"
		}
		if err := c.push.Service().FinishLogin(session.UserID, r.Form.Get("auth_req_id"), status, r.Form.Get("proof")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := c.oauthHandler.CompleteCIBA(r.Form.Get("auth_req_id"), session.UserID, approve); err != nil {
			http.Error(w, "sign-in request is not pending", http.StatusBadRequest)
			return
		}
		c.renderPage(w, r, "push_approve.html", "Sign-in", "Sign-in", map[string]string{}, map[string]any{
			"Approved": approve,
			"Pending":  false,
		})
		return
	}
	pending, err := c.push.Service().PendingLogins(session.UserID)
	if err != nil || len(pending) == 0 {
		c.renderPage(w, r, "push_approve.html", "Sign-in", "Sign-in", map[string]string{}, map[string]any{
			"Pending": false,
		})
		return
	}
	item := pending[0]
	extra := map[string]any{
		"Pending":         true,
		"AuthReqID":       item.AuthReqID,
		"InteractionType": item.InteractionType,
	}
	switch item.InteractionType {
	case "number_choose":
		extra["Choices"] = push.NumberChoices(item.BindingMessage)
	case "input_manual":
	default:
		extra["BindingMessage"] = item.BindingMessage
	}
	c.renderPage(w, r, "push_approve.html", "Sign-in", "Approve sign-in", map[string]string{}, extra)
}

func (c *WebController) HandleLoginPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleLoginPage")()
	setNoStore(w)
	params := extractOAuthParams(r)
	c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
		"Error":     "",
		"LoginHint": params["login_hint"],
	})
}

func (c *WebController) HandleLogin(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleLogin")()
	setNoStore(w)
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	params := extractOAuthParamsFromForm(r)
	if !c.botOK(w, r, username) {
		return
	}

	if c.cfg != nil && c.cfg.Security.DisablePasswords {
		c.startPasswordless(w, r, username, params)
		return
	}

	identifierFirst := c.cfg != nil && c.cfg.Security.IdentifierFirst
	if identifierFirst && r.FormValue("login_step") != "password" {
		c.continueFromIdentifier(w, r, username, params)
		return
	}

	if existing, lookupErr := c.userSvc.FindByLogin(username); lookupErr == nil && existing.NeedsMigration() {
		c.beginMigration(w, r, existing, params)
		return
	}

	user, err := c.userSvc.Authenticate(username, password)
	if err != nil {
		if existing, lookupErr := c.userSvc.FindByLogin(username); lookupErr == nil && c.account != nil {
			c.account.Record(existing, r, false, false)
		}
		params["login_hint"] = username
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error":       "Invalid credentials",
			"LoginHint":   username,
			"AskPassword": true,
		})
		return
	}

	c.finishLogin(w, r, user, params)
}

// continueFromIdentifier runs after the email step. A pending account with
// no password goes straight to the email code. Everyone else is asked for
// a password, including an unknown identifier, so the first screen does
// not reveal which accounts exist.
func (c *WebController) continueFromIdentifier(w http.ResponseWriter, r *http.Request, username string, params map[string]string) {
	defer telemetry.Step("controller.WebController.continueFromIdentifier")()
	if username == "" {
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error":       "Enter your email.",
			"AskPassword": false,
		})
		return
	}
	params["login_hint"] = username
	if existing, err := c.userSvc.FindByLogin(username); err == nil && existing.NeedsMigration() {
		c.beginMigration(w, r, existing, params)
		return
	}
	c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
		"Error":       "",
		"LoginHint":   username,
		"AskPassword": true,
	})
}

func (c *WebController) startPasswordless(w http.ResponseWriter, r *http.Request, username string, params map[string]string) {
	defer telemetry.Step("controller.WebController.startPasswordless")()
	mode := "otp"
	if c.cfg != nil && c.cfg.Security.PasswordlessMode != "" {
		mode = c.cfg.Security.PasswordlessMode
	}
	if username == "" {
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error": "Enter your email.",
		})
		return
	}
	params["login_hint"] = username
	user, err := c.userSvc.FindByLogin(username)
	canSend := err == nil && user != nil && !user.Disabled && strings.TrimSpace(user.Email) != "" && c.account != nil
	if canSend {
		var sendErr error
		if mode == "link" {
			sendErr = c.account.SendLoginLink(user, c.account.RequestIP(r), paramsQuery(params))
		} else {
			sendErr = c.account.SendLoginOTP(user, c.account.RequestIP(r))
		}
		if sendErr != nil {
			msg := "We could not send the sign-in email. Try again."
			if errors.Is(sendErr, service.ErrRateLimited) {
				msg = "Too many codes. Try again later."
			}
			if errors.Is(sendErr, mailer.ErrDisabled) {
				msg = "Sign-in email is not configured on this server."
			}
			c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
				"Error":     msg,
				"LoginHint": username,
			})
			return
		}
	}
	if mode == "link" {
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error":     "",
			"Status":    "If an account matches, a sign-in link is on its way.",
			"LoginHint": username,
		})
		return
	}
	http.Redirect(w, r, "/login/otp?"+paramsQuery(params), http.StatusFound)
}

func (c *WebController) HandleLoginOTPPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleLoginOTPPage")()
	params := extractOAuthParams(r)
	c.renderPage(w, r, "login_otp.html", "Sign-in code", "Enter your code", params, map[string]any{
		"Error":     "",
		"LoginHint": params["login_hint"],
	})
}

func (c *WebController) HandleLoginOTP(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleLoginOTP")()
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	params := extractOAuthParamsFromForm(r)
	username := strings.TrimSpace(r.FormValue("username"))
	if username == "" {
		username = params["login_hint"]
	}
	user, err := c.userSvc.FindByLogin(username)
	if err != nil || user == nil || user.Disabled || c.account == nil {
		c.renderPage(w, r, "login_otp.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     "That code is not valid.",
			"LoginHint": username,
		})
		return
	}
	if err := c.account.ConsumeLoginOTP(user.ID, r.FormValue("otp")); err != nil {
		msg := "That code is not valid."
		if errors.Is(err, service.ErrRateLimited) {
			msg = "Too many attempts. Try again later."
		}
		c.renderPage(w, r, "login_otp.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     msg,
			"LoginHint": username,
		})
		return
	}
	c.finishLogin(w, r, user, params)
}

func (c *WebController) HandleLoginOTPResend(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleLoginOTPResend")()
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	params := extractOAuthParamsFromForm(r)
	username := strings.TrimSpace(r.FormValue("username"))
	user, err := c.userSvc.FindByLogin(username)
	if err != nil || user == nil || user.Disabled || c.account == nil {
		c.renderPage(w, r, "login_otp.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     "We could not send a new code.",
			"LoginHint": username,
		})
		return
	}
	if err := c.account.SendLoginOTP(user, c.account.RequestIP(r)); err != nil {
		msg := "We could not send a new code."
		if errors.Is(err, service.ErrRateLimited) {
			msg = "Too many codes. Try again later."
		}
		c.renderPage(w, r, "login_otp.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     msg,
			"LoginHint": username,
		})
		return
	}
	c.renderPage(w, r, "login_otp.html", "Sign-in code", "Enter your code", params, map[string]any{
		"Error":     "",
		"Notice":    "We sent a new code.",
		"LoginHint": username,
	})
}

func (c *WebController) HandleLoginLink(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleLoginLink")()
	params := extractOAuthParams(r)
	if c.account == nil {
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error": "That sign-in link is not valid.",
		})
		return
	}
	userID, err := c.account.ConsumeLoginLink(r.URL.Query().Get("token"))
	if err != nil {
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error": "That sign-in link is not valid.",
		})
		return
	}
	user, err := c.userSvc.GetUser(userID)
	if err != nil || user == nil || user.Disabled {
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error": "That sign-in link is not valid.",
		})
		return
	}
	c.finishLogin(w, r, user, params)
}

func (c *WebController) beginMigration(w http.ResponseWriter, r *http.Request, user *models.User, params map[string]string) {
	defer telemetry.Step("controller.WebController.beginMigration")()
	if c.account == nil {
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error": "We could not send the sign-in code. Try again.",
		})
		return
	}
	if err := c.account.SendMigrationOTP(user, c.account.RequestIP(r)); err != nil {
		msg := "We could not send the sign-in code. Try again."
		if errors.Is(err, service.ErrRateLimited) {
			msg = "Too many codes. Try again later."
		}
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error":     msg,
			"LoginHint": user.Username,
		})
		return
	}
	params["login_hint"] = user.Username
	http.Redirect(w, r, "/login/migrate?"+paramsQuery(params), http.StatusFound)
}

func (c *WebController) HandleMigrateOTPPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMigrateOTPPage")()
	params := extractOAuthParams(r)
	c.renderPage(w, r, "login_migrate.html", "Sign-in code", "Enter your code", params, map[string]any{
		"Error":     "",
		"LoginHint": params["login_hint"],
	})
}

func (c *WebController) HandleMigrateOTP(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMigrateOTP")()
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	params := extractOAuthParamsFromForm(r)
	username := r.FormValue("username")
	if username == "" {
		username = params["login_hint"]
	}
	user, err := c.userSvc.FindByLogin(username)
	if err != nil || !user.NeedsMigration() {
		c.renderPage(w, r, "login_migrate.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     "That code is not valid.",
			"LoginHint": username,
		})
		return
	}
	if err := c.account.ConsumeMigrationOTP(user.ID, r.FormValue("otp")); err != nil {
		msg := "That code is not valid."
		if errors.Is(err, service.ErrRateLimited) {
			msg = "Too many attempts. Try again later."
		}
		c.renderPage(w, r, "login_migrate.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     msg,
			"LoginHint": username,
		})
		return
	}
	if c.oauthHandler != nil {
		c.oauthHandler.SetPasswordResetSession(w, r, user.ID, user.Username)
	}
	http.Redirect(w, r, "/login/migrate/password?"+paramsQuery(params), http.StatusFound)
}

func (c *WebController) HandleMigrateResend(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMigrateResend")()
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	params := extractOAuthParamsFromForm(r)
	username := r.FormValue("username")
	user, err := c.userSvc.FindByLogin(username)
	if err != nil || user == nil || !user.NeedsMigration() || c.account == nil {
		c.renderPage(w, r, "login_migrate.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     "We could not send a new code.",
			"LoginHint": username,
		})
		return
	}
	if err := c.account.SendMigrationOTP(user, c.account.RequestIP(r)); err != nil {
		c.renderPage(w, r, "login_migrate.html", "Sign-in code", "Enter your code", params, map[string]any{
			"Error":     "We could not send a new code.",
			"LoginHint": username,
		})
		return
	}
	c.renderPage(w, r, "login_migrate.html", "Sign-in code", "Enter your code", params, map[string]any{
		"Error":     "",
		"Notice":    "We sent a new code.",
		"LoginHint": username,
	})
}

func (c *WebController) HandleMigratePasswordPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMigratePasswordPage")()
	params := extractOAuthParams(r)
	session := c.getSession(r)
	if session == nil || !session.PasswordPending {
		http.Redirect(w, r, "/login?"+paramsQuery(params), http.StatusFound)
		return
	}
	c.renderPage(w, r, "login_migrate_password.html", "Choose a password", "Choose a password", params, map[string]any{
		"Error": "",
	})
}

func (c *WebController) HandleMigratePassword(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMigratePassword")()
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	params := extractOAuthParamsFromForm(r)
	session := c.getSession(r)
	if session == nil || !session.PasswordPending {
		http.Redirect(w, r, "/login?"+paramsQuery(params), http.StatusFound)
		return
	}
	password := r.FormValue("password")
	if password != r.FormValue("password_confirm") {
		c.renderPage(w, r, "login_migrate_password.html", "Choose a password", "Choose a password", params, map[string]any{
			"Error": "Those passwords do not match.",
		})
		return
	}
	if err := c.userSvc.SetPassword(session.UserID, password); err != nil {
		msg := "Choose a different password."
		var pe *service.PasswordError
		if errors.As(err, &pe) {
			msg = pe.Error()
		}
		c.renderPage(w, r, "login_migrate_password.html", "Choose a password", "Choose a password", params, map[string]any{
			"Error": msg,
		})
		return
	}
	user, err := c.userSvc.GetUser(session.UserID)
	if err != nil {
		c.renderPage(w, r, "login_migrate_password.html", "Choose a password", "Choose a password", params, map[string]any{
			"Error": "Choose a different password.",
		})
		return
	}
	if c.oauthHandler != nil {
		c.oauthHandler.RevokeRequestSession(r)
	}
	c.finishLogin(w, r, user, params)
}

func (c *WebController) finishLogin(w http.ResponseWriter, r *http.Request, user *models.User, params map[string]string) {
	defer telemetry.Step("controller.WebController.finishLogin")()
	if c.cfg != nil && c.cfg.Security.MFA.Required && c.totpSvc != nil {
		mfaEnabled, _ := c.totpSvc.IsMFAEnabled(user.ID)
		if err := c.oauthHandler.SetSessionRequest(w, r, user.ID, user.Username, false); err != nil {
			c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
				"Error": "Could not create a session.",
			})
			return
		}
		if !mfaEnabled {
			http.Redirect(w, r, "/mfa/enroll?"+paramsQuery(params), http.StatusFound)
			return
		}
		c.renderPage(w, r, "mfa.html", "Two-Factor Authentication", "Two-Factor Authentication", params, map[string]any{
			"Error": "",
		})
		return
	}
	if c.account != nil {
		c.account.Record(user, r, true, false)
	}
	if c.oauthHandler != nil {
		if err := c.oauthHandler.SetSessionRequest(w, r, user.ID, user.Username, true); err != nil {
			c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
				"Error": "Could not create a session.",
			})
			return
		}
	}
	c.redirectAfterLogin(w, r, params)
}

func (c *WebController) botOK(w http.ResponseWriter, r *http.Request, username string) bool {
	defer telemetry.Step("controller.WebController.botOK")()
	if c == nil || c.cfg == nil || c.cfg.Security.BotProtection.Provider == "" {
		return true
	}
	if err := service.VerifyBot(r.Context(), c.cfg.Security.BotProtection, r.FormValue("bot_token"), r.RemoteAddr); err != nil {
		if username != "" && c.userSvc != nil {
			if existing, lookupErr := c.userSvc.FindByLogin(username); lookupErr == nil && c.account != nil {
				c.account.Record(existing, r, false, false)
			}
		}
		if c.audit != nil {
			c.audit.Write("user", username, "bot.failure", "login", username, r, map[string]any{"provider": c.cfg.Security.BotProtection.Provider})
		}
		writeError(w, http.StatusBadRequest, "bot_failed", "Bot verification failed")
		return false
	}
	return true
}

func paramsQuery(params map[string]string) string {
	defer telemetry.Step("controller.paramsQuery")()
	q := url.Values{}
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	return q.Encode()
}

func (c *WebController) HandleSocialStart(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleSocialStart")()
	setNoStore(w)
	if c.social == nil {
		http.NotFound(w, r)
		return
	}
	params := extractOAuthParams(r)
	// Opt-in headless return: when the consumer app wants the browser handed
	// back to its own page instead of flowing through Atrium HTML or the
	// `/oauth/authorize` hop, it passes `envsync_return_to=<allowlisted URL>`
	// on the start request. Reject unknown URLs here so a crafted link can't
	// smuggle a redirect through our callback.
	returnTo := strings.TrimSpace(r.URL.Query().Get(service.EnvsyncReturnParam))
	if returnTo != "" {
		if !c.social.ReturnToAllowed(returnTo) {
			http.Error(w, "return_to is not allowed", http.StatusBadRequest)
			return
		}
		params[service.EnvsyncReturnParam] = returnTo
		// The callback can lose the state row (Back, Forward, reload). The
		// cookie lets that browser return to the same allowlisted URL. It is
		// not accepted as proof that the login succeeded.
		c.setSocialFlowCookie(w, returnTo)
	}
	authURL, err := c.social.Begin(r.Context(), chi.URLParam(r, "provider"), params)
	if errors.Is(err, service.ErrSocialProviderNotFound) {
		// A consumer app that passed an allowlisted return_to must not be
		// stranded on an Atrium 404 when the operator simply hasn't enabled
		// the provider yet. Send the error back to the landing page.
		if returnTo != "" {
			c.socialReturnError(w, r, returnTo, "", chi.URLParam(r, "provider"), "provider_not_found")
			return
		}
		http.NotFound(w, r)
		return
	}
	if err != nil {
		if returnTo != "" {
			c.socialReturnError(w, r, returnTo, "", chi.URLParam(r, "provider"), "provider_unavailable")
			return
		}
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error": "The identity provider is unavailable.",
		})
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (c *WebController) HandleSocialCallback(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleSocialCallback")()
	setNoStore(w)
	if c.social == nil {
		http.NotFound(w, r)
		return
	}
	id := chi.URLParam(r, "provider")
	// envsync_return_to on this request is ignored. The return URL comes from
	// the consumed state row, the signed flow cookie, or social.hosted_auth_url.
	upstreamErr := strings.TrimSpace(r.URL.Query().Get("error"))
	pending, takeErr := c.social.TakeLogin(id, strings.TrimSpace(r.URL.Query().Get("state")))
	params := pending.Params
	if params == nil {
		params = map[string]string{}
	}

	// Hosted MCP OAuth stores hosted_oauth_flow and also sets envsync_return_to
	// to the hosted page. The one-time oauth_social code has to win over the
	// social ticket return. A lost state has no flow id and uses the cancel
	// path below.
	if flowID := strings.TrimSpace(params["hosted_oauth_flow"]); flowID != "" && c.oauthHandler != nil && c.oauthHandler.HostedEnabled() {
		c.finishHostedSocialFromPending(w, r, flowID, id, pending, takeErr)
		return
	}

	// Classify the provider error before any code exchange. A disabled or
	// unknown provider still resolves a return URL from state, the cookie, or
	// the hosted auth URL so the browser is not left on Atrium's login page.
	if !c.social.ProviderEnabled(id) || upstreamErr != "" || takeErr != nil {
		code := service.SocialErrorInvalidState
		switch {
		case !c.social.ProviderEnabled(id):
			code = "provider_not_found"
		case upstreamErr == "access_denied":
			code = service.SocialErrorCancelled
		case upstreamErr != "":
			code = service.SocialErrorProviderRejected
		}
		c.finishSocialCallbackError(w, r, params, id, service.SocialResult{}, code, false)
		return
	}

	result, err := c.social.CompletePending(r.Context(), id, strings.TrimSpace(r.URL.Query().Get("code")), pending)
	if result.Params == nil {
		result.Params = params
	}
	if err != nil {
		c.finishSocialCallbackError(w, r, result.Params, id, result, socialErrorCode(err), socialErrorBenign(err))
		return
	}
	// Success stays bound to the return URL stored with this unused state.
	// The flow cookie and hosted_auth_url are error destinations only.
	returnTo := strings.TrimSpace(result.Params[service.EnvsyncReturnParam])
	if c.social.ReturnToAllowed(returnTo) {
		c.socialReturn(w, r, returnTo, id, result, "")
		return
	}
	c.finishLogin(w, r, result.User, result.Params)
}

type socialReturnSource int

const (
	socialReturnNone socialReturnSource = iota
	socialReturnState
	socialReturnCookie
	socialReturnHosted
)

// resolveSocialReturn picks an error destination. errorsOnly is false for a
// successful login, which may use only the return URL stored in the state row.
func (c *WebController) resolveSocialReturn(stored string, r *http.Request, errorsOnly bool) (string, socialReturnSource) {
	if c == nil || c.social == nil {
		return "", socialReturnNone
	}
	if c.social.ReturnToAllowed(stored) {
		return stored, socialReturnState
	}
	if !errorsOnly {
		return "", socialReturnNone
	}
	if got := c.socialFlowReturn(r); got != "" {
		return got, socialReturnCookie
	}
	if got := c.social.HostedAuthURL(); got != "" {
		return got, socialReturnHosted
	}
	return "", socialReturnNone
}

func (c *WebController) finishSocialCallbackError(w http.ResponseWriter, r *http.Request, params map[string]string, provider string, result service.SocialResult, code string, benign bool) {
	defer telemetry.Step("controller.WebController.finishSocialCallbackError")()
	if params == nil {
		params = map[string]string{}
	}
	dest, source := c.resolveSocialReturn(strings.TrimSpace(params[service.EnvsyncReturnParam]), r, true)
	if source == socialReturnNone || dest == "" {
		if code == "provider_not_found" {
			http.NotFound(w, r)
			return
		}
		if code == "social_registration_disabled" {
			writeHTMLStatus(w, http.StatusForbidden, "Social registration is disabled", "Social registration is disabled. Sign in with an existing account.")
			return
		}
		c.renderPage(w, r, "login.html", "Login", "Sign In", params, map[string]any{
			"Error": socialPageError(code),
		})
		return
	}
	// Cookie and hosted_auth_url are fallbacks. They get an error ticket with
	// an empty profile so a lost state cannot mint a user or carry identity.
	if source != socialReturnState || !benign {
		c.socialReturnError(w, r, dest, "", provider, code)
		return
	}
	c.socialReturn(w, r, dest, provider, result, code)
}

func socialErrorCode(err error) string {
	switch {
	case errors.Is(err, service.ErrSocialProviderNotFound):
		return "provider_not_found"
	case errors.Is(err, service.ErrSocialRegistrationDisabled):
		return "social_registration_disabled"
	case errors.Is(err, service.ErrSocialEmailInUse):
		return "email_in_use"
	case errors.Is(err, service.ErrSocialEmailMissing):
		return "email_missing"
	case errors.Is(err, service.ErrSocialAccountDisabled):
		return "account_disabled"
	case errors.Is(err, service.ErrSocialState):
		return service.SocialErrorInvalidState
	default:
		return service.SocialErrorProviderRejected
	}
}

func socialErrorBenign(err error) bool {
	return errors.Is(err, service.ErrSocialRegistrationDisabled) ||
		errors.Is(err, service.ErrSocialEmailInUse) ||
		errors.Is(err, service.ErrSocialEmailMissing)
}

func socialPageError(code string) string {
	switch code {
	case service.SocialErrorCancelled:
		return "Sign-in was cancelled."
	case "email_in_use":
		return "An account with this email already exists. Sign in with your password."
	case "email_missing":
		return "Your provider didn't return a verified email. Sign in another way."
	case "account_disabled":
		return "Invalid credentials"
	case service.SocialErrorInvalidState:
		return "Sign-in could not be completed. Try again."
	default:
		return "The identity provider rejected the sign-in."
	}
}

func (c *WebController) setSocialFlowCookie(w http.ResponseWriter, returnTo string) {
	if c == nil || c.social == nil || w == nil {
		return
	}
	value, err := c.social.SealFlow(returnTo, time.Now())
	if err != nil || value == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     service.SocialFlowCookie,
		Value:    value,
		Path:     "/login/social",
		MaxAge:   int(service.SocialFlowTTL.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (c *WebController) socialFlowReturn(r *http.Request) string {
	if c == nil || c.social == nil || r == nil {
		return ""
	}
	cookie, err := r.Cookie(service.SocialFlowCookie)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return ""
	}
	got, ok := c.social.OpenFlow(cookie.Value, time.Now())
	if !ok {
		return ""
	}
	return got
}

func (c *WebController) hostedAuthURL() string {
	if c == nil || c.social == nil {
		return ""
	}
	return c.social.HostedAuthURL()
}

func setNoStore(w http.ResponseWriter) {
	if w == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
}

// socialReturn issues a one-shot ticket carrying the social outcome and
// 302s to the consumer app. `errorCode` is empty on success and set for
// benign outcomes the app must still handle headlessly.
//
// A successful handoff for an account that still needs local MFA does not
// issue the ticket and does not mark the session MFA-verified. The browser
// finishes MFA first; the held return keeps envsync_return_to and the other
// start parameters until that check succeeds.
//
// On success (errorCode == "" and a resolved user, MFA already satisfied) we
// also establish an Atrium session before the redirect: the consumer app will
// typically call `/oauth/authorize` next, and without a session that hop would
// land on the login page even though the subject just authenticated via the
// IdP. The cookie is set on the Atrium origin as part of this same response;
// the browser carries it on the follow-up authorize request.
func (c *WebController) socialReturn(w http.ResponseWriter, r *http.Request, returnTo, provider string, result service.SocialResult, errorCode string) {
	defer telemetry.Step("controller.WebController.socialReturn")()
	if errorCode == "" && result.User != nil {
		needed, err := c.socialMFARequired(result.User)
		if err != nil {
			c.socialReturnError(w, r, returnTo, "", provider, "mfa_required")
			return
		}
		if needed {
			c.challengeSocialMFA(w, r, returnTo, provider, result)
			return
		}
	}
	c.completeSocialReturn(w, r, returnTo, provider, result, errorCode, false)
}

// socialMFARequired reports whether this account must finish local MFA before
// a headless social ticket is issued. The deployment flag covers accounts that
// still have to enroll. An authenticator that is already enrolled also blocks
// the ticket, including when the flag is off.
func (c *WebController) socialMFARequired(user *models.User) (bool, error) {
	defer telemetry.Step("controller.WebController.socialMFARequired")()
	if c == nil || user == nil {
		return false, nil
	}
	policy := c.cfg != nil && c.cfg.Security.MFA.Required
	if c.totpSvc == nil {
		if policy {
			return false, fmt.Errorf("mfa unavailable")
		}
		return false, nil
	}
	enabled, err := c.totpSvc.IsMFAEnabled(user.ID)
	if err != nil {
		return false, err
	}
	return policy || enabled, nil
}

// challengeSocialMFA opens an unverified session and holds the headless return
// until the TOTP check (or enrollment, when MFA is required and not set up)
// succeeds. It does not issue a ticket.
func (c *WebController) challengeSocialMFA(w http.ResponseWriter, r *http.Request, returnTo, provider string, result service.SocialResult) {
	defer telemetry.Step("controller.WebController.challengeSocialMFA")()
	if c == nil || c.oauthHandler == nil || c.social == nil || c.totpSvc == nil || result.User == nil {
		c.socialReturnError(w, r, returnTo, "", provider, "mfa_required")
		return
	}
	sessionID, err := c.oauthHandler.StartBrowserSession(w, r, result.User.ID, result.User.Username, false)
	if err != nil || sessionID == "" {
		c.socialReturnError(w, r, returnTo, "", provider, "mfa_required")
		return
	}
	if err := c.social.HoldMFAReturn(sessionID, provider, result, returnTo); err != nil {
		c.oauthHandler.RevokeSessionID(sessionID)
		c.socialReturnError(w, r, returnTo, "", provider, "mfa_required")
		return
	}
	params := socialReturnParams(result.Params, returnTo)
	enabled, err := c.totpSvc.IsMFAEnabled(result.User.ID)
	if err != nil {
		c.oauthHandler.RevokeSessionID(sessionID)
		c.socialReturnError(w, r, returnTo, "", provider, "mfa_required")
		return
	}
	if !enabled {
		http.Redirect(w, r, "/mfa/enroll?"+paramsQuery(params), http.StatusFound)
		return
	}
	c.renderPage(w, r, "mfa.html", "Two-Factor Authentication", "Two-Factor Authentication", params, map[string]any{
		"Error": "",
	})
}

func socialReturnParams(params map[string]string, returnTo string) map[string]string {
	out := map[string]string{}
	for k, v := range params {
		out[k] = v
	}
	if returnTo != "" {
		out[service.EnvsyncReturnParam] = returnTo
	}
	return out
}

// completeSocialReturn issues the ticket and, on success, a session that is
// already MFA-verified. Callers that still owe MFA use challengeSocialMFA.
func (c *WebController) completeSocialReturn(w http.ResponseWriter, r *http.Request, returnTo, provider string, result service.SocialResult, errorCode string, mfa bool) {
	defer telemetry.Step("controller.WebController.completeSocialReturn")()
	if errorCode == "" && result.User != nil && c.oauthHandler != nil {
		// A session failure here must not block the handoff — the consumer
		// app can still start a fresh sign-in from the returned profile.
		_ = c.oauthHandler.SetSessionRequest(w, r, result.User.ID, result.User.Username, true)
		if c.account != nil {
			c.account.Record(result.User, r, true, mfa)
		}
	}
	ticket, err := c.social.IssueTicket(provider, result, errorCode, returnTo)
	if err != nil {
		http.Error(w, "could not issue ticket", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, appendTicket(returnTo, ticket), http.StatusFound)
}

// finishSocialHandoff issues the held headless ticket after MFA has succeeded.
// It reports whether this session was waiting on that handoff.
func (c *WebController) finishSocialHandoff(w http.ResponseWriter, r *http.Request, session *oauth.Session) bool {
	defer telemetry.Step("controller.WebController.finishSocialHandoff")()
	if c == nil || c.social == nil || session == nil || session.ID == "" {
		return false
	}
	handoff, err := c.social.TakeMFAReturn(session.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		returnTo := handoff.ReturnTo
		provider := handoff.Provider
		if errors.Is(err, service.ErrSocialAccountDisabled) && returnTo != "" {
			if c.oauthHandler != nil {
				c.oauthHandler.RevokeSessionID(session.ID)
			}
			c.socialReturnError(w, r, returnTo, "", provider, "account_disabled")
			return true
		}
		if returnTo != "" && c.social.ReturnToAllowed(returnTo) {
			c.socialReturnError(w, r, returnTo, "", provider, "mfa_required")
			return true
		}
		http.Error(w, "could not issue ticket", http.StatusInternalServerError)
		return true
	}
	if !c.social.ReturnToAllowed(handoff.ReturnTo) {
		http.Error(w, "return_to is not allowed", http.StatusBadRequest)
		return true
	}
	c.completeSocialReturn(w, r, handoff.ReturnTo, handoff.Provider, handoff.Result, "", true)
	return true
}

// socialReturnError bails out to the consumer app without a user payload.
// Used for provider-not-found, state, upstream-rejected, etc. — outcomes
// where Atrium has no verified identity to hand off.
func (c *WebController) socialReturnError(w http.ResponseWriter, r *http.Request, returnTo, _unused, provider, errorCode string) {
	defer telemetry.Step("controller.WebController.socialReturnError")()
	if c == nil || c.social == nil || !c.social.ReturnToAllowed(returnTo) {
		http.Error(w, "return_to is not allowed", http.StatusBadRequest)
		return
	}
	// Empty result: this ticket never carries a user, even when the caller
	// recovered the URL from the flow cookie or hosted_auth_url.
	ticket, err := c.social.IssueTicket(provider, service.SocialResult{}, errorCode, returnTo)
	if err != nil {
		http.Redirect(w, r, appendNamedQuery(returnTo, "error", service.SocialErrorReturnFailed), http.StatusFound)
		return
	}
	http.Redirect(w, r, appendTicket(returnTo, ticket), http.StatusFound)
}

func appendTicket(returnTo, ticket string) string {
	return appendNamedQuery(returnTo, "ticket", ticket)
}

func appendNamedQuery(returnTo, key, value string) string {
	sep := "?"
	if strings.Contains(returnTo, "?") {
		sep = "&"
	}
	return returnTo + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
}

// HandleSocialTicketExchange trades the opaque code issued by the headless
// social callback for the verified profile. Accepts form-encoded or JSON body
// with field `ticket`. The ticket is single-use: a second call returns 404.
// This endpoint never renders HTML; it is for consumer apps only.
func (c *WebController) HandleSocialTicketExchange(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleSocialTicketExchange")()
	if c.social == nil {
		http.NotFound(w, r)
		return
	}
	var ticket string
	contentType := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(contentType, "application/json") {
		var body struct {
			Ticket string `json:"ticket"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", "invalid ticket body")
			return
		}
		ticket = strings.TrimSpace(body.Ticket)
	} else {
		_ = r.ParseForm()
		ticket = strings.TrimSpace(r.FormValue("ticket"))
	}
	if ticket == "" {
		writeError(w, http.StatusBadRequest, "ticket_missing", "ticket is required")
		return
	}
	result, err := c.social.ExchangeTicket(ticket)
	if err != nil {
		writeError(w, http.StatusNotFound, "ticket_not_found", "ticket is invalid, used, or expired")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"provider":       result.Provider,
		"user_id":        result.UserID,
		"subject":        result.Subject,
		"email":          result.Email,
		"email_verified": result.EmailVerified,
		"given_name":     result.GivenName,
		"family_name":    result.FamilyName,
		"error_code":     result.ErrorCode,
	})
}

func writeHTMLStatus(w http.ResponseWriter, status int, title, message string) {
	defer telemetry.Step("controller.writeHTMLStatus")()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>%s</title></head><body><h1>%s</h1><p>%s</p><p><a href=\"/login\">Sign in</a></p></body></html>", title, title, message)
}

// ──────────────────────────────────────────────
// MFA Verification Flow
// ──────────────────────────────────────────────

func (c *WebController) HandleMFA(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMFA")()
	setNoStore(w)
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	if strings.TrimSpace(r.FormValue("action")) == "cancel" {
		c.cancelHostedMFA(w, r)
		return
	}
	code := r.FormValue("code")
	params := extractOAuthParamsFromForm(r)

	session := c.getSession(r)
	if session == nil {
		http.Redirect(w, r, "/login?"+r.Form.Encode(), http.StatusFound)
		return
	}

	valid, err := c.totpSvc.VerifyLogin(session.UserID, code)
	if err != nil || !valid {
		if user, lookupErr := c.userSvc.GetUser(session.UserID); lookupErr == nil && c.account != nil {
			c.account.Record(user, r, false, true)
		}
		c.renderPage(w, r, "mfa.html", "Two-Factor Authentication", "Two-Factor Authentication", params, map[string]any{
			"Error": "Invalid TOTP code",
		})
		return
	}

	c.oauthHandler.MarkSessionMFA(w, r)
	if c.finishSocialHandoff(w, r, session) {
		return
	}
	if user, lookupErr := c.userSvc.GetUser(session.UserID); lookupErr == nil && c.account != nil {
		c.account.Record(user, r, true, true)
	}
	c.redirectAfterLogin(w, r, params)
}

// cancelHostedMFA revokes the pending browser session and returns to
// social.hosted_auth_url. When that URL is unset the session stays, which is
// the self-host MFA page. The redirect is an error ticket, never a login.
func (c *WebController) cancelHostedMFA(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.cancelHostedMFA")()
	hosted := c.hostedAuthURL()
	params := extractOAuthParamsFromForm(r)
	if hosted == "" {
		session := c.getSession(r)
		if session == nil {
			http.Redirect(w, r, "/login?"+r.Form.Encode(), http.StatusFound)
			return
		}
		c.renderPage(w, r, "mfa.html", "Two-Factor Authentication", "Two-Factor Authentication", params, map[string]any{
			"Error": "",
		})
		return
	}
	provider := ""
	if session := c.getSession(r); session != nil && c.social != nil {
		handoff, err := c.social.TakeMFAReturn(session.ID)
		if err == nil || handoff.Provider != "" {
			provider = handoff.Provider
		}
	}
	if c.oauthHandler != nil {
		c.oauthHandler.ClearSession(w, r)
	}
	c.socialReturnError(w, r, hosted, "", provider, service.SocialErrorCancelled)
}

// ──────────────────────────────────────────────
// MFA Enrollment Flow
// ──────────────────────────────────────────────

func (c *WebController) HandleMFAEnrollPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMFAEnrollPage")()
	setNoStore(w)
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?"+r.URL.RawQuery, http.StatusFound)
		return
	}

	params := extractOAuthParams(r)

	result, err := c.totpSvc.EnableMFA(session.UserID, session.Username)
	if err != nil {
		c.renderPage(w, r, "mfa_enroll.html", "Setup Two-Factor Authentication", "Setup Two-Factor Authentication", params, map[string]any{
			"Error": "Failed to generate MFA enrollment",
		})
		return
	}

	c.renderPage(w, r, "mfa_enroll.html", "Setup Two-Factor Authentication", "Setup Two-Factor Authentication", params, map[string]any{
		"QRCodeBase64": result.QRBase64,
		"Secret":       result.Secret,
		"Issuer":       c.cfg.Security.MFA.Issuer,
		"Username":     session.Username,
		"Error":        "",
	})
}

func (c *WebController) HandleMFAEnrollVerify(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleMFAEnrollVerify")()
	setNoStore(w)
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	code := r.FormValue("code")
	secret := r.FormValue("secret")
	params := extractOAuthParamsFromForm(r)

	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?"+r.Form.Encode(), http.StatusFound)
		return
	}

	if err := c.totpSvc.ConfirmMFA(session.UserID, code); err != nil {
		result, enrollErr := c.totpSvc.EnableMFA(session.UserID, session.Username)
		shown := secret
		qr := ""
		if enrollErr == nil && result != nil {
			shown = result.Secret
			qr = result.QRBase64
		}
		c.renderPage(w, r, "mfa_enroll.html", "Setup Two-Factor Authentication", "Setup Two-Factor Authentication", params, map[string]any{
			"QRCodeBase64": qr,
			"Secret":       shown,
			"Issuer":       c.cfg.Security.MFA.Issuer,
			"Username":     session.Username,
			"Error":        "Invalid code. Please try again.",
		})
		return
	}

	c.oauthHandler.MarkSessionMFA(w, r)
	if c.finishSocialHandoff(w, r, session) {
		return
	}
	c.redirectAfterLogin(w, r, params)
}

// ──────────────────────────────────────────────
// Registration Flow
// ──────────────────────────────────────────────

func (c *WebController) registrationDisabled() bool {
	defer telemetry.Step("controller.WebController.registrationDisabled")()
	return c != nil && c.cfg != nil && c.cfg.Security.DisableRegistration
}

func writeRegistrationDisabled(w http.ResponseWriter) {
	defer telemetry.Step("controller.writeRegistrationDisabled")()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Registration disabled</title></head><body><h1>Registration is disabled</h1><p><a href="/login">Sign in</a></p></body></html>`))
}

func (c *WebController) HandleRegisterPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleRegisterPage")()
	if c.registrationDisabled() {
		writeRegistrationDisabled(w)
		return
	}
	params := extractOAuthParams(r)
	c.renderPage(w, r, "register.html", "Register", "Create Account", params, map[string]any{
		"Error": "",
	})
}

func (c *WebController) HandleRegister(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleRegister")()
	if c.registrationDisabled() {
		writeRegistrationDisabled(w)
		return
	}
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")
	email := r.FormValue("email")
	params := extractOAuthParamsFromForm(r)
	if !c.botOK(w, r, username) {
		return
	}

	var err error
	if c.account != nil {
		_, err = c.account.Register(username, password, email, "")
	} else {
		_, err = c.userSvc.CreateUser(username, password, email, "")
	}
	if err != nil {
		if errors.Is(err, service.ErrRegistrationDisabled) {
			writeRegistrationDisabled(w)
			return
		}
		c.renderPage(w, r, "register.html", "Register", "Create Account", params, map[string]any{
			"Error": err.Error(),
		})
		return
	}

	// Registration successful. Keep the OAuth request, not the password.
	q := url.Values{}
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	loginURL := "/login"
	if encoded := q.Encode(); encoded != "" {
		loginURL += "?" + encoded
	}
	http.Redirect(w, r, loginURL, http.StatusFound)
}

// ──────────────────────────────────────────────
// Organization selector
// ──────────────────────────────────────────────

func (c *WebController) HandleOrgSelectPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleOrgSelectPage")()
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?"+r.URL.RawQuery, http.StatusFound)
		return
	}
	params := c.oauthParams(r, false)
	screen, err := c.oauthHandler.OrgScreen(params["client_id"], session.UserID, params["organization"], params["prompt"])
	if err != nil {
		c.renderOrganization(w, r, params, session.Username, nil, "Could not load organizations", "", false)
		return
	}
	if !screen.Show {
		http.Redirect(w, r, c.buildAuthorizeURL(params), http.StatusFound)
		return
	}
	orgs, err := c.oauthHandler.UserOrgs(session.UserID)
	if err != nil {
		c.renderOrganization(w, r, params, session.Username, nil, "Could not load organizations", "", false)
		return
	}
	selected := ""
	if len(orgs) == 1 {
		selected = orgs[0].ID
	}
	c.renderOrganization(w, r, params, session.Username, orgs, "", selected, screen.Empty || len(orgs) == 0)
}

func (c *WebController) HandleOrgSelect(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleOrgSelect")()
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?"+r.Form.Encode(), http.StatusFound)
		return
	}
	params := extractOAuthParamsFromForm(r)
	action := strings.TrimSpace(r.FormValue("action"))
	if action == "" {
		action = "continue"
	}
	orgs, err := c.oauthHandler.UserOrgs(session.UserID)
	if action == "cancel" || action == "deny" {
		description := service.OrgCancelDescription
		if err == nil && len(orgs) == 0 {
			description = service.OrgEmptyDescription
		}
		c.redirectAccessDenied(w, r, params, description)
		return
	}
	if err != nil {
		c.renderOrganization(w, r, params, session.Username, orgs, "Could not load organizations", "", false)
		return
	}
	chosen := postedOrganization(r)
	var match *models.Organization
	for _, org := range orgs {
		if org.Slug == chosen || org.ID == chosen {
			match = org
			break
		}
	}
	if match == nil {
		selected := ""
		if len(orgs) == 1 {
			selected = orgs[0].ID
		}
		c.renderOrganization(w, r, params, session.Username, orgs, "Choose an organization you belong to", selected, len(orgs) == 0)
		return
	}
	params["organization"] = match.ID
	// The selector was shown. Drop select_account so authorize does not show it again.
	params["prompt"] = stripPromptValue(params["prompt"], "select_account")
	http.Redirect(w, r, c.buildAuthorizeURL(params), http.StatusFound)
}

func (c *WebController) renderOrganization(w http.ResponseWriter, r *http.Request, params map[string]string, username string, orgs []*models.Organization, message, selectedID string, showEmpty bool) {
	defer telemetry.Step("controller.WebController.renderOrganization")()
	if orgs == nil {
		orgs = []*models.Organization{}
	}
	c.renderPage(w, r, "organization.html", "Organization", "Choose an organization", params, map[string]any{
		"Username":     username,
		"Orgs":         orgs,
		"Error":        message,
		"SelectedID":   selectedID,
		"Empty":        showEmpty,
		"Single":       !showEmpty && len(orgs) == 1,
		"EmptyMessage": service.OrgEmptyDescription,
		"EmptyHelp":    service.OrgEmptyHelp,
	})
}

func (c *WebController) redirectAccessDenied(w http.ResponseWriter, r *http.Request, params map[string]string, description string) {
	defer telemetry.Step("controller.WebController.redirectAccessDenied")()
	redirectURI := params["redirect_uri"]
	state := params["state"]
	if c.oauthHandler != nil && oauth.IsOutOfBandRedirect(redirectURI) && isValidRedirectURI(redirectURI, c.clientRedirects(params["client_id"])) {
		c.oauthHandler.RenderOutOfBand(w, params["client_id"], "", state, "access_denied", description)
		return
	}
	if isValidRedirectURI(redirectURI, c.clientRedirects(params["client_id"])) {
		query := url.Values{}
		query.Set("error", "access_denied")
		query.Set("error_description", description)
		if state != "" {
			query.Set("state", state)
		}
		errorURL := redirectURI
		if strings.Contains(errorURL, "?") {
			errorURL += "&"
		} else {
			errorURL += "?"
		}
		errorURL += query.Encode()
		if isValidRedirectURL(errorURL) {
			http.Redirect(w, r, errorURL, http.StatusFound)
			return
		}
	}
	http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
}

// postedOrganization returns the last non-empty organization value.
// The shared hidden field is submitted before the selected radio button.
func postedOrganization(r *http.Request) string {
	defer telemetry.Step("controller.postedOrganization")()
	chosen := ""
	for _, value := range r.Form["organization"] {
		value = strings.TrimSpace(value)
		if value != "" {
			chosen = value
		}
	}
	return chosen
}

func (c *WebController) oauthParams(r *http.Request, fromForm bool) map[string]string {
	defer telemetry.Step("controller.WebController.oauthParams")()
	params := extractOAuthParams(r)
	if fromForm {
		params = extractOAuthParamsFromForm(r)
	}
	if requestURI := params["request_uri"]; requestURI != "" && c.oauthHandler != nil {
		if par, err := c.oauthHandler.GetPARParams(requestURI); err == nil {
			for k, v := range par {
				if params[k] == "" {
					params[k] = v
				}
			}
		}
	}
	return params
}

// ──────────────────────────────────────────────
// Consent Flow
// ──────────────────────────────────────────────

func (c *WebController) HandleConsentPage(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleConsentPage")()
	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?"+r.URL.RawQuery, http.StatusFound)
		return
	}

	params := extractOAuthParams(r)
	if c.oauthHandler != nil {
		c.oauthHandler.ApplyRequestObject(params)
	}

	// If PAR, fetch stored params and merge (scope, redirect_uri, etc. are in PAR, not URL)
	if requestURI := params["request_uri"]; requestURI != "" && c.oauthHandler != nil {
		if par, err := c.oauthHandler.GetPARParams(requestURI); err == nil {
			for k, v := range par {
				if params[k] == "" {
					params[k] = v
				}
			}
		}
	}

	client := (*models.Client)(nil)
	if c.oauthHandler != nil {
		client = c.oauthHandler.ConsentClient(params["client_id"])
	}
	if service.UsesMCPConsentWizard(client) {
		email := ""
		username := session.Username
		if c.userSvc != nil {
			if user, err := c.userSvc.GetUser(session.UserID); err == nil && user != nil {
				email = user.Email
				if user.Username != "" {
					username = user.Username
				}
			}
		}
		c.renderMCPConsent(w, r, params, username, email, client, mcpWizardState{Step: 1, Preset: service.MCPPresetMinimal, OrgID: params["organization"]})
		return
	}
	actorName := ""
	if id := params["requested_actor"]; id != "" && c.oauthHandler != nil {
		actorName = c.oauthHandler.ClientName(id)
	}
	fields := strings.Fields(params["scope"])
	var scopes []service.ConsentScope
	if c.oauthHandler != nil {
		scopes = c.oauthHandler.PresentScopes(params["client_id"], fields)
	} else {
		scopes = service.PresentConsentScopes(fields, nil, nil)
	}
	c.renderPage(w, r, "consent.html", "Authorize", "Authorize Access", params, map[string]any{
		"Username":  session.Username,
		"Scopes":    scopes,
		"ActorName": actorName,
	})
}

func (c *WebController) HandleConsent(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleConsent")()
	_ = r.ParseForm()
	if !csrfOK(r) {
		rejectCSRF(w)
		return
	}
	action := r.FormValue("action")
	params := extractOAuthParamsFromForm(r)
	if c.oauthHandler != nil {
		c.oauthHandler.ApplyRequestObject(params)
	}

	session := c.getSession(r)
	if session == nil || !session.Authenticated {
		http.Redirect(w, r, "/login?"+r.Form.Encode(), http.StatusFound)
		return
	}

	if requestURI := params["request_uri"]; requestURI != "" && c.oauthHandler != nil {
		if par, err := c.oauthHandler.GetPARParams(requestURI); err == nil {
			for k, v := range par {
				if params[k] == "" {
					params[k] = v
				}
			}
		}
	}
	if c.oauthHandler != nil {
		if client := c.oauthHandler.ConsentClient(params["client_id"]); service.UsesMCPConsentWizard(client) {
			c.handleMCPWizard(w, r, params, client)
			return
		}
	}

	if action == "deny" {
		redirectURI := params["redirect_uri"]
		state := params["state"]
		if c.oauthHandler != nil && oauth.IsOutOfBandRedirect(redirectURI) && isValidRedirectURI(redirectURI, c.clientRedirects(params["client_id"])) {
			c.oauthHandler.RenderOutOfBand(w, params["client_id"], "", state, "access_denied", "User denied the request")
			return
		}
		if isValidRedirectURI(redirectURI, c.clientRedirects(params["client_id"])) {
			errorURL := redirectURI
			if strings.Contains(errorURL, "?") {
				errorURL += "&"
			} else {
				errorURL += "?"
			}
			errorURL += "error=access_denied&error_description=User+denied+the+request"
			if state != "" {
				errorURL += "&state=" + url.QueryEscape(state)
			}
			if isValidRedirectURL(errorURL) {
				http.Redirect(w, r, errorURL, http.StatusFound)
				return
			}
		}
		http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
		return
	}

	// If PAR, fetch stored params to get real scope, redirect_uri, etc.
	if requestURI := params["request_uri"]; requestURI != "" {
		if par, err := c.oauthHandler.GetPARParams(requestURI); err == nil {
			for k, v := range par {
				if params[k] == "" {
					params[k] = v
				}
			}
		}
	}

	// Only the scopes the user accepted are stored and sent back to authorize.
	clientID := params["client_id"]
	requested := strings.Fields(params["scope"])
	var granted []string
	mark := false
	if c.oauthHandler != nil {
		granted, mark = c.oauthHandler.ChooseScopes(clientID, requested, r.PostForm["optional_scope"])
	} else {
		granted = service.GrantScopes(requested, r.PostForm["optional_scope"], nil)
	}
	if c.oauthHandler != nil && clientID != "" && len(requested) > 0 {
		saved := append([]string{}, granted...)
		if mark {
			saved = service.WithScopeConsent(saved)
		}
		_ = c.oauthHandler.SaveConsent(session.UserID, clientID, saved)
	}
	params["scope"] = strings.Join(granted, " ")
	if params["requested_actor"] != "" {
		c.oauthHandler.GrantActorConsent(session.ID, clientID, params["requested_actor"])
	}

	// prompt=consent forced this screen. Leaving it on the authorize URL
	// shows the screen again instead of issuing a code.
	params["prompt"] = stripPromptValue(params["prompt"], "consent")

	// Redirect to authorize
	authorizeURL := c.buildAuthorizeURL(params)
	http.Redirect(w, r, authorizeURL, http.StatusFound)
}

// stripPromptValue removes one space-delimited prompt token.
func stripPromptValue(prompt, drop string) string {
	defer telemetry.Step("controller.stripPromptValue")()
	if prompt == "" || drop == "" {
		return prompt
	}
	kept := make([]string, 0, 2)
	for _, part := range strings.Fields(prompt) {
		if part != drop {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, " ")
}
