package controller

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

func (c *WebController) HandleHostedSocialStart(w http.ResponseWriter, r *http.Request) {
	defer telemetry.Step("controller.WebController.HandleHostedSocialStart")()
	if c == nil || c.oauthHandler == nil || c.social == nil || !c.oauthHandler.HostedEnabled() {
		http.NotFound(w, r)
		return
	}
	// The return URL is fixed by Atrium config. Ignore any return target on this request.
	params, err := c.oauthHandler.HostedSocialParams(r.Context(), r.URL.Query().Get("flow"))
	if err != nil {
		c.redirectHostedOAuthError(w, r, "invalid_flow")
		return
	}
	authURL, err := c.social.Begin(r.Context(), chi.URLParam(r, "provider"), params)
	if err != nil {
		c.redirectHostedOAuthError(w, r, hostedSocialErrorCode(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, authURL, http.StatusFound)
}

// finishHostedSocialFromPending finishes a hosted MCP OAuth social callback
// after TakeLogin has already consumed the state row. A take error matches
// what Complete returned for a missing or expired state, including an expired
// row that still carries hosted_oauth_flow.
func (c *WebController) finishHostedSocialFromPending(w http.ResponseWriter, r *http.Request, flowID, provider string, pending service.SocialPending, takeErr error) {
	defer telemetry.Step("controller.WebController.finishHostedSocialFromPending")()
	if takeErr != nil {
		c.finishHostedSocial(w, r, flowID, provider, service.SocialResult{Params: pending.Params}, takeErr)
		return
	}
	result, err := c.social.CompletePending(r.Context(), provider, strings.TrimSpace(r.URL.Query().Get("code")), pending)
	c.finishHostedSocial(w, r, flowID, provider, result, err)
}

func (c *WebController) finishHostedSocial(w http.ResponseWriter, r *http.Request, flowID, provider string, result service.SocialResult, cause error) {
	defer telemetry.Step("controller.WebController.finishHostedSocial")()
	_ = provider
	if cause != nil || result.User == nil {
		c.redirectHostedOAuthError(w, r, hostedSocialErrorCode(cause))
		return
	}
	if c == nil || c.oauthHandler == nil {
		c.redirectHostedOAuthError(w, r, "provider_rejected")
		return
	}
	code, err := c.oauthHandler.RememberHostedSocial(r.Context(), flowID, result.User)
	if err != nil {
		c.redirectHostedOAuthError(w, r, "provider_rejected")
		return
	}
	location, err := c.oauthHandler.HostedBrowserURL(url.Values{"oauth_social": {code}})
	if err != nil {
		http.Error(w, "hosted sign-in is unavailable", http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, location, http.StatusFound)
}

func (c *WebController) redirectHostedOAuthError(w http.ResponseWriter, r *http.Request, code string) {
	defer telemetry.Step("controller.WebController.redirectHostedOAuthError")()
	if code == "" {
		code = "provider_rejected"
	}
	if c == nil || c.oauthHandler == nil {
		http.Error(w, "hosted sign-in is unavailable", http.StatusBadRequest)
		return
	}
	location, err := c.oauthHandler.HostedBrowserURL(url.Values{"oauth_error": {code}})
	if err != nil {
		http.Error(w, "hosted sign-in is unavailable", http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, location, http.StatusFound)
}

func hostedSocialErrorCode(err error) string {
	defer telemetry.Step("controller.hostedSocialErrorCode")()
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
		return "invalid_state"
	default:
		if err == nil {
			return ""
		}
		return "provider_rejected"
	}
}
