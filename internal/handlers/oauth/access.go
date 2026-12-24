package oauth

import (
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

func (h *Handler) SetAccess(access *service.AccessService) {
	defer telemetry.Step("oauth.Handler.SetAccess")()
	if h != nil {
		h.access = access
	}
}

func (h *Handler) narrowScopes(userID, orgID, clientID string, scopes []string) ([]string, error) {
	defer telemetry.Step("oauth.Handler.narrowScopes")()
	if h == nil || h.access == nil || userID == "" {
		return scopes, nil
	}
	keep := h.optionalNames(clientID)
	if client := h.loadClient(clientID); dcrRegistered(client) {
		keep = h.consentOptional(client, scopes)
	}
	return h.access.Narrow(userID, orgID, scopes, keep...)
}
