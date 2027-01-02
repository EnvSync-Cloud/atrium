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

// NarrowConsentScopes applies role grants for the selected organization.
func (h *Handler) NarrowConsentScopes(userID, orgID, clientID string, scopes []string) ([]string, error) {
	defer telemetry.Step("oauth.Handler.NarrowConsentScopes")()
	return h.narrowScopes(userID, orgID, clientID, scopes)
}

func (h *Handler) narrowScopes(userID, orgID, clientID string, scopes []string) ([]string, error) {
	defer telemetry.Step("oauth.Handler.narrowScopes")()
	if h == nil || h.access == nil || userID == "" {
		return scopes, nil
	}
	keep := h.optionalNames(clientID)
	if client := h.loadClient(clientID); dcrRegistered(client) || cimdRegistered(client) || service.UsesMCPConsentWizard(client) {
		keep = service.MergeNameList(keep, h.consentOptional(client, scopes), service.MCPCatalogNames())
	}
	return h.access.Narrow(userID, orgID, scopes, keep...)
}
