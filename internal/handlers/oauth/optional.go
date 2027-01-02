package oauth

import (
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/internal/telemetry"
)

func (h *Handler) SetScopeRepo(repo *repository.ScopeRepository) {
	defer telemetry.Step("oauth.Handler.SetScopeRepo")()
	if h != nil {
		h.scopeRepo = repo
	}
}

func (h *Handler) OptionalCatalog() map[string]service.OptionalDef {
	defer telemetry.Step("oauth.Handler.OptionalCatalog")()
	return h.optionalCatalog()
}

func (h *Handler) optionalCatalog() map[string]service.OptionalDef {
	defer telemetry.Step("oauth.Handler.optionalCatalog")()
	var configured []service.OptionalDef
	if h != nil && h.cfg != nil {
		configured = make([]service.OptionalDef, 0, len(h.cfg.OIDC.OptionalScopes))
		for _, item := range h.cfg.OIDC.OptionalScopes {
			configured = append(configured, service.OptionalDef{
				Name:        item.Name,
				Label:       item.Label,
				Description: item.Description,
			})
		}
	}
	var rows []*models.Scope
	if h != nil && h.scopeRepo != nil {
		listed, err := h.scopeRepo.List()
		if err == nil {
			rows = listed
		}
	}
	return service.MergeOptionalCatalog(configured, rows)
}

func (h *Handler) loadClient(clientID string) *models.Client {
	defer telemetry.Step("oauth.Handler.loadClient")()
	if h == nil || h.clientRepo == nil || clientID == "" {
		return nil
	}
	client, err := h.clientRepo.GetByID(clientID)
	if err != nil {
		return nil
	}
	return client
}

func (h *Handler) optionalNames(clientID string) []string {
	defer telemetry.Step("oauth.Handler.optionalNames")()
	client := h.loadClient(clientID)
	if client == nil {
		return nil
	}
	return service.OptionalNames(client.OptionalScopes, h.optionalCatalog())
}

// consentOptional is the checkbox set for this request.
// A dynamically registered client treats every requested catalog scope as optional,
// even when its client record has an empty optional_scopes list.
func (h *Handler) consentOptional(client *models.Client, requested []string) []string {
	defer telemetry.Step("oauth.Handler.consentOptional")()
	if h == nil || client == nil {
		return nil
	}
	catalog := h.optionalCatalog()
	names := service.OptionalNames(client.OptionalScopes, catalog)
	if !dcrRegistered(client) && !cimdRegistered(client) {
		return names
	}
	return service.MergeNameList(names, service.CatalogOptional(requested, catalog))
}

// PresentScopes is the consent list for the scopes this client requested.
func (h *Handler) PresentScopes(clientID string, requested []string) []service.ConsentScope {
	defer telemetry.Step("oauth.Handler.PresentScopes")()
	if h == nil {
		return service.PresentConsentScopes(requested, nil, nil)
	}
	catalog := h.optionalCatalog()
	client := h.loadClient(clientID)
	return service.PresentConsentScopes(requested, h.consentOptional(client, requested), catalog)
}

// ChooseScopes keeps baseline scopes and the optional scopes the user checked.
// mark is true when the request included at least one of the client's optional scopes.
func (h *Handler) ChooseScopes(clientID string, requested, submitted []string) (granted []string, mark bool) {
	defer telemetry.Step("oauth.Handler.ChooseScopes")()
	if h == nil {
		return service.GrantScopes(requested, submitted, nil), false
	}
	optional := h.consentOptional(h.loadClient(clientID), requested)
	return service.GrantScopes(requested, submitted, optional), service.IncludesOptional(requested, optional)
}

func (h *Handler) allowList(client *models.Client) []string {
	defer telemetry.Step("oauth.Handler.allowList")()
	if client == nil {
		return nil
	}
	if h == nil {
		return client.Scopes
	}
	return service.AllowList(client.Scopes, service.OptionalNames(client.OptionalScopes, h.optionalCatalog()))
}
