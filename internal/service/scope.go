package service

import (
	"strings"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
	"github.com/bravo68web/atrium/pkg/crypto"
)

const ManagementScope = "management"

const (
	ScopeConsentClaim = "scope_consent"
	ScopeConsentValue = "selected"
)

const (
	TokenVaultScope       = "token_vault"
	TokenVaultLabel       = "Provide agent access to Token Vault"
	TokenVaultDescription = "The agent can use Token Vault tools with this application."
)

// OptionalDef is one admin-defined scope that can be offered as a consent checkbox.
type OptionalDef struct {
	Name        string
	Label       string
	Description string
}

// ConsentScope is one row on the consent or device screen.
type ConsentScope struct {
	Name        string
	Label       string
	Description string
	Optional    bool
}

func ScopeLabel(scope string) string {
	defer telemetry.Step("service.ScopeLabel")()
	switch scope {
	case "openid":
		return "Sign you in"
	case "profile":
		return "Read your profile"
	case "email":
		return "Read your email address"
	case "offline_access":
		return "Stay signed in"
	case TokenVaultScope:
		return TokenVaultLabel
	default:
		return scope
	}
}

func InternalScope(scope string) bool {
	defer telemetry.Step("service.InternalScope")()
	return scope == ScopeConsentClaim
}

// customOptionalName reports whether a name can be a user-defined optional scope.
// Baseline identity scopes and internal markers are never checkboxes.
func customOptionalName(name string) bool {
	defer telemetry.Step("service.customOptionalName")()
	name = strings.TrimSpace(name)
	if name == "" || identityScope(name) || InternalScope(name) || name == ManagementScope {
		return false
	}
	return true
}

// MergeOptionalCatalog combines config entries with optional rows from the scope table.
// Config entries always count. A database row counts only when it is marked optional.
// A non-empty database label or description replaces the config value. An empty one keeps the other.
func MergeOptionalCatalog(configured []OptionalDef, rows []*models.Scope) map[string]OptionalDef {
	defer telemetry.Step("service.MergeOptionalCatalog")()
	catalog := map[string]OptionalDef{}
	for _, item := range configured {
		name := strings.TrimSpace(item.Name)
		if !customOptionalName(name) {
			continue
		}
		def := OptionalDef{
			Name:        name,
			Label:       strings.TrimSpace(item.Label),
			Description: strings.TrimSpace(item.Description),
		}
		if def.Label == "" {
			def.Label = name
		}
		catalog[name] = def
	}
	for _, row := range rows {
		if row == nil || !row.Optional {
			continue
		}
		name := strings.TrimSpace(row.Name)
		if !customOptionalName(name) {
			continue
		}
		def, ok := catalog[name]
		if !ok {
			def = OptionalDef{Name: name, Label: name}
		}
		if label := strings.TrimSpace(row.Label); label != "" {
			def.Label = label
		}
		if desc := strings.TrimSpace(row.Description); desc != "" {
			def.Description = desc
		}
		if def.Label == "" {
			def.Label = name
		}
		catalog[name] = def
	}
	return catalog
}

// OptionalNames is the client's optional list intersected with the catalog.
func OptionalNames(clientOptional []string, catalog map[string]OptionalDef) []string {
	defer telemetry.Step("service.OptionalNames")()
	if len(clientOptional) == 0 || len(catalog) == 0 {
		return nil
	}
	out := make([]string, 0, len(clientOptional))
	seen := map[string]struct{}{}
	for _, name := range clientOptional {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		if _, ok := catalog[name]; !ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// CatalogOptional returns requested names that are entries in the optional catalog.
func CatalogOptional(requested []string, catalog map[string]OptionalDef) []string {
	defer telemetry.Step("service.CatalogOptional")()
	if len(requested) == 0 || len(catalog) == 0 {
		return nil
	}
	out := make([]string, 0, len(requested))
	seen := map[string]struct{}{}
	for _, name := range requested {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		if _, ok := catalog[name]; !ok || !customOptionalName(name) {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// MergeNameList appends names in order and drops blanks and duplicates.
func MergeNameList(lists ...[]string) []string {
	defer telemetry.Step("service.MergeNameList")()
	out := make([]string, 0)
	seen := map[string]struct{}{}
	for _, list := range lists {
		for _, name := range list {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// IncludesOptional reports whether the request asks for one of the client's optional scopes.
// The consent marker is stored even when the user leaves every checkbox clear.
func IncludesOptional(requested, optional []string) bool {
	defer telemetry.Step("service.IncludesOptional")()
	set := map[string]struct{}{}
	for _, scope := range optional {
		scope = strings.TrimSpace(scope)
		if customOptionalName(scope) {
			set[scope] = struct{}{}
		}
	}
	for _, scope := range requested {
		scope = strings.TrimSpace(scope)
		if _, ok := set[scope]; ok {
			return true
		}
	}
	return false
}

// GrantScopes keeps every requested scope the user cannot turn off.
// An optional scope is kept only when the submitted values include it.
// Submitted values that were not requested, or that are not optional, are ignored.
// Baseline identity scopes stay even when they appear in the optional set.
func GrantScopes(requested, submitted, optional []string) []string {
	defer telemetry.Step("service.GrantScopes")()
	chosen := map[string]struct{}{}
	for _, scope := range submitted {
		scope = strings.TrimSpace(scope)
		if scope != "" {
			chosen[scope] = struct{}{}
		}
	}
	optionalSet := map[string]struct{}{}
	for _, scope := range optional {
		scope = strings.TrimSpace(scope)
		if scope != "" && !identityScope(scope) {
			optionalSet[scope] = struct{}{}
		}
	}
	out := make([]string, 0, len(requested))
	seen := map[string]struct{}{}
	for _, scope := range requested {
		scope = strings.TrimSpace(scope)
		if scope == "" || InternalScope(scope) {
			continue
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		if _, ok := optionalSet[scope]; ok {
			if _, chosen := chosen[scope]; !chosen {
				continue
			}
		}
		out = append(out, scope)
	}
	return out
}

// PresentConsentScopes builds the consent rows for a request.
// A checkbox is rendered only for a requested name that is in the client's optional set and the catalog.
func PresentConsentScopes(requested, optional []string, catalog map[string]OptionalDef) []ConsentScope {
	defer telemetry.Step("service.PresentConsentScopes")()
	optionalSet := map[string]struct{}{}
	for _, name := range optional {
		name = strings.TrimSpace(name)
		if !customOptionalName(name) {
			continue
		}
		if catalog != nil {
			if _, ok := catalog[name]; !ok {
				continue
			}
		}
		optionalSet[name] = struct{}{}
	}
	out := make([]ConsentScope, 0, len(requested))
	seen := map[string]struct{}{}
	for _, scope := range requested {
		scope = strings.TrimSpace(scope)
		if scope == "" || InternalScope(scope) {
			continue
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		item := ConsentScope{Name: scope, Label: ScopeLabel(scope)}
		if _, ok := optionalSet[scope]; ok {
			item.Optional = true
			if catalog != nil {
				def := catalog[scope]
				label := strings.TrimSpace(def.Label)
				if label != "" && !strings.EqualFold(label, scope) {
					item.Label = label
				}
				item.Description = strings.TrimSpace(def.Description)
				if item.Description == "" && scope == TokenVaultScope {
					item.Description = TokenVaultDescription
				}
			}
		}
		out = append(out, item)
	}
	return out
}

// AllowList is the client's registered scopes plus its optional scope names.
func AllowList(clientScopes, optionalNames []string) []string {
	defer telemetry.Step("service.AllowList")()
	if len(optionalNames) == 0 {
		return clientScopes
	}
	out := make([]string, 0, len(clientScopes)+len(optionalNames))
	seen := map[string]struct{}{}
	for _, name := range append(append([]string{}, clientScopes...), optionalNames...) {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func WithScopeConsent(scopes []string) []string {
	defer telemetry.Step("service.WithScopeConsent")()
	if HasScope(scopes, ScopeConsentClaim) {
		return scopes
	}
	out := make([]string, len(scopes)+1)
	copy(out, scopes)
	out[len(scopes)] = ScopeConsentClaim
	return out
}

func PublicScopes(scopes []string) []string {
	defer telemetry.Step("service.PublicScopes")()
	if len(scopes) == 0 {
		return scopes
	}
	out := make([]string, 0, len(scopes))
	seen := map[string]struct{}{}
	for _, scope := range scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" || InternalScope(scope) {
			continue
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}
	return out
}

func PresentScope(scope string) string {
	defer telemetry.Step("service.PresentScope")()
	return strings.Join(PublicScopes(strings.Fields(scope)), " ")
}

func SameScopeSet(a, b []string) bool {
	defer telemetry.Step("service.SameScopeSet")()
	left := PublicScopes(a)
	right := PublicScopes(b)
	if len(left) != len(right) {
		return false
	}
	seen := map[string]struct{}{}
	for _, scope := range left {
		seen[scope] = struct{}{}
	}
	for _, scope := range right {
		if _, ok := seen[scope]; !ok {
			return false
		}
	}
	return true
}

func SplitScopeConsent(scope string) (string, bool) {
	defer telemetry.Step("service.SplitScopeConsent")()
	parts := strings.Fields(scope)
	return strings.Join(PublicScopes(parts), " "), HasScope(parts, ScopeConsentClaim)
}

func StripManagement(scopes []string) []string {
	defer telemetry.Step("service.StripManagement")()
	if len(scopes) == 0 {
		return scopes
	}
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s != ManagementScope {
			out = append(out, s)
		}
	}
	return out
}

func HasScope(scopes []string, want string) bool {
	defer telemetry.Step("service.HasScope")()
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

func HasGrant(grants []string, want string) bool {
	defer telemetry.Step("service.HasGrant")()
	for _, g := range grants {
		if g == want {
			return true
		}
	}
	return false
}

func AllowedScopes(requested string, clientScopes []string) ([]string, error) {
	defer telemetry.Step("service.AllowedScopes")()
	scopes := crypto.NormalizeScopes(requested)
	if len(scopes) == 0 {
		out := make([]string, len(clientScopes))
		copy(out, clientScopes)
		return out, nil
	}
	allowed := make(map[string]struct{}, len(clientScopes))
	for _, s := range clientScopes {
		allowed[s] = struct{}{}
	}
	for _, s := range scopes {
		if _, ok := allowed[s]; !ok {
			return nil, errInvalidScope(s)
		}
	}
	return scopes, nil
}

type scopeError string

func (e scopeError) Error() string { return string(e) }

func errInvalidScope(scope string) error {
	defer telemetry.Step("service.errInvalidScope")()
	return scopeError("scope " + scope + " is not allowed for this client")
}
