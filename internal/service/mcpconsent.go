package service

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

const (
	MCPPresetMinimal  = "minimal"
	MCPPresetReadOnly = "readonly"
	MCPPresetFull     = "full"
)

var mcpMinimalScopes = []string{"mcp:access.read", "mcp:guide.read"}

var mcpReadOnlyScopes = []string{
	"mcp:access.read", "mcp:guide.read",
	"mcp:projects.read", "mcp:environments.read",
	"mcp:secrets.read", "mcp:variables.read", "mcp:changes.read",
	"mcp:members.read", "mcp:audit.read", "mcp:agents.read",
}

var mcpWriteScopes = []string{"mcp:projects.write", "mcp:environments.write"}

var mcpSensitiveScopes = []string{
	"mcp:projects.delete", "mcp:environments.delete", "mcp:changes.write",
	"step_up", "token_vault",
}

var mcpSensitiveLabels = map[string]string{
	"mcp:projects.delete":     "Delete projects",
	"mcp:environments.delete": "Delete environments",
	"mcp:changes.write":       "Create and modify secrets",
	"step_up":                 "Step up for five minutes",
	"token_vault":             "Use Token Vault",
}

var mcpGroupOrder = []string{"Access & guides", "Projects", "Environments", "Secrets & variables", "Organization", "Other permissions"}

var mcpScopeMeta = map[string]struct {
	Label string
	Group string
}{
	"mcp:access.read":        {Label: "Check MCP access", Group: "Access & guides"},
	"mcp:guide.read":         {Label: "Read guides and list providers", Group: "Access & guides"},
	"mcp:projects.read":      {Label: "View projects", Group: "Projects"},
	"mcp:projects.write":     {Label: "Create and update projects", Group: "Projects"},
	"mcp:environments.read":  {Label: "View environments", Group: "Environments"},
	"mcp:environments.write": {Label: "Create and update environments", Group: "Environments"},
	"mcp:secrets.read":       {Label: "Read encrypted secrets", Group: "Secrets & variables"},
	"mcp:variables.read":     {Label: "Read encrypted variables", Group: "Secrets & variables"},
	"mcp:changes.read":       {Label: "View change requests", Group: "Secrets & variables"},
	"mcp:members.read":       {Label: "View members", Group: "Organization"},
	"mcp:audit.read":         {Label: "View audit logs", Group: "Organization"},
	"mcp:agents.read":        {Label: "View agent access", Group: "Organization"},
}

var mcpIdentityLabels = map[string]string{
	"openid":         "Sign in",
	"profile":        "User profile",
	"email":          "Email address",
	"address":        "Address",
	"phone":          "Phone number",
	"offline_access": "Background access",
}

// MCPScopeGroup is one collapsible domain on step 3.
type MCPScopeGroup struct {
	Name   string
	Scopes []ConsentScope
}

// UsesMCPConsentWizard reports whether this client uses the three-step MCP flow.
func UsesMCPConsentWizard(client *models.Client) bool {
	defer telemetry.Step("service.UsesMCPConsentWizard")()
	if client == nil {
		return false
	}
	switch client.RegistrationSource {
	case "cimd", "dcr":
		return true
	}
	if client.SkipConsent {
		return false
	}
	return hasMCPPrefixScope(append(append([]string{}, client.Scopes...), client.OptionalScopes...))
}

func hasMCPPrefixScope(scopes []string) bool {
	for _, scope := range scopes {
		if strings.HasPrefix(strings.TrimSpace(scope), "mcp:") {
			return true
		}
	}
	return false
}

// SensitiveMCPScope reports a scope that needs an explicit step-3 opt-in.
func SensitiveMCPScope(scope string) bool {
	defer telemetry.Step("service.SensitiveMCPScope")()
	for _, name := range mcpSensitiveScopes {
		if name == scope {
			return true
		}
	}
	return false
}

// MCPCatalogNames is the built-in MCP consent catalog, including sensitive names.
func MCPCatalogNames() []string {
	defer telemetry.Step("service.MCPCatalogNames")()
	out := make([]string, 0, len(mcpScopeMeta)+len(mcpSensitiveScopes))
	for name := range mcpScopeMeta {
		out = append(out, name)
	}
	out = append(out, mcpSensitiveScopes...)
	return uniqueScopes(out)
}

// EligibleMCPScopes is the set the user may choose: permitted ∩ catalog, plus
// requested identity scopes. scope_consent is never eligible.
func EligibleMCPScopes(client *models.Client, requested []string, extraCatalog map[string]OptionalDef) []string {
	defer telemetry.Step("service.EligibleMCPScopes")()
	permitted := permittedClientScopes(client, extraCatalog)
	catalog := map[string]struct{}{}
	for _, name := range MCPCatalogNames() {
		catalog[name] = struct{}{}
	}
	for name := range extraCatalog {
		if customOptionalName(name) {
			catalog[name] = struct{}{}
		}
	}
	var out []string
	seen := map[string]struct{}{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || InternalScope(name) {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	for _, name := range requested {
		if identityScope(name) {
			add(name)
		}
	}
	unrestricted := len(permitted) == 0 && client != nil && (client.RegistrationSource == "dcr" || client.RegistrationSource == "cimd")
	for name := range catalog {
		if unrestricted || containsScope(permitted, name) {
			add(name)
		}
	}
	sort.Strings(out)
	return out
}

func permittedClientScopes(client *models.Client, extraCatalog map[string]OptionalDef) []string {
	if client == nil {
		return nil
	}
	optional := OptionalNames(client.OptionalScopes, extraCatalog)
	listed := AllowList(client.Scopes, optional)
	if len(listed) > 0 {
		return listed
	}
	return nil
}

// PresetMCPScopes returns the scopes a step-1 preset would select.
// Sensitive names are included for Full access as available, not granted.
func PresetMCPScopes(preset string, eligible []string, requested []string) []string {
	defer telemetry.Step("service.PresetMCPScopes")()
	wanted := map[string]struct{}{}
	for _, name := range requested {
		if identityScope(name) && containsScope(eligible, name) {
			wanted[name] = struct{}{}
		}
	}
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case MCPPresetReadOnly:
		for _, name := range mcpReadOnlyScopes {
			wanted[name] = struct{}{}
		}
	case MCPPresetFull:
		for _, name := range mcpReadOnlyScopes {
			wanted[name] = struct{}{}
		}
		for _, name := range mcpWriteScopes {
			wanted[name] = struct{}{}
		}
		for _, name := range mcpSensitiveScopes {
			wanted[name] = struct{}{}
		}
	default:
		for _, name := range mcpMinimalScopes {
			wanted[name] = struct{}{}
		}
	}
	out := make([]string, 0, len(wanted))
	for _, name := range eligible {
		if _, ok := wanted[name]; ok {
			out = append(out, name)
		}
	}
	return out
}

// ParseRawScopes splits newline- or space-separated scopes.
func ParseRawScopes(raw string) []string {
	defer telemetry.Step("service.ParseRawScopes")()
	replacer := strings.NewReplacer(",", " ", "\n", " ", "\r", " ", "\t", " ")
	return uniqueScopes(strings.Fields(replacer.Replace(raw)))
}

// ValidateMCPBaseScopes checks a step-1 raw or preset selection.
func ValidateMCPBaseScopes(selected, eligible, requested []string) error {
	defer telemetry.Step("service.ValidateMCPBaseScopes")()
	allow := map[string]struct{}{}
	for _, name := range eligible {
		allow[name] = struct{}{}
	}
	seen := map[string]struct{}{}
	for _, name := range selected {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if InternalScope(name) {
			return fmt.Errorf("%s is not a grantable permission", name)
		}
		if _, ok := allow[name]; !ok {
			return fmt.Errorf("%s is not available for this client", name)
		}
		seen[name] = struct{}{}
	}
	for _, name := range requested {
		if identityScope(name) && containsScope(eligible, name) {
			if _, ok := seen[name]; !ok {
				return fmt.Errorf("%s is required and cannot be removed", name)
			}
		}
	}
	return nil
}

// FinalizeMCPGrant builds the scopes issued on Authorize.
// Sensitive scopes require an explicit opt-in. Identity scopes from the
// original request stay. scope_consent is never granted as a permission.
func FinalizeMCPGrant(selected, sensitiveOptIn, eligible, requested []string) ([]string, error) {
	defer telemetry.Step("service.FinalizeMCPGrant")()
	if err := ValidateMCPBaseScopes(selected, eligible, requested); err != nil {
		return nil, err
	}
	optIn := map[string]struct{}{}
	for _, name := range sensitiveOptIn {
		optIn[strings.TrimSpace(name)] = struct{}{}
	}
	allow := map[string]struct{}{}
	for _, name := range eligible {
		allow[name] = struct{}{}
	}
	var out []string
	seen := map[string]struct{}{}
	add := func(name string) error {
		name = strings.TrimSpace(name)
		if name == "" || InternalScope(name) {
			return nil
		}
		if _, ok := allow[name]; !ok {
			return fmt.Errorf("%s is not available for this client", name)
		}
		if SensitiveMCPScope(name) {
			if _, ok := optIn[name]; !ok {
				return fmt.Errorf("%s requires explicit approval", name)
			}
		}
		if _, ok := seen[name]; ok {
			return nil
		}
		seen[name] = struct{}{}
		out = append(out, name)
		return nil
	}
	for _, name := range requested {
		if identityScope(name) {
			if err := add(name); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range selected {
		if identityScope(name) {
			continue
		}
		if err := add(name); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// FilterScopesToEligible drops names that are no longer available.
func FilterScopesToEligible(selected, eligible []string) []string {
	defer telemetry.Step("service.FilterScopesToEligible")()
	allow := map[string]struct{}{}
	for _, name := range eligible {
		allow[name] = struct{}{}
	}
	var out []string
	for _, name := range selected {
		if _, ok := allow[name]; ok && !InternalScope(name) {
			out = append(out, name)
		}
	}
	return uniqueScopes(out)
}

// MCPIdentityScopes are requested identity scopes that stay required.
func MCPIdentityScopes(requested, eligible []string) []string {
	defer telemetry.Step("service.MCPIdentityScopes")()
	var out []string
	for _, name := range requested {
		if identityScope(name) && containsScope(eligible, name) {
			out = append(out, name)
		}
	}
	return uniqueScopes(out)
}

// GroupMCPScopes builds step-3 domain groups for non-required, non-sensitive scopes.
func GroupMCPScopes(selected []string, extraCatalog map[string]OptionalDef) []MCPScopeGroup {
	defer telemetry.Step("service.GroupMCPScopes")()
	buckets := map[string][]ConsentScope{}
	for _, name := range selected {
		if identityScope(name) || SensitiveMCPScope(name) || InternalScope(name) {
			continue
		}
		item := ConsentScope{Name: name, Label: name, Optional: true}
		if meta, ok := mcpScopeMeta[name]; ok {
			item.Label = meta.Label
			buckets[meta.Group] = append(buckets[meta.Group], item)
			continue
		}
		if extraCatalog != nil {
			if def, ok := extraCatalog[name]; ok {
				if strings.TrimSpace(def.Label) != "" {
					item.Label = def.Label
				}
				item.Description = def.Description
			}
		}
		buckets["Other permissions"] = append(buckets["Other permissions"], item)
	}
	var groups []MCPScopeGroup
	for _, name := range mcpGroupOrder {
		if len(buckets[name]) == 0 {
			continue
		}
		groups = append(groups, MCPScopeGroup{Name: name, Scopes: buckets[name]})
	}
	return groups
}

// SensitiveConsentScopes are the eligible sensitive rows, all optional.
func SensitiveConsentScopes(eligible []string) []ConsentScope {
	defer telemetry.Step("service.SensitiveConsentScopes")()
	var out []ConsentScope
	for _, name := range mcpSensitiveScopes {
		if !containsScope(eligible, name) {
			continue
		}
		label := mcpSensitiveLabels[name]
		if label == "" {
			label = name
		}
		out = append(out, ConsentScope{Name: name, Label: label, Optional: true})
	}
	return out
}

// IdentityConsentScopes are required rows for requested identity scopes.
func IdentityConsentScopes(requested, eligible []string) []ConsentScope {
	defer telemetry.Step("service.IdentityConsentScopes")()
	var out []ConsentScope
	for _, name := range MCPIdentityScopes(requested, eligible) {
		label := mcpIdentityLabels[name]
		if label == "" {
			label = ScopeLabel(name)
		}
		out = append(out, ConsentScope{Name: name, Label: label, Optional: false})
	}
	return out
}

// DisplayMCPScopeLabel is the human-readable label for a wizard row.
func DisplayMCPScopeLabel(scope string, extraCatalog map[string]OptionalDef) string {
	defer telemetry.Step("service.DisplayMCPScopeLabel")()
	if label := mcpIdentityLabels[scope]; label != "" {
		return label
	}
	if label := mcpSensitiveLabels[scope]; label != "" {
		return label
	}
	if meta, ok := mcpScopeMeta[scope]; ok {
		return meta.Label
	}
	if extraCatalog != nil {
		if def, ok := extraCatalog[scope]; ok && strings.TrimSpace(def.Label) != "" {
			return def.Label
		}
	}
	return ScopeLabel(scope)
}

func uniqueScopes(names []string) []string {
	out := make([]string, 0, len(names))
	seen := map[string]struct{}{}
	for _, name := range names {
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

func containsScope(list []string, want string) bool {
	for _, name := range list {
		if name == want {
			return true
		}
	}
	return false
}
