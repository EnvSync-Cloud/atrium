package service

import (
	"strings"
	"testing"

	"github.com/bravo68web/atrium/internal/models"
)

func TestUsesMCPConsentWizard(t *testing.T) {
	if !UsesMCPConsentWizard(&models.Client{RegistrationSource: "dcr"}) {
		t.Fatal("dcr")
	}
	if !UsesMCPConsentWizard(&models.Client{RegistrationSource: "cimd"}) {
		t.Fatal("cimd")
	}
	if !UsesMCPConsentWizard(&models.Client{RegistrationSource: "management", Scopes: []string{"openid", "mcp:access.read"}}) {
		t.Fatal("static mcp")
	}
	if UsesMCPConsentWizard(&models.Client{RegistrationSource: "management", SkipConsent: true, Scopes: []string{"mcp:access.read"}}) {
		t.Fatal("skip consent first party")
	}
	if UsesMCPConsentWizard(&models.Client{RegistrationSource: "management", Scopes: []string{"openid", "token_vault"}}) {
		t.Fatal("token_vault first party without mcp prefix")
	}
}

func TestPresetMCPScopesFiltersEligible(t *testing.T) {
	eligible := []string{"openid", "mcp:access.read", "mcp:guide.read", "mcp:projects.read", "mcp:projects.write", "mcp:projects.delete"}
	min := PresetMCPScopes(MCPPresetMinimal, eligible, []string{"openid"})
	if strings.Join(min, " ") != "openid mcp:access.read mcp:guide.read" {
		t.Fatalf("minimal %v", min)
	}
	read := PresetMCPScopes(MCPPresetReadOnly, eligible, []string{"openid"})
	if !containsScope(read, "mcp:projects.read") || containsScope(read, "mcp:projects.write") {
		t.Fatalf("readonly %v", read)
	}
	full := PresetMCPScopes(MCPPresetFull, eligible, []string{"openid"})
	if !containsScope(full, "mcp:projects.write") || !containsScope(full, "mcp:projects.delete") {
		t.Fatalf("full %v", full)
	}
	narrow := PresetMCPScopes(MCPPresetFull, []string{"openid", "mcp:access.read"}, []string{"openid"})
	if strings.Join(narrow, " ") != "openid mcp:access.read" {
		t.Fatalf("narrow full %v", narrow)
	}
}

func TestValidateMCPBaseScopes(t *testing.T) {
	eligible := []string{"openid", "mcp:access.read", "mcp:guide.read"}
	if err := ValidateMCPBaseScopes([]string{"openid", "mcp:access.read"}, eligible, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateMCPBaseScopes([]string{"mcp:access.read"}, eligible, []string{"openid"}); err == nil {
		t.Fatal("removed required")
	}
	if err := ValidateMCPBaseScopes([]string{"openid", "mcp:projects.write"}, eligible, []string{"openid"}); err == nil {
		t.Fatal("ineligible")
	}
	if err := ValidateMCPBaseScopes([]string{"openid", "scope_consent"}, eligible, []string{"openid"}); err == nil {
		t.Fatal("scope_consent")
	}
}

func TestFinalizeMCPGrantSensitiveOff(t *testing.T) {
	eligible := []string{"openid", "mcp:access.read", "mcp:projects.delete", "token_vault"}
	granted, err := FinalizeMCPGrant([]string{"openid", "mcp:access.read"}, nil, eligible, []string{"openid"})
	if err != nil {
		t.Fatal(err)
	}
	if containsScope(granted, "mcp:projects.delete") || containsScope(granted, "token_vault") {
		t.Fatalf("sensitive granted %v", granted)
	}
	if _, err := FinalizeMCPGrant([]string{"openid", "mcp:access.read", "mcp:projects.delete", "token_vault"}, nil, eligible, []string{"openid"}); err == nil {
		t.Fatal("sensitive without opt-in")
	}
	granted, err = FinalizeMCPGrant([]string{"openid", "mcp:access.read", "token_vault"}, []string{"token_vault"}, eligible, []string{"openid"})
	if err != nil || !containsScope(granted, "token_vault") || containsScope(granted, "mcp:projects.delete") {
		t.Fatalf("opt-in %v %v", granted, err)
	}
	if _, err := FinalizeMCPGrant([]string{"openid", "admin"}, nil, eligible, []string{"openid"}); err == nil {
		t.Fatal("tamper")
	}
	if containsScope(granted, ScopeConsentClaim) {
		t.Fatal("scope_consent granted")
	}
}

func TestParseRawScopes(t *testing.T) {
	got := ParseRawScopes("openid\nmcp:access.read mcp:guide.read")
	if strings.Join(got, " ") != "openid mcp:access.read mcp:guide.read" {
		t.Fatalf("%v", got)
	}
}

func TestEligibleIncludesCatalogBeyondRequest(t *testing.T) {
	client := &models.Client{
		RegistrationSource: "dcr",
		Scopes:             []string{"openid", "mcp:access.read", "mcp:projects.read", "mcp:projects.write"},
	}
	eligible := EligibleMCPScopes(client, []string{"openid", "mcp:access.read"}, nil)
	if !containsScope(eligible, "mcp:projects.write") || !containsScope(eligible, "openid") {
		t.Fatalf("%v", eligible)
	}
	if containsScope(eligible, "mcp:environments.read") {
		t.Fatalf("not permitted %v", eligible)
	}
}

func TestCIMDScopeRestrictsEligible(t *testing.T) {
	client := &models.Client{RegistrationSource: "cimd", Scopes: []string{"openid", "mcp:access.read"}}
	eligible := EligibleMCPScopes(client, []string{"openid"}, nil)
	if !containsScope(eligible, "mcp:access.read") || containsScope(eligible, "mcp:guide.read") {
		t.Fatalf("%v", eligible)
	}
}

func TestGroupMCPScopesUsesLockedLabels(t *testing.T) {
	groups := GroupMCPScopes([]string{
		"openid", "mcp:access.read", "mcp:projects.read", "mcp:environments.write",
		"mcp:secrets.read", "mcp:members.read", "mcp:projects.delete", "custom_a",
	}, map[string]OptionalDef{"custom_a": {Name: "custom_a", Label: "Custom A", Description: "Reads custom records"}})
	names := make([]string, 0, len(groups))
	for _, group := range groups {
		names = append(names, group.Name)
	}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "Access & guides") || !strings.Contains(joined, "Projects") ||
		!strings.Contains(joined, "Environments") || !strings.Contains(joined, "Secrets & variables") ||
		!strings.Contains(joined, "Organization") || !strings.Contains(joined, "Other permissions") {
		t.Fatalf("groups %v", names)
	}
	for _, group := range groups {
		for _, scope := range group.Scopes {
			if SensitiveMCPScope(scope.Name) || identityScope(scope.Name) {
				t.Fatalf("locked scope in group %s", scope.Name)
			}
		}
	}
}

func TestEmptyCIMDScopeIsUnrestrictedCatalog(t *testing.T) {
	client := &models.Client{RegistrationSource: "cimd"}
	eligible := EligibleMCPScopes(client, []string{"openid"}, nil)
	if !containsScope(eligible, "mcp:access.read") || !containsScope(eligible, "openid") {
		t.Fatalf("%v", eligible)
	}
}
