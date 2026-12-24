package service

import (
	"strings"
	"testing"

	"github.com/bravo68web/atrium/internal/models"
)

func TestGrantScopesKeepsBaselineAndCheckedOptional(t *testing.T) {
	optional := []string{"custom_a", "reports:read", "openid"}
	requested := []string{"openid", "profile", "custom_a", "reports:read", ScopeConsentClaim, "custom_a", ""}
	checked := GrantScopes(requested, []string{" custom_a ", "reports:read", "admin"}, optional)
	if strings.Join(checked, " ") != "openid profile custom_a reports:read" {
		t.Fatalf("checked %v", checked)
	}
	unchecked := GrantScopes(requested, []string{"admin", "unknown"}, optional)
	if strings.Join(unchecked, " ") != "openid profile" {
		t.Fatalf("unchecked %v", unchecked)
	}
	some := GrantScopes(requested, []string{"openid", "reports:read"}, optional)
	if strings.Join(some, " ") != "openid profile reports:read" {
		t.Fatalf("some %v", some)
	}
	if IncludesOptional(requested, optional) != true || IncludesOptional([]string{"openid", "profile"}, optional) {
		t.Fatal("includes optional")
	}
	marked := WithScopeConsent(append([]string{}, unchecked...))
	again := WithScopeConsent(marked)
	if strings.Join(again, " ") != "openid profile "+ScopeConsentClaim {
		t.Fatalf("marker %v", again)
	}
	public, selected := SplitScopeConsent(strings.Join(marked, " "))
	if public != "openid profile" || !selected {
		t.Fatalf("split %q %v", public, selected)
	}
	if PresentScope(strings.Join(marked, " ")) != "openid profile" {
		t.Fatal(PresentScope(strings.Join(marked, " ")))
	}
	if !SameScopeSet(marked, []string{"profile", "openid"}) || SameScopeSet(marked, []string{"openid"}) {
		t.Fatal("set compare")
	}
	if PublicScopes(nil) != nil {
		t.Fatal("nil scopes changed")
	}
}

func TestOptionalCatalogMergesConfigAndRows(t *testing.T) {
	configured := []OptionalDef{
		{Name: " custom_a ", Label: " Custom A ", Description: "Reads custom records"},
		{Name: "openid", Label: "Should not be optional"},
		{Name: "reports:read", Label: "From config", Description: "Config description"},
		{Name: "", Label: "blank"},
	}
	rows := []*models.Scope{
		{Name: "reports:read", Label: "Read reports", Description: "", Optional: true},
		{Name: "custom_a", Label: "", Description: "From the database", Optional: true},
		{Name: "notes.read", Label: "Notes", Optional: false},
		{Name: "openid", Label: "Sign-in", Optional: true},
		{Name: ScopeConsentClaim, Label: "marker", Optional: true},
		nil,
	}
	catalog := MergeOptionalCatalog(configured, rows)
	if len(catalog) != 2 {
		t.Fatalf("catalog %#v", catalog)
	}
	custom := catalog["custom_a"]
	if custom.Label != "Custom A" || custom.Description != "From the database" {
		t.Fatalf("custom %#v", custom)
	}
	reports := catalog["reports:read"]
	if reports.Label != "Read reports" || reports.Description != "Config description" {
		t.Fatalf("reports %#v", reports)
	}
	names := OptionalNames([]string{"openid", "custom_a", "missing", "reports:read", "custom_a"}, catalog)
	if strings.Join(names, " ") != "custom_a reports:read" {
		t.Fatalf("names %v", names)
	}
	rowsShown := PresentConsentScopes(
		[]string{"openid", "profile", "custom_a", "reports:read", "notes.read", ScopeConsentClaim},
		names,
		catalog,
	)
	if len(rowsShown) != 5 {
		t.Fatalf("rows %#v", rowsShown)
	}
	if rowsShown[0].Optional || rowsShown[0].Label != "Sign you in" || rowsShown[0].Name != "openid" {
		t.Fatalf("baseline %#v", rowsShown[0])
	}
	if !rowsShown[2].Optional || rowsShown[2].Label != "Custom A" || rowsShown[2].Description != "From the database" {
		t.Fatalf("custom row %#v", rowsShown[2])
	}
	if !rowsShown[3].Optional || rowsShown[3].Description != "Config description" || rowsShown[3].Label != "Read reports" {
		t.Fatalf("reports row %#v", rowsShown[3])
	}
	if rowsShown[4].Optional || rowsShown[4].Name != "notes.read" {
		t.Fatalf("plain row %#v", rowsShown[4])
	}
	allowed := AllowList([]string{"openid", "profile"}, []string{"custom_a", "openid"})
	if strings.Join(allowed, " ") != "openid profile custom_a" {
		t.Fatalf("allow %v", allowed)
	}
	if strings.Join(AllowList([]string{"openid"}, nil), " ") != "openid" {
		t.Fatal("empty optional list changed the allow list")
	}
}

func TestTokenVaultConsentLabel(t *testing.T) {
	catalog := MergeOptionalCatalog([]OptionalDef{{Name: TokenVaultScope, Label: TokenVaultScope}}, nil)
	optional := CatalogOptional([]string{"openid", TokenVaultScope, "notes.read"}, catalog)
	if strings.Join(optional, " ") != TokenVaultScope {
		t.Fatalf("catalog optional %v", optional)
	}
	rows := PresentConsentScopes([]string{"openid", TokenVaultScope}, MergeNameList(nil, optional), catalog)
	if len(rows) != 2 || rows[0].Optional || rows[1].Name != TokenVaultScope || !rows[1].Optional {
		t.Fatalf("rows %#v", rows)
	}
	if rows[1].Label != TokenVaultLabel || rows[1].Description != TokenVaultDescription {
		t.Fatalf("token vault row %#v", rows[1])
	}
	named := MergeOptionalCatalog([]OptionalDef{{Name: TokenVaultScope, Label: "Vault tools", Description: "Custom copy"}}, nil)
	custom := PresentConsentScopes([]string{TokenVaultScope}, []string{TokenVaultScope}, named)
	if custom[0].Label != "Vault tools" || custom[0].Description != "Custom copy" {
		t.Fatalf("custom label %#v", custom[0])
	}
}
