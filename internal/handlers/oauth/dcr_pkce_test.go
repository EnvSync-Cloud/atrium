package oauth

import (
	"testing"

	"github.com/bravo68web/atrium/internal/models"
)

func TestDCRPKCEAppliesOnlyToDynamicClients(t *testing.T) {
	admin := &models.Client{RegistrationSource: "management"}
	if got := dcrPKCEProblem(admin, true, "", ""); got != "" {
		t.Fatalf("admin %q", got)
	}
	if got := dcrPKCEProblem(admin, true, "challenge", "plain"); got != "" {
		t.Fatalf("admin plain %q", got)
	}
	dcr := &models.Client{RegistrationSource: "dcr"}
	if got := dcrPKCEProblem(dcr, false, "", ""); got != "" {
		t.Fatalf("implicit %q", got)
	}
	if got := dcrPKCEProblem(dcr, true, "challenge", "S256"); got != "" {
		t.Fatalf("s256 %q", got)
	}
	if got := dcrPKCEProblem(dcr, true, "", ""); got != "code_challenge and S256 code_challenge_method are required." {
		t.Fatalf("missing %q", got)
	}
	if got := dcrPKCEProblem(dcr, true, "challenge", ""); got != "code_challenge and S256 code_challenge_method are required." {
		t.Fatalf("missing method %q", got)
	}
	if got := dcrPKCEProblem(dcr, true, "challenge", "plain"); got != "code_challenge_method must be S256. The plain method is not accepted." {
		t.Fatalf("plain %q", got)
	}
	if got := dcrPKCEProblem(dcr, true, "challenge", "S512"); got != "code_challenge_method must be S256." {
		t.Fatalf("other %q", got)
	}
	cimd := &models.Client{RegistrationSource: "cimd"}
	if got := dcrPKCEProblem(cimd, true, "", ""); got != "code_challenge and S256 code_challenge_method are required." {
		t.Fatalf("cimd missing %q", got)
	}
	if got := dcrPKCEProblem(cimd, true, "challenge", "plain"); got != "code_challenge_method must be S256. The plain method is not accepted." {
		t.Fatalf("cimd plain %q", got)
	}
	if got := dcrPKCEProblem(cimd, true, "challenge", "S256"); got != "" {
		t.Fatalf("cimd s256 %q", got)
	}
}
