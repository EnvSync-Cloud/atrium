package oauth

import (
	"net/url"
	"strings"
	"testing"

	"github.com/bravo68web/atrium/pkg/crypto"
)

func TestCodeResponseLocationHonorsFragmentOnly(t *testing.T) {
	params := url.Values{}
	params.Set("code", "abc")
	params.Set("state", "s")

	fragment := codeResponseLocation("https://app.example/cb", "fragment", params)
	base, frag, ok := strings.Cut(fragment, "#")
	if !ok || strings.Contains(base, "code=") || !strings.Contains(frag, "code=abc") || !strings.Contains(frag, "state=s") {
		t.Fatalf("fragment location %s", fragment)
	}

	query := codeResponseLocation("https://app.example/cb", "", params)
	qbase, qfrag, ok := strings.Cut(query, "#")
	if !ok || qfrag != "_" || !strings.Contains(qbase, "code=abc") || strings.Contains(qbase, "#") {
		t.Fatalf("query location %s", query)
	}

	explicit := codeResponseLocation("https://app.example/cb?from=idp", "query", params)
	ebase, efrag, ok := strings.Cut(explicit, "#")
	if !ok || efrag != "_" || !strings.Contains(ebase, "from=idp") || !strings.Contains(ebase, "code=abc") {
		t.Fatalf("explicit query %s", explicit)
	}

	other := codeResponseLocation("https://app.example/cb", "form_post", params)
	if !strings.HasSuffix(other, "#_") || !strings.Contains(other, "?code=") {
		t.Fatalf("other mode %s", other)
	}
}

func TestValidS256Challenge(t *testing.T) {
	verifier, err := crypto.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	challenge := crypto.GenerateCodeChallenge(verifier)
	if !validS256Challenge(challenge) {
		t.Fatalf("rejected %s", challenge)
	}
	if validS256Challenge("") || validS256Challenge("plain-challenge") || validS256Challenge(challenge+"=") || validS256Challenge(challenge+"x") {
		t.Fatal("accepted a challenge that is not S256")
	}
}
