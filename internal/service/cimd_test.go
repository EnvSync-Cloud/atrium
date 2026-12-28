package service

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseCIMDURL(t *testing.T) {
	if _, err := ParseCIMDURL("https://app.example/client.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCIMDURL("https://app.example/"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"https://app.example",
		"http://app.example/client.json",
		"https://user:pass@app.example/client.json",
		"https://app.example/client.json#frag",
		"https://app.example/./client.json",
		"https://app.example/foo/../client.json",
		"not-a-url",
	} {
		if _, err := ParseCIMDURL(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestParseCIMDDocument(t *testing.T) {
	id := "https://app.example/client.json"
	valid := map[string]any{
		"client_id":     id,
		"client_name":   "Notes\u202eMCP",
		"redirect_uris": []string{"https://app.example/cb"},
		"client_uri":    "https://app.example",
		"tos_uri":       "https://app.example/tos",
		"policy_uri":    "https://app.example/privacy",
		"logo_uri":      "https://app.example/logo.png",
	}
	raw, _ := json.Marshal(valid)
	doc, err := ParseCIMDDocument(raw, id)
	if err != nil {
		t.Fatal(err)
	}
	if doc.ClientName != "NotesMCP" {
		t.Fatalf("name %q", doc.ClientName)
	}
	if doc.ClientURI == "" || doc.TOSURI == "" || doc.PolicyURI == "" || doc.LogoURI == "" {
		t.Fatalf("uris %+v", doc)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"array", `[]`},
		{"mismatch", `{"client_id":"https://other.example/c","redirect_uris":["https://app.example/cb"]}`},
		{"no redirects", `{"client_id":"` + id + `","redirect_uris":[]}`},
		{"secret", `{"client_id":"` + id + `","client_secret":"s","redirect_uris":["https://app.example/cb"]}`},
		{"basic auth", `{"client_id":"` + id + `","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://app.example/cb"]}`},
		{"http redirect", `{"client_id":"` + id + `","redirect_uris":["http://evil.example/cb"]}`},
		{"js logo", `{"client_id":"` + id + `","redirect_uris":["https://app.example/cb"],"logo_uri":"javascript:alert(1)"}`},
	}
	for _, tc := range cases {
		doc, err := ParseCIMDDocument([]byte(tc.raw), id)
		if tc.name == "js logo" {
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if doc.LogoURI != "" {
				t.Fatalf("%s stored javascript logo", tc.name)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
}

func TestClientFromCIMDIsPublic(t *testing.T) {
	doc := &CIMDDocument{
		ClientID: "https://app.example/client.json", ClientName: "Notes",
		RedirectURIs: []string{"http://127.0.0.1:8787/cb"},
		Scope:        "openid mcp:access.read management",
	}
	client := ClientFromCIMD(doc)
	if client.TokenEndpointAuthMethod != "none" || client.RegistrationSource != "cimd" || client.Secret != "" {
		t.Fatalf("%+v", client)
	}
	if len(client.Scopes) != 2 || client.Scopes[1] != "mcp:access.read" {
		t.Fatalf("scopes %v", client.Scopes)
	}
	if client.SkipConsent {
		t.Fatal("skip consent")
	}
}

func TestValidateCIMDRedirect(t *testing.T) {
	if err := ValidateCIMDRedirect("https://app.example/cb"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCIMDRedirect("http://127.0.0.1:3/cb"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCIMDRedirect("http://localhost/cb"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCIMDRedirect("http://[::1]/cb"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCIMDRedirect("http://192.168.1.4/cb"); err == nil {
		t.Fatal("private http")
	}
	if err := ValidateCIMDRedirect("https://app.example/cb#x"); err == nil {
		t.Fatal("fragment")
	}
}

func TestParseCIMDDocumentRejectsNonObject(t *testing.T) {
	if _, err := ParseCIMDDocument([]byte(`"https://app.example/client.json"`), "https://app.example/client.json"); err == nil {
		t.Fatal("string accepted")
	}
	if _, err := ParseCIMDDocument([]byte(`null`), "https://app.example/client.json"); err == nil {
		t.Fatal("null accepted")
	}
}

func TestParseCIMDURLRejectsDotSegmentsInRaw(t *testing.T) {
	_, err := ParseCIMDURL("https://app.example/foo/../bar")
	if err == nil || !strings.Contains(err.Error(), "dot") {
		t.Fatalf("err %v", err)
	}
}

func TestFetchLogoRejectsSVGAndAcceptsPNG(t *testing.T) {
	png := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "svg") {
			_, _ = w.Write([]byte("<svg xmlns='http://www.w3.org/2000/svg'></svg>"))
			return
		}
		_, _ = w.Write(png)
	}))
	t.Cleanup(srv.Close)
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	cfg := testFetchCfg(host)
	body, ctype, err := FetchLogo(context.Background(), cfg, srv.URL+"/ok.png")
	if err != nil || ctype != "image/png" || len(body) < 8 {
		t.Fatalf("png %s %v", ctype, err)
	}
	if _, _, err := FetchLogo(context.Background(), cfg, srv.URL+"/x.svg"); err == nil {
		t.Fatal("svg accepted")
	}
	if _, _, err := FetchLogo(context.Background(), cfg, "javascript:alert(1)"); err == nil {
		t.Fatal("javascript accepted")
	}
	if _, _, err := FetchLogo(context.Background(), cfg, "data:image/png;base64,aaaa"); err == nil {
		t.Fatal("data accepted")
	}
}
