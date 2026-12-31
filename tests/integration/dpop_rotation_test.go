package integration

import (
	"crypto/ecdsa"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bravo68web/atrium/internal/service"
)

func TestDPoPRefreshRotatesOnlyWithBothProofs(t *testing.T) {
	ts, cleanup := setupTestServer(t)
	defer cleanup()
	mgmt := managementAccessToken(t, ts.URL)
	createUser(t, ts.URL, mgmt)
	client := registerClient(t, ts.URL, `{
		"name":"Web",
		"redirect_uris":["https://app.example/cb"],
		"grant_types":["authorization_code","refresh_token"],
		"scopes":["openid","profile"],
		"dpop_bound_access_tokens":true,
		"skip_consent":true
	}`)
	verifier, challenge := s256Pair(t)
	minted := postPasswordCode(t, ts.URL, client.ID, client.Secret, passwordCodeBody(client.ID, "ada", "correct horse", "https://app.example/cb", challenge, "openid profile"))
	code, _ := minted.body["code"].(string)
	if minted.status != http.StatusOK || code == "" {
		t.Fatalf("mint %d %s", minted.status, minted.raw)
	}

	dpop := service.NewDPoPService()
	current, err := dpop.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	next, err := dpop.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := dpop.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	currentJKT, err := dpop.GetPublicKeyThumbprint(&current.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	nextJKT, err := dpop.GetPublicKeyThumbprint(&next.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tokenURL := ts.URL + "/oauth/token"
	proof, err := dpop.CreateDPoPProof(current, http.MethodPost, tokenURL, "")
	if err != nil {
		t.Fatal(err)
	}
	redeemed := redeemCode(t, ts.URL, client.ID, client.Secret, code, "https://app.example/cb", verifier, proof)
	refresh, _ := redeemed.body["refresh_token"].(string)
	access, _ := redeemed.body["access_token"].(string)
	if redeemed.status != http.StatusOK || refresh == "" || access == "" {
		t.Fatalf("redeem %d %s", redeemed.status, redeemed.raw)
	}
	if !userInfoOK(t, ts.URL, dpop, current, access) {
		t.Fatal("current key rejected")
	}
	if userInfoOK(t, ts.URL, dpop, attacker, access) {
		t.Fatal("attacker key accepted")
	}

	same := refreshWith(t, ts.URL, client.ID, client.Secret, refresh, dpop, current, nil, "", "")
	refresh, _ = same.body["refresh_token"].(string)
	access, _ = same.body["access_token"].(string)
	if same.status != http.StatusOK || refresh == "" || access == "" || same.body["token_type"] != "DPoP" {
		t.Fatalf("same key refresh %d %s", same.status, same.raw)
	}

	stolen := refreshWith(t, ts.URL, client.ID, client.Secret, refresh, dpop, attacker, nil, "", "")
	if stolen.status != http.StatusBadRequest || stolen.body["error"] != "invalid_dpop_proof" {
		t.Fatalf("new key alone %d %s", stolen.status, stolen.raw)
	}
	unbound := refreshWith(t, ts.URL, client.ID, client.Secret, refresh, dpop, current, next, "", currentJKT)
	if unbound.status != http.StatusBadRequest || unbound.body["error"] != "invalid_dpop_proof" {
		t.Fatalf("proof without dpop_jkt %d %s", unbound.status, unbound.raw)
	}
	swapped := refreshWith(t, ts.URL, client.ID, client.Secret, refresh, dpop, current, attacker, nextJKT, currentJKT)
	if swapped.status != http.StatusBadRequest || swapped.body["error"] != "invalid_dpop_proof" {
		t.Fatalf("swapped bind %d %s", swapped.status, swapped.raw)
	}

	rotated := refreshWith(t, ts.URL, client.ID, client.Secret, refresh, dpop, current, next, nextJKT, currentJKT)
	newRefresh, _ := rotated.body["refresh_token"].(string)
	newAccess, _ := rotated.body["access_token"].(string)
	if rotated.status != http.StatusOK || newRefresh == "" || newRefresh == refresh {
		t.Fatalf("rotation %d %s", rotated.status, rotated.raw)
	}
	if !userInfoOK(t, ts.URL, dpop, next, newAccess) {
		t.Fatal("rotated key rejected")
	}
	if userInfoOK(t, ts.URL, dpop, current, newAccess) {
		t.Fatal("old key still bound")
	}

	replay := refreshWith(t, ts.URL, client.ID, client.Secret, refresh, dpop, current, nil, "", "")
	if replay.status != http.StatusBadRequest || replay.body["error"] != "invalid_grant" {
		t.Fatalf("replay %d %s", replay.status, replay.raw)
	}
	afterReplay := refreshWith(t, ts.URL, client.ID, client.Secret, newRefresh, dpop, next, nil, "", "")
	if afterReplay.status != http.StatusBadRequest || afterReplay.body["error"] != "invalid_grant" {
		t.Fatalf("family %d %s", afterReplay.status, afterReplay.raw)
	}
}

func refreshWith(t *testing.T, base, id, secret, refresh string, dpop *service.DPoPService, current, next *ecdsa.PrivateKey, dpopJKT, prevJKT string) tokenCall {
	t.Helper()
	tokenURL := base + "/oauth/token"
	var currentProof string
	var err error
	if dpopJKT == "" && next == nil {
		currentProof, err = dpop.CreateDPoPProof(current, http.MethodPost, tokenURL, "")
	} else {
		currentProof, err = dpop.CreateDPoPProofWithClaims(current, http.MethodPost, tokenURL, "", dpopJKT, "")
	}
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refresh)
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(id, secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", currentProof)
	if next != nil {
		bind, err := dpop.CreateDPoPProofWithClaims(next, http.MethodPost, tokenURL, "", "", prevJKT)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("DPoP-Bind", bind)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return decodeTokenCall(t, resp)
}

func userInfoOK(t *testing.T, base string, dpop *service.DPoPService, key *ecdsa.PrivateKey, access string) bool {
	t.Helper()
	proof, err := dpop.CreateDPoPProof(key, http.MethodGet, base+"/oidc/userinfo", access)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, base+"/oidc/userinfo", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "DPoP "+access)
	req.Header.Set("DPoP", proof)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	return resp.StatusCode == http.StatusOK && strings.Contains(body, "ada")
}
