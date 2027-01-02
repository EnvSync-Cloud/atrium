package service

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCSRFMatchFormAndHeader(t *testing.T) {
	token := "aabbccddeeff00112233445566778899"
	form := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"csrf_token": {token}}.Encode()))
	form.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	form.AddCookie(&http.Cookie{Name: CSRFCookie, Value: token})
	if !CSRFMatch(form) {
		t.Fatal("form csrf_token should match")
	}

	jsonReq := httptest.NewRequest(http.MethodPost, "/login/passkey/begin", strings.NewReader(`{"username":"ada"}`))
	jsonReq.Header.Set("Content-Type", "application/json")
	jsonReq.Header.Set("X-CSRF-Token", token)
	jsonReq.AddCookie(&http.Cookie{Name: CSRFCookie, Value: token})
	if !CSRFMatch(jsonReq) {
		t.Fatal("X-CSRF-Token should match when the form field is empty")
	}

	wrong := httptest.NewRequest(http.MethodPost, "/login/passkey/begin", strings.NewReader(`{}`))
	wrong.Header.Set("Content-Type", "application/json")
	wrong.Header.Set("X-CSRF-Token", "deadbeef")
	wrong.AddCookie(&http.Cookie{Name: CSRFCookie, Value: token})
	if CSRFMatch(wrong) {
		t.Fatal("mismatched header must fail")
	}
}
