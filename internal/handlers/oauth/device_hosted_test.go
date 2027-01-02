package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/queue"
	"github.com/bravo68web/atrium/internal/service"
)

func postDeviceJSON(h http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return out
}

type countQueue struct {
	*queue.MemoryQueue
	mu       sync.Mutex
	approves int
	denies   int
}

func (c *countQueue) Approve(id, userID string) error {
	c.mu.Lock()
	c.approves++
	c.mu.Unlock()
	return c.MemoryQueue.Approve(id, userID)
}

func (c *countQueue) Deny(id, reason string) error {
	c.mu.Lock()
	c.denies++
	c.mu.Unlock()
	return c.MemoryQueue.Deny(id, reason)
}

func (c *countQueue) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.approves, c.denies
}

func (e *deviceApproveEnv) useQueue(t *testing.T, deviceCode string) *countQueue {
	t.Helper()
	cq := &countQueue{MemoryQueue: queue.NewMemoryQueue(8)}
	if deviceCode != "" {
		if err := cq.Enqueue(&queue.AuthRequest{
			ID:        deviceCode,
			Type:      queue.AuthRequestTypeDevice,
			Status:    queue.StatusPending,
			ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	e.h.q = cq
	return cq
}

func (e *deviceApproveEnv) allowTokenVault(t *testing.T) {
	t.Helper()
	e.cfg.OIDC.OptionalScopes = []config.OptionalScopeConfig{{
		Name:        "token_vault",
		Label:       "Provide agent access to Token Vault",
		Description: "The agent can use Token Vault tools with this application.",
	}}
	client, err := e.clients.GetByID("cli-device")
	if err != nil {
		t.Fatal(err)
	}
	client.OptionalScopes = []string{"token_vault"}
	if err := e.clients.Update(client); err != nil {
		t.Fatal(err)
	}
}

func (e *deviceApproveEnv) startSession(t *testing.T, mfa bool) *models.BrowserSession {
	t.Helper()
	sess, err := e.sessions.Start(e.user.ID, e.user.Username, "device-test", "127.0.0.1", mfa)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func (e *deviceApproveEnv) linkFamily(t *testing.T, sess *models.BrowserSession, access, refresh string, accessExpiry time.Time) {
	t.Helper()
	family := "family-" + sess.ID
	if err := e.codes.Save(&models.AuthorizationCode{
		Code: "code-" + sess.ID, ClientID: "cli-device", UserID: sess.UserID,
		RedirectURI: "https://cli.example/cb", Scopes: []string{"openid"},
		FamilyID: family, SessionID: sess.ID, AuthTime: sess.AuthTime,
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if access != "" {
		if accessExpiry.IsZero() {
			accessExpiry = time.Now().Add(time.Hour)
		}
		if err := e.tokens.SaveAccessToken(&models.AccessToken{
			Token: access, ClientID: "cli-device", UserID: sess.UserID,
			Scopes: []string{"openid"}, TokenType: "Bearer", ExpiresAt: accessExpiry,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if refresh != "" {
		if err := e.tokens.SaveRefreshToken(&models.RefreshToken{
			Token: refresh, AccessToken: access, ClientID: "cli-device", UserID: sess.UserID,
			Scopes: []string{"openid"}, FamilyID: family, ExpiresAt: time.Now().Add(24 * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func saveHostedDevice(t *testing.T, env *deviceApproveEnv, deviceCode, userCode string, scopes []string, expires time.Time) {
	t.Helper()
	if expires.IsZero() {
		expires = time.Now().Add(time.Hour)
	}
	if scopes == nil {
		scopes = []string{"openid"}
	}
	env.save(t, &models.DeviceCode{
		DeviceCode: deviceCode, UserCode: userCode, ClientID: "cli-device",
		Scopes: scopes, Status: "pending", ExpiresAt: expires, Interval: 5,
	})
}

func TestDeviceAuthorizationVerificationURI(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.cfg.Security.Issuer = "https://idp.example"
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/device", strings.NewReader("client_id=cli-device&scope=openid"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	env.h.HandleDeviceAuthorization(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("default %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	userCode, _ := body["user_code"].(string)
	if body["verification_uri"] != "https://idp.example/device" {
		t.Fatalf("uri %v", body["verification_uri"])
	}
	if body["verification_uri_complete"] != "https://idp.example/device?user_code="+url.QueryEscape(userCode) {
		t.Fatalf("complete %v", body["verification_uri_complete"])
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("cache %s", rec.Header().Get("Cache-Control"))
	}

	env.cfg.Device.VerificationURI = "https://envsync.cloud/auth?mode=device"
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/oauth/device", strings.NewReader("client_id=cli-device&scope=openid"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	env.h.HandleDeviceAuthorization(rec, req)
	body = decodeBody(t, rec)
	userCode, _ = body["user_code"].(string)
	if body["verification_uri"] != "https://envsync.cloud/auth?mode=device" {
		t.Fatalf("custom uri %v", body["verification_uri"])
	}
	want := "https://envsync.cloud/auth?mode=device&user_code=" + url.QueryEscape(userCode)
	if body["verification_uri_complete"] != want {
		t.Fatalf("custom complete %v", body["verification_uri_complete"])
	}
}

func TestLegacyDeviceRedirectDropsExtraQuery(t *testing.T) {
	env := newDeviceApproveEnv(t)
	plain := httptest.NewRequest(http.MethodGet, "/device?user_code=ABCD-EFGH&next=https://evil.example/phish", nil)
	plainRec := httptest.NewRecorder()
	env.h.HandleDeviceVerification(plainRec, plain)
	if plainRec.Code != http.StatusFound || !strings.HasPrefix(plainRec.Header().Get("Location"), "/login") {
		t.Fatalf("built-in %d %s", plainRec.Code, plainRec.Header().Get("Location"))
	}

	env.cfg.Device.VerificationURI = "https://envsync.cloud/auth?mode=device"
	req := httptest.NewRequest(http.MethodGet, "/device?user_code=ab%20cd%26x&next=https://evil.example/phish&mode=steal", nil)
	rec := httptest.NewRecorder()
	env.h.HandleDeviceVerification(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if loc != "https://envsync.cloud/auth?mode=device&user_code=AB+CD%26X" {
		t.Fatalf("location %s", loc)
	}
	if strings.Contains(loc, "evil.example") || strings.Contains(loc, "mode=steal") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("redirect %s cache %s", loc, rec.Header().Get("Cache-Control"))
	}

	env.cfg.Device.VerificationURI = "javascript:alert(1)"
	unsafe := httptest.NewRecorder()
	env.h.HandleDeviceVerification(unsafe, httptest.NewRequest(http.MethodGet, "/device?user_code=ABCD-EFGH", nil))
	if unsafe.Code == http.StatusFound && strings.Contains(unsafe.Header().Get("Location"), "javascript:") {
		t.Fatalf("unsafe redirect %s", unsafe.Header().Get("Location"))
	}

	env.cfg.Security.Issuer = "https://idp.example"
	env.cfg.Device.VerificationURI = "https://idp.example/device?mode=device"
	loop := httptest.NewRecorder()
	env.h.HandleDeviceVerification(loop, httptest.NewRequest(http.MethodGet, "https://idp.example/device?user_code=ABCD-EFGH&next=https://evil.example", nil))
	if loop.Code == http.StatusFound && strings.Contains(loop.Header().Get("Location"), "/device") {
		t.Fatalf("loop %s", loop.Header().Get("Location"))
	}
}

func TestDeviceLookupDoesNotDiscloseDeviceCode(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.allowTokenVault(t)
	const deviceSecret = "device-secret-should-not-leak"
	saveHostedDevice(t, env, deviceSecret, "ABCD-EFGH", []string{"openid", "profile", "token_vault"}, time.Time{})

	missing := postDeviceJSON(env.h.HandleDeviceLookup, "/api/devices/lookup", `{"user_code":"MISS-CODE"}`)
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "not_found") || strings.Contains(missing.Body.String(), deviceSecret) {
		t.Fatalf("missing %d %s", missing.Code, missing.Body.String())
	}

	rec := postDeviceJSON(env.h.HandleDeviceLookup, "/api/devices/lookup", `{"user_code":"abcd-efgh"}`)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("lookup %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), deviceSecret) || strings.Contains(rec.Body.String(), "device_code") {
		t.Fatalf("disclosed %s", rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["status"] != "pending" || body["client_id"] != "cli-device" || body["client_name"] != "CLI" {
		t.Fatalf("lookup body %v", body)
	}
	rawScopes, _ := json.Marshal(body["scopes"])
	var scopes []deviceScopeView
	if err := json.Unmarshal(rawScopes, &scopes); err != nil {
		t.Fatal(err)
	}
	var vault *deviceScopeView
	for i := range scopes {
		if scopes[i].Name == "token_vault" {
			vault = &scopes[i]
		}
		if scopes[i].Name == "openid" && scopes[i].Optional {
			t.Fatalf("openid optional %+v", scopes[i])
		}
	}
	if vault == nil || !vault.Optional || vault.Label == "" || vault.Description == "" {
		t.Fatalf("vault scope %+v all %+v", vault, scopes)
	}

	saveHostedDevice(t, env, "device-expired-secret", "EXPI-REDC", []string{"openid"}, time.Now().Add(-time.Minute))
	expired := postDeviceJSON(env.h.HandleDeviceLookup, "/api/devices/lookup", `{"user_code":"EXPI-REDC"}`)
	if expired.Code != http.StatusBadRequest || !strings.Contains(expired.Body.String(), "expired_token") || strings.Contains(expired.Body.String(), "device-expired-secret") {
		t.Fatalf("expired %d %s", expired.Code, expired.Body.String())
	}
}

func TestDeviceConsentApproveRecordsSessionAndOptionalScope(t *testing.T) {
	env := newDeviceApproveEnv(t)
	env.allowTokenVault(t)
	sess := env.startSession(t, true)
	const deviceSecret = "approve-device-secret"
	const accessSecret = "access-secret-should-not-leak"
	const refreshSecret = "refresh-secret-should-not-leak"
	saveHostedDevice(t, env, deviceSecret, "OPTN-CODE", []string{"openid", "profile", "token_vault"}, time.Time{})
	env.linkFamily(t, sess, accessSecret, refreshSecret, time.Time{})
	cq := env.useQueue(t, deviceSecret)

	skipped := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"OPTN-CODE","user_id":"`+env.user.ID+`","session_id":"`+sess.ID+`"
	}`)
	if skipped.Code != http.StatusOK || strings.Contains(skipped.Body.String(), deviceSecret) || strings.Contains(skipped.Body.String(), "scope_consent") || strings.Contains(skipped.Body.String(), "token_vault") {
		t.Fatalf("skip vault %d %s", skipped.Code, skipped.Body.String())
	}
	stored, err := env.devices.GetByDeviceCode(deviceSecret)
	if err != nil || stored.SessionID != sess.ID || stored.Status != "approved" {
		t.Fatalf("stored %+v err=%v", stored, err)
	}
	if strings.Join(stored.Scopes, " ") != "openid profile "+service.ScopeConsentClaim {
		t.Fatalf("scopes %v", stored.Scopes)
	}
	if stored.AuthTime.Unix() != sess.AuthTime.Unix() {
		t.Fatalf("auth time %s want %s", stored.AuthTime, sess.AuthTime)
	}
	clients, err := env.sessions.Clients(sess.ID)
	if err != nil || len(clients) != 1 || clients[0] != "cli-device" {
		t.Fatalf("clients %v err=%v", clients, err)
	}
	approves, denies := cq.counts()
	if approves != 1 || denies != 0 {
		t.Fatalf("queue approve=%d deny=%d", approves, denies)
	}

	saveHostedDevice(t, env, "approve-device-secret-2", "OPTN-YESX", []string{"openid", "profile", "token_vault"}, time.Time{})
	env.useQueue(t, "approve-device-secret-2")
	opted := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"OPTN-YESX","user_id":"`+env.user.ID+`","access_token":"`+accessSecret+`","session_id":"not-the-linked-session","optional_scopes":["token_vault"]
	}`)
	if opted.Code != http.StatusOK || strings.Contains(opted.Body.String(), accessSecret) || strings.Contains(opted.Body.String(), "approve-device-secret-2") {
		t.Fatalf("opt in %d %s", opted.Code, opted.Body.String())
	}
	optBody := decodeBody(t, opted)
	granted, _ := optBody["scopes"].([]any)
	joined := make([]string, 0, len(granted))
	for _, item := range granted {
		joined = append(joined, item.(string))
	}
	if strings.Join(joined, " ") != "openid profile token_vault" {
		t.Fatalf("granted %v", joined)
	}
	stored, err = env.devices.GetByDeviceCode("approve-device-secret-2")
	if err != nil || stored.SessionID != sess.ID {
		t.Fatalf("preferred session %+v err=%v", stored, err)
	}
	if !strings.Contains(strings.Join(stored.Scopes, " "), "token_vault") || !strings.Contains(strings.Join(stored.Scopes, " "), service.ScopeConsentClaim) {
		t.Fatalf("stored scopes %v", stored.Scopes)
	}
}

func TestDeviceConsentSessionResolution(t *testing.T) {
	env := newDeviceApproveEnv(t)
	sess := env.startSession(t, true)
	const accessSecret = "access-for-refresh-path"
	const refreshSecret = "refresh-for-session-path"
	env.linkFamily(t, sess, accessSecret, refreshSecret, time.Time{})

	saveHostedDevice(t, env, "dev-refresh-only", "REFR-CODE", nil, time.Time{})
	refreshOnly := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"REFR-CODE","user_id":"`+env.user.ID+`","refresh_token":"`+refreshSecret+`"
	}`)
	if refreshOnly.Code != http.StatusOK {
		t.Fatalf("refresh %d %s", refreshOnly.Code, refreshOnly.Body.String())
	}
	stored, err := env.devices.GetByDeviceCode("dev-refresh-only")
	if err != nil || stored.SessionID != sess.ID {
		t.Fatalf("refresh session %+v err=%v", stored, err)
	}

	other := env.startSession(t, true)
	saveHostedDevice(t, env, "dev-fallback", "FALL-CODE", nil, time.Time{})
	if err := env.tokens.SaveAccessToken(&models.AccessToken{
		Token: "expired-access-token", ClientID: "cli-device", UserID: env.user.ID,
		Scopes: []string{"openid"}, TokenType: "Bearer", ExpiresAt: time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	fallback := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"FALL-CODE","user_id":"`+env.user.ID+`","access_token":"expired-access-token","session_id":"`+other.ID+`"
	}`)
	if fallback.Code != http.StatusOK || strings.Contains(fallback.Body.String(), "expired-access-token") {
		t.Fatalf("fallback %d %s", fallback.Code, fallback.Body.String())
	}
	stored, err = env.devices.GetByDeviceCode("dev-fallback")
	if err != nil || stored.SessionID != other.ID {
		t.Fatalf("fallback session %+v err=%v", stored, err)
	}

	saveHostedDevice(t, env, "dev-nosess", "NOSE-CODE", nil, time.Time{})
	missing := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{"user_code":"NOSE-CODE","user_id":"`+env.user.ID+`"}`)
	if missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "invalid_request") {
		t.Fatalf("missing session %d %s", missing.Code, missing.Body.String())
	}

	stranger, err := env.users.CreateUser("bea", "Correct-horse-1", "bea@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.tokens.SaveAccessToken(&models.AccessToken{
		Token: "stranger-access", ClientID: "cli-device", UserID: stranger.ID,
		Scopes: []string{"openid"}, TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	saveHostedDevice(t, env, "dev-mismatch", "MISM-CODE", nil, time.Time{})
	mismatch := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"MISM-CODE","user_id":"`+env.user.ID+`","access_token":"stranger-access","session_id":"`+sess.ID+`"
	}`)
	if mismatch.Code != http.StatusForbidden || !strings.Contains(mismatch.Body.String(), "access_denied") || strings.Contains(mismatch.Body.String(), "stranger-access") {
		t.Fatalf("mismatch %d %s", mismatch.Code, mismatch.Body.String())
	}
	stored, err = env.devices.GetByDeviceCode("dev-mismatch")
	if err != nil || stored.Status != "pending" {
		t.Fatalf("mismatch stored %+v err=%v", stored, err)
	}

	env.cfg.Security.MFA.Required = true
	weak := env.startSession(t, false)
	saveHostedDevice(t, env, "dev-mfa", "MFAN-CODE", nil, time.Time{})
	mfa := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"MFAN-CODE","user_id":"`+env.user.ID+`","session_id":"`+weak.ID+`"
	}`)
	if mfa.Code != http.StatusForbidden {
		t.Fatalf("mfa %d %s", mfa.Code, mfa.Body.String())
	}
	if err := env.sessions.MarkMFA(weak.ID); err != nil {
		t.Fatal(err)
	}
	mfa = postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"MFAN-CODE","user_id":"`+env.user.ID+`","session_id":"`+weak.ID+`"
	}`)
	if mfa.Code != http.StatusOK {
		t.Fatalf("mfa ok %d %s", mfa.Code, mfa.Body.String())
	}

	env.cfg.Security.MFA.Required = false
	pendingReset, err := env.sessions.StartPasswordReset(env.user.ID, env.user.Username, "device-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	saveHostedDevice(t, env, "dev-reset", "PASS-CODE", nil, time.Time{})
	reset := postDeviceJSON(env.h.HandleDeviceDeny, "/api/devices/deny", `{
		"user_code":"PASS-CODE","user_id":"`+env.user.ID+`","session_id":"`+pendingReset.ID+`"
	}`)
	if reset.Code != http.StatusForbidden {
		t.Fatalf("password pending %d %s", reset.Code, reset.Body.String())
	}

	if _, err := env.db.Exec(`UPDATE users SET disabled = 1 WHERE id = ?`, env.user.ID); err != nil {
		t.Fatal(err)
	}
	saveHostedDevice(t, env, "dev-disabled", "DISA-CODE", nil, time.Time{})
	disabled := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", `{
		"user_code":"DISA-CODE","user_id":"`+env.user.ID+`","session_id":"`+sess.ID+`"
	}`)
	if disabled.Code != http.StatusForbidden || !strings.Contains(disabled.Body.String(), "disabled") {
		t.Fatalf("disabled %d %s", disabled.Code, disabled.Body.String())
	}
}

func TestDeviceConsentRepeatedAndConcurrentTransitions(t *testing.T) {
	env := newDeviceApproveEnv(t)
	sess := env.startSession(t, true)
	const deviceSecret = "race-device-secret"
	saveHostedDevice(t, env, deviceSecret, "RACE-HOST", nil, time.Time{})
	cq := env.useQueue(t, deviceSecret)
	body := `{"user_code":"RACE-HOST","user_id":"` + env.user.ID + `","session_id":"` + sess.ID + `"}`

	first := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", body)
	second := postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", body)
	if first.Code != http.StatusOK || second.Code != http.StatusConflict || !strings.Contains(second.Body.String(), "invalid_grant") {
		t.Fatalf("repeat %d %s then %d %s", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	if strings.Contains(first.Body.String(), deviceSecret) || strings.Contains(second.Body.String(), deviceSecret) {
		t.Fatalf("repeat disclosed %s %s", first.Body.String(), second.Body.String())
	}
	approves, _ := cq.counts()
	if approves != 1 {
		t.Fatalf("repeat queue updates %d", approves)
	}

	const denySecret = "deny-device-secret"
	saveHostedDevice(t, env, denySecret, "DENY-HOST", nil, time.Time{})
	denyQueue := env.useQueue(t, denySecret)
	denied := postDeviceJSON(env.h.HandleDeviceDeny, "/api/devices/deny", `{
		"user_code":"DENY-HOST","user_id":"`+env.user.ID+`","session_id":"`+sess.ID+`"
	}`)
	if denied.Code != http.StatusOK || decodeBody(t, denied)["status"] != "denied" || strings.Contains(denied.Body.String(), denySecret) {
		t.Fatalf("deny %d %s", denied.Code, denied.Body.String())
	}
	again := postDeviceJSON(env.h.HandleDeviceDeny, "/api/devices/deny", `{
		"user_code":"DENY-HOST","user_id":"`+env.user.ID+`","session_id":"`+sess.ID+`"
	}`)
	if again.Code != http.StatusConflict {
		t.Fatalf("deny repeat %d %s", again.Code, again.Body.String())
	}
	_, denies := denyQueue.counts()
	if denies != 1 {
		t.Fatalf("deny queue %d", denies)
	}
	lookup := postDeviceJSON(env.h.HandleDeviceLookup, "/api/devices/lookup", `{"user_code":"DENY-HOST"}`)
	if lookup.Code != http.StatusOK || decodeBody(t, lookup)["status"] != "denied" || strings.Contains(lookup.Body.String(), denySecret) {
		t.Fatalf("denied lookup %d %s", lookup.Code, lookup.Body.String())
	}

	const raceSecret = "concurrent-device-secret"
	saveHostedDevice(t, env, raceSecret, "CONC-HOST", []string{"openid", "token_vault"}, time.Time{})
	env.allowTokenVault(t)
	raceQueue := env.useQueue(t, raceSecret)
	approveBody := `{"user_code":"CONC-HOST","user_id":"` + env.user.ID + `","session_id":"` + sess.ID + `","optional_scopes":["token_vault"]}`
	denyBody := `{"user_code":"CONC-HOST","user_id":"` + env.user.ID + `","session_id":"` + sess.ID + `"}`
	var wg sync.WaitGroup
	recs := make([]*httptest.ResponseRecorder, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		recs[0] = postDeviceJSON(env.h.HandleDeviceConsentApprove, "/api/devices/consent/approve", approveBody)
	}()
	go func() {
		defer wg.Done()
		recs[1] = postDeviceJSON(env.h.HandleDeviceDeny, "/api/devices/deny", denyBody)
	}()
	wg.Wait()
	wins := 0
	for _, rec := range recs {
		if strings.Contains(rec.Body.String(), raceSecret) {
			t.Fatalf("race disclosed %s", rec.Body.String())
		}
		if rec.Code == http.StatusOK {
			wins++
		} else if rec.Code != http.StatusConflict {
			t.Fatalf("race %d %s", rec.Code, rec.Body.String())
		}
	}
	if wins != 1 {
		t.Fatalf("wins %d responses %d %s / %d %s", wins, recs[0].Code, recs[0].Body.String(), recs[1].Code, recs[1].Body.String())
	}
	stored, err := env.devices.GetByDeviceCode(raceSecret)
	if err != nil || (stored.Status != "approved" && stored.Status != "denied") {
		t.Fatalf("race stored %+v err=%v", stored, err)
	}
	raceApproves, raceDenies := raceQueue.counts()
	if raceApproves+raceDenies != 1 {
		t.Fatalf("race queue approve=%d deny=%d", raceApproves, raceDenies)
	}
	if stored.Status == "approved" && raceApproves != 1 {
		t.Fatalf("approved without a single queue approve: %d", raceApproves)
	}
	if stored.Status == "denied" && raceDenies != 1 {
		t.Fatalf("denied without a single queue deny: %d", raceDenies)
	}
	if stored.Status == "approved" && !strings.Contains(strings.Join(stored.Scopes, " "), "token_vault") {
		t.Fatalf("winner scopes %v", stored.Scopes)
	}
	if stored.Status == "denied" && strings.Join(stored.Scopes, " ") != "openid token_vault" {
		t.Fatalf("deny changed scopes %v", stored.Scopes)
	}
}
