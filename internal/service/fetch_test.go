package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
)

func testFetchCfg(ips ...string) *config.Config {
	cfg := config.DefaultConfig()
	cfg.Security.AllowInsecureFetch = true
	cfg.Security.FetchAllowIPs = ips
	return cfg
}

func TestFetchSafeHTTPSOnly(t *testing.T) {
	_, _, err := FetchSafe(context.Background(), nil, http.MethodGet, "http://example.com/x", nil, nil)
	if err == nil {
		t.Fatal("http accepted")
	}
}

func TestFetchSafeBlocksReservedIPs(t *testing.T) {
	cfg := config.DefaultConfig()
	for _, raw := range []string{
		"https://127.0.0.1/",
		"https://10.0.0.1/",
		"https://192.168.0.1/",
		"https://169.254.169.254/",
		"https://169.254.1.1/",
		"https://100.64.0.1/",
		"https://100.100.100.200/",
		"https://224.0.0.1/",
		"https://0.0.0.0/",
		"https://240.0.0.1/",
		"https://192.0.2.1/",
		"https://[::1]/",
		"https://[::ffff:127.0.0.1]/",
		"https://[::ffff:169.254.169.254]/",
		"https://[fc00::1]/",
		"https://[fe80::1]/",
		"https://[ff02::1]/",
		"https://[2001:db8::1]/",
	} {
		if err := ValidateFetchTarget(cfg, raw); err == nil {
			t.Fatalf("allowed %s", raw)
		}
		if _, _, err := FetchSafe(context.Background(), cfg, http.MethodGet, raw, nil, nil); err == nil {
			t.Fatalf("fetched %s", raw)
		}
	}
}

func TestFetchSafeRejectsIfAnyResolvedAddressBlocked(t *testing.T) {
	prev := lookupNetIP
	t.Cleanup(func() { lookupNetIP = prev })
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := resolveFetchIPs(context.Background(), config.DefaultConfig(), "rebinder.example"); err == nil {
		t.Fatal("mixed answers accepted")
	}
}

func TestFetchSafePinsDialToValidatedIP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := testFetchCfg(host)
	prev := lookupNetIP
	t.Cleanup(func() { lookupNetIP = prev })
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(host)}, nil
	}
	raw := "https://metadata.example:" + port + "/"
	body, status, err := FetchSafe(context.Background(), cfg, http.MethodGet, raw, nil, nil)
	if err != nil || status != 200 || !bytes.Contains(body, []byte("ok")) {
		t.Fatalf("pin %d %s %v", status, body, err)
	}
}

func TestFetchSafeDoesNotFollowRedirects(t *testing.T) {
	hits := 0
	forbidden := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits++
	}))
	t.Cleanup(forbidden.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, forbidden.URL+"/secret", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	cfg := testFetchCfg(host)
	body, status, err := FetchSafe(context.Background(), cfg, http.MethodGet, srv.URL+"/doc", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusFound {
		t.Fatalf("status %d body %s", status, body)
	}
	if hits != 0 {
		t.Fatalf("followed redirect hits=%d", hits)
	}
}

func TestFetchSafeCapsMetadataSize(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), MaxCIMDBytes+2))
	}))
	t.Cleanup(srv.Close)
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	cfg := testFetchCfg(host)
	_, _, err := FetchSafeLimit(context.Background(), cfg, http.MethodGet, srv.URL+"/", nil, nil, MaxCIMDBytes, false)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err %v", err)
	}
}

func TestFetchSafeTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		time.Sleep(6 * time.Second)
	}()
	cfg := testFetchCfg("127.0.0.1")
	start := time.Now()
	_, _, err = FetchSafe(context.Background(), cfg, http.MethodGet, "https://"+ln.Addr().String()+"/", nil, nil)
	if err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 6*time.Second {
		t.Fatalf("timeout too slow %s", time.Since(start))
	}
}

func TestFetchSafeDoesNotSendCookies(t *testing.T) {
	var gotCookie string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	cfg := testFetchCfg(host)
	header := http.Header{}
	header.Set("Cookie", "session=secret")
	if _, _, err := FetchSafe(context.Background(), cfg, http.MethodGet, srv.URL+"/", nil, header); err != nil {
		t.Fatal(err)
	}
	if gotCookie != "" {
		t.Fatalf("cookie sent %q", gotCookie)
	}
}

func TestFetchLimiter(t *testing.T) {
	ResetFetchLimiter()
	t.Cleanup(ResetFetchLimiter)
	limiter := NewFetchLimiter(2, 3, time.Minute)
	now := time.Now()
	if !limiter.Allow("a.example", now) {
		t.Fatal("first")
	}
	if !limiter.Allow("a.example", now) {
		t.Fatal("second")
	}
	if limiter.Allow("a.example", now) {
		t.Fatal("per-host")
	}
	if !limiter.Allow("b.example", now) {
		t.Fatal("other host")
	}
	if limiter.Allow("c.example", now) {
		t.Fatal("global")
	}
}

func TestFetchExceptionsDisabledWithoutTestEnv(t *testing.T) {
	if !FetchExceptionsEnabled() {
		t.Fatal("go test should enable exceptions")
	}
	off := false
	fetchExceptionsTest = &off
	t.Cleanup(func() { fetchExceptionsTest = nil })
	if FetchExceptionsEnabled() {
		t.Fatal("override off")
	}
	cfg := testFetchCfg("127.0.0.1")
	if err := ValidateFetchTarget(cfg, "https://127.0.0.1/"); err == nil {
		t.Fatal("loopback allowed without exceptions")
	}
	if _, _, err := FetchSafe(context.Background(), cfg, http.MethodGet, "https://127.0.0.1/", nil, nil); err == nil {
		t.Fatal("insecure allowlist applied in production mode")
	}
}

func TestFetchSafeSkipVerifyNeedsException(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`ok`))
	}))
	t.Cleanup(srv.Close)
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	cfg := testFetchCfg(host)
	cfg.Security.AllowInsecureFetch = true
	if _, _, err := FetchSafe(context.Background(), cfg, http.MethodGet, srv.URL+"/", nil, nil); err != nil {
		t.Fatal(err)
	}
	_ = srv.Client().Transport.(*http.Transport).TLSClientConfig
}

func TestHTTPTLSServerUsesInsecureSkipVerify(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	cfg := testFetchCfg(host)
	if _, _, err := FetchSafe(context.Background(), cfg, http.MethodGet, srv.URL+"/", nil, nil); err != nil {
		t.Fatal(err)
	}
}
