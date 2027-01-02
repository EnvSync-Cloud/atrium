package service

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	fetchLimit        = 1 << 20
	fetchTotalTimeout = 5 * time.Second
)

// lookupNetIP resolves hostnames for FetchSafe. Tests replace it.
var lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	docnet1         = netip.MustParsePrefix("192.0.2.0/24")
	docnet2         = netip.MustParsePrefix("198.51.100.0/24")
	docnet3         = netip.MustParsePrefix("203.0.113.0/24")
	ietfProtocol    = netip.MustParsePrefix("192.0.0.0/24")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	reserved4       = netip.MustParsePrefix("240.0.0.0/4")
	thisNet         = netip.MustParsePrefix("0.0.0.0/8")
	v6Doc           = netip.MustParsePrefix("2001:db8::/32")
	v6Discard       = netip.MustParsePrefix("100::/64")
	awsMeta6        = netip.MustParseAddr("fd00:ec2::254")
	ecsMeta4        = netip.MustParseAddr("169.254.170.2")
	imds4           = netip.MustParseAddr("169.254.169.254")
	imds4b          = netip.MustParseAddr("169.254.169.253")
	alibabaMeta4    = netip.MustParseAddr("100.100.100.200")
)

// fetchExceptionsTest overrides FetchExceptionsEnabled in unit tests.
var fetchExceptionsTest *bool

var (
	fetchLimiter     = NewFetchLimiter(20, 60, time.Minute)
	fetchLimiterLock sync.Mutex
)

// FetchLimiter is a per-host and global fixed window for outbound metadata fetches.
type FetchLimiter struct {
	mu        sync.Mutex
	perHost   int
	globalMax int
	window    time.Duration
	hosts     map[string]limitBucket
	global    limitBucket
}

type limitBucket struct {
	start time.Time
	count int
}

// NewFetchLimiter builds an in-process window.
func NewFetchLimiter(perHost, globalMax int, window time.Duration) *FetchLimiter {
	if perHost < 1 {
		perHost = 1
	}
	if globalMax < 1 {
		globalMax = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	return &FetchLimiter{perHost: perHost, globalMax: globalMax, window: window, hosts: map[string]limitBucket{}}
}

// ResetFetchLimiter drops counters. Tests use it.
func ResetFetchLimiter() {
	fetchLimiterLock.Lock()
	defer fetchLimiterLock.Unlock()
	fetchLimiter = NewFetchLimiter(20, 60, time.Minute)
}

// Allow reports whether host may make another fetch at now.
func (l *FetchLimiter) Allow(host string, now time.Time) bool {
	if l == nil {
		return true
	}
	key := strings.ToLower(strings.TrimSpace(host))
	if key == "" {
		key = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	reset := func(b *limitBucket) {
		if b.start.IsZero() || now.Sub(b.start) >= l.window {
			*b = limitBucket{start: now, count: 0}
		}
	}
	reset(&l.global)
	item := l.hosts[key]
	reset(&item)
	if l.global.count >= l.globalMax || item.count >= l.perHost {
		l.hosts[key] = item
		return false
	}
	l.global.count++
	item.count++
	l.hosts[key] = item
	return true
}

func takeFetchSlot(host string) bool {
	fetchLimiterLock.Lock()
	limiter := fetchLimiter
	fetchLimiterLock.Unlock()
	return limiter.Allow(host, time.Now())
}

// FetchExceptionsEnabled reports whether insecure-fetch and IP allowlists may apply.
// Production binaries ignore those options unless ATRIUM_TEST_UNSAFE_FETCH=1.
func FetchExceptionsEnabled() bool {
	defer telemetry.Step("service.FetchExceptionsEnabled")()
	if fetchExceptionsTest != nil {
		return *fetchExceptionsTest
	}
	if testing.Testing() {
		return true
	}
	return os.Getenv("ATRIUM_TEST_UNSAFE_FETCH") == "1"
}

// FetchSafe performs an outbound GET or POST that cannot reach private networks.
// Redirects are not followed. The body is capped at 1 MiB.
func FetchSafe(ctx context.Context, cfg *config.Config, method, rawURL string, body io.Reader, header http.Header) ([]byte, int, error) {
	defer telemetry.Step("service.FetchSafe")()
	return FetchSafeLimit(ctx, cfg, method, rawURL, body, header, fetchLimit, false)
}

// FetchSafeLimit is FetchSafe with an explicit size cap. rateLimit counts against the CIMD limiter.
func FetchSafeLimit(ctx context.Context, cfg *config.Config, method, rawURL string, body io.Reader, header http.Header, maxBytes int, rateLimit bool) ([]byte, int, error) {
	defer telemetry.Step("service.FetchSafeLimit")()
	if maxBytes <= 0 {
		maxBytes = fetchLimit
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTotalTimeout)
	defer cancel()
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, 0, fmt.Errorf("url is not absolute")
	}
	if err := validateFetchURL(cfg, u); err != nil {
		return nil, 0, err
	}
	if rateLimit && !takeFetchSlot(u.Hostname()) {
		return nil, 0, fmt.Errorf("metadata fetch rate limited")
	}
	ips, err := resolveFetchIPs(ctx, cfg, u.Hostname())
	if err != nil {
		return nil, 0, err
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(ips[0].String(), port)
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: u.Hostname(),
	}
	if cfg != nil && cfg.Security.AllowInsecureFetch && FetchExceptionsEnabled() {
		tlsConfig.InsecureSkipVerify = true
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: fetchTotalTimeout, KeepAlive: -1}).DialContext(ctx, network, target)
		},
		TLSClientConfig:   tlsConfig,
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if !isValidRedirectURL(cfg, rawURL) {
		return nil, 0, fmt.Errorf("url is not allowed")
	}
	ctx, end := telemetry.Start(ctx, "http.client")
	span := trace.SpanFromContext(ctx)
	span.SetAttributes(
		attribute.String("server.address", u.Hostname()),
		attribute.String("http.request.method", method),
	)
	var httpStatus int
	defer func() {
		if httpStatus != 0 {
			span.SetAttributes(attribute.Int("http.response.status_code", httpStatus))
		}
		end()
	}()
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, 0, err
	}
	for k, values := range header {
		if strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		for _, v := range values {
			req.Header.Add(k, v)
		}
	}
	req.Header.Del("Cookie")
	req.Header.Del("Set-Cookie")
	req.Header.Set("Connection", "close")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	httpStatus = resp.StatusCode
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(payload) > maxBytes {
		return nil, resp.StatusCode, fmt.Errorf("response exceeds %d bytes", maxBytes)
	}
	return payload, resp.StatusCode, nil
}

// ValidateFetchTarget rejects URLs that FetchSafe would refuse, without dialing.
func ValidateFetchTarget(cfg *config.Config, raw string) error {
	defer telemetry.Step("service.ValidateFetchTarget")()
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("url must be absolute http or https")
	}
	if err := validateFetchURL(cfg, u); err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !ipAllowed(cfg, ip) {
		return fmt.Errorf("url host is not allowed")
	}
	return nil
}

// isValidRedirectURL reports whether an absolute URL may be requested.
// The name is the check used immediately before the outbound call.
func isValidRedirectURL(cfg *config.Config, rawURL string) bool {
	defer telemetry.Step("service.isValidRedirectURL")()
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return false
	}
	return validateFetchURL(cfg, parsed) == nil
}

func validateFetchURL(cfg *config.Config, u *url.URL) error {
	defer telemetry.Step("service.validateFetchURL")()
	if u == nil {
		return fmt.Errorf("only https urls can be fetched")
	}
	if u.User != nil {
		return fmt.Errorf("url must not include a username or password")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return fmt.Errorf("url must not include a fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if cfg != nil && cfg.Security.AllowInsecureFetch && FetchExceptionsEnabled() && isLoopbackHost(host) {
			return nil
		}
		return fmt.Errorf("only https urls can be fetched")
	default:
		return fmt.Errorf("only https urls can be fetched")
	}
}

func resolveFetchIPs(ctx context.Context, cfg *config.Config, host string) ([]netip.Addr, error) {
	defer telemetry.Step("service.resolveFetchIPs")()
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ipAllowed(cfg, ip) {
			return nil, fmt.Errorf("url host is not allowed")
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	found, err := lookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("url host is not allowed")
	}
	allowed := make([]netip.Addr, 0, len(found))
	for _, ip := range found {
		if !ipAllowed(cfg, ip) {
			return nil, fmt.Errorf("url host is not allowed")
		}
		allowed = append(allowed, ip.Unmap())
	}
	return allowed, nil
}

func ipAllowed(cfg *config.Config, ip netip.Addr) bool {
	defer telemetry.Step("service.ipAllowed")()
	ip = ip.Unmap()
	if cfg != nil && FetchExceptionsEnabled() {
		for _, raw := range cfg.Security.FetchAllowIPs {
			if allowed, err := netip.ParseAddr(raw); err == nil && allowed.Unmap() == ip {
				return true
			}
		}
	}
	return !isBlockedIP(ip)
}

func isBlockedIP(ip netip.Addr) bool {
	defer telemetry.Step("service.isBlockedIP")()
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if isMetadataIP(ip) {
		return true
	}
	if ip.Is4() {
		return cgnatPrefix.Contains(ip) || docnet1.Contains(ip) || docnet2.Contains(ip) || docnet3.Contains(ip) ||
			ietfProtocol.Contains(ip) || benchmarkPrefix.Contains(ip) || reserved4.Contains(ip) || thisNet.Contains(ip)
	}
	return v6Doc.Contains(ip) || v6Discard.Contains(ip)
}

func isMetadataIP(ip netip.Addr) bool {
	defer telemetry.Step("service.isMetadataIP")()
	ip = ip.Unmap()
	return ip == imds4 || ip == imds4b || ip == ecsMeta4 || ip == awsMeta6 || ip == alibabaMeta4
}

func isLoopbackHost(host string) bool {
	defer telemetry.Step("service.isLoopbackHost")()
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
