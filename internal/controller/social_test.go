package controller

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/pkg/passhash"
)

// A disabled or unknown provider must not strand an allowlisted consumer app
// on an Atrium 404. The landing /auth page needs the error back in-band so it
// can render helpful copy on the same card.
func TestHandleSocialStartUnknownProviderRedirectsWhenAllowlisted(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "social-start.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "http://localhost:8080"
	cfg.Social.ReturnAllowlist = []string{"https://envsync.cloud/auth"}
	// No providers configured — the start call must hit ErrSocialProviderNotFound.
	userRepo := repository.NewUserRepository(db)
	socialRepo := repository.NewSocialRepository(db)
	users := service.NewUserService(userRepo, nil, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	socialSvc := service.NewSocialService(cfg, users, userRepo, socialRepo, nil, nil)
	web := &WebController{cfg: cfg, social: socialSvc}

	mux := chi.NewRouter()
	mux.Get("/login/social/{provider}", web.HandleSocialStart)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	returnTo := "https://envsync.cloud/auth"
	resp, err := client.Get(ts.URL + "/login/social/github?envsync_return_to=" + url.QueryEscape(returnTo))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 to landing", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	prefix := returnTo + "?ticket="
	if !strings.HasPrefix(loc, prefix) {
		t.Fatalf("Location = %q, want prefix %q", loc, prefix)
	}
	ticket, err := url.QueryUnescape(strings.TrimPrefix(loc, prefix))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := socialSvc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatal(err)
	}
	if payload.ErrorCode != "provider_not_found" {
		t.Fatalf("payload.ErrorCode = %q, want provider_not_found", payload.ErrorCode)
	}
}

// Without a return_to, the old behaviour stands: 404 on the Atrium host.
func TestHandleSocialStartUnknownProviderStays404WithoutReturnTo(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "social-start-404.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.Issuer = "http://localhost:8080"
	userRepo := repository.NewUserRepository(db)
	socialRepo := repository.NewSocialRepository(db)
	users := service.NewUserService(userRepo, nil, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	socialSvc := service.NewSocialService(cfg, users, userRepo, socialRepo, nil, nil)
	web := &WebController{cfg: cfg, social: socialSvc}

	mux := chi.NewRouter()
	mux.Get("/login/social/{provider}", web.HandleSocialStart)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/login/social/github")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}
