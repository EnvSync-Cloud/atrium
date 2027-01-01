package service

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/social"
	"github.com/bravo68web/atrium/internal/testpg"
	"github.com/bravo68web/atrium/pkg/passhash"
)

func TestSocialVerifiedProviderDoesNotAdoptUnverifiedLocalPassword(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, users, repo := newSocialTest(t, upstream, config.DefaultConfig())
	if _, err := users.CreateUser("ada", "correct horse", "ada@example.com", ""); err != nil {
		t.Fatal(err)
	}
	result, _, err := beginAndComplete(t, svc, "code-unverified-local")
	if !errors.Is(err, ErrSocialEmailInUse) {
		t.Fatalf("err = %v", err)
	}
	if result.User != nil {
		t.Fatalf("unverified local account was linked: %+v", result.User)
	}
	if _, err := repo.FindIdentity("acme", "user-1"); err == nil {
		t.Fatal("provider subject was linked to the unverified account")
	}
	signedIn, err := users.Authenticate("ada", "correct horse")
	if err != nil || signedIn.Username != "ada" {
		t.Fatalf("password login user=%v err=%v", signedIn, err)
	}
	list, err := users.ListUsers()
	if err != nil || len(list) != 1 {
		t.Fatalf("users=%v err=%v", list, err)
	}
}

func TestSocialAmbiguousEmailFailsClosed(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, _, userRepo, repo := newSocialFixture(t, upstream, config.DefaultConfig())
	now := time.Now().UTC()
	for _, user := range []*models.User{
		{ID: "padded", Username: "padded", PasswordHash: "hash-padded", Email: " ada@example.com ", EmailVerified: true, CreatedAt: now},
		{ID: "canonical", Username: "canonical", PasswordHash: "hash-canonical", Email: "ada@example.com", EmailVerified: true, CreatedAt: now},
	} {
		if err := userRepo.Create(user); err != nil {
			t.Fatal(err)
		}
	}
	result, _, err := beginAndComplete(t, svc, "code-ambiguous")
	if !errors.Is(err, ErrSocialEmailInUse) {
		t.Fatalf("err = %v", err)
	}
	if result.User != nil {
		t.Fatalf("ambiguous email resolved to %+v", result.User)
	}
	if _, err := repo.FindIdentity("acme", "user-1"); err == nil {
		t.Fatal("ambiguous email was linked")
	}
	list, err := userRepo.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("users=%d err=%v", len(list), err)
	}
}

func TestSocialLinksUniqueLegacyPaddedEmail(t *testing.T) {
	upstream := socialUserInfoServer(t)
	defer upstream.Close()
	svc, users, userRepo, repo := newSocialFixture(t, upstream, config.DefaultConfig())
	hashed, err := passhash.Bcrypt(bcrypt.MinCost).Hash("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	legacy := &models.User{
		ID: "legacy-ada", Username: "ada", PasswordHash: hashed,
		Email: " ada@example.com ", EmailVerified: true, CreatedAt: time.Now().UTC(),
	}
	if err := userRepo.Create(legacy); err != nil {
		t.Fatal(err)
	}
	result, _, err := beginAndComplete(t, svc, "code-legacy-pad")
	if err != nil {
		t.Fatal(err)
	}
	if result.User == nil || result.User.ID != legacy.ID {
		t.Fatalf("user = %+v", result.User)
	}
	if _, err := repo.FindIdentity("acme", "user-1"); err != nil {
		t.Fatal(err)
	}
	signedIn, err := users.Authenticate("ada", "correct horse")
	if err != nil || signedIn.ID != legacy.ID {
		t.Fatalf("password login user=%v err=%v", signedIn, err)
	}
}

func newSocialFixture(t *testing.T, upstream *httptest.Server, cfg *config.Config) (*SocialService, *UserService, *repository.UserRepository, *repository.SocialRepository) {
	t.Helper()
	db := testpg.Open(t)
	cfg.Security.Issuer = "http://localhost:8080"
	cfg.Social.Providers = []config.SocialProvider{{
		ID: "acme", Type: "oauth2", Enabled: true, ClientID: "cid", ClientSecret: "sec",
		AuthorizationEndpoint: upstream.URL + "/authorize",
		TokenEndpoint:         upstream.URL + "/token",
		UserinfoEndpoint:      upstream.URL + "/userinfo",
	}}
	userRepo := repository.NewUserRepository(db)
	users := NewUserService(userRepo, nil, &cfg.Security, passhash.Bcrypt(bcrypt.MinCost))
	socialRepo := repository.NewSocialRepository(db)
	svc := NewSocialService(cfg, users, userRepo, socialRepo, nil, social.NewClient(upstream.Client()))
	return svc, users, userRepo, socialRepo
}
