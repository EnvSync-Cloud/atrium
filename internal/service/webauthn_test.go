package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/pkg/passhash"
)

func TestSignCountRejected(t *testing.T) {
	if signCountRejected(0, 0) {
		t.Fatal("zero to zero is allowed")
	}
	if signCountRejected(0, 1) {
		t.Fatal("increase from zero is allowed")
	}
	if !signCountRejected(2, 2) {
		t.Fatal("equal non-zero must reject")
	}
	if !signCountRejected(5, 3) {
		t.Fatal("decrease must reject")
	}
	if signCountRejected(3, 8) {
		t.Fatal("increase is allowed")
	}
}

func TestClipPasskeyName(t *testing.T) {
	if got := clipPasskeyName("  "); got != "Passkey" {
		t.Fatalf("empty %q", got)
	}
	if got := clipPasskeyName(strings.Repeat("b", 64)); got != strings.Repeat("b", 64) {
		t.Fatalf("64 ascii %q", got)
	}
	got := clipPasskeyName(strings.Repeat("a", 63) + "é")
	if !utf8.ValidString(got) {
		t.Fatalf("invalid utf-8 %q", got)
	}
	if got != strings.Repeat("a", 63) {
		t.Fatalf("truncated %q", got)
	}
}

func TestBeginRegistrationRequiresResidentKeyAndUserVerification(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "wa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Normalize()
	userRepo := repository.NewUserRepository(db)
	users := NewUserService(userRepo, NewTOTPService(userRepo, &cfg.Security.MFA), &cfg.Security, passhash.Bcrypt(0))
	user, err := users.CreateUser("ada", "Correct-horse-1", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewWebAuthnService(repository.NewWebAuthnRepository(db), users, cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.BeginRegistration(user)
	if err != nil {
		t.Fatal(err)
	}
	var pk map[string]any
	if err := json.Unmarshal(result.PublicKey, &pk); err != nil {
		t.Fatal(err)
	}
	sel, _ := pk["authenticatorSelection"].(map[string]any)
	if sel["residentKey"] != "required" {
		t.Fatalf("residentKey %v", sel["residentKey"])
	}
	if sel["userVerification"] != "required" {
		t.Fatalf("userVerification %v", sel["userVerification"])
	}
	if req, ok := sel["requireResidentKey"].(bool); ok && !req {
		t.Fatal("requireResidentKey is false")
	}
}
