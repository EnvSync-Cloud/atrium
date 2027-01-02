package repository

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/bravo68web/atrium/internal/models"
)

func TestGetByEmailFailsClosedWhenNormalizedRowsCollide(t *testing.T) {
	db := setupTestDB(t)
	padded := &models.User{
		ID: "padded", Username: "padded", PasswordHash: "hash-padded",
		Email: " ada@example.com ", EmailVerified: true, CreatedAt: time.Now().UTC(),
	}
	canonical := &models.User{
		ID: "canonical", Username: "canonical", PasswordHash: "hash-canonical",
		Email: "ada@example.com", EmailVerified: true, CreatedAt: time.Now().UTC(),
	}
	if err := db.users.Create(padded); err != nil {
		t.Fatal(err)
	}
	if err := db.users.Create(canonical); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"ada@example.com", "  Ada@Example.com "} {
		got, err := db.users.GetByEmail(query)
		if !errors.Is(err, ErrAmbiguousEmail) || got != nil {
			t.Fatalf("query %q got %+v err %v", query, got, err)
		}
	}
}

func TestGetByEmailKeepsAUniqueLegacyPaddedRow(t *testing.T) {
	db := setupTestDB(t)
	padded := &models.User{
		ID: "legacy", Username: "ada", PasswordHash: "hash-legacy",
		Email: " ada@example.com ", EmailVerified: true, CreatedAt: time.Now().UTC(),
	}
	if err := db.users.Create(padded); err != nil {
		t.Fatal(err)
	}
	got, err := db.users.GetByEmail("ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "legacy" || got.Email != " ada@example.com " || got.PasswordHash != "hash-legacy" || !got.EmailVerified {
		t.Fatalf("got %+v", got)
	}
	if _, err := db.users.GetByEmail("missing@example.com"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing email err = %v", err)
	}
}
