package repository

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

const webauthnCredentialColumns = `id, user_id, credential_id, public_key, sign_count, COALESCE(transports, ''), COALESCE(aaguid, ''), backup_eligible, backup_state, clone_warning, COALESCE(friendly_name, ''), created_at, last_used_at`

type WebAuthnRepository struct {
	db database.SQL
}

func NewWebAuthnRepository(db database.SQL) *WebAuthnRepository {
	defer telemetry.Step("repository.NewWebAuthnRepository")()
	return &WebAuthnRepository{db: db}
}

func (r *WebAuthnRepository) Insert(c *models.WebAuthnCredential) error {
	defer telemetry.Step("repository.WebAuthnRepository.Insert")()
	_, err := r.db.Exec(`INSERT INTO webauthn_credentials (
		id, user_id, credential_id, public_key, sign_count, transports, aaguid,
		backup_eligible, backup_state, clone_warning, friendly_name, created_at, last_used_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.CredentialID, c.PublicKey, int64(c.SignCount), c.Transports, c.AAGUID,
		boolInt(c.BackupEligible), boolInt(c.BackupState), boolInt(c.CloneWarning), c.FriendlyName, c.CreatedAt, c.LastUsedAt,
	)
	return err
}

func (r *WebAuthnRepository) ListByUser(userID string) ([]*models.WebAuthnCredential, error) {
	defer telemetry.Step("repository.WebAuthnRepository.ListByUser")()
	rows, err := r.db.Query(`SELECT `+webauthnCredentialColumns+` FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]*models.WebAuthnCredential, 0)
	for rows.Next() {
		item, err := scanWebAuthnCredential(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (r *WebAuthnRepository) GetByID(id string) (*models.WebAuthnCredential, error) {
	defer telemetry.Step("repository.WebAuthnRepository.GetByID")()
	return scanWebAuthnCredential(r.db.QueryRow(`SELECT `+webauthnCredentialColumns+` FROM webauthn_credentials WHERE id = ?`, id).Scan)
}

func (r *WebAuthnRepository) GetByCredentialID(credentialID string) (*models.WebAuthnCredential, error) {
	defer telemetry.Step("repository.WebAuthnRepository.GetByCredentialID")()
	return scanWebAuthnCredential(r.db.QueryRow(`SELECT `+webauthnCredentialColumns+` FROM webauthn_credentials WHERE credential_id = ?`, credentialID).Scan)
}

func (r *WebAuthnRepository) Rename(userID, id, name string) error {
	defer telemetry.Step("repository.WebAuthnRepository.Rename")()
	res, err := r.db.Exec(`UPDATE webauthn_credentials SET friendly_name = ? WHERE id = ? AND user_id = ?`, name, id, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("passkey not found")
	}
	return nil
}

func (r *WebAuthnRepository) Delete(userID, id string) error {
	defer telemetry.Step("repository.WebAuthnRepository.Delete")()
	res, err := r.db.Exec(`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("passkey not found")
	}
	return nil
}

func (r *WebAuthnRepository) UpdateUsage(id string, signCount uint32, backupState, cloneWarning bool, usedAt time.Time) error {
	defer telemetry.Step("repository.WebAuthnRepository.UpdateUsage")()
	next := int64(signCount)
	_, err := r.db.Exec(`UPDATE webauthn_credentials SET sign_count = CASE WHEN ? > sign_count THEN ? ELSE sign_count END, backup_state = ?, clone_warning = ?, last_used_at = ? WHERE id = ?`,
		next, next, boolInt(backupState), boolInt(cloneWarning), usedAt, id)
	return err
}

func (r *WebAuthnRepository) SaveChallenge(ch *models.WebAuthnChallenge) error {
	defer telemetry.Step("repository.WebAuthnRepository.SaveChallenge")()
	userID := any(nil)
	if ch.UserID != "" {
		userID = ch.UserID
	}
	_, err := r.db.Exec(`INSERT INTO webauthn_challenges (id, user_id, purpose, challenge, session_json, used, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, userID, ch.Purpose, ch.Challenge, ch.SessionJSON, boolInt(ch.Used), ch.CreatedAt, ch.ExpiresAt,
	)
	return err
}

func (r *WebAuthnRepository) ConsumeChallenge(id, purpose string, now time.Time) (*models.WebAuthnChallenge, error) {
	defer telemetry.Step("repository.WebAuthnRepository.ConsumeChallenge")()
	row := r.db.QueryRow(`SELECT id, COALESCE(user_id, ''), purpose, challenge, session_json, used, created_at, expires_at
		FROM webauthn_challenges WHERE id = ? AND purpose = ?`, id, purpose)
	ch := &models.WebAuthnChallenge{}
	var used int
	var created, expires dbTime
	if err := row.Scan(&ch.ID, &ch.UserID, &ch.Purpose, &ch.Challenge, &ch.SessionJSON, &used, &created, &expires); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("challenge not found")
		}
		return nil, err
	}
	ch.Used = used != 0
	ch.CreatedAt = created.Time
	ch.ExpiresAt = expires.Time
	if ch.Used || !ch.ExpiresAt.After(now) {
		return nil, fmt.Errorf("challenge not found")
	}
	res, err := r.db.Exec(`UPDATE webauthn_challenges SET used = 1 WHERE id = ? AND used = 0 AND expires_at > ?`, id, now)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("challenge not found")
	}
	ch.Used = true
	return ch, nil
}

func scanWebAuthnCredential(scan func(dest ...any) error) (*models.WebAuthnCredential, error) {
	c := &models.WebAuthnCredential{}
	var signCount int64
	var backupEligible, backupState, cloneWarning int
	var created, lastUsed dbTime
	if err := scan(
		&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey, &signCount, &c.Transports, &c.AAGUID,
		&backupEligible, &backupState, &cloneWarning, &c.FriendlyName, &created, &lastUsed,
	); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("passkey not found")
		}
		return nil, err
	}
	c.SignCount = uint32(signCount)
	c.BackupEligible = backupEligible != 0
	c.BackupState = backupState != 0
	c.CloneWarning = cloneWarning != 0
	c.CreatedAt = created.Time
	if !lastUsed.Time.IsZero() {
		t := lastUsed.Time
		c.LastUsedAt = &t
	}
	return c, nil
}
