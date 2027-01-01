package repository

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bravo68web/atrium/internal/database"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

// ErrAmbiguousEmail means more than one user matches the normalized mailbox.
// Callers must fail closed instead of using an arbitrary row.
var ErrAmbiguousEmail = errors.New("ambiguous email")

const userColumns = `id, username, password_hash, COALESCE(email, ''), COALESCE(phone_number, ''), created_at,
	last_login_at, COALESCE(email_verified, 0), COALESCE(disabled, 0), COALESCE(given_name, ''), COALESCE(family_name, ''), COALESCE(attributes, '{}'), COALESCE(user_metadata, '{}'), COALESCE(migration_pending, 0)`

func decodeStringMap(raw string) map[string]string {
	defer telemetry.Step("repository.decodeStringMap")()
	out := map[string]string{}
	if raw == "" || raw == "{}" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	if out == nil {
		return map[string]string{}
	}
	return out
}

func (r *UserRepository) SetAttributes(id string, attrs map[string]string) error {
	defer telemetry.Step("repository.UserRepository.SetAttributes")()
	return r.setStringMap(id, "attributes", attrs)
}

func (r *UserRepository) SetUserMetadata(id string, attrs map[string]string) error {
	defer telemetry.Step("repository.UserRepository.SetUserMetadata")()
	return r.setStringMap(id, "user_metadata", attrs)
}

func (r *UserRepository) setStringMap(id, column string, attrs map[string]string) error {
	defer telemetry.Step("repository.UserRepository.setStringMap")()
	if column != "attributes" && column != "user_metadata" {
		return fmt.Errorf("unknown user field")
	}
	if attrs == nil {
		attrs = map[string]string{}
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(`UPDATE users SET `+column+` = ? WHERE id = ?`, string(raw), id)
	return err
}

func scanUser(scan func(dest ...any) error) (*models.User, error) {
	defer telemetry.Step("repository.scanUser")()
	user := &models.User{}
	var lastLogin sql.NullTime
	var emailVerified, disabled, migrationPending int
	var attrs, meta string
	if err := scan(
		&user.ID, &user.Username, &user.PasswordHash,
		&user.Email, &user.PhoneNumber, &user.CreatedAt,
		&lastLogin, &emailVerified, &disabled, &user.GivenName, &user.FamilyName, &attrs, &meta, &migrationPending,
	); err != nil {
		return nil, err
	}
	user.Attributes = decodeStringMap(attrs)
	user.UserMetadata = decodeStringMap(meta)
	if lastLogin.Valid {
		t := lastLogin.Time
		user.LastLoginAt = &t
	}
	user.EmailVerified = emailVerified != 0
	user.Disabled = disabled != 0
	user.MigrationPending = migrationPending != 0
	user.HasPassword = strings.TrimSpace(user.PasswordHash) != ""
	return user, nil
}

type UserRepository struct {
	db database.SQL
}

func NewUserRepository(db database.SQL) *UserRepository {
	defer telemetry.Step("repository.NewUserRepository")()
	return &UserRepository{db: db}
}

func (r *UserRepository) Create(user *models.User) error {
	defer telemetry.Step("repository.UserRepository.Create")()
	rawAttrs, err := marshalStringMap(user.Attributes)
	if err != nil {
		return err
	}
	rawMeta, err := marshalStringMap(user.UserMetadata)
	if err != nil {
		return err
	}
	query := `INSERT INTO users (id, username, password_hash, email, phone_number, created_at,
		email_verified, disabled, given_name, family_name, attributes, user_metadata, migration_pending)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err = r.db.Exec(query,
		user.ID, user.Username, user.PasswordHash,
		user.Email, user.PhoneNumber, user.CreatedAt,
		boolInt(user.EmailVerified), boolInt(user.Disabled), user.GivenName, user.FamilyName, rawAttrs, rawMeta,
		boolInt(user.MigrationPending),
	)
	return err
}

func marshalStringMap(attrs map[string]string) (string, error) {
	defer telemetry.Step("repository.marshalStringMap")()
	if attrs == nil {
		attrs = map[string]string{}
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (r *UserRepository) GetByID(id string) (*models.User, error) {
	defer telemetry.Step("repository.UserRepository.GetByID")()
	return scanUser(r.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE id = ?`, id).Scan)
}

func (r *UserRepository) GetByUsername(username string) (*models.User, error) {
	defer telemetry.Step("repository.UserRepository.GetByUsername")()
	return scanUser(r.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE username = ?`, username).Scan)
}

func (r *UserRepository) GetByEmail(email string) (*models.User, error) {
	defer telemetry.Step("repository.UserRepository.GetByEmail")()
	// Case-insensitive and trimmed so " Ada@Example.com " matches a stored
	// mailbox, including one legacy row that still has surrounding whitespace.
	// Two rows that trim to the same address are not a unique match: QueryRow
	// would pick one of them, so this fails closed instead.
	rows, err := r.db.Query(`SELECT `+userColumns+` FROM users WHERE lower(trim(email)) = lower(trim(?)) LIMIT 2`, email)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var found *models.User
	for rows.Next() {
		user, err := scanUser(rows.Scan)
		if err != nil {
			return nil, err
		}
		if found != nil {
			return nil, ErrAmbiguousEmail
		}
		found = user
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if found == nil {
		return nil, sql.ErrNoRows
	}
	return found, nil
}

func (r *UserRepository) List() ([]*models.User, error) {
	defer telemetry.Step("repository.UserRepository.List")()
	rows, err := r.db.Query(`SELECT ` + userColumns + ` FROM users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	users := make([]*models.User, 0)
	for rows.Next() {
		user, err := scanUser(rows.Scan)
		if err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, nil
}

func (r *UserRepository) UpdateProfile(user *models.User) error {
	defer telemetry.Step("repository.UserRepository.UpdateProfile")()
	res, err := r.db.Exec(`UPDATE users SET email = ?, phone_number = ?, given_name = ?, family_name = ?,
		email_verified = ?, disabled = ? WHERE id = ?`,
		user.Email, user.PhoneNumber, user.GivenName, user.FamilyName,
		boolInt(user.EmailVerified), boolInt(user.Disabled), user.ID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

func (r *UserRepository) TouchLastLogin(id string, at time.Time) error {
	defer telemetry.Step("repository.UserRepository.TouchLastLogin")()
	_, err := r.db.Exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, at, id)
	return err
}

func (r *UserRepository) UpdatePasswordHash(id, hash string) error {
	defer telemetry.Step("repository.UserRepository.UpdatePasswordHash")()
	return r.SetPasswordState(id, hash, false)
}

func (r *UserRepository) SetPasswordState(id, hash string, migrationPending bool) error {
	defer telemetry.Step("repository.UserRepository.SetPasswordState")()
	res, err := r.db.Exec(`UPDATE users SET password_hash = ?, migration_pending = ? WHERE id = ?`, hash, boolInt(migrationPending), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

var userChildDeletes = []string{
	`DELETE FROM authorization_codes WHERE user_id = ?`,
	`DELETE FROM consents WHERE user_id = ?`,
	`DELETE FROM ciba_requests WHERE user_id = ?`,
	`DELETE FROM access_tokens WHERE user_id = ?`,
	`DELETE FROM refresh_tokens WHERE user_id = ?`,
	`DELETE FROM device_codes WHERE user_id = ?`,
	`DELETE FROM session_clients WHERE sid IN (SELECT id FROM sessions WHERE user_id = ?)`,
	`DELETE FROM sessions WHERE user_id = ?`,
	`DELETE FROM email_tokens WHERE user_id = ?`,
	`DELETE FROM login_events WHERE user_id = ?`,
	`DELETE FROM social_identities WHERE user_id = ?`,
	`DELETE FROM org_memberships WHERE user_id = ?`,
	`DELETE FROM pairwise_subjects WHERE user_id = ?`,
	`DELETE FROM user_roles WHERE user_id = ?`,
	`DELETE FROM user_scopes WHERE user_id = ?`,
	`DELETE FROM push_registration_tokens WHERE user_id = ?`,
	`DELETE FROM push_auth_requests WHERE user_id = ?`,
	`DELETE FROM push_devices WHERE user_id = ?`,
	`DELETE FROM webauthn_challenges WHERE user_id = ?`,
	`DELETE FROM webauthn_credentials WHERE user_id = ?`,
}

func (r *UserRepository) Delete(id string) error {
	defer telemetry.Step("repository.UserRepository.Delete")()
	if _, err := r.GetByID(id); err != nil {
		return fmt.Errorf("user not found")
	}
	run := func(q database.SQL) error {
		for _, stmt := range userChildDeletes {
			if _, err := q.Exec(stmt, id); err != nil {
				return err
			}
		}
		res, err := q.Exec(`DELETE FROM users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("user not found")
		}
		return nil
	}
	if tx, ok := r.db.(*database.DB); ok {
		return tx.WithTx(run)
	}
	return run(r.db)
}

func (r *UserRepository) UpdateMFA(id string, mfaEnabled bool, mfaSecret string) error {
	defer telemetry.Step("repository.UserRepository.UpdateMFA")()
	query := `UPDATE users SET mfa_enabled = ?, mfa_secret = ?, mfa_pending_secret = NULL WHERE id = ?`
	_, err := r.db.Exec(query, boolInt(mfaEnabled), mfaSecret, id)
	return err
}

func (r *UserRepository) GetMFA(id string) (bool, string, error) {
	defer telemetry.Step("repository.UserRepository.GetMFA")()
	query := `SELECT mfa_enabled, COALESCE(mfa_secret, '') FROM users WHERE id = ?`
	var mfaEnabled bit
	var mfaSecret string
	err := r.db.QueryRow(query, id).Scan(&mfaEnabled, &mfaSecret)
	return mfaEnabled.Bool(), mfaSecret, err
}

func (r *UserRepository) SavePendingSecret(id string, secret string) error {
	defer telemetry.Step("repository.UserRepository.SavePendingSecret")()
	query := `UPDATE users SET mfa_pending_secret = ? WHERE id = ?`
	_, err := r.db.Exec(query, secret, id)
	return err
}

func (r *UserRepository) GetPendingSecret(id string) (string, error) {
	defer telemetry.Step("repository.UserRepository.GetPendingSecret")()
	query := `SELECT COALESCE(mfa_pending_secret, '') FROM users WHERE id = ?`
	var secret string
	err := r.db.QueryRow(query, id).Scan(&secret)
	if err != nil {
		return "", err
	}
	if secret == "" {
		return "", fmt.Errorf("no pending MFA secret found")
	}
	return secret, nil
}

func (r *UserRepository) ClearPendingSecret(id string) error {
	defer telemetry.Step("repository.UserRepository.ClearPendingSecret")()
	query := `UPDATE users SET mfa_pending_secret = NULL WHERE id = ?`
	_, err := r.db.Exec(query, id)
	return err
}
