package repository

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/telemetry"
)

type SocialLogin struct {
	State     string
	Provider  string
	Verifier  string
	Nonce     string
	Params    map[string]string
	ExpiresAt time.Time
	Used      bool
}

type SocialRepository struct {
	db database.SQL
}

func NewSocialRepository(db database.SQL) *SocialRepository {
	defer telemetry.Step("repository.NewSocialRepository")()
	return &SocialRepository{db: db}
}

func (r *SocialRepository) SaveLogin(row SocialLogin) error {
	defer telemetry.Step("repository.SocialRepository.SaveLogin")()
	raw, err := json.Marshal(row.Params)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(`INSERT INTO social_logins (state, provider, verifier, nonce, params_json, expires_at, used)
		VALUES (?, ?, ?, ?, ?, ?, 0)`,
		row.State, row.Provider, row.Verifier, row.Nonce, string(raw), row.ExpiresAt.UTC().Format(time.RFC3339))
	return err
}

// Consume marks a login row used and returns it. A missing, used, or other-provider state returns sql.ErrNoRows.
func (r *SocialRepository) Consume(state, provider string) (SocialLogin, error) {
	defer telemetry.Step("repository.SocialRepository.Consume")()
	res, err := r.db.Exec(`UPDATE social_logins SET used = 1 WHERE state = ? AND provider = ? AND used = 0`, state, provider)
	if err != nil {
		return SocialLogin{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return SocialLogin{}, err
	}
	if n == 0 {
		return SocialLogin{}, sql.ErrNoRows
	}
	var raw string
	var exp dbTime
	var used bit
	row := SocialLogin{Params: map[string]string{}}
	err = r.db.QueryRow(`SELECT state, provider, verifier, nonce, params_json, expires_at, used FROM social_logins WHERE state = ?`, state).
		Scan(&row.State, &row.Provider, &row.Verifier, &row.Nonce, &raw, &exp, &used)
	if err != nil {
		return SocialLogin{}, err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &row.Params); err != nil {
			return SocialLogin{}, err
		}
	}
	row.ExpiresAt = exp.Time
	row.Used = used.Bool()
	return row, nil
}

func (r *SocialRepository) FindIdentity(provider, subject string) (string, error) {
	defer telemetry.Step("repository.SocialRepository.FindIdentity")()
	var userID string
	err := r.db.QueryRow(`SELECT user_id FROM social_identities WHERE provider = ? AND subject = ?`, provider, subject).Scan(&userID)
	return userID, err
}

func (r *SocialRepository) InsertIdentity(provider, subject, userID, email string, created time.Time) error {
	defer telemetry.Step("repository.SocialRepository.InsertIdentity")()
	_, err := r.db.Exec(`INSERT INTO social_identities (provider, subject, user_id, email, created_at) VALUES (?, ?, ?, ?, ?)`,
		provider, subject, userID, email, created.UTC().Format(time.RFC3339))
	return err
}

func IsNotFound(err error) bool {
	defer telemetry.Step("repository.IsNotFound")()
	return errors.Is(err, sql.ErrNoRows)
}

// SocialTicket is the one-shot ticket issued when a social callback has to
// return headlessly to an allowlisted external URL. It carries the verified
// profile fields (or an error code) so the consumer app can continue login
// or onboarding without ever rendering an Atrium HTML page.
type SocialTicket struct {
	Ticket        string
	Provider      string
	UserID        string
	Subject       string
	Email         string
	EmailVerified bool
	GivenName     string
	FamilyName    string
	ErrorCode     string
	ReturnTo      string
	ExpiresAt     time.Time
	Used          bool
}

func (r *SocialRepository) SaveTicket(row SocialTicket) error {
	defer telemetry.Step("repository.SocialRepository.SaveTicket")()
	verified := 0
	if row.EmailVerified {
		verified = 1
	}
	_, err := r.db.Exec(`INSERT INTO social_tickets
		(ticket, provider, user_id, subject, email, email_verified, given_name, family_name, error_code, return_to, created_at, expires_at, used)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		row.Ticket,
		row.Provider,
		nullIfEmpty(row.UserID),
		nullIfEmpty(row.Subject),
		nullIfEmpty(row.Email),
		verified,
		nullIfEmpty(row.GivenName),
		nullIfEmpty(row.FamilyName),
		nullIfEmpty(row.ErrorCode),
		row.ReturnTo,
		time.Now().UTC().Format(time.RFC3339),
		row.ExpiresAt.UTC().Format(time.RFC3339),
	)
	return err
}

// ConsumeTicket atomically marks the ticket used and returns its contents.
// A missing, already-used, or expired ticket returns sql.ErrNoRows.
func (r *SocialRepository) ConsumeTicket(ticket string) (SocialTicket, error) {
	defer telemetry.Step("repository.SocialRepository.ConsumeTicket")()
	res, err := r.db.Exec(`UPDATE social_tickets SET used = 1 WHERE ticket = ? AND used = 0`, ticket)
	if err != nil {
		return SocialTicket{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return SocialTicket{}, err
	}
	if n == 0 {
		return SocialTicket{}, sql.ErrNoRows
	}
	var (
		row          SocialTicket
		userID       sql.NullString
		subject      sql.NullString
		email        sql.NullString
		givenName    sql.NullString
		familyName   sql.NullString
		errorCode    sql.NullString
		verifiedInt  int
		expiresAtStr string
	)
	err = r.db.QueryRow(`SELECT ticket, provider, user_id, subject, email, email_verified, given_name, family_name, error_code, return_to, expires_at
		FROM social_tickets WHERE ticket = ?`, ticket).
		Scan(&row.Ticket, &row.Provider, &userID, &subject, &email, &verifiedInt, &givenName, &familyName, &errorCode, &row.ReturnTo, &expiresAtStr)
	if err != nil {
		return SocialTicket{}, err
	}
	row.UserID = userID.String
	row.Subject = subject.String
	row.Email = email.String
	row.GivenName = givenName.String
	row.FamilyName = familyName.String
	row.ErrorCode = errorCode.String
	row.EmailVerified = verifiedInt == 1
	if parsed, err := time.Parse(time.RFC3339, expiresAtStr); err == nil {
		row.ExpiresAt = parsed
	}
	if time.Now().After(row.ExpiresAt) {
		return SocialTicket{}, sql.ErrNoRows
	}
	return row, nil
}

func nullIfEmpty(value string) interface{} {
	if value == "" {
		return nil
	}
	return value
}

// SocialMFAPending is the headless return held until local MFA succeeds.
// SessionID is the unverified browser session created for that challenge.
type SocialMFAPending struct {
	SessionID     string
	Provider      string
	UserID        string
	ReturnTo      string
	Params        map[string]string
	Subject       string
	Email         string
	EmailVerified bool
	GivenName     string
	FamilyName    string
	ExpiresAt     time.Time
}

func (r *SocialRepository) SaveMFAPending(row SocialMFAPending) error {
	defer telemetry.Step("repository.SocialRepository.SaveMFAPending")()
	if row.Params == nil {
		row.Params = map[string]string{}
	}
	raw, err := json.Marshal(row.Params)
	if err != nil {
		return err
	}
	verified := 0
	if row.EmailVerified {
		verified = 1
	}
	_, err = r.db.Exec(`INSERT INTO social_mfa_pending
		(session_id, provider, user_id, return_to, params_json, subject, email, email_verified, given_name, family_name, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (session_id) DO UPDATE SET
			provider = excluded.provider,
			user_id = excluded.user_id,
			return_to = excluded.return_to,
			params_json = excluded.params_json,
			subject = excluded.subject,
			email = excluded.email,
			email_verified = excluded.email_verified,
			given_name = excluded.given_name,
			family_name = excluded.family_name,
			expires_at = excluded.expires_at`,
		row.SessionID, row.Provider, row.UserID, row.ReturnTo, string(raw),
		nullIfEmpty(row.Subject), nullIfEmpty(row.Email), verified,
		nullIfEmpty(row.GivenName), nullIfEmpty(row.FamilyName),
		row.ExpiresAt.UTC().Format(time.RFC3339),
	)
	return err
}

// TakeMFAPending deletes the held return and yields it. A missing or expired
// row returns sql.ErrNoRows. A second call for the same session finds nothing.
func (r *SocialRepository) TakeMFAPending(sessionID string) (SocialMFAPending, error) {
	defer telemetry.Step("repository.SocialRepository.TakeMFAPending")()
	var (
		row      SocialMFAPending
		params   string
		subject  sql.NullString
		email    sql.NullString
		given    sql.NullString
		family   sql.NullString
		verified int
		exp      string
	)
	err := r.db.QueryRow(`DELETE FROM social_mfa_pending WHERE session_id = ? RETURNING
		provider, user_id, return_to, params_json, subject, email, email_verified, given_name, family_name, expires_at`, sessionID).
		Scan(&row.Provider, &row.UserID, &row.ReturnTo, &params, &subject, &email, &verified, &given, &family, &exp)
	if err != nil {
		return SocialMFAPending{}, err
	}
	row.SessionID = sessionID
	row.Subject = subject.String
	row.Email = email.String
	row.GivenName = given.String
	row.FamilyName = family.String
	row.EmailVerified = verified == 1
	if params != "" {
		if err := json.Unmarshal([]byte(params), &row.Params); err != nil {
			return SocialMFAPending{}, err
		}
	}
	if row.Params == nil {
		row.Params = map[string]string{}
	}
	if parsed, err := time.Parse(time.RFC3339, exp); err == nil {
		row.ExpiresAt = parsed
	}
	if !row.ExpiresAt.IsZero() && time.Now().After(row.ExpiresAt) {
		return SocialMFAPending{}, sql.ErrNoRows
	}
	return row, nil
}
