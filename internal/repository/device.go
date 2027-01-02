package repository

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/bravo68web/atrium/internal/database"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

// ErrDeviceGrantNotPending is returned when a pending-only device update
// matches no row (already approved, denied, expired, or missing).
var ErrDeviceGrantNotPending = errors.New("device grant is not pending")

type DeviceCodeRepository struct {
	db database.SQL
}

func NewDeviceCodeRepository(db database.SQL) *DeviceCodeRepository {
	defer telemetry.Step("repository.NewDeviceCodeRepository")()
	return &DeviceCodeRepository{db: db}
}

func (r *DeviceCodeRepository) Save(dc *models.DeviceCode) error {
	defer telemetry.Step("repository.DeviceCodeRepository.Save")()
	scopes, _ := json.Marshal(dc.Scopes)
	query := `INSERT INTO device_codes (device_code, user_code, client_id, scopes, status, expires_at, interval, user_id, session_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := r.db.Exec(query,
		dc.DeviceCode, dc.UserCode, dc.ClientID,
		string(scopes), dc.Status, dc.ExpiresAt, dc.Interval,
		dc.UserID, dc.SessionID,
	)
	return err
}

func scanDevice(scan func(dest ...any) error) (*models.DeviceCode, error) {
	defer telemetry.Step("repository.scanDevice")()
	dc := &models.DeviceCode{}
	var scopes string
	var userID, sessionID sql.NullString
	var authTime sql.NullTime
	if err := scan(
		&dc.DeviceCode, &dc.UserCode, &dc.ClientID,
		&scopes, &dc.Status, &dc.ExpiresAt, &dc.Interval,
		&userID, &sessionID, &authTime,
	); err != nil {
		return nil, err
	}
	dc.UserID = userID.String
	dc.SessionID = sessionID.String
	if authTime.Valid {
		dc.AuthTime = authTime.Time
	}
	if err := json.Unmarshal([]byte(scopes), &dc.Scopes); err != nil {
		return nil, err
	}
	return dc, nil
}

const deviceColumns = `device_code, user_code, client_id, scopes, status, expires_at, interval, user_id, session_id, auth_time`

func (r *DeviceCodeRepository) GetByDeviceCode(deviceCode string) (*models.DeviceCode, error) {
	defer telemetry.Step("repository.DeviceCodeRepository.GetByDeviceCode")()
	return scanDevice(r.db.QueryRow(`SELECT `+deviceColumns+` FROM device_codes WHERE device_code = ?`, deviceCode).Scan)
}

func (r *DeviceCodeRepository) GetByUserCode(userCode string) (*models.DeviceCode, error) {
	defer telemetry.Step("repository.DeviceCodeRepository.GetByUserCode")()
	return scanDevice(r.db.QueryRow(`SELECT `+deviceColumns+` FROM device_codes WHERE user_code = ?`, userCode).Scan)
}

func pendingUpdate(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrDeviceGrantNotPending
	}
	return nil
}

func (r *DeviceCodeRepository) UpdateStatus(deviceCode, status string) error {
	defer telemetry.Step("repository.DeviceCodeRepository.UpdateStatus")()
	res, err := r.db.Exec("UPDATE device_codes SET status = ? WHERE device_code = ? AND status = 'pending'", status, deviceCode)
	return pendingUpdate(res, err)
}

func (r *DeviceCodeRepository) SetScopes(deviceCode string, scopes []string) error {
	defer telemetry.Step("repository.DeviceCodeRepository.SetScopes")()
	if scopes == nil {
		scopes = []string{}
	}
	raw, err := json.Marshal(scopes)
	if err != nil {
		return err
	}
	res, err := r.db.Exec(`UPDATE device_codes SET scopes = ? WHERE device_code = ? AND status = 'pending'`, string(raw), deviceCode)
	return pendingUpdate(res, err)
}

func (r *DeviceCodeRepository) Approve(deviceCode, userID, sessionID string, authTime time.Time) error {
	defer telemetry.Step("repository.DeviceCodeRepository.Approve")()
	var at any
	if !authTime.IsZero() {
		at = authTime
	}
	res, err := r.db.Exec(`UPDATE device_codes SET status = 'approved', user_id = ?, session_id = ?, auth_time = ? WHERE device_code = ? AND status = 'pending'`,
		userID, sessionID, at, deviceCode)
	return pendingUpdate(res, err)
}

// ApprovePending sets the granted scopes and the approving session in one pending-only update.
// A concurrent approve or deny matches no row.
func (r *DeviceCodeRepository) ApprovePending(deviceCode, userID, sessionID string, authTime time.Time, scopes []string) error {
	defer telemetry.Step("repository.DeviceCodeRepository.ApprovePending")()
	if scopes == nil {
		scopes = []string{}
	}
	raw, err := json.Marshal(scopes)
	if err != nil {
		return err
	}
	var at any
	if !authTime.IsZero() {
		at = authTime
	}
	res, err := r.db.Exec(`UPDATE device_codes SET status = 'approved', user_id = ?, session_id = ?, auth_time = ?, scopes = ? WHERE device_code = ? AND status = 'pending'`,
		userID, sessionID, at, string(raw), deviceCode)
	return pendingUpdate(res, err)
}
