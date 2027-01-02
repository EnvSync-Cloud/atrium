package service

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/telemetry"
)

const (
	webAuthnPurposeRegister     = "register"
	webAuthnPurposeAuthenticate = "authenticate"
)

var (
	ErrWebAuthnDisabled   = errors.New("passkeys are disabled")
	ErrWebAuthnChallenge  = errors.New("passkey challenge is invalid or expired")
	ErrWebAuthnClone      = errors.New("passkey sign count did not increase")
	ErrWebAuthnUnknown    = errors.New("unknown passkey")
	ErrWebAuthnUser       = errors.New("passkey sign-in could not be completed")
	ErrWebAuthnCredential = errors.New("passkey verification failed")
)

type WebAuthnService struct {
	repo  *repository.WebAuthnRepository
	users *UserService
	cfg   *config.Config
	wa    *webauthn.WebAuthn
}

func NewWebAuthnService(repo *repository.WebAuthnRepository, users *UserService, cfg *config.Config) (*WebAuthnService, error) {
	defer telemetry.Step("service.NewWebAuthnService")()
	s := &WebAuthnService{repo: repo, users: users, cfg: cfg}
	if cfg == nil || !cfg.Security.WebAuthn.Enabled {
		return s, nil
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  cfg.Security.WebAuthn.RPID,
		RPDisplayName:         cfg.Security.WebAuthn.RPDisplayName,
		RPOrigins:             cfg.Security.WebAuthn.Origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: %w", err)
	}
	s.wa = wa
	return s, nil
}

func (s *WebAuthnService) Enabled() bool {
	return s != nil && s.wa != nil && s.cfg != nil && s.cfg.Security.WebAuthn.Enabled
}

type PasskeyBeginResult struct {
	ChallengeID string          `json:"challenge_id"`
	PublicKey   json.RawMessage `json:"publicKey"`
	Mediation   string          `json:"mediation,omitempty"`
}

type PasskeyView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Transports string     `json:"transports,omitempty"`
	AAGUID     string     `json:"aaguid,omitempty"`
}

func (s *WebAuthnService) require() error {
	if !s.Enabled() {
		return ErrWebAuthnDisabled
	}
	return nil
}

func (s *WebAuthnService) List(userID string) ([]PasskeyView, error) {
	defer telemetry.Step("service.WebAuthnService.List")()
	if err := s.require(); err != nil {
		return nil, err
	}
	rows, err := s.repo.ListByUser(userID)
	if err != nil {
		return nil, err
	}
	out := make([]PasskeyView, 0, len(rows))
	for _, row := range rows {
		out = append(out, passkeyView(row))
	}
	return out, nil
}

func passkeyView(row *models.WebAuthnCredential) PasskeyView {
	return PasskeyView{
		ID:         row.ID,
		Name:       row.FriendlyName,
		CreatedAt:  row.CreatedAt,
		LastUsedAt: row.LastUsedAt,
		Transports: row.Transports,
		AAGUID:     row.AAGUID,
	}
}

func (s *WebAuthnService) BeginRegistration(user *models.User) (*PasskeyBeginResult, error) {
	defer telemetry.Step("service.WebAuthnService.BeginRegistration")()
	if err := s.require(); err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrWebAuthnUser
	}
	wu, err := s.webUser(user)
	if err != nil {
		return nil, err
	}
	creation, session, err := s.wa.BeginRegistration(wu,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(wu.WebAuthnCredentials()).CredentialDescriptors()),
	)
	if err != nil {
		return nil, err
	}
	return s.storeBegin(webAuthnPurposeRegister, user.ID, creation, session)
}

func (s *WebAuthnService) FinishRegistration(user *models.User, challengeID, name string, credentialJSON []byte) (*PasskeyView, error) {
	defer telemetry.Step("service.WebAuthnService.FinishRegistration")()
	if err := s.require(); err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrWebAuthnUser
	}
	session, err := s.takeSession(challengeID, webAuthnPurposeRegister)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credentialJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrWebAuthnCredential, err.Error())
	}
	wu, err := s.webUser(user)
	if err != nil {
		return nil, err
	}
	cred, err := s.wa.CreateCredential(wu, *session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrWebAuthnCredential, err.Error())
	}
	if !parsed.Response.AttestationObject.AuthData.Flags.UserVerified() {
		return nil, fmt.Errorf("%w: user verification required", ErrWebAuthnCredential)
	}
	stored := storedFromCredential(user.ID, name, cred)
	if err := s.repo.Insert(stored); err != nil {
		return nil, err
	}
	view := passkeyView(stored)
	return &view, nil
}

func (s *WebAuthnService) BeginLogin(username string, conditional bool) (*PasskeyBeginResult, error) {
	defer telemetry.Step("service.WebAuthnService.BeginLogin")()
	if err := s.require(); err != nil {
		return nil, err
	}
	username = strings.TrimSpace(username)
	opts := []webauthn.LoginOption{
		webauthn.WithUserVerification(protocol.VerificationRequired),
	}
	mediation := protocol.MediationDefault
	if conditional {
		mediation = protocol.MediationConditional
	}
	// Always emit discoverable options so an identifier does not reveal whether
	// an enabled, passkey-enrolled account exists. Bind the session to the user
	// when the identifier matches so email-first finish still requires that account.
	assertion, session, err := s.wa.BeginDiscoverableMediatedLogin(mediation, opts...)
	if err != nil {
		return nil, err
	}
	userID := ""
	if username != "" && s.users != nil {
		if user, findErr := s.users.FindByLogin(username); findErr == nil && user != nil && !user.Disabled {
			wu, loadErr := s.webUser(user)
			if loadErr == nil && len(wu.WebAuthnCredentials()) > 0 {
				session.UserID = []byte(user.ID)
				userID = user.ID
			}
		}
	}
	return s.storeBegin(webAuthnPurposeAuthenticate, userID, assertion, session)
}

func (s *WebAuthnService) FinishLogin(challengeID string, credentialJSON []byte) (*models.User, error) {
	defer telemetry.Step("service.WebAuthnService.FinishLogin")()
	if err := s.require(); err != nil {
		return nil, err
	}
	session, err := s.takeSession(challengeID, webAuthnPurposeAuthenticate)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credentialJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrWebAuthnCredential, err.Error())
	}
	var (
		user *models.User
		cred *webauthn.Credential
	)
	if len(session.UserID) == 0 {
		handler := func(rawID, userHandle []byte) (webauthn.User, error) {
			found, lookupErr := s.userFromHandle(rawID, userHandle)
			if lookupErr != nil {
				return nil, lookupErr
			}
			user = found
			return s.webUser(found)
		}
		_, cred, err = s.wa.ValidatePasskeyLogin(handler, *session, parsed)
	} else {
		user, err = s.users.GetUser(string(session.UserID))
		if err != nil {
			return nil, ErrWebAuthnUser
		}
		wu, loadErr := s.webUser(user)
		if loadErr != nil {
			return nil, loadErr
		}
		cred, err = s.wa.ValidateLogin(wu, *session, parsed)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrWebAuthnCredential, err.Error())
	}
	if user == nil || user.Disabled {
		return nil, ErrWebAuthnUser
	}
	if cred == nil {
		return nil, ErrWebAuthnUnknown
	}
	if !parsed.Response.AuthenticatorData.Flags.UserVerified() {
		return nil, fmt.Errorf("%w: user verification required", ErrWebAuthnCredential)
	}
	if cred.Authenticator.CloneWarning {
		return nil, ErrWebAuthnClone
	}
	stored, err := s.repo.GetByCredentialID(base64.RawURLEncoding.EncodeToString(cred.ID))
	if err != nil {
		return nil, ErrWebAuthnUnknown
	}
	if stored.UserID != user.ID {
		return nil, ErrWebAuthnUser
	}
	if signCountRejected(stored.SignCount, cred.Authenticator.SignCount) {
		return nil, ErrWebAuthnClone
	}
	now := time.Now().UTC()
	if err := s.repo.UpdateUsage(stored.ID, cred.Authenticator.SignCount, cred.Flags.BackupState, cred.Authenticator.CloneWarning, now); err != nil {
		return nil, err
	}
	return user, nil
}

func signCountRejected(stored, next uint32) bool {
	if next > 0 && next <= stored {
		return true
	}
	if stored > 0 && next <= stored {
		return true
	}
	return false
}

func (s *WebAuthnService) Rename(userID, id, name string) error {
	defer telemetry.Step("service.WebAuthnService.Rename")()
	if err := s.require(); err != nil {
		return err
	}
	return s.repo.Rename(userID, id, clipPasskeyName(name))
}

func (s *WebAuthnService) Delete(userID, id string) error {
	defer telemetry.Step("service.WebAuthnService.Delete")()
	if err := s.require(); err != nil {
		return err
	}
	return s.repo.Delete(userID, id)
}

func (s *WebAuthnService) storeBegin(purpose, userID string, options any, session *webauthn.SessionData) (*PasskeyBeginResult, error) {
	rawSession, err := json.Marshal(session)
	if err != nil {
		return nil, err
	}
	rawOptions, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		PublicKey json.RawMessage `json:"publicKey"`
		Mediation string          `json:"mediation"`
	}
	if err := json.Unmarshal(rawOptions, &envelope); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	ttl := 5 * time.Minute
	if s.cfg != nil && s.cfg.Security.WebAuthn.ChallengeTTL > 0 {
		ttl = s.cfg.Security.WebAuthn.ChallengeTTL
	}
	id := uuid.NewString()
	ch := &models.WebAuthnChallenge{
		ID:          id,
		UserID:      userID,
		Purpose:     purpose,
		Challenge:   session.Challenge,
		SessionJSON: string(rawSession),
		CreatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	if err := s.repo.SaveChallenge(ch); err != nil {
		return nil, err
	}
	return &PasskeyBeginResult{
		ChallengeID: id,
		PublicKey:   envelope.PublicKey,
		Mediation:   envelope.Mediation,
	}, nil
}

func (s *WebAuthnService) takeSession(id, purpose string) (*webauthn.SessionData, error) {
	ch, err := s.repo.ConsumeChallenge(id, purpose, time.Now().UTC())
	if err != nil {
		return nil, ErrWebAuthnChallenge
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(ch.SessionJSON), &session); err != nil {
		return nil, ErrWebAuthnChallenge
	}
	return &session, nil
}

func (s *WebAuthnService) webUser(user *models.User) (*webAuthnUser, error) {
	rows, err := s.repo.ListByUser(user.ID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		creds = append(creds, credentialFromStored(row))
	}
	display := strings.TrimSpace(user.GivenName + " " + user.FamilyName)
	if display == "" {
		display = user.Username
	}
	return &webAuthnUser{user: user, display: display, creds: creds}, nil
}

func (s *WebAuthnService) userFromHandle(rawID, userHandle []byte) (*models.User, error) {
	if len(userHandle) > 0 && s.users != nil {
		if user, err := s.users.GetUser(string(userHandle)); err == nil {
			return user, nil
		}
	}
	if len(rawID) == 0 {
		return nil, ErrWebAuthnUnknown
	}
	row, err := s.repo.GetByCredentialID(base64.RawURLEncoding.EncodeToString(rawID))
	if err != nil {
		return nil, ErrWebAuthnUnknown
	}
	return s.users.GetUser(row.UserID)
}

type webAuthnUser struct {
	user    *models.User
	display string
	creds   []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte {
	return []byte(u.user.ID)
}

func (u *webAuthnUser) WebAuthnName() string {
	if u.user.Email != "" {
		return u.user.Email
	}
	return u.user.Username
}

func (u *webAuthnUser) WebAuthnDisplayName() string {
	return u.display
}

func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.creds
}

func clipPasskeyName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Passkey"
	}
	if len(name) <= 64 {
		return name
	}
	name = name[:64]
	for len(name) > 0 && !utf8.ValidString(name) {
		name = name[:len(name)-1]
	}
	if name == "" {
		return "Passkey"
	}
	return name
}

func storedFromCredential(userID, name string, cred *webauthn.Credential) *models.WebAuthnCredential {
	name = clipPasskeyName(name)
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	now := time.Now().UTC()
	return &models.WebAuthnCredential{
		ID:             uuid.NewString(),
		UserID:         userID,
		CredentialID:   base64.RawURLEncoding.EncodeToString(cred.ID),
		PublicKey:      base64.StdEncoding.EncodeToString(cred.PublicKey),
		SignCount:      cred.Authenticator.SignCount,
		Transports:     strings.Join(transports, ","),
		AAGUID:         formatAAGUID(cred.Authenticator.AAGUID),
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		CloneWarning:   cred.Authenticator.CloneWarning,
		FriendlyName:   name,
		CreatedAt:      now,
	}
}

func credentialFromStored(row *models.WebAuthnCredential) webauthn.Credential {
	id, _ := base64.RawURLEncoding.DecodeString(row.CredentialID)
	pub, _ := base64.StdEncoding.DecodeString(row.PublicKey)
	var transports []protocol.AuthenticatorTransport
	if row.Transports != "" {
		for _, part := range strings.Split(row.Transports, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				transports = append(transports, protocol.AuthenticatorTransport(part))
			}
		}
	}
	return webauthn.Credential{
		ID:        id,
		PublicKey: pub,
		Transport: transports,
		Flags: webauthn.CredentialFlags{
			BackupEligible: row.BackupEligible,
			BackupState:    row.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:       parseAAGUID(row.AAGUID),
			SignCount:    row.SignCount,
			CloneWarning: row.CloneWarning,
		},
	}
}

func formatAAGUID(raw []byte) string {
	if len(raw) == 16 {
		id, err := uuid.FromBytes(raw)
		if err == nil {
			return id.String()
		}
	}
	if len(raw) == 0 {
		return ""
	}
	return hex.EncodeToString(raw)
}

func parseAAGUID(value string) []byte {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if id, err := uuid.Parse(value); err == nil {
		b := id[:]
		out := make([]byte, 16)
		copy(out, b)
		return out
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return nil
	}
	return raw
}
