package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/social"
	"github.com/bravo68web/atrium/internal/telemetry"
	"github.com/bravo68web/atrium/pkg/crypto"
)

var (
	ErrSocialProviderNotFound     = errors.New("social provider not found")
	ErrSocialState                = errors.New("invalid social login state")
	ErrSocialRegistrationDisabled = errors.New("social registration is disabled")
	ErrSocialEmailInUse           = errors.New("email already registered")
	ErrSocialAccountDisabled      = errors.New("account disabled")
	// Returned when the upstream profile has no email or an unverified one. We
	// refuse to mint a directory user without a verified address so later
	// linking (OTP, membership lookup) has a source of truth.
	ErrSocialEmailMissing = errors.New("social profile missing verified email")
)

// SocialButton is one link on the login page.
type SocialButton struct {
	ID   string
	Name string
}

// SocialResult is a completed upstream login.
type SocialResult struct {
	User   *models.User
	Params map[string]string
	// Profile is set on both success and benign errors (ErrSocialEmailInUse,
	// ErrSocialRegistrationDisabled). Allowed consumer apps need the verified
	// email to continue login or an OTP link flow — Atrium must not render an
	// HTML error in that case.
	Profile social.Profile
}

// EnvsyncReturnParam is the query key a consumer app sets on `/login/social/{id}`
// to opt into the headless return flow. Value must be in SocialConfig.ReturnAllowlist.
const EnvsyncReturnParam = "envsync_return_to"

// SocialTicketTTL is how long a social ticket remains valid at rest.
const SocialTicketTTL = 2 * time.Minute

// SocialMFAReturnTTL is how long a headless return waits for local MFA.
const SocialMFAReturnTTL = 10 * time.Minute

// SocialMFAHandoff is a headless return resumed after local MFA succeeds.
type SocialMFAHandoff struct {
	Provider string
	ReturnTo string
	Result   SocialResult
}

// SocialTicketResult is the payload consumer apps receive from the ticket
// exchange endpoint. It is only ever returned once (single-use).
type SocialTicketResult struct {
	Provider string
	// UserID is the Atrium directory user id. Set only on a success ticket
	// (or when Atrium already had a user for this subject). Distinct from
	// Subject, which is the provider-side account id. Consumer apps that
	// look up memberships must key on UserID, not Subject.
	UserID        string
	Subject       string
	Email         string
	EmailVerified bool
	GivenName     string
	FamilyName    string
	ErrorCode     string
}

type SocialService struct {
	cfg      *config.Config
	users    *UserService
	userRepo *repository.UserRepository
	repo     *repository.SocialRepository
	account  *AccountService
	upstream *social.Client
}

func NewSocialService(cfg *config.Config, users *UserService, userRepo *repository.UserRepository, repo *repository.SocialRepository, account *AccountService, upstream *social.Client) *SocialService {
	defer telemetry.Step("service.NewSocialService")()
	if upstream == nil {
		upstream = social.NewClient(nil)
	}
	return &SocialService{cfg: cfg, users: users, userRepo: userRepo, repo: repo, account: account, upstream: upstream}
}

func (s *SocialService) Buttons() []SocialButton {
	defer telemetry.Step("service.SocialService.Buttons")()
	if s == nil || s.cfg == nil {
		return nil
	}
	var out []SocialButton
	for _, p := range s.cfg.Social.Providers {
		if !p.Enabled || p.ClientID == "" || p.ClientSecret == "" {
			continue
		}
		resolved, err := social.Resolve(p)
		if err != nil {
			continue
		}
		out = append(out, SocialButton{ID: p.ID, Name: resolved.Name})
	}
	return out
}

func (s *SocialService) provider(id string) (config.SocialProvider, bool) {
	defer telemetry.Step("service.SocialService.provider")()
	if s == nil || s.cfg == nil {
		return config.SocialProvider{}, false
	}
	for _, p := range s.cfg.Social.Providers {
		if p.ID == id && p.Enabled && p.ClientID != "" && p.ClientSecret != "" {
			return p, true
		}
	}
	return config.SocialProvider{}, false
}

// ProviderEnabled reports whether id is configured, enabled, and has credentials.
func (s *SocialService) ProviderEnabled(id string) bool {
	defer telemetry.Step("service.SocialService.ProviderEnabled")()
	_, ok := s.provider(id)
	return ok
}

// Begin stores a single-use state and returns the upstream authorization URL.
func (s *SocialService) Begin(ctx context.Context, id string, params map[string]string) (string, error) {
	defer telemetry.Step("service.SocialService.Begin")()
	raw, ok := s.provider(id)
	if !ok {
		return "", ErrSocialProviderNotFound
	}
	resolved, err := social.Resolve(raw)
	if err != nil {
		return "", err
	}
	resolved, err = s.upstream.Prepare(ctx, resolved)
	if err != nil {
		return "", err
	}
	state, err := randomHex(32)
	if err != nil {
		return "", err
	}
	nonce, err := randomHex(16)
	if err != nil {
		return "", err
	}
	verifier := ""
	challenge := ""
	if resolved.UsePKCE {
		verifier, err = crypto.GenerateCodeVerifier()
		if err != nil {
			return "", err
		}
		challenge = crypto.GenerateCodeChallenge(verifier)
	}
	copied := map[string]string{}
	for k, v := range params {
		copied[k] = v
	}
	if err := s.repo.SaveLogin(repository.SocialLogin{
		State:     state,
		Provider:  id,
		Verifier:  verifier,
		Nonce:     nonce,
		Params:    copied,
		ExpiresAt: time.Now().Add(10 * time.Minute),
	}); err != nil {
		return "", err
	}
	return social.AuthorizeURL(resolved, s.redirectURI(id), state, nonce, challenge)
}

// SocialPending is a social login state row after it has been consumed.
// Params still carry envsync_return_to when the start request stored one.
// Verifier and Nonce are only useful for a later code exchange.
type SocialPending struct {
	Params   map[string]string
	Verifier string
	Nonce    string
}

// TakeLogin consumes the single-use state row and does not contact the
// provider. The provider does not have to still be enabled, so a callback can
// recover envsync_return_to after the operator turns the provider off.
// An empty, reused, or mismatched state returns ErrSocialState and no params.
// An expired row returns ErrSocialState plus the stored params.
func (s *SocialService) TakeLogin(id, state string) (SocialPending, error) {
	defer telemetry.Step("service.SocialService.TakeLogin")()
	if s == nil || s.repo == nil || state == "" {
		return SocialPending{}, ErrSocialState
	}
	row, err := s.repo.Consume(state, id)
	if err != nil {
		return SocialPending{}, ErrSocialState
	}
	pending := SocialPending{Params: row.Params, Verifier: row.Verifier, Nonce: row.Nonce}
	if pending.Params == nil {
		pending.Params = map[string]string{}
	}
	// The state row is already consumed. Carry the stored params so the
	// callback can still honour an allowlisted envsync_return_to.
	if time.Now().After(row.ExpiresAt) {
		return pending, ErrSocialState
	}
	return pending, nil
}

// Complete exchanges the code and finds or creates the local user.
// A successful result is only possible for a state row that TakeLogin accepts.
func (s *SocialService) Complete(ctx context.Context, id, code, state string) (SocialResult, error) {
	defer telemetry.Step("service.SocialService.Complete")()
	pending, err := s.TakeLogin(id, state)
	if err != nil {
		return SocialResult{Params: pending.Params}, err
	}
	return s.CompletePending(ctx, id, code, pending)
}

// CompletePending exchanges code for a pending state that TakeLogin already
// consumed. It does not read a return URL from anywhere except pending.Params.
func (s *SocialService) CompletePending(ctx context.Context, id, code string, pending SocialPending) (SocialResult, error) {
	defer telemetry.Step("service.SocialService.CompletePending")()
	params := pending.Params
	if params == nil {
		params = map[string]string{}
	}
	raw, ok := s.provider(id)
	if !ok {
		return SocialResult{Params: params}, ErrSocialProviderNotFound
	}
	if code == "" {
		return SocialResult{Params: params}, ErrSocialState
	}
	resolved, err := social.Resolve(raw)
	if err != nil {
		return SocialResult{Params: params}, err
	}
	resolved, err = s.upstream.Prepare(ctx, resolved)
	if err != nil {
		return SocialResult{Params: params}, err
	}
	redirectURI := s.redirectURI(id)
	tok, err := s.upstream.Exchange(ctx, resolved, redirectURI, code, pending.Verifier)
	if err != nil {
		return SocialResult{Params: params}, err
	}
	profile, err := s.upstream.Profile(ctx, resolved, redirectURI, tok, pending.Nonce)
	if err != nil {
		return SocialResult{Params: params}, err
	}
	user, err := s.findOrCreate(id, profile)
	if err != nil {
		return SocialResult{Params: params, Profile: profile}, err
	}
	return SocialResult{User: user, Params: params, Profile: profile}, nil
}

// ReturnToAllowed reports whether `returnTo` is in the configured allowlist
// of landing-card URLs. An empty allowlist always returns false — operators
// must opt in explicitly before Atrium will trust a return URL.
func (s *SocialService) ReturnToAllowed(returnTo string) bool {
	defer telemetry.Step("service.SocialService.ReturnToAllowed")()
	if s == nil || s.cfg == nil || returnTo == "" {
		return false
	}
	for _, allowed := range s.cfg.Social.ReturnAllowlist {
		if strings.EqualFold(strings.TrimSpace(allowed), returnTo) {
			return true
		}
	}
	return false
}

// IssueTicket persists a one-shot ticket carrying a verified social profile
// (or an error code for benign outcomes such as `ErrSocialEmailInUse`) and
// returns the opaque code the consumer app will exchange.
func (s *SocialService) IssueTicket(provider string, result SocialResult, errorCode string, returnTo string) (string, error) {
	defer telemetry.Step("service.SocialService.IssueTicket")()
	code, err := randomHex(32)
	if err != nil {
		return "", err
	}
	row := repository.SocialTicket{
		Ticket:        code,
		Provider:      provider,
		Subject:       result.Profile.Subject,
		Email:         result.Profile.Email,
		EmailVerified: result.Profile.EmailVerified,
		GivenName:     result.Profile.GivenName,
		FamilyName:    result.Profile.FamilyName,
		ErrorCode:     errorCode,
		ReturnTo:      returnTo,
		ExpiresAt:     time.Now().Add(SocialTicketTTL),
	}
	if result.User != nil {
		row.UserID = result.User.ID
		if row.Email == "" {
			row.Email = result.User.Email
		}
	}
	if err := s.repo.SaveTicket(row); err != nil {
		return "", err
	}
	return code, nil
}

// ExchangeTicket consumes a ticket and returns its payload. A missing,
// already-used, or expired ticket returns sql.ErrNoRows.
func (s *SocialService) ExchangeTicket(ticket string) (SocialTicketResult, error) {
	defer telemetry.Step("service.SocialService.ExchangeTicket")()
	row, err := s.repo.ConsumeTicket(ticket)
	if err != nil {
		return SocialTicketResult{}, err
	}
	return SocialTicketResult{
		Provider:      row.Provider,
		UserID:        row.UserID,
		Subject:       row.Subject,
		Email:         row.Email,
		EmailVerified: row.EmailVerified,
		GivenName:     row.GivenName,
		FamilyName:    row.FamilyName,
		ErrorCode:     row.ErrorCode,
	}, nil
}

// HoldMFAReturn stores a successful headless login until local MFA finishes.
// The ticket is not issued here. returnTo was already allowlisted by the caller.
func (s *SocialService) HoldMFAReturn(sessionID, provider string, result SocialResult, returnTo string) error {
	defer telemetry.Step("service.SocialService.HoldMFAReturn")()
	if s == nil || s.repo == nil || sessionID == "" || provider == "" || returnTo == "" || result.User == nil {
		return fmt.Errorf("social mfa return is incomplete")
	}
	params := map[string]string{}
	for k, v := range result.Params {
		params[k] = v
	}
	params[EnvsyncReturnParam] = returnTo
	return s.repo.SaveMFAPending(repository.SocialMFAPending{
		SessionID:     sessionID,
		Provider:      provider,
		UserID:        result.User.ID,
		ReturnTo:      returnTo,
		Params:        params,
		Subject:       result.Profile.Subject,
		Email:         result.Profile.Email,
		EmailVerified: result.Profile.EmailVerified,
		GivenName:     result.Profile.GivenName,
		FamilyName:    result.Profile.FamilyName,
		ExpiresAt:     time.Now().Add(SocialMFAReturnTTL),
	})
}

// TakeMFAReturn consumes the held headless return for this session. A missing
// or expired hold returns sql.ErrNoRows. A disabled account returns
// ErrSocialAccountDisabled and still carries Provider and ReturnTo.
func (s *SocialService) TakeMFAReturn(sessionID string) (SocialMFAHandoff, error) {
	defer telemetry.Step("service.SocialService.TakeMFAReturn")()
	if s == nil || s.repo == nil || sessionID == "" {
		return SocialMFAHandoff{}, sql.ErrNoRows
	}
	row, err := s.repo.TakeMFAPending(sessionID)
	if err != nil {
		return SocialMFAHandoff{}, err
	}
	handoff := SocialMFAHandoff{
		Provider: row.Provider,
		ReturnTo: row.ReturnTo,
		Result: SocialResult{
			Params: row.Params,
			Profile: social.Profile{
				Subject:       row.Subject,
				Email:         row.Email,
				EmailVerified: row.EmailVerified,
				GivenName:     row.GivenName,
				FamilyName:    row.FamilyName,
			},
		},
	}
	if s.users == nil {
		return handoff, fmt.Errorf("social mfa return has no user directory")
	}
	user, err := s.users.GetUser(row.UserID)
	if err != nil {
		return handoff, err
	}
	if user.Disabled {
		return handoff, ErrSocialAccountDisabled
	}
	handoff.Result.User = user
	return handoff, nil
}

func (s *SocialService) findOrCreate(provider string, profile social.Profile) (*models.User, error) {
	defer telemetry.Step("service.SocialService.findOrCreate")()
	userID, err := s.repo.FindIdentity(provider, profile.Subject)
	if err == nil {
		user, err := s.users.GetUser(userID)
		if err != nil {
			return nil, err
		}
		if user.Disabled {
			return nil, ErrSocialAccountDisabled
		}
		return user, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// Verified-email gate for both new accounts and linking. An unverified
	// address is not proof the caller owns an existing password account, so it
	// must not attach to one and must not mint a directory user either.
	email := normalizeEmail(profile.Email)
	if email == "" || !profile.EmailVerified {
		return nil, ErrSocialEmailMissing
	}
	existing, err := s.userRepo.GetByEmail(email)
	if errors.Is(err, repository.ErrAmbiguousEmail) {
		// Two stored rows trim to this mailbox. Do not pick one.
		return nil, ErrSocialEmailInUse
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if existing != nil {
		// Signing into an account that already owns this mailbox is not
		// registration. `disable_social_registration` still blocks the create
		// path below. A verified local mailbox joins the existing user and
		// keeps that user's password. An unverified local mailbox does not:
		// the provider proved the address, not the password already on the row.
		return s.linkVerifiedEmail(provider, profile, existing, email)
	}
	// Split the two flags: `disable_registration` closes password sign-up, but
	// social sign-up is gated separately by `disable_social_registration`. This
	// lets operators keep self-serve password accounts off (EnvSync hosted) while
	// allowing verified GitHub / Google subjects to continue through to the
	// consumer app, which then applies its own linking / onboarding rules.
	if s.cfg.Security.DisableSocialRegistration {
		return nil, ErrSocialRegistrationDisabled
	}
	username, err := s.uniqueUsername(profile.Username, profile.Email, provider, profile.Subject)
	if err != nil {
		return nil, err
	}
	secret, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	user, err := s.users.InsertUser(NewUser{
		Username:      username,
		Password:      secret,
		Email:         email,
		GivenName:     profile.GivenName,
		FamilyName:    profile.FamilyName,
		EmailVerified: profile.EmailVerified,
	})
	if err != nil {
		return nil, err
	}
	if err := s.repo.InsertIdentity(provider, profile.Subject, user.ID, email, time.Now()); err != nil {
		return nil, err
	}
	if s.account != nil {
		s.account.EmitRegistered(user, "social", provider)
	}
	return user, nil
}

// linkVerifiedEmail attaches a provider subject to the directory user that
// already owns this mailbox. The provider must have verified the address, and
// the local account's email must already be verified. The password hash is
// left untouched, so that account can keep signing in with a password or with
// the newly linked provider.
//
// An unverified local account is not linked. Registration stores a password
// before the mailbox is confirmed, so keeping that hash and attaching the
// provider would let the person who registered the address sign in as the
// person who proved it at the provider. The caller gets ErrSocialEmailInUse
// and the stored password stays where it is.
//
// A mismatch between the looked-up row and the normalized address fails
// closed with ErrSocialEmailInUse: do not link, and do not create a second
// user. A disabled account is not linked.
func (s *SocialService) linkVerifiedEmail(provider string, profile social.Profile, existing *models.User, email string) (*models.User, error) {
	defer telemetry.Step("service.SocialService.linkVerifiedEmail")()
	if existing == nil || email == "" || !profile.EmailVerified || normalizeEmail(existing.Email) != email {
		return nil, ErrSocialEmailInUse
	}
	if existing.Disabled {
		return nil, ErrSocialAccountDisabled
	}
	if !existing.EmailVerified {
		return nil, ErrSocialEmailInUse
	}
	if err := s.repo.InsertIdentity(provider, profile.Subject, existing.ID, email, time.Now()); err != nil {
		// A concurrent callback may have inserted this subject after our
		// FindIdentity miss. If that row is this same user, the login is the
		// one we wanted. A row for someone else must not be treated as success.
		linkedID, findErr := s.repo.FindIdentity(provider, profile.Subject)
		if findErr == nil && linkedID == existing.ID {
			return existing, nil
		}
		return nil, err
	}
	return existing, nil
}

func (s *SocialService) uniqueUsername(hint, email, provider, subject string) (string, error) {
	defer telemetry.Step("service.SocialService.uniqueUsername")()
	base := sanitizeUsername(hint)
	if base == "" && email != "" {
		local := email
		if i := strings.IndexByte(email, '@'); i >= 0 {
			local = email[:i]
		}
		base = sanitizeUsername(local)
	}
	if base == "" {
		base = sanitizeUsername(provider + "-" + subject)
	}
	if base == "" {
		base = "user"
	}
	candidate := base
	for n := 2; n < 1000; n++ {
		_, err := s.userRepo.GetByUsername(candidate)
		if errors.Is(err, sql.ErrNoRows) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
		candidate = fmt.Sprintf("%s-%d", base, n)
	}
	return "", fmt.Errorf("could not choose a username")
}

func (s *SocialService) redirectURI(id string) string {
	defer telemetry.Step("service.SocialService.redirectURI")()
	issuer := ""
	port := 8080
	if s.cfg != nil {
		issuer = strings.TrimRight(s.cfg.Security.Issuer, "/")
		if s.cfg.Server.Port > 0 {
			port = s.cfg.Server.Port
		}
	}
	if issuer == "" {
		issuer = fmt.Sprintf("http://localhost:%d", port)
	}
	return issuer + "/login/social/" + id + "/callback"
}

func sanitizeUsername(value string) string {
	defer telemetry.Step("service.sanitizeUsername")()
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	return strings.Trim(out, "-")
}

func randomHex(n int) (string, error) {
	defer telemetry.Step("service.randomHex")()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
