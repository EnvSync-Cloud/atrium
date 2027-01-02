package service

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/telemetry"
	"github.com/google/uuid"
)

var (
	ErrOrgDisabled = errors.New("organizations are disabled")
	ErrOrgInvalid  = errors.New("unknown organization")
	ErrOrgDenied   = errors.New("user is not a member of the organization")
	ErrOrgMember   = errors.New("organization member not found")
	ErrOrgRole     = errors.New("role must be member or admin")
)

const (
	// OrgEmptyDescription is the OAuth error_description when no organization can be chosen.
	OrgEmptyDescription = "You are not a member of any organization that can be used with this app"
	// OrgEmptyHelp is the page text that follows OrgEmptyDescription.
	OrgEmptyHelp = "Ask an administrator to add you to an organization, then sign in again."
	// OrgCancelDescription is the OAuth error_description when the person cancels the organization step.
	OrgCancelDescription = "The organization choice was cancelled"
)

// OrgChoice is the organization stamped on a token.
type OrgChoice struct {
	ID   string
	Slug string
	Name string
}

type OrgService struct {
	repo *repository.OrgRepository
	cfg  *config.Config
}

func NewOrgService(repo *repository.OrgRepository, cfg *config.Config) *OrgService {
	defer telemetry.Step("service.NewOrgService")()
	return &OrgService{repo: repo, cfg: cfg}
}

func (s *OrgService) Enabled() bool {
	defer telemetry.Step("service.OrgService.Enabled")()
	return s != nil && s.cfg != nil && s.cfg.Org.Enabled
}

func (s *OrgService) Autolookup() bool {
	defer telemetry.Step("service.OrgService.Autolookup")()
	return s.Enabled() && s.cfg.Org.EnabledDomainBasedAutolookup
}

// Resolve picks the organization for a token. A nil choice means the token
// has no organization. Domain autolookup fills an omitted organization only
// when that flag is on and the user is already a member of the matching org.
func (s *OrgService) Resolve(client *models.Client, user *models.User, requested string) (*OrgChoice, error) {
	defer telemetry.Step("service.OrgService.Resolve")()
	requested = strings.TrimSpace(requested)
	if !s.Enabled() {
		if requested != "" {
			return nil, ErrOrgDisabled
		}
		return nil, nil
	}
	var (
		target *models.Organization
		err    error
	)
	if client != nil && client.OrgID != "" {
		target, err = s.repo.Get(client.OrgID)
		if err != nil {
			return nil, ErrOrgInvalid
		}
		if requested != "" && requested != target.ID && requested != target.Slug {
			return nil, ErrOrgInvalid
		}
	} else if requested != "" {
		target, err = s.repo.Get(requested)
		if err != nil {
			target, err = s.repo.GetBySlug(requested)
		}
		if err != nil {
			return nil, ErrOrgInvalid
		}
	} else if s.Autolookup() && user != nil {
		if domain := EmailDomain(user.Email); domain != "" {
			found, lookErr := s.repo.GetByDomain(domain)
			if lookErr == nil {
				member, memErr := s.repo.IsMember(found.ID, user.ID)
				if memErr != nil {
					return nil, memErr
				}
				if member {
					target = found
				}
			}
		}
	}
	if target == nil {
		return nil, nil
	}
	if user == nil {
		if client != nil && client.OrgID == target.ID {
			return choice(target), nil
		}
		return nil, ErrOrgDenied
	}
	member, err := s.repo.IsMember(target.ID, user.ID)
	if err != nil {
		return nil, err
	}
	if !member {
		return nil, ErrOrgDenied
	}
	return choice(target), nil
}

func choice(org *models.Organization) *OrgChoice {
	defer telemetry.Step("service.choice")()
	return &OrgChoice{ID: org.ID, Slug: org.Slug, Name: org.Name}
}

func (s *OrgService) Create(name, slug string, domains []string, logoURL string) (*models.Organization, error) {
	defer telemetry.Step("service.OrgService.Create")()
	if !s.Enabled() {
		return nil, ErrOrgDisabled
	}
	slug = strings.ToLower(strings.TrimSpace(slug))
	if !validSlug(slug) {
		return nil, fmt.Errorf("slug must be lowercase letters, numbers, and hyphens")
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("name is required")
	}
	logoURL, err := normalizeLogoURL(logoURL)
	if err != nil {
		return nil, err
	}
	org := &models.Organization{ID: uuid.NewString(), Slug: slug, Name: strings.TrimSpace(name), LogoURL: logoURL, CreatedAt: time.Now().UTC()}
	if err := s.repo.Create(org); err != nil {
		return nil, err
	}
	for _, domain := range domains {
		if err := s.AddDomain(org.ID, domain); err != nil {
			return nil, err
		}
	}
	return s.repo.Get(org.ID)
}

func normalizeLogoURL(raw string) (string, error) {
	defer telemetry.Step("service.normalizeLogoURL")()
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("logo_url must be an absolute http or https url")
	}
	return raw, nil
}

func (s *OrgService) AddDomain(orgID, domain string) error {
	defer telemetry.Step("service.OrgService.AddDomain")()
	if !s.Enabled() {
		return ErrOrgDisabled
	}
	domain, err := NormalizeDomain(domain)
	if err != nil {
		return err
	}
	if _, err := s.repo.Get(orgID); err != nil {
		if org, slugErr := s.repo.GetBySlug(orgID); slugErr == nil {
			orgID = org.ID
		} else {
			return ErrOrgInvalid
		}
	}
	return s.repo.AddDomain(orgID, domain)
}

func (s *OrgService) Members(id string) ([]models.OrgMember, error) {
	defer telemetry.Step("service.OrgService.Members")()
	if !s.Enabled() {
		return nil, ErrOrgDisabled
	}
	org, err := s.Get(id)
	if err != nil {
		return nil, ErrOrgInvalid
	}
	return s.repo.ListMembers(org.ID)
}

func (s *OrgService) AddMember(orgID, userID, role string) error {
	defer telemetry.Step("service.OrgService.AddMember")()
	if !s.Enabled() {
		return ErrOrgDisabled
	}
	role, err := memberRole(role, true)
	if err != nil {
		return err
	}
	if _, err := s.repo.Get(orgID); err != nil {
		org, slugErr := s.repo.GetBySlug(orgID)
		if slugErr != nil {
			return ErrOrgInvalid
		}
		orgID = org.ID
	}
	return s.repo.AddMember(orgID, userID, role, time.Now().UTC())
}

// AcceptIssuance reports whether a new token may name this organization.
// An empty orgID is allowed. An empty userID is allowed when the organization
// is still active, which is the client-credentials case. A user must be a member.
func (s *OrgService) AcceptIssuance(orgID, userID string) error {
	defer telemetry.Step("service.OrgService.AcceptIssuance")()
	if orgID == "" {
		return nil
	}
	if !s.Enabled() {
		return ErrOrgDisabled
	}
	if _, err := s.repo.Get(orgID); err != nil {
		return ErrOrgInvalid
	}
	if userID == "" {
		return nil
	}
	member, err := s.repo.IsMember(orgID, userID)
	if err != nil {
		return err
	}
	if !member {
		return ErrOrgDenied
	}
	return nil
}

// Delete soft-deletes an organization. Deleting an id that was already
// deleted succeeds. A slug that was released by delete is not a tombstone:
// that call returns ErrOrgInvalid unless a new organization now uses the slug.
func (s *OrgService) Delete(idOrSlug string) error {
	defer telemetry.Step("service.OrgService.Delete")()
	if !s.Enabled() {
		return ErrOrgDisabled
	}
	org, err := s.Get(idOrSlug)
	if err != nil {
		return s.retiredOrInvalid(idOrSlug)
	}
	err = s.repo.Retire(org.ID, time.Now().UTC())
	if errors.Is(err, sql.ErrNoRows) {
		return s.retiredOrInvalid(org.ID)
	}
	return err
}

func (s *OrgService) retiredOrInvalid(id string) error {
	defer telemetry.Step("service.OrgService.retiredOrInvalid")()
	retired, err := s.repo.IsRetired(id)
	if err != nil {
		return err
	}
	if retired {
		return nil
	}
	return ErrOrgInvalid
}

// IsRetired reports that this id is an organization that was already deleted.
// Lookup is by id only. The slug is released at delete time.
func (s *OrgService) IsRetired(id string) (bool, error) {
	defer telemetry.Step("service.OrgService.IsRetired")()
	if !s.Enabled() {
		return false, ErrOrgDisabled
	}
	return s.repo.IsRetired(id)
}

// RemoveMember drops a membership and revokes that person's grants for the
// organization. A missing membership on a live organization is success.
// removed is true only when a membership row was deleted.
func (s *OrgService) RemoveMember(idOrSlug, userID string) (bool, error) {
	defer telemetry.Step("service.OrgService.RemoveMember")()
	if !s.Enabled() {
		return false, ErrOrgDisabled
	}
	org, err := s.Get(idOrSlug)
	if err != nil {
		return false, ErrOrgInvalid
	}
	return s.repo.DropMember(org.ID, userID)
}

// SetMemberRole sets an existing member's role to admin or member.
// Setting the current role succeeds and does not write a new row.
func (s *OrgService) SetMemberRole(idOrSlug, userID, role string) (string, error) {
	defer telemetry.Step("service.OrgService.SetMemberRole")()
	if !s.Enabled() {
		return "", ErrOrgDisabled
	}
	role, err := memberRole(role, false)
	if err != nil {
		return "", err
	}
	org, err := s.Get(idOrSlug)
	if err != nil {
		return "", ErrOrgInvalid
	}
	current, err := s.repo.MemberRole(org.ID, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrOrgMember
	}
	if err != nil {
		return "", err
	}
	if current == role {
		return role, nil
	}
	if err := s.repo.SetMemberRole(org.ID, userID, role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrOrgMember
		}
		return "", err
	}
	return role, nil
}

func memberRole(role string, emptyIsMember bool) (string, error) {
	defer telemetry.Step("service.memberRole")()
	switch role {
	case "admin", "member":
		return role, nil
	case "":
		if emptyIsMember {
			return "member", nil
		}
	}
	return "", ErrOrgRole
}

// NeedsChoice reports that the browser must ask which organization to use.
// A bound client, or a request that already names an organization, does not ask.
func (s *OrgService) NeedsChoice(client *models.Client, userID, requested string) (bool, error) {
	defer telemetry.Step("service.OrgService.NeedsChoice")()
	if !s.Enabled() || strings.TrimSpace(requested) != "" || (client != nil && client.OrgID != "") {
		return false, nil
	}
	orgs, err := s.ListForUser(userID)
	if err != nil {
		return false, err
	}
	return len(orgs) > 1, nil
}

func (s *OrgService) ListForUser(userID string) ([]*models.Organization, error) {
	defer telemetry.Step("service.OrgService.ListForUser")()
	if !s.Enabled() {
		return nil, nil
	}
	return s.repo.ListForUser(userID)
}

func (s *OrgService) List() ([]*models.Organization, error) {
	defer telemetry.Step("service.OrgService.List")()
	if !s.Enabled() {
		return nil, ErrOrgDisabled
	}
	return s.repo.List()
}

func (s *OrgService) Get(idOrSlug string) (*models.Organization, error) {
	defer telemetry.Step("service.OrgService.Get")()
	org, err := s.repo.Get(idOrSlug)
	if err == nil {
		return org, nil
	}
	return s.repo.GetBySlug(idOrSlug)
}

// Update changes the name, slug, and logo. A nil field keeps the stored value.
// An empty logo clears it. The id does not change.
func (s *OrgService) Update(id string, name, slug, logoURL *string) (*models.Organization, error) {
	defer telemetry.Step("service.OrgService.Update")()
	if !s.Enabled() {
		return nil, ErrOrgDisabled
	}
	org, err := s.Get(id)
	if err != nil {
		return nil, ErrOrgInvalid
	}
	nextName := org.Name
	if name != nil {
		nextName = strings.TrimSpace(*name)
		if nextName == "" {
			return nil, fmt.Errorf("name is required")
		}
	}
	nextSlug := org.Slug
	if slug != nil {
		nextSlug = strings.ToLower(strings.TrimSpace(*slug))
		if !validSlug(nextSlug) {
			return nil, fmt.Errorf("slug must be lowercase letters, numbers, and hyphens")
		}
		if nextSlug != org.Slug {
			existing, lookErr := s.repo.GetBySlug(nextSlug)
			if lookErr == nil && existing.ID != org.ID {
				return nil, fmt.Errorf("slug is already in use")
			}
		}
	}
	nextLogo := org.LogoURL
	if logoURL != nil {
		nextLogo, err = normalizeLogoURL(*logoURL)
		if err != nil {
			return nil, err
		}
	}
	if nextName == org.Name && nextSlug == org.Slug && nextLogo == org.LogoURL {
		return org, nil
	}
	org.Name = nextName
	org.Slug = nextSlug
	org.LogoURL = nextLogo
	if err := s.repo.Update(org); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("slug is already in use")
		}
		return nil, err
	}
	return s.repo.Get(org.ID)
}

// EmailDomain returns the host part of an email address.
func EmailDomain(email string) string {
	defer telemetry.Step("service.EmailDomain")()
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return ""
	}
	return email[at+1:]
}

// NormalizeDomain checks a bare hostname used for organization lookup.
func NormalizeDomain(domain string) (string, error) {
	defer telemetry.Step("service.NormalizeDomain")()
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimPrefix(domain, "@")
	if domain == "" || strings.Contains(domain, " ") || strings.Contains(domain, "/") || strings.Contains(domain, ":") || strings.Contains(domain, "*") {
		return "", fmt.Errorf("domain must be a bare hostname")
	}
	for _, r := range domain {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' {
			continue
		}
		return "", fmt.Errorf("domain must be a bare hostname")
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return "", fmt.Errorf("domain must be a bare hostname")
	}
	return domain, nil
}

func validSlug(slug string) bool {
	defer telemetry.Step("service.validSlug")()
	if slug == "" || len(slug) > 64 {
		return false
	}
	for i, r := range slug {
		if unicode.IsDigit(r) || (r >= 'a' && r <= 'z') {
			continue
		}
		if r == '-' && i > 0 {
			continue
		}
		return false
	}
	return true
}
