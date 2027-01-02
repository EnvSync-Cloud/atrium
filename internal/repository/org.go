package repository

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

type OrgRepository struct {
	db database.SQL
}

func NewOrgRepository(db database.SQL) *OrgRepository {
	defer telemetry.Step("repository.NewOrgRepository")()
	return &OrgRepository{db: db}
}

func (r *OrgRepository) Create(org *models.Organization) error {
	defer telemetry.Step("repository.OrgRepository.Create")()
	_, err := r.db.Exec(`INSERT INTO organizations (id, slug, name, logo_url, created_at) VALUES (?, ?, ?, ?, ?)`,
		org.ID, org.Slug, org.Name, org.LogoURL, org.CreatedAt)
	return err
}

func (r *OrgRepository) Update(org *models.Organization) error {
	defer telemetry.Step("repository.OrgRepository.Update")()
	res, err := r.db.Exec(`UPDATE organizations SET name = ?, slug = ?, logo_url = ? WHERE id = ? AND deleted_at IS NULL`,
		org.Name, org.Slug, org.LogoURL, org.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func scanOrg(scan func(dest ...any) error) (*models.Organization, error) {
	defer telemetry.Step("repository.scanOrg")()
	org := &models.Organization{}
	var created dbTime
	if err := scan(&org.ID, &org.Slug, &org.Name, &org.LogoURL, &created); err != nil {
		return nil, err
	}
	org.CreatedAt = created.Time
	return org, nil
}

func (r *OrgRepository) Get(id string) (*models.Organization, error) {
	defer telemetry.Step("repository.OrgRepository.Get")()
	return r.one(`SELECT o.id, o.slug, o.name, o.logo_url, o.created_at, d.domain
		FROM organizations o
		LEFT JOIN organization_domains d ON d.org_id = o.id
		WHERE o.id = ? AND o.deleted_at IS NULL
		ORDER BY d.domain`, id)
}

func (r *OrgRepository) GetBySlug(slug string) (*models.Organization, error) {
	defer telemetry.Step("repository.OrgRepository.GetBySlug")()
	return r.one(`SELECT o.id, o.slug, o.name, o.logo_url, o.created_at, d.domain
		FROM organizations o
		LEFT JOIN organization_domains d ON d.org_id = o.id
		WHERE o.slug = ? AND o.deleted_at IS NULL
		ORDER BY d.domain`, slug)
}

func (r *OrgRepository) GetByDomain(domain string) (*models.Organization, error) {
	defer telemetry.Step("repository.OrgRepository.GetByDomain")()
	return r.one(`SELECT o.id, o.slug, o.name, o.logo_url, o.created_at, d.domain
		FROM organizations o
		JOIN organization_domains match ON match.org_id = o.id AND match.domain = ?
		LEFT JOIN organization_domains d ON d.org_id = o.id
		WHERE o.deleted_at IS NULL
		ORDER BY d.domain`, domain)
}

func (r *OrgRepository) ListForUser(userID string) ([]*models.Organization, error) {
	defer telemetry.Step("repository.OrgRepository.ListForUser")()
	return r.list(`SELECT o.id, o.slug, o.name, o.logo_url, o.created_at
		FROM organizations o
		JOIN org_memberships m ON m.org_id = o.id
		WHERE m.user_id = ? AND o.deleted_at IS NULL
		ORDER BY o.name`, userID)
}

func (r *OrgRepository) List() ([]*models.Organization, error) {
	defer telemetry.Step("repository.OrgRepository.List")()
	return r.list(`SELECT id, slug, name, logo_url, created_at FROM organizations WHERE deleted_at IS NULL ORDER BY slug`)
}

// list reads every organization before loading domains. SQLite allows one
// open statement, so a domain query cannot run while these rows are open.
func (r *OrgRepository) list(query string, args ...any) ([]*models.Organization, error) {
	defer telemetry.Step("repository.OrgRepository.list")()
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	out := []*models.Organization{}
	for rows.Next() {
		org, err := scanOrg(rows.Scan)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, org)
	}
	err = rows.Err()
	closeErr := rows.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err := r.attachDomains(out); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *OrgRepository) AddDomain(orgID, domain string) error {
	defer telemetry.Step("repository.OrgRepository.AddDomain")()
	_, err := r.db.Exec(`INSERT INTO organization_domains (domain, org_id) VALUES (?, ?)`, domain, orgID)
	return err
}

func (r *OrgRepository) RemoveDomain(orgID, domain string) error {
	defer telemetry.Step("repository.OrgRepository.RemoveDomain")()
	res, err := r.db.Exec(`DELETE FROM organization_domains WHERE org_id = ? AND domain = ?`, orgID, domain)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (r *OrgRepository) AddMember(orgID, userID, role string, at time.Time) error {
	defer telemetry.Step("repository.OrgRepository.AddMember")()
	_, err := r.db.Exec(`INSERT INTO org_memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)`,
		orgID, userID, role, at)
	return err
}

// DropMember removes a membership when one exists and revokes that person's
// org-scoped grants. A missing membership is success. removed is true when a
// row was deleted.
func (r *OrgRepository) DropMember(orgID, userID string) (bool, error) {
	defer telemetry.Step("repository.OrgRepository.DropMember")()
	var removed bool
	err := r.inTx(func(q database.SQL) error {
		res, err := q.Exec(`DELETE FROM org_memberships WHERE org_id = ? AND user_id = ?`, orgID, userID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		removed = n > 0
		return revokeOrgUserGrants(q, orgID, userID)
	})
	return removed, err
}

func (r *OrgRepository) SetMemberRole(orgID, userID, role string) error {
	defer telemetry.Step("repository.OrgRepository.SetMemberRole")()
	res, err := r.db.Exec(`UPDATE org_memberships SET role = ? WHERE org_id = ? AND user_id = ?`, role, orgID, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// IsRetired reports that this id belongs to an organization that was deleted.
// Lookup is by id only. The slug is released at delete time.
func (r *OrgRepository) IsRetired(id string) (bool, error) {
	defer telemetry.Step("repository.OrgRepository.IsRetired")()
	var found string
	err := r.db.QueryRow(`SELECT id FROM organizations WHERE id = ? AND deleted_at IS NOT NULL`, id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Retire soft-deletes an organization, releases its slug and domains, and
// revokes tokens and authorization codes scoped to it. Audit rows stay.
func (r *OrgRepository) Retire(id string, at time.Time) error {
	defer telemetry.Step("repository.OrgRepository.Retire")()
	return r.inTx(func(q database.SQL) error {
		var current string
		err := q.QueryRow(`SELECT id FROM organizations WHERE id = ? AND deleted_at IS NULL`, id).Scan(&current)
		if err != nil {
			return err
		}
		slug, err := freeRetiredSlug(q, id)
		if err != nil {
			return err
		}
		if err := revokeOrgGrants(q, id); err != nil {
			return err
		}
		if _, err := q.Exec(`DELETE FROM org_memberships WHERE org_id = ?`, id); err != nil {
			return err
		}
		if _, err := q.Exec(`DELETE FROM organization_domains WHERE org_id = ?`, id); err != nil {
			return err
		}
		if _, err := q.Exec(`DELETE FROM user_roles WHERE org_id = ?`, id); err != nil {
			return err
		}
		if _, err := q.Exec(`DELETE FROM user_scopes WHERE org_id = ?`, id); err != nil {
			return err
		}
		res, err := q.Exec(`UPDATE organizations SET slug = ?, deleted_at = ? WHERE id = ? AND deleted_at IS NULL`, slug, at, id)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (r *OrgRepository) inTx(fn func(database.SQL) error) error {
	defer telemetry.Step("repository.OrgRepository.inTx")()
	if tx, ok := r.db.(*database.DB); ok {
		return tx.WithTx(fn)
	}
	return fn(r.db)
}

func revokeOrgGrants(q database.SQL, orgID string) error {
	defer telemetry.Step("repository.revokeOrgGrants")()
	if _, err := q.Exec(`UPDATE refresh_tokens SET revoked = 1 WHERE org_id = ?`, orgID); err != nil {
		return err
	}
	if _, err := q.Exec(`UPDATE access_tokens SET revoked = 1 WHERE org_id = ?`, orgID); err != nil {
		return err
	}
	_, err := q.Exec(`UPDATE authorization_codes SET used = 1 WHERE org_id = ?`, orgID)
	return err
}

func revokeOrgUserGrants(q database.SQL, orgID, userID string) error {
	defer telemetry.Step("repository.revokeOrgUserGrants")()
	if _, err := q.Exec(`UPDATE refresh_tokens SET revoked = 1 WHERE org_id = ? AND user_id = ?`, orgID, userID); err != nil {
		return err
	}
	if _, err := q.Exec(`UPDATE access_tokens SET revoked = 1 WHERE org_id = ? AND user_id = ?`, orgID, userID); err != nil {
		return err
	}
	_, err := q.Exec(`UPDATE authorization_codes SET used = 1 WHERE org_id = ? AND user_id = ?`, orgID, userID)
	return err
}

func freeRetiredSlug(q database.SQL, id string) (string, error) {
	defer telemetry.Step("repository.freeRetiredSlug")()
	base := retiredSlug(id)
	candidate := base
	for n := 0; n < 50; n++ {
		var owner string
		err := q.QueryRow(`SELECT id FROM organizations WHERE slug = ?`, candidate).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
		if owner == id {
			return candidate, nil
		}
		suffix := strconv.Itoa(n + 2)
		stem := base
		if len(stem)+len(suffix) > 64 {
			stem = stem[:64-len(suffix)]
		}
		candidate = stem + suffix
	}
	return "", fmt.Errorf("organization slug could not be retired")
}

func retiredSlug(id string) string {
	defer telemetry.Step("repository.retiredSlug")()
	var b strings.Builder
	b.WriteString("retired")
	for _, r := range strings.ToLower(id) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	slug := b.String()
	if slug == "retired" {
		slug = "retiredorg"
	}
	if len(slug) > 64 {
		slug = slug[:64]
	}
	return slug
}

func (r *OrgRepository) ListMembers(orgID string) ([]models.OrgMember, error) {
	defer telemetry.Step("repository.OrgRepository.ListMembers")()
	rows, err := r.db.Query(`SELECT m.user_id, u.username, COALESCE(u.email, ''), COALESCE(u.given_name, ''), COALESCE(u.family_name, ''), m.role
		FROM org_memberships m
		JOIN users u ON u.id = m.user_id
		WHERE m.org_id = ?
		ORDER BY u.username`, orgID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []models.OrgMember{}
	for rows.Next() {
		var member models.OrgMember
		if err := rows.Scan(&member.UserID, &member.Username, &member.Email, &member.GivenName, &member.FamilyName, &member.Role); err != nil {
			return nil, err
		}
		out = append(out, member)
	}
	return out, rows.Err()
}

func (r *OrgRepository) MemberRole(orgID, userID string) (string, error) {
	defer telemetry.Step("repository.OrgRepository.MemberRole")()
	var role string
	err := r.db.QueryRow(`SELECT role FROM org_memberships WHERE org_id = ? AND user_id = ?`, orgID, userID).Scan(&role)
	return role, err
}

func (r *OrgRepository) IsMember(orgID, userID string) (bool, error) {
	defer telemetry.Step("repository.OrgRepository.IsMember")()
	var one int
	err := r.db.QueryRow(`SELECT 1 FROM org_memberships WHERE org_id = ? AND user_id = ? LIMIT 1`, orgID, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// OrgGrant is one organization visible to a userinfo or token check.
// Member is false when the organization exists and the user is not in it.
type OrgGrant struct {
	Slug   string
	Role   string
	Exists bool
	Member bool
}

// VisibleMembership loads the slug and membership in one query.
// Domains stay out of this path. Callers that need domains use Get.
func (r *OrgRepository) VisibleMembership(orgID, userID string) (OrgGrant, error) {
	defer telemetry.Step("repository.OrgRepository.VisibleMembership")()
	if r == nil || orgID == "" {
		return OrgGrant{}, nil
	}
	var slug string
	var role sql.NullString
	err := r.db.QueryRow(`SELECT o.slug, m.role
		FROM organizations o
		LEFT JOIN org_memberships m ON m.org_id = o.id AND m.user_id = ?
		WHERE o.id = ? AND o.deleted_at IS NULL`, userID, orgID).Scan(&slug, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return OrgGrant{}, nil
	}
	if err != nil {
		return OrgGrant{}, err
	}
	grant := OrgGrant{Slug: slug, Exists: true, Member: role.Valid}
	if role.Valid {
		grant.Role = role.String
	}
	return grant, nil
}

func (r *OrgRepository) SetClientOrg(clientID, orgID string) error {
	defer telemetry.Step("repository.OrgRepository.SetClientOrg")()
	_, err := r.db.Exec(`UPDATE clients SET org_id = ? WHERE id = ?`, orgID, clientID)
	return err
}

func (r *OrgRepository) one(query string, args ...any) (*models.Organization, error) {
	defer telemetry.Step("repository.OrgRepository.one")()
	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var org *models.Organization
	for rows.Next() {
		var created dbTime
		var domain sql.NullString
		row := &models.Organization{}
		if err := rows.Scan(&row.ID, &row.Slug, &row.Name, &row.LogoURL, &created, &domain); err != nil {
			return nil, err
		}
		if org == nil {
			row.CreatedAt = created.Time
			org = row
		}
		if domain.Valid && domain.String != "" {
			org.Domains = append(org.Domains, domain.String)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if org == nil {
		return nil, sql.ErrNoRows
	}
	return org, nil
}

func (r *OrgRepository) attachDomains(orgs []*models.Organization) error {
	defer telemetry.Step("repository.OrgRepository.attachDomains")()
	const size = 200
	for start := 0; start < len(orgs); start += size {
		end := start + size
		if end > len(orgs) {
			end = len(orgs)
		}
		if err := r.attachDomainChunk(orgs[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (r *OrgRepository) attachDomainChunk(orgs []*models.Organization) error {
	if len(orgs) == 0 {
		return nil
	}
	args := make([]any, len(orgs))
	holders := make([]string, len(orgs))
	byID := make(map[string]*models.Organization, len(orgs))
	for i, org := range orgs {
		args[i] = org.ID
		holders[i] = "?"
		byID[org.ID] = org
	}
	rows, err := r.db.Query(`SELECT org_id, domain FROM organization_domains WHERE org_id IN (`+strings.Join(holders, ",")+`) ORDER BY domain`, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var orgID, domain string
		if err := rows.Scan(&orgID, &domain); err != nil {
			return err
		}
		org := byID[orgID]
		if org == nil || domain == "" {
			continue
		}
		org.Domains = append(org.Domains, domain)
	}
	return rows.Err()
}
