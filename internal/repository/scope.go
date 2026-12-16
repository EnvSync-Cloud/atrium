package repository

import (
	"database/sql"
	"time"

	"github.com/bravo68web/atrium/internal/database"

	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/telemetry"
)

type ScopeRepository struct {
	db database.SQL
}

func NewScopeRepository(db database.SQL) *ScopeRepository {
	defer telemetry.Step("repository.NewScopeRepository")()
	return &ScopeRepository{db: db}
}

const scopeColumns = `name, description, resource_server, is_default, created_at, COALESCE(label, ''), COALESCE(optional, 0)`

func (r *ScopeRepository) Create(scope *models.Scope) error {
	defer telemetry.Step("repository.ScopeRepository.Create")()
	query := `INSERT INTO scopes (name, description, resource_server, is_default, created_at, label, optional)
		VALUES (?, ?, ?, ?, ?, ?, ?)`

	_, err := r.db.Exec(query,
		scope.Name, scope.Description, scope.ResourceServer,
		boolInt(scope.IsDefault), time.Now(), scope.Label, boolInt(scope.Optional),
	)
	return err
}

func (r *ScopeRepository) Get(name string) (*models.Scope, error) {
	defer telemetry.Step("repository.ScopeRepository.Get")()
	query := `SELECT ` + scopeColumns + ` FROM scopes WHERE name = ?`
	return scanScope(r.db.QueryRow(query, name).Scan)
}

func (r *ScopeRepository) List() ([]*models.Scope, error) {
	defer telemetry.Step("repository.ScopeRepository.List")()
	query := `SELECT ` + scopeColumns + ` FROM scopes ORDER BY name`

	rows, err := r.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	scopes := make([]*models.Scope, 0)
	for rows.Next() {
		scope, err := scanScope(rows.Scan)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, scope)
	}
	return scopes, rows.Err()
}

func (r *ScopeRepository) ListByResource(resourceURI string) ([]*models.Scope, error) {
	defer telemetry.Step("repository.ScopeRepository.ListByResource")()
	query := `SELECT ` + scopeColumns + ` FROM scopes WHERE resource_server = ? ORDER BY name`

	rows, err := r.db.Query(query, resourceURI)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	scopes := make([]*models.Scope, 0)
	for rows.Next() {
		scope, err := scanScope(rows.Scan)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, scope)
	}
	return scopes, rows.Err()
}

func (r *ScopeRepository) Delete(name string) error {
	defer telemetry.Step("repository.ScopeRepository.Delete")()
	_, err := r.db.Exec("DELETE FROM scopes WHERE name = ?", name)
	return err
}

func scanScope(scan func(dest ...any) error) (*models.Scope, error) {
	defer telemetry.Step("repository.scanScope")()
	scope := &models.Scope{}
	var resourceServer sql.NullString
	var isDefault, optional bit
	if err := scan(
		&scope.Name, &scope.Description, &resourceServer,
		&isDefault, &scope.CreatedAt, &scope.Label, &optional,
	); err != nil {
		return nil, err
	}
	if resourceServer.Valid {
		scope.ResourceServer = resourceServer.String
	}
	scope.IsDefault = isDefault.Bool()
	scope.Optional = optional.Bool()
	return scope, nil
}
