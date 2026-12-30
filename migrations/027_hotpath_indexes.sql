-- Indexes for token, session, and organization lookups on the auth hot path.
-- Live schema is applied by database.Migrate; this file is the record.
-- Sessions and tokens themselves are not cached. These indexes only speed
-- the point lookups that still hit the database.

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_id ON refresh_tokens(id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_access ON refresh_tokens(access_token);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_org_user ON refresh_tokens(org_id, user_id);
CREATE INDEX IF NOT EXISTS idx_access_tokens_org_user ON access_tokens(org_id, user_id);
CREATE INDEX IF NOT EXISTS idx_authorization_codes_user ON authorization_codes(user_id);
CREATE INDEX IF NOT EXISTS idx_authorization_codes_org_user ON authorization_codes(org_id, user_id);
CREATE INDEX IF NOT EXISTS idx_org_memberships_user ON org_memberships(user_id);
CREATE INDEX IF NOT EXISTS idx_organization_domains_org ON organization_domains(org_id);
CREATE INDEX IF NOT EXISTS idx_device_codes_user_code ON device_codes(user_code);
CREATE INDEX IF NOT EXISTS idx_device_codes_user ON device_codes(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions(user_id) WHERE revoked = 0;
CREATE INDEX IF NOT EXISTS idx_user_roles_org ON user_roles(org_id);
CREATE INDEX IF NOT EXISTS idx_user_scopes_org ON user_scopes(org_id);
CREATE INDEX IF NOT EXISTS idx_pairwise_subjects_user ON pairwise_subjects(user_id);
