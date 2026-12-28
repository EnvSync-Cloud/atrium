-- Passkey (WebAuthn) credentials and single-use ceremony challenges.
-- Live schema is applied by database.Migrate; this file is the record.

CREATE TABLE IF NOT EXISTS webauthn_credentials (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	credential_id TEXT NOT NULL UNIQUE,
	public_key TEXT NOT NULL,
	sign_count INTEGER NOT NULL DEFAULT 0,
	transports TEXT NOT NULL DEFAULT '',
	aaguid TEXT NOT NULL DEFAULT '',
	backup_eligible INTEGER NOT NULL DEFAULT 0,
	backup_state INTEGER NOT NULL DEFAULT 0,
	clone_warning INTEGER NOT NULL DEFAULT 0,
	friendly_name TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	last_used_at DATETIME,
	FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
	id TEXT PRIMARY KEY,
	user_id TEXT,
	purpose TEXT NOT NULL,
	challenge TEXT NOT NULL,
	session_json TEXT NOT NULL,
	used INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at);
