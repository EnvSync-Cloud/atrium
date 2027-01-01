-- Held headless social returns. The callback stores the allowlisted return
-- and the verified profile here, then the browser finishes local MFA. The
-- row is deleted when the handoff ticket is issued. It is not a session.
CREATE TABLE IF NOT EXISTS social_mfa_pending (
  session_id     TEXT PRIMARY KEY,
  provider       TEXT NOT NULL,
  user_id        TEXT NOT NULL,
  return_to      TEXT NOT NULL,
  params_json    TEXT NOT NULL,
  subject        TEXT NULL,
  email          TEXT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0,
  given_name     TEXT NULL,
  family_name    TEXT NULL,
  expires_at     TEXT NOT NULL
);
