-- Opaque, single-use tickets issued when an allowlisted `return_to` is in
-- the social login start. Consumer apps trade the ticket at
-- `POST /login/social/ticket/exchange` for the verified profile. 2 minute TTL,
-- consumed on first read.
CREATE TABLE IF NOT EXISTS social_tickets (
  ticket         TEXT PRIMARY KEY,
  provider       TEXT NOT NULL,
  user_id        TEXT NULL,
  subject        TEXT NULL,
  email          TEXT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0,
  given_name     TEXT NULL,
  family_name    TEXT NULL,
  error_code     TEXT NULL,
  return_to      TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  expires_at     TEXT NOT NULL,
  used           INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_social_tickets_expires ON social_tickets(expires_at);
