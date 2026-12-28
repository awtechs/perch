-- Additive deployment: apply once before deploying the new approval Worker.
CREATE TABLE IF NOT EXISTS trusted_sessions (
  id TEXT PRIMARY KEY,
  grant_request_id TEXT NOT NULL UNIQUE REFERENCES approvals(id),
  client TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_json TEXT NOT NULL,
  owner_sub TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK(expires_at>created_at),
  root_step INTEGER UNIQUE,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS trusted_sessions_lookup ON trusted_sessions(client,target_id,expires_at);
ALTER TABLE approvals ADD COLUMN trust_session_id TEXT REFERENCES trusted_sessions(id);
