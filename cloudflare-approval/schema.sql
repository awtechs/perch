PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  client TEXT NOT NULL,
  request_key TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_json TEXT NOT NULL,
  command TEXT NOT NULL,
  cwd TEXT NOT NULL,
  timeout INTEGER NOT NULL CHECK(timeout BETWEEN 1 AND 300),
  state TEXT NOT NULL CHECK(state IN ('pending','approved','ready','denied','claimed','succeeded','failed','expired')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER,
  owner_sub TEXT,
  root_step INTEGER UNIQUE,
  claimed_at INTEGER,
  completed_at INTEGER,
  exit_code INTEGER,
  output TEXT,
  trust_session_id TEXT REFERENCES trusted_sessions(id),
  UNIQUE(client,request_key)
);
CREATE INDEX IF NOT EXISTS approvals_queue ON approvals(target_id,state,created_at);
CREATE TABLE IF NOT EXISTS root_attempts (
  bucket INTEGER PRIMARY KEY,
  attempts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked_clients (
  client TEXT PRIMARY KEY,
  revoked_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_factor (
  owner_sub TEXT PRIMARY KEY,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','active')),
  expires_at INTEGER NOT NULL,
  confirmed_step INTEGER
);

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
-- Restrict the frequent expiration sweep to open approval states. Existing
-- completed/expired audit rows remain untouched, and all trust guards remain.
CREATE INDEX IF NOT EXISTS approvals_open_expiration
  ON approvals(state, expires_at)
  WHERE state IN ('pending','approved','ready');
