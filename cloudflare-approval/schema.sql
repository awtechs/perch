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
