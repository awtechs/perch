-- Restrict the frequent expiration sweep to open approval states. Existing
-- completed/expired audit rows remain untouched, and all trust guards remain.
CREATE INDEX IF NOT EXISTS approvals_open_expiration
  ON approvals(state, expires_at)
  WHERE state IN ('pending','approved','ready');
