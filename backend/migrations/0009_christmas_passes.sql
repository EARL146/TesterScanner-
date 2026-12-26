-- Promotional access never replaces an existing paid subscription.
CREATE TABLE IF NOT EXISTS christmas_passes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  season INTEGER NOT NULL,
  plan TEXT NOT NULL CHECK (plan IN ('pro', 'max')),
  expires_at TEXT NOT NULL,
  PRIMARY KEY (user_id, season)
);
