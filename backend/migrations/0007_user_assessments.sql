ALTER TABLE users ADD COLUMN domains_scanned_count INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS user_assessments (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host TEXT NOT NULL,
  url TEXT NOT NULL,
  risk TEXT NOT NULL DEFAULT 'Low',
  issue_count INTEGER NOT NULL DEFAULT 0 CHECK (issue_count >= 0),
  report_json TEXT NOT NULL,
  assessed_at TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_user_assessments_user_assessed
  ON user_assessments(user_id, assessed_at DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_user_assessments_user_host
  ON user_assessments(user_id, host);
