CREATE TABLE auth_identities_tiktok (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('google', 'email', 'tiktok')),
  provider_subject TEXT NOT NULL,
  provider_email TEXT COLLATE NOCASE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (provider, provider_subject)
);

INSERT INTO auth_identities_tiktok (id, user_id, provider, provider_subject, provider_email, created_at)
SELECT id, user_id, provider, provider_subject, provider_email, created_at
FROM auth_identities;

DROP TABLE auth_identities;
ALTER TABLE auth_identities_tiktok RENAME TO auth_identities;

CREATE INDEX idx_auth_identities_user_id ON auth_identities(user_id);

CREATE TABLE tiktok_auth_challenges (
  id TEXT PRIMARY KEY NOT NULL,
  open_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  avatar_url TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

CREATE INDEX idx_tiktok_auth_challenges_expiry
  ON tiktok_auth_challenges(expires_at, consumed_at);
