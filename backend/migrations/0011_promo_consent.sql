CREATE TABLE IF NOT EXISTS promo_consent (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL COLLATE NOCASE,
  opted_in INTEGER NOT NULL CHECK (opted_in IN (0, 1)),
  opted_in_at TEXT,
  opted_out_at TEXT,
  notice_version TEXT NOT NULL,
  CHECK (opted_in = 0 OR opted_in_at IS NOT NULL)
);

CREATE VIEW IF NOT EXISTS promo_subscribers AS
SELECT p.user_id, u.email, p.opted_in_at
FROM promo_consent p JOIN users u ON u.id = p.user_id AND u.email = p.email
WHERE p.opted_in = 1 AND u.email_verified = 1;
