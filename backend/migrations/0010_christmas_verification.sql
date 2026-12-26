CREATE TABLE IF NOT EXISTS christmas_codes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plan TEXT NOT NULL CHECK(plan IN ('pro','max')),
  challenge TEXT NOT NULL,
  digest TEXT NOT NULL,
  issued INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  consumed INTEGER,
  PRIMARY KEY(user_id, plan)
);
