ALTER TABLE users ADD COLUMN plan TEXT DEFAULT 'free';
ALTER TABLE users ADD COLUMN plan_expires_at DATETIME;

CREATE TABLE IF NOT EXISTS payment_orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_email TEXT NOT NULL COLLATE NOCASE,
  plan TEXT NOT NULL CHECK (plan IN ('pro', 'max')),
  exact_amount REAL NOT NULL,
  reference_no TEXT UNIQUE,
  status TEXT DEFAULT 'pending' CHECK (status IN ('pending', 'paid', 'expired')),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_payment_orders_status_amount_created
  ON payment_orders(status, exact_amount, created_at);

CREATE INDEX IF NOT EXISTS idx_payment_orders_email_status
  ON payment_orders(user_email, status, created_at);

CREATE TABLE IF NOT EXISTS unclaimed_payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  amount REAL NOT NULL,
  reference_no TEXT UNIQUE NOT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS site_stats (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  visitors INTEGER DEFAULT 0,
  domains_scanned INTEGER DEFAULT 0
);

INSERT OR IGNORE INTO site_stats (id, visitors, domains_scanned)
VALUES (1, 0, 0);

CREATE TABLE IF NOT EXISTS daily_visitors (
  visitor_hash TEXT PRIMARY KEY,
  visit_date TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_daily_visitors_visit_date
  ON daily_visitors(visit_date);
