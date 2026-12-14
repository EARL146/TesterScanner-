CREATE TABLE IF NOT EXISTS analytics_daily_page_views (
  day TEXT NOT NULL,
  path TEXT NOT NULL,
  page_views INTEGER NOT NULL DEFAULT 0 CHECK (page_views >= 0),
  PRIMARY KEY (day, path)
);

CREATE TABLE IF NOT EXISTS analytics_daily_visitors (
  day TEXT NOT NULL,
  visitor_hash TEXT NOT NULL,
  PRIMARY KEY (day, visitor_hash)
);

