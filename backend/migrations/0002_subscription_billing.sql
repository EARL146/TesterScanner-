ALTER TABLE domain_subscriptions ADD COLUMN provider_custom_id TEXT;

ALTER TABLE billing_events ADD COLUMN provider_subscription_id TEXT;
ALTER TABLE billing_events ADD COLUMN provider_transaction_id TEXT;
ALTER TABLE billing_events ADD COLUMN amount_cents INTEGER;
ALTER TABLE billing_events ADD COLUMN currency TEXT;
ALTER TABLE billing_events ADD COLUMN occurred_at TEXT;

CREATE INDEX IF NOT EXISTS idx_billing_events_subscription
  ON billing_events(provider_subscription_id, received_at);

CREATE TABLE IF NOT EXISTS subscription_payments (
  id TEXT PRIMARY KEY NOT NULL,
  subscription_id TEXT NOT NULL REFERENCES domain_subscriptions(id) ON DELETE CASCADE,
  provider_transaction_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('completed', 'refunded', 'reversed', 'failed', 'review')),
  amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  paid_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_subscription_payments_subscription
  ON subscription_payments(subscription_id, paid_at);
