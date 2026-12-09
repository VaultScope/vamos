-- Self-service password reset. Only a SHA-256 hash of the emailed token is stored, so a leaked
-- database row cannot be used to reset an account. One outstanding token per customer.
ALTER TABLE customers
    ADD COLUMN IF NOT EXISTS password_reset_token_hash TEXT,
    ADD COLUMN IF NOT EXISTS password_reset_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS password_reset_sent_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_customers_password_reset_token_hash
    ON customers (password_reset_token_hash) WHERE password_reset_token_hash IS NOT NULL;
