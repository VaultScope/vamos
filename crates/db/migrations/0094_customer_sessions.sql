-- Where a customer is signed in, so that they can see it and end one of them. A session is a token;
-- `jti` is its own id. Tokens from before this table get their row with their next request.
CREATE TABLE customer_sessions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    jti          TEXT NOT NULL UNIQUE,
    customer_id  UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    -- Counts instead of the version in the token. "Sign out everywhere else" raises the account's
    -- version and that of the one session that stays.
    auth_version BIGINT NOT NULL,
    -- 'password', 'passkey' or 'support'; empty if it began before this table.
    method       TEXT,
    browser      TEXT,
    system       TEXT,
    ip           TEXT,
    -- Two letters, if Cloudflare says so.
    country      TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    used_at      TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ NOT NULL,
    -- The row stays, without what it says about the device, until the token would have expired.
    ended_at     TIMESTAMPTZ
);
CREATE INDEX idx_customer_sessions_customer ON customer_sessions (customer_id);
CREATE INDEX idx_customer_sessions_expires ON customer_sessions (expires_at);
