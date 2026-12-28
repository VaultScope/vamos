-- An API key or a connected app can be told to ask first: what can't be undone or costs money then
-- waits for the customer's yes in the dashboard. Existing keys go on as they are.
ALTER TABLE customer_api_keys ADD COLUMN ask_first BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE app_grants ADD COLUMN ask_first BOOLEAN NOT NULL DEFAULT false;

-- One request that waits, or was answered. A yes counts once, and only for exactly this request.
CREATE TABLE key_approvals (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    key_id UUID NOT NULL REFERENCES customer_api_keys(id) ON DELETE CASCADE,
    -- SHA-256 over method, path, query and body. The body itself is not kept: it can hold secrets.
    request_hash TEXT NOT NULL,
    -- What it wants to do, such as `cancel`, and with what: the names as they were then.
    action TEXT NOT NULL,
    service_id UUID REFERENCES services(id) ON DELETE CASCADE,
    subject TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'allowed', 'refused', 'used')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_key_approvals_customer ON key_approvals (customer_id, expires_at DESC);
-- The same request asked twice at the same moment is one question.
CREATE UNIQUE INDEX idx_key_approvals_open ON key_approvals (key_id, request_hash) WHERE state IN ('waiting', 'allowed');
