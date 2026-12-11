-- Passkeys (WebAuthn) for customer sign-in. Only public keys are stored.
CREATE TABLE customer_passkeys (
    id            UUID PRIMARY KEY,
    customer_id   UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    passkey       JSONB NOT NULL,
    name          TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ
);
CREATE INDEX customer_passkeys_customer_idx ON customer_passkeys (customer_id);

-- One open sign-in or registration ceremony; used once, then deleted.
CREATE TABLE webauthn_challenges (
    id          UUID PRIMARY KEY,
    customer_id UUID REFERENCES customers(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('register', 'login')),
    state       JSONB NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX webauthn_challenges_expires_idx ON webauthn_challenges (expires_at);
