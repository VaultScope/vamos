-- One-time codes and short-lived access tokens for signing in to the OCD panel with the
-- VaultScope account (see crates/api/src/routes/ocd_sso.rs). Only SHA-256 hashes are stored.
CREATE TABLE ocd_sso_tokens (
    token_hash      text PRIMARY KEY,
    kind            text NOT NULL CHECK (kind IN ('code', 'access')),
    customer_id     uuid NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    redirect_uri    text,
    code_challenge  text,
    expires_at      timestamptz NOT NULL,
    used_at         timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ocd_sso_tokens_expires_at_idx ON ocd_sso_tokens (expires_at);
