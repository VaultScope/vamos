-- Discord roles for customers and partners.
--
-- A customer links their Discord account (OAuth). VaultScope then
--   * reports how many running services they have per category (OCD, VPS, Dedicated, SFTP,
--     Game Servers) as Discord "linked role" values, which server admins turn into roles in
--     Discord's server settings, and
--   * gives the Verified Customer and Partner roles directly through the bot (role IDs are
--     configured in CAMOS: settings discord_*).

-- Set by staff in CAMOS.
ALTER TABLE customers ADD COLUMN IF NOT EXISTS is_partner BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS discord_links (
    customer_id UUID PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,
    discord_user_id TEXT NOT NULL UNIQUE,
    discord_username TEXT NOT NULL,
    -- OAuth tokens, encrypted with the API's encryption key.
    access_token_enc TEXT NOT NULL,
    refresh_token_enc TEXT NOT NULL,
    token_expires_at TIMESTAMPTZ NOT NULL,
    -- What was last pushed to Discord successfully (counts and roles); NULL = never.
    synced_state JSONB,
    last_synced_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One-time OAuth `state` values (stored hashed) binding a Discord authorization to the
-- customer who started it.
CREATE TABLE IF NOT EXISTS discord_link_states (
    state_hash TEXT PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_discord_link_states_expires ON discord_link_states(expires_at);
