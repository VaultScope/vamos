-- Apps that a customer lets into the account: Vi in Discord, and MCP clients such as Claude Code or
-- Codex. What such an app holds is a row in customer_api_keys, so permissions, channels, the
-- activity log and removing it work as for every other key.
-- Rows without `app` are keys the customer made by hand; all existing rows are.
ALTER TABLE customer_api_keys
    -- 'vi', or the client id of an MCP client.
    ADD COLUMN app TEXT,
    -- Who uses the app, as far as it says so: the Discord account of a Vi connection.
    ADD COLUMN app_user_id TEXT,
    ADD COLUMN app_user_name TEXT,
    -- The system of the computer the customer said yes on, to tell two of the same app apart.
    ADD COLUMN app_device TEXT;

-- MCP clients that registered themselves (id 'mcp_…'), or that are described at an address of their
-- own (the id is that address; read again after `fresh_until`).
CREATE TABLE app_clients (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    redirect_uris TEXT[] NOT NULL,
    fresh_until   TIMESTAMPTZ,
    used_at       TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- "May this app …?": one row per question that waits for an answer, and per yes that the app has
-- not picked up yet. Only SHA-256 hashes of the secrets are stored.
CREATE TABLE app_grants (
    id             UUID PRIMARY KEY,
    app            TEXT NOT NULL,
    app_name       TEXT NOT NULL,
    app_user_id    TEXT,
    app_user_name  TEXT,
    app_device     TEXT,
    -- What only the app knows and shows to get its key, and what stands in the link it sent.
    secret_hash    TEXT NOT NULL UNIQUE,
    link_hash      TEXT UNIQUE,
    redirect_uri   TEXT,
    code_challenge TEXT,
    state          TEXT NOT NULL CHECK (state IN ('waiting', 'allowed', 'refused', 'used')),
    -- What the app asked for; after the yes, what the customer chose.
    scopes         TEXT[] NOT NULL,
    key_days       INTEGER,
    customer_id    UUID REFERENCES customers(id) ON DELETE CASCADE,
    key_id         UUID REFERENCES customer_api_keys(id) ON DELETE CASCADE,
    polled_at      TIMESTAMPTZ,
    expires_at     TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (state NOT IN ('allowed', 'used') OR customer_id IS NOT NULL)
);
CREATE INDEX idx_app_grants_expires ON app_grants (expires_at);

-- What an MCP client signs in with: an access token for an hour and a refresh token for the next one.
CREATE TABLE app_tokens (
    token_hash TEXT PRIMARY KEY,
    key_id     UUID NOT NULL REFERENCES customer_api_keys(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    used_at    TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_app_tokens_key ON app_tokens (key_id, kind);

-- Which programs use a key through the MCP server, by the name they give themselves.
CREATE TABLE api_key_clients (
    key_id       UUID NOT NULL REFERENCES customer_api_keys(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    version      TEXT,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (key_id, name)
);
