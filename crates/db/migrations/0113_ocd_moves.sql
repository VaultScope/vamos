-- Apps and game servers that a customer takes along to a server of their own. One command does it
-- there: it fetches the containers with their settings and data and says how far it is.
CREATE TABLE ocd_moves (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    service_ids UUID[] NOT NULL,
    -- Whether they go on running here, too.
    keep_running BOOLEAN NOT NULL,
    -- Space the data takes, as far as known.
    bytes BIGINT NOT NULL DEFAULT 0,
    -- Of the number in the command. Empty once it is over.
    code_hash TEXT UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    -- `waiting` for the command, `running`, `done`, `failed` or `cancelled`
    state TEXT NOT NULL DEFAULT 'waiting',
    -- `prepare`, `images`, `copy`, `load`, `unpack` or `start`
    step TEXT,
    step_service UUID,
    -- What the other server calls itself.
    server_name TEXT,
    -- Why it failed, in the words of the other server.
    problem TEXT,
    -- Those that ran and were stopped for this.
    stopped UUID[] NOT NULL DEFAULT '{}',
    stopped_at TIMESTAMPTZ,
    -- The backup made of each one, by service.
    backups JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);
CREATE INDEX idx_ocd_moves_customer ON ocd_moves (customer_id, created_at DESC);
CREATE INDEX idx_ocd_moves_running ON ocd_moves (seen_at) WHERE state = 'running';
