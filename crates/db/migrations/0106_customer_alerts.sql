-- Where a customer wants to be told that something is wrong with their services, and what was sent there.
CREATE TABLE customer_alert_channels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    -- 'discord' is a webhook of a Discord channel, 'discord_dm' a message to the linked Discord account.
    kind TEXT NOT NULL CHECK (kind IN ('email', 'discord', 'discord_dm', 'ntfy', 'webhook')),
    -- The address, sealed: whoever knows it can write there. Empty for 'email' and 'discord_dm'.
    encrypted_url TEXT,
    -- What the dashboard shows of it.
    hint TEXT NOT NULL DEFAULT '',
    -- The access token of ntfy, or what a webhook is signed with. Sealed.
    encrypted_secret TEXT,
    events TEXT[] NOT NULL,
    -- How full a storage has to be, in percent.
    storage_percent INTEGER NOT NULL DEFAULT 90 CHECK (storage_percent BETWEEN 50 AND 99),
    language TEXT NOT NULL CHECK (language IN ('en', 'de')),
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    tested_at TIMESTAMPTZ,
    last_sent_at TIMESTAMPTZ,
    -- Why the last message didn't arrive. Empty if it did.
    last_problem TEXT
);
CREATE INDEX idx_customer_alert_channels_customer ON customer_alert_channels (customer_id);
CREATE UNIQUE INDEX customer_alert_channels_one ON customer_alert_channels (customer_id, kind) WHERE kind IN ('email', 'discord_dm');

CREATE TABLE customer_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id UUID NOT NULL REFERENCES customer_alert_channels(id) ON DELETE CASCADE,
    event TEXT NOT NULL,
    service_id UUID REFERENCES services(id) ON DELETE CASCADE,
    -- What it is about. Nobody is told twice about the same thing while it is still open.
    subject TEXT NOT NULL,
    open BOOLEAN NOT NULL DEFAULT true,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    -- The page in the dashboard, without the language in front.
    path TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sending', 'sent', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX customer_alerts_once ON customer_alerts (channel_id, subject) WHERE open;
CREATE INDEX idx_customer_alerts_due ON customer_alerts (next_attempt_at) WHERE state IN ('pending', 'sending');
