-- Read-only snapshot of what upstream providers (Hetzner Cloud, Hetzner Robot) sell.
-- Synced by the Admin "Providers" page and a background schedule. Never changes
-- products on its own: staff apply costs or create products from offers explicitly.

CREATE TABLE IF NOT EXISTS provider_catalog (
    provider TEXT NOT NULL,
    offer_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    specs JSONB NOT NULL DEFAULT '{}',
    locations TEXT[] NOT NULL DEFAULT '{}',
    monthly_net NUMERIC(12,4),
    setup_net NUMERIC(12,4),
    hourly_net NUMERIC(12,4),
    previous_monthly_net NUMERIC(12,4),
    price_changed_at TIMESTAMPTZ,
    currency TEXT NOT NULL DEFAULT 'EUR',
    prices JSONB NOT NULL DEFAULT '[]',
    available BOOLEAN NOT NULL DEFAULT true,
    deprecated BOOLEAN NOT NULL DEFAULT false,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, offer_id),
    CONSTRAINT provider_catalog_kind_check CHECK (kind IN ('cloud', 'dedicated', 'auction'))
);

CREATE INDEX IF NOT EXISTS idx_provider_catalog_provider_kind ON provider_catalog (provider, kind);

CREATE TABLE IF NOT EXISTS provider_sync_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider TEXT NOT NULL,
    trigger TEXT NOT NULL DEFAULT 'manual',
    staff_id UUID REFERENCES staff(id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    ok BOOLEAN NOT NULL DEFAULT false,
    offers_seen INTEGER NOT NULL DEFAULT 0,
    offers_added INTEGER NOT NULL DEFAULT 0,
    offers_removed INTEGER NOT NULL DEFAULT 0,
    price_changes INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    CONSTRAINT provider_sync_runs_trigger_check CHECK (trigger IN ('manual', 'schedule'))
);

CREATE INDEX IF NOT EXISTS idx_provider_sync_runs_provider ON provider_sync_runs (provider, started_at DESC);
