-- Every price change, from any source (staff edit, markup setting, provider syncs, "apply
-- costs"), recorded with old and new values and the products it affects. Shown on the CAMOS
-- dashboard and sent as webhooks.
CREATE TABLE IF NOT EXISTS price_change_events (
    id UUID PRIMARY KEY,
    -- staff_edit | markup_setting | reliablesite_sync | hetzner_cloud_sync | hetzner_robot_sync | apply_costs
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    actor_email TEXT,
    -- [{ "kind": "product"|"offer", "id", "name", "field": "price"|"cost"|"setup_fee"|"provider_cost", "old", "new" }]
    changes JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- [{ "id", "name", "price", "cost", "provider_cost", "margin", "at_or_below_cost" }]
    affected_products JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_price_change_events_created ON price_change_events (created_at DESC);
