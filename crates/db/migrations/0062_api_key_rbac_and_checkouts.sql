-- Fine-grained API key permissions and usage channels.
-- `scopes` now holds granular permissions (e.g. 'orders:ocd', 'services:power')
-- or the legacy bundles 'read', 'services', 'support', 'full'; existing rows keep working.
ALTER TABLE customer_api_keys
    ADD COLUMN IF NOT EXISTS channels TEXT[] NOT NULL DEFAULT ARRAY['api', 'mcp']::TEXT[];

ALTER TABLE customer_api_keys
    DROP CONSTRAINT IF EXISTS customer_api_keys_channels_valid;
ALTER TABLE customer_api_keys
    ADD CONSTRAINT customer_api_keys_channels_valid
    CHECK (cardinality(channels) >= 1 AND channels <@ ARRAY['api', 'mcp']::TEXT[]);

-- Orders placed with an API key (REST or MCP) that need payment are parked here
-- until the customer completes payment in the browser via the checkout link.
CREATE TABLE IF NOT EXISTS order_checkouts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    api_key_id UUID REFERENCES customer_api_keys(id) ON DELETE SET NULL,
    product_id UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    payload JSONB NOT NULL,
    total_net NUMERIC(12, 2) NOT NULL,
    total_gross NUMERIC(12, 2) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'completed', 'expired', 'cancelled')),
    service_id UUID REFERENCES services(id) ON DELETE SET NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_order_checkouts_customer
    ON order_checkouts (customer_id, created_at DESC);
