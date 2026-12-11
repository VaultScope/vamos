-- Marketing analytics (CAMOS > Analytics).
--
-- Visits are counted per day, source, medium, campaign and landing page. No IP address,
-- user agent or identifier is stored, and nothing is written on the visitor's device.
-- Conversions link a sign-up or order to the campaign that brought the customer, only
-- when the visitor allowed analytics in the consent banner.

CREATE TABLE IF NOT EXISTS analytics_visits_daily (
    day DATE NOT NULL,
    source TEXT NOT NULL,
    medium TEXT NOT NULL,
    campaign TEXT NOT NULL,
    landing TEXT NOT NULL,
    visits INTEGER NOT NULL DEFAULT 0 CHECK (visits >= 0),
    PRIMARY KEY (day, source, medium, campaign, landing)
);

CREATE TABLE IF NOT EXISTS analytics_conversions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind TEXT NOT NULL CHECK (kind IN ('signup', 'order')),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    service_id UUID REFERENCES services(id) ON DELETE SET NULL,
    product_id UUID REFERENCES products(id) ON DELETE SET NULL,
    source TEXT NOT NULL,
    medium TEXT NOT NULL,
    campaign TEXT NOT NULL,
    amount_net NUMERIC(12,2) NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_analytics_conversions_created ON analytics_conversions (created_at);
CREATE INDEX IF NOT EXISTS idx_analytics_conversions_customer ON analytics_conversions (customer_id);
-- One sign-up record per customer.
CREATE UNIQUE INDEX IF NOT EXISTS idx_analytics_conversions_signup
    ON analytics_conversions (customer_id) WHERE kind = 'signup';
