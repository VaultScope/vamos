-- Migration 0058: Partner campaigns can bundle a time-limited add-on grant.
-- The grant is bound to the partner-claimed service: it ends at the earlier of
-- `expires_at` or the moment that service is terminated / deleted.

ALTER TABLE partners
    ADD COLUMN IF NOT EXISTS addon_grant_type TEXT,
    ADD COLUMN IF NOT EXISTS addon_grant_months INT;

ALTER TABLE partners
    DROP CONSTRAINT IF EXISTS partners_addon_grant_months_check;
ALTER TABLE partners
    ADD CONSTRAINT partners_addon_grant_months_check
    CHECK (addon_grant_months IS NULL OR addon_grant_months BETWEEN 1 AND 12);

CREATE TABLE IF NOT EXISTS partner_addon_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    service_id UUID NOT NULL UNIQUE REFERENCES services(id) ON DELETE CASCADE,
    partner_id UUID REFERENCES partners(id) ON DELETE SET NULL,
    addon_type TEXT NOT NULL DEFAULT 'ocd_domain',
    extra_subdomains INT NOT NULL DEFAULT 5,
    unlimited_custom_domains BOOLEAN NOT NULL DEFAULT true,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_partner_addon_grants_customer
    ON partner_addon_grants(customer_id, expires_at DESC);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vaultscope') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE partner_addon_grants TO vaultscope;
    END IF;
END
$$;
