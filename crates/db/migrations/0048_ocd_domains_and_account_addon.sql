-- Migration 0048: OCD Explicit Subdomain & Custom Domain Routing + Account-Level Domain Add-On (€1.99/mo per Account)
-- Also updates OCD product specs to Shared vCPU & Shared RAM.

CREATE TABLE IF NOT EXISTS ocd_domain_addons (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL UNIQUE REFERENCES customers(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'active',
    price_eur NUMERIC(10,2) NOT NULL DEFAULT 1.99,
    extra_subdomains INT NOT NULL DEFAULT 5,
    unlimited_custom_domains BOOLEAN NOT NULL DEFAULT true,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT false,
    next_due TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '1 month'),
    stripe_payment_intent_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ocd_domain_addons_customer ON ocd_domain_addons(customer_id);

CREATE TABLE IF NOT EXISTS ocd_domains (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    domain TEXT NOT NULL UNIQUE,
    domain_type TEXT NOT NULL DEFAULT 'vaultscope_subdomain',
    target_port INT NOT NULL DEFAULT 80,
    verification_token TEXT NOT NULL,
    verification_record_type TEXT NOT NULL DEFAULT 'TXT',
    verification_record_name TEXT NOT NULL,
    verification_record_value TEXT NOT NULL,
    routing_target TEXT NOT NULL DEFAULT 'fsn1.ocd.vaultscope.de',
    dns_verified BOOLEAN NOT NULL DEFAULT false,
    tls_status TEXT NOT NULL DEFAULT 'pending_verification',
    verified_at TIMESTAMPTZ,
    last_checked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ocd_domains_customer ON ocd_domains(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ocd_domains_service ON ocd_domains(service_id);

-- Update OCD Compute Plan specs to explicitly market Shared vCPU & Shared RAM + 1 Free Subdomain Slot
UPDATE products
SET specs = jsonb_set(
    jsonb_set(
        jsonb_set(
            specs,
            '{cpu}',
            '"1 vCPU (Shared)"'::jsonb,
            true
        ),
        '{ram}',
        '"1 GB RAM (Shared)"'::jsonb,
        true
    ),
    '{runtime}',
    '"Pelican Panel (ocd.vaultscope.de)"'::jsonb,
    true
),
updated_at = now()
WHERE target = 'ocd-starter' AND LOWER(category) IN ('odp', 'ocd');

UPDATE products
SET specs = jsonb_set(
    jsonb_set(
        jsonb_set(
            specs,
            '{cpu}',
            '"2 vCPU (Shared)"'::jsonb,
            true
        ),
        '{ram}',
        '"4 GB RAM (Shared)"'::jsonb,
        true
    ),
    '{runtime}',
    '"Pelican Panel (ocd.vaultscope.de)"'::jsonb,
    true
),
updated_at = now()
WHERE target = 'ocd-standard' AND LOWER(category) IN ('odp', 'ocd');

UPDATE products
SET specs = jsonb_set(
    jsonb_set(
        jsonb_set(
            specs,
            '{cpu}',
            '"4 vCPU (Shared)"'::jsonb,
            true
        ),
        '{ram}',
        '"8 GB RAM (Shared)"'::jsonb,
        true
    ),
    '{runtime}',
    '"Pelican Panel (ocd.vaultscope.de)"'::jsonb,
    true
),
updated_at = now()
WHERE target = 'ocd-pro' AND LOWER(category) IN ('odp', 'ocd');
