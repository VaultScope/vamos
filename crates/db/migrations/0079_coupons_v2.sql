-- Coupons: product/category locks, per-customer limits, first-order-only, validity window,
-- minimum order, and how long the discount lasts (first invoice, N billing periods, forever).
-- Discounts are always computed by the API; Stripe only sees the final amount.

ALTER TABLE coupons
    ADD COLUMN IF NOT EXISTS description TEXT,
    ADD COLUMN IF NOT EXISTS starts_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS product_ids UUID[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS categories TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS per_customer_limit INTEGER,
    ADD COLUMN IF NOT EXISTS first_order_only BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS min_order_net NUMERIC(12,2),
    ADD COLUMN IF NOT EXISTS duration TEXT NOT NULL DEFAULT 'once',
    ADD COLUMN IF NOT EXISTS duration_cycles INTEGER;

ALTER TABLE coupons DROP CONSTRAINT IF EXISTS coupons_v2_valid;
ALTER TABLE coupons ADD CONSTRAINT coupons_v2_valid CHECK (
    discount_value > 0
    AND (discount_type <> 'percentage' OR discount_value <= 100)
    AND (usage_limit IS NULL OR usage_limit > 0)
    AND usage_count >= 0
    AND (per_customer_limit IS NULL OR per_customer_limit > 0)
    AND (min_order_net IS NULL OR min_order_net >= 0)
    AND duration IN ('once', 'repeating', 'forever')
    AND (
        (duration = 'repeating' AND duration_cycles BETWEEN 2 AND 120)
        OR (duration <> 'repeating' AND duration_cycles IS NULL)
    )
    AND (starts_at IS NULL OR expires_at IS NULL OR starts_at < expires_at)
);

-- Codes are matched case-insensitively.
CREATE UNIQUE INDEX IF NOT EXISTS idx_coupons_code_upper ON coupons (upper(code));

-- Every use of a coupon. `reserved` rows hold a use while a customer pays (counted until
-- expires_at), `applied` rows are completed orders, `released` rows gave the use back.
-- Renewal discounts are logged with kind = 'renewal' and never count against limits.
CREATE TABLE IF NOT EXISTS coupon_redemptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    coupon_id UUID NOT NULL REFERENCES coupons(id) ON DELETE RESTRICT,
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    product_id UUID REFERENCES products(id) ON DELETE SET NULL,
    service_id UUID REFERENCES services(id) ON DELETE SET NULL,
    invoice_id UUID REFERENCES invoices(id) ON DELETE SET NULL,
    payment_intent_id TEXT UNIQUE,
    code TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'order' CHECK (kind IN ('order', 'renewal')),
    status TEXT NOT NULL CHECK (status IN ('reserved', 'applied', 'released')),
    discount_net NUMERIC(12,2) NOT NULL CHECK (discount_net >= 0),
    expires_at TIMESTAMPTZ,
    applied_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_coupon ON coupon_redemptions (coupon_id, status);
CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_customer ON coupon_redemptions (customer_id, coupon_id);

-- The discount a service keeps on renewals, copied at order time so later coupon edits
-- never change what an existing customer was promised. NULL cycles = forever.
ALTER TABLE services
    ADD COLUMN IF NOT EXISTS coupon_id UUID REFERENCES coupons(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS coupon_code TEXT,
    ADD COLUMN IF NOT EXISTS coupon_discount_type coupon_discount_type,
    ADD COLUMN IF NOT EXISTS coupon_discount_value NUMERIC(10,2),
    ADD COLUMN IF NOT EXISTS coupon_cycles_remaining INTEGER;
