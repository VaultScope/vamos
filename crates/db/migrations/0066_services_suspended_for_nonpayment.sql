-- Marks services the billing job suspended for an overdue invoice, so paying that invoice can
-- bring them back automatically. Services suspended by staff (abuse, manual holds) stay off.
ALTER TABLE services ADD COLUMN IF NOT EXISTS suspended_for_nonpayment BOOLEAN NOT NULL DEFAULT false;
