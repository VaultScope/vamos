-- Migration 0049: Add Cloudflare DNS Record ID tracking to ocd_domains
ALTER TABLE ocd_domains ADD COLUMN IF NOT EXISTS cloudflare_record_id TEXT;
