-- Migration 0052: Allow locking a partner campaign to a specific OCD Pelican Egg UUID / App Template slug

ALTER TABLE partners
    ADD COLUMN IF NOT EXISTS ocd_egg_uuid TEXT,
    ADD COLUMN IF NOT EXISTS ocd_template_slug TEXT;
