-- Migration 0053: Mark only Nodvard Deck as featured in OCD App Store by default

ALTER TABLE ocd_app_templates
    ALTER COLUMN featured SET DEFAULT false;

UPDATE ocd_app_templates
SET featured = (slug = 'nodvard-deck'),
    updated_at = now();
