-- Migrate OCD application templates, domain routing defaults, and showcase records
-- from legacy *.ocd.vaultscope.de to *.vaultscope.dev while keeping ocd.vaultscope.de
-- exclusively as the Pelican Panel URL.

UPDATE ocd_app_templates
SET env_schema = REPLACE(env_schema::text, '.ocd.vaultscope.de', '.vaultscope.dev')::jsonb,
    updated_at = NOW()
WHERE env_schema::text LIKE '%.ocd.vaultscope.de%';

ALTER TABLE ocd_domains
    ALTER COLUMN routing_target SET DEFAULT 'fsn1.vaultscope.dev';

UPDATE ocd_domains
SET routing_target = REPLACE(routing_target, 'fsn1.ocd.vaultscope.de', 'fsn1.vaultscope.dev'),
    verification_record_value = REPLACE(verification_record_value, 'fsn1.ocd.vaultscope.de', 'fsn1.vaultscope.dev'),
    updated_at = NOW()
WHERE routing_target LIKE '%fsn1.ocd.vaultscope.de%'
   OR verification_record_value LIKE '%fsn1.ocd.vaultscope.de%';

UPDATE ocd_domains
SET domain = REPLACE(domain, '.ocd.vaultscope.de', '.vaultscope.dev'),
    verification_record_name = REPLACE(verification_record_name, '.ocd.vaultscope.de', '.vaultscope.dev'),
    updated_at = NOW()
WHERE domain LIKE '%.ocd.vaultscope.de';

UPDATE services
SET hostname = REPLACE(hostname, '.ocd.vaultscope.de', '.vaultscope.dev'),
    config = REPLACE(config::text, '.ocd.vaultscope.de', '.vaultscope.dev')::jsonb,
    updated_at = NOW()
WHERE ocd_template_slug IS NOT NULL
  AND (hostname LIKE '%.ocd.vaultscope.de' OR config::text LIKE '%.ocd.vaultscope.de%');
