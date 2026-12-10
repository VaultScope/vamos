-- Live egg tests on 2026-12-09 showed two orderable Managed Cloud apps that never work:
-- RethinkDB's egg installs no binary (the server never starts), and the generic
-- "docker-container" egg only serves a placeholder page instead of the chosen image.
-- Stop selling them on managed hosting until the eggs are fixed. BYO export is unaffected.
UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb)
        || '{"managed_unavailable": "its server image is being repaired"}'::jsonb,
    updated_at = now()
WHERE slug IN ('rethinkdb', 'docker-container');
