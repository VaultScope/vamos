-- Custom multi-container Compose stacks only run on the customer's own server (BYO); the order
-- API already refuses them on managed hosting, so stop listing them there.
UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb)
        || '{"managed_unavailable": "multi-container stacks need your own server"}'::jsonb,
    updated_at = now()
WHERE slug = 'custom-compose';
