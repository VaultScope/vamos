-- Migration 0050: Register Nodvard Deck Pelican Egg (a891236f-5c8c-46ba-ba10-e2cf071739d1, ID 32) in OCD App Store

INSERT INTO ocd_app_templates (
    slug, name, category, description, description_de, image_repo, default_tag, default_port,
    spdx_license, license_tier, source_code_url, is_first_party, allow_managed_commercial, allow_byo_vps,
    min_cpu_cores, min_ram_mb, min_disk_gb, env_schema, volumes_schema, compose_template, featured
) VALUES (
    'nodvard-deck',
    'Nodvard Deck',
    'Project Management',
    'Nodvard Deck for Pelican. Runs rootless and persists all application data under /home/container.',
    'Nodvard Deck für Pelican. Läuft ohne Root-Rechte und speichert alle Daten persistent unter /home/container.',
    'ghcr.io/nodvard/deck-pelican',
    'test',
    8000,
    'MIT',
    'osi_permissive',
    'https://nodvard.de',
    false,
    true,
    true,
    1.0,
    1024,
    10,
    '[
        {"key":"NODVARD_DECK_TIMEZONE","label":"Timezone","default":"Europe/Berlin"},
        {"key":"NODVARD_DECK_TRUSTED_PROXIES","label":"Trusted Proxies","default":""},
        {"key":"NODVARD_DECK_COOKIE_SECURE","label":"Secure Cookies (0 or 1)","default":""}
    ]'::jsonb,
    '[{"name":"nodvard_deck_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_uuid":"a891236f-5c8c-46ba-ba10-e2cf071739d1","pelican_egg_id":32}'::jsonb,
    true
)
ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    category = EXCLUDED.category,
    description = EXCLUDED.description,
    description_de = EXCLUDED.description_de,
    image_repo = EXCLUDED.image_repo,
    default_tag = EXCLUDED.default_tag,
    default_port = EXCLUDED.default_port,
    env_schema = EXCLUDED.env_schema,
    volumes_schema = EXCLUDED.volumes_schema,
    compose_template = EXCLUDED.compose_template,
    updated_at = now();
