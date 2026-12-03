-- Migration 0054: Fix broken OCI image tags, align OCD specs to Enterprise HDD,
-- record Nodvard Deck's special PolyForm-Noncommercial commercial license,
-- remove Pelican Game Eggs / proprietary game hosting from Managed Cloud, and restrict
-- Managed Cloud deployment to templates backed by verified Pelican Eggs on ocd.vaultscope.de.

-- 1. Ensure OCD plans advertise Enterprise HDD instead of NVMe
UPDATE products
SET specs = jsonb_set(
        specs,
        '{disk}',
        to_jsonb(replace(specs->>'disk', 'NVMe', 'Enterprise HDD'))
    )
WHERE category IN ('odp', 'ocd')
  AND specs ? 'disk'
  AND specs->>'disk' LIKE '%NVMe%';

-- 2. Fix invalid / unreachable upstream OCI image references verified via registry v2 manifests
UPDATE ocd_app_templates
SET image_repo = 'ghcr.io/toeverything/affine',
    default_tag = 'stable',
    updated_at = now()
WHERE slug = 'AFFiNE';

UPDATE ocd_app_templates
SET image_repo = 'directus/directus',
    default_tag = '11.4.0',
    spdx_license = 'BSL-1.1',
    license_tier = 'byo_only_restricted',
    allow_managed_commercial = false,
    updated_at = now()
WHERE slug = 'directus';

UPDATE ocd_app_templates
SET image_repo = 'mattermost/focalboard',
    default_tag = '7.11.4',
    updated_at = now()
WHERE slug = 'focalboard';

-- 3. Nodvard Deck: PolyForm-Noncommercial-1.0.0 with VaultScope special commercial maintainer license
UPDATE ocd_app_templates
SET spdx_license = 'PolyForm-Noncommercial-1.0.0',
    license_tier = 'licensed_commercial',
    allow_managed_commercial = true,
    allow_byo_vps = true,
    description = 'Nodvard Deck for Pelican. Runs rootless under /home/container. Licensed under PolyForm-Noncommercial-1.0.0; VaultScope holds a special commercial license with the maintainers permitting managed hosting for business and regular clients.',
    description_de = 'Nodvard Deck für Pelican. Läuft rootless unter /home/container. Lizenziert unter PolyForm-Noncommercial-1.0.0; VaultScope verfügt über eine spezielle kommerzielle Lizenzvereinbarung mit den Entwicklern für geschäftliche und private Kunden.',
    compose_template = '{"pelican_egg_uuid":"a891236f-5c8c-46ba-ba10-e2cf071739d1","pelican_egg_id":32,"commercial_license_grant":true,"commercial_license_holder":"VaultScope"}'::jsonb,
    updated_at = now()
WHERE slug = 'nodvard-deck';

-- 4. Disable Pelican Game Eggs & proprietary game server EULAs on Managed Cloud (BYO VPS Export Only)
UPDATE ocd_app_templates
SET spdx_license = 'Proprietary-EULA',
    license_tier = 'byo_only_restricted',
    allow_managed_commercial = false,
    updated_at = now()
WHERE slug IN ('factorio-server', 'terraria-tshock', 'valheim-server');

UPDATE ocd_app_templates
SET spdx_license = 'GPL-3.0-only (Mojang-EULA)',
    license_tier = 'byo_only_restricted',
    allow_managed_commercial = false,
    updated_at = now()
WHERE slug = 'papermc';

UPDATE ocd_app_templates
SET license_tier = 'byo_only_restricted',
    allow_managed_commercial = false,
    updated_at = now()
WHERE slug = 'minetest-luanti';

-- 5. Keep Managed Commercial Cloud enabled ONLY on templates verified with working,
-- license-compliant Pelican runtime Eggs on ocd.vaultscope.de; mark remaining templates
-- (placeholders or non-commercial/BSL/proprietary EULAs) as BYO VPS Export Only.
UPDATE ocd_app_templates
SET allow_managed_commercial = (
        slug IN (
            'nodvard-deck',
            'uptime-kuma',
            'forgejo',
            'pocketbase',
            'ntfy',
            'caddy',
            'postgres',
            'mariadb'
        )
    ),
    updated_at = now();
