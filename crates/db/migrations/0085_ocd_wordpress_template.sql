-- WordPress in the OCD catalog.
--
-- Runs on the "VaultScope Apps" egg (deploy/pelican/eggs/egg-vaultscope-apps.json, slug
-- `wordpress`): WordPress core from wordpress.org on FrankenPHP (PHP + Caddy in one static
-- binary). With WORDPRESS_DB_HOST empty the site uses SQLite through the official "SQLite
-- Database Integration" plugin, so one server is a complete site on every tier; with it set,
-- WordPress uses that MySQL/MariaDB server (e.g. a MariaDB OCD app or a Pelican database).
-- Updates reinstall the core and keep wp-content/, wp-config.php and data/.
--
-- Not offered for BYO export: the portable bundle is built from image_repo, and the shared
-- Pelican yolk image doesn't run WordPress on its own.

INSERT INTO ocd_app_templates (
    slug, name, category, description, description_de, image_repo, default_tag, default_port,
    spdx_license, license_tier, source_code_url, is_first_party, allow_managed_commercial, allow_byo_vps,
    min_cpu_cores, min_ram_mb, min_disk_gb, env_schema, volumes_schema, compose_template, featured
) VALUES (
    'wordpress',
    'WordPress',
    'Productivity & Content',
    'The world''s most used CMS for websites and blogs, on PHP 8.6 with FrankenPHP. Works on its own with SQLite, or with your MySQL/MariaDB server. Free subdomain with HTTPS, one-click core updates.',
    'Das meistgenutzte CMS für Websites und Blogs, auf PHP 8.6 mit FrankenPHP. Läuft eigenständig mit SQLite oder mit Ihrem MySQL/MariaDB-Server. Kostenlose Subdomain mit HTTPS, Core-Updates per Klick.',
    'ghcr.io/parkervcp/yolks',
    'debian',
    8080,
    'GPL-2.0-or-later',
    'osi_copyleft',
    'https://github.com/WordPress/WordPress',
    false,
    true,
    false,
    1.0,
    512,
    5,
    '[
        {"key":"WORDPRESS_DB_HOST","label":"MySQL/MariaDB host","default":"","help":"Leave empty to use SQLite on this server. To use MySQL or MariaDB, enter host or host:port."},
        {"key":"WORDPRESS_DB_NAME","label":"Database name","default":"","help":"Only used with a MySQL/MariaDB host."},
        {"key":"WORDPRESS_DB_USER","label":"Database user","default":"","help":"Only used with a MySQL/MariaDB host."},
        {"key":"WORDPRESS_DB_PASSWORD","label":"Database password","secret":true,"help":"Only used with a MySQL/MariaDB host."}
    ]'::jsonb,
    '[{"name":"wordpress_site","mount":"/home/container"}]'::jsonb,
    '{
        "pelican_egg_uuid": "6f1d3c2a-8b47-4e59-9a1c-5d7e2b4f8a30",
        "version_source": {"kind": "release", "host": "wordpress", "repo": "WordPress/WordPress"},
        "tier_verification": {
            "verified_min_tier": "starter",
            "failed_tiers": [],
            "tests_run": 212,
            "tested_at": "2026-12-16",
            "tested_versions": {"wordpress": "7.1.1 -> 7.2", "frankenphp": "1.14.1", "php": "8.6.0"},
            "summary": "Verified on the FSN1 Pelican node with each tier''s limits: install, web installer, login, REST API, media upload with thumbnails, pretty permalinks, plugin install, WordPress''s own auto-update, restart through Wings and an update from 7.1.1 to 7.2. Uncached, 20 concurrent users from outside: Starter 19 req/s (408 MB RAM peak), Standard 33 req/s, Pro 62 req/s. Also verified locally with an external MariaDB 11.4.",
            "summary_de": "Auf dem Pelican-Node FSN1 mit den Limits jedes Tarifs verifiziert: Installation, Web-Installer, Login, REST-API, Medien-Upload mit Vorschaubildern, Permalinks, Plugin-Installation, WordPress-Auto-Update, Neustart über Wings und Update von 7.1.1 auf 7.2. Ungecacht, 20 gleichzeitige Nutzer von außen: Starter 19 Anfragen/s (408 MB RAM-Spitze), Standard 33/s, Pro 62/s. Lokal auch mit externem MariaDB 11.4 verifiziert."
        }
    }'::jsonb,
    false
)
ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    category = EXCLUDED.category,
    description = EXCLUDED.description,
    description_de = EXCLUDED.description_de,
    image_repo = EXCLUDED.image_repo,
    default_tag = EXCLUDED.default_tag,
    default_port = EXCLUDED.default_port,
    spdx_license = EXCLUDED.spdx_license,
    license_tier = EXCLUDED.license_tier,
    source_code_url = EXCLUDED.source_code_url,
    allow_managed_commercial = EXCLUDED.allow_managed_commercial,
    allow_byo_vps = EXCLUDED.allow_byo_vps,
    min_cpu_cores = EXCLUDED.min_cpu_cores,
    min_ram_mb = EXCLUDED.min_ram_mb,
    min_disk_gb = EXCLUDED.min_disk_gb,
    env_schema = EXCLUDED.env_schema,
    volumes_schema = EXCLUDED.volumes_schema,
    compose_template = EXCLUDED.compose_template,
    updated_at = now();
