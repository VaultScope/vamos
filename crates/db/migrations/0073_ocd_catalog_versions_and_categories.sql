-- OCD catalog clean-up before launch.
--
-- 1. Apps that can't run on managed hosting leave the catalog instead of sitting there hidden:
--    RethinkDB (its download server is gone) and custom multi-container Compose stacks
--    (Pelican runs one container per server).
-- 2. The single-binary apps move to the "VaultScope Apps" egg
--    (deploy/pelican/eggs/egg-vaultscope-apps.json), which installs a chosen release, so new
--    servers get the latest release and existing ones can be updated in place.
-- 3. 33 categories become 10.
-- 4. Catalog settings the apps never read (no egg variable behind them) are removed, so the
--    order form only offers settings that take effect.
-- 5. A table caches the latest upstream release of each app.

DELETE FROM ocd_app_templates WHERE slug IN ('rethinkdb', 'custom-compose');

-- 2. VaultScope Apps egg.
UPDATE ocd_app_templates
SET compose_template = (COALESCE(compose_template, '{}'::jsonb) - 'pelican_egg_id' - 'managed_unavailable')
        || jsonb_build_object(
            'pelican_egg_uuid', '6f1d3c2a-8b47-4e59-9a1c-5d7e2b4f8a30',
            'version_source', CASE slug
                WHEN 'forgejo' THEN '{"kind":"release","host":"codeberg","repo":"forgejo/forgejo"}'::jsonb
                WHEN 'gitea' THEN '{"kind":"release","host":"github","repo":"go-gitea/gitea"}'::jsonb
                WHEN 'pocketbase' THEN '{"kind":"release","host":"github","repo":"pocketbase/pocketbase"}'::jsonb
                WHEN 'filebrowser' THEN '{"kind":"release","host":"github","repo":"filebrowser/filebrowser"}'::jsonb
                WHEN 'ntfy' THEN '{"kind":"release","host":"github","repo":"binwiederhier/ntfy"}'::jsonb
                WHEN 'caddy' THEN '{"kind":"release","host":"github","repo":"caddyserver/caddy"}'::jsonb
                WHEN 'uptime-kuma' THEN '{"kind":"release","host":"github","repo":"louislam/uptime-kuma"}'::jsonb
                ELSE '{"kind":"fixed"}'::jsonb
            END),
    image_repo = CASE WHEN slug = 'uptime-kuma' THEN 'ghcr.io/pelican-eggs/yolks' ELSE 'ghcr.io/parkervcp/yolks' END,
    default_tag = CASE WHEN slug = 'uptime-kuma' THEN 'nodejs_22' ELSE 'debian' END,
    updated_at = now()
WHERE slug IN ('forgejo', 'gitea', 'pocketbase', 'filebrowser', 'ntfy', 'caddy', 'uptime-kuma', 'docker-container');

-- 3. Categories.
UPDATE ocd_app_templates
SET category = CASE
        WHEN category IN ('Developer Runtimes') THEN 'Developer Runtimes'
        WHEN category IN ('Databases & Cache', 'Relational Database', 'In-Memory Cache & KV', 'Analytics Database',
                          'AI & Vector Search', 'Search Engine', 'No-Code Database') THEN 'Databases & Search'
        WHEN category IN ('Git & Actions CI', 'Backend-as-a-Service', 'Headless CMS & BaaS') THEN 'Developer Tools'
        WHEN category IN ('Edge Ingress TLS', 'Encrypted Tunnel') THEN 'Web & Networking'
        WHEN category IN ('Observability', 'Status Monitoring', 'Metrics TSDB') THEN 'Monitoring & Analytics'
        WHEN category IN ('Knowledge Base & Wiki', 'Project Management', 'Document Archive', 'Headless Publishing',
                          'Encrypted Messaging') THEN 'Productivity & Content'
        WHEN category IN ('Cloud & WebDAV', 'Media Streaming', 'Photo & AI Backup') THEN 'Files & Media'
        WHEN category IN ('AI & Local LLMs', 'Workflow Automation', 'Discord Automation', 'Smart Home Core') THEN 'Automation & AI'
        WHEN category IN ('Identity & OIDC', 'Password Vault') THEN 'Security & Identity'
        WHEN category IN ('Game Server JVM') THEN 'Game Servers'
        ELSE category
    END,
    updated_at = now();

-- 4. Settings without an egg variable behind them. MariaDB's user, password and database stay:
--    the connector builds the first-boot SQL from them.
UPDATE ocd_app_templates t
SET env_schema = COALESCE((
        SELECT jsonb_agg(e ORDER BY ord)
        FROM jsonb_array_elements(t.env_schema) WITH ORDINALITY AS x(e, ord)
        WHERE NOT (
            (t.slug = 'forgejo' AND e->>'key' IN ('ROOT_URL', 'USER_UID', 'USER_GID'))
            OR (t.slug = 'pocketbase' AND e->>'key' = 'PB_ENCRYPTION_KEY')
            OR (t.slug = 'uptime-kuma' AND e->>'key' = 'UPTIME_KUMA_DISABLE_FRAME_SAMEORIGIN')
            OR (t.slug = 'ntfy' AND e->>'key' = 'NTFY_BASE_URL')
            OR (t.slug = 'mariadb' AND e->>'key' = 'MARIADB_ROOT_PASSWORD')
            OR (e->>'key' IN ('OCD_APP_SLUG', 'APP_VERSION'))
        )
    ), '[]'::jsonb),
    updated_at = now()
WHERE jsonb_typeof(t.env_schema) = 'array';

-- 5. Latest upstream release per app, refreshed by the API every few hours.
CREATE TABLE IF NOT EXISTS ocd_app_versions (
    slug TEXT PRIMARY KEY,
    latest_version TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    checked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
