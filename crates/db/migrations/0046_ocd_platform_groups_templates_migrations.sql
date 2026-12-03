-- Migration 0046: OCD (One-Click Deploy) Platform — Docker App Store, OCD Groups, Target VPS Nodes & Universal Migrations

CREATE TABLE IF NOT EXISTS ocd_app_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    description_de TEXT NOT NULL DEFAULT '',
    image_repo TEXT NOT NULL,
    default_tag TEXT NOT NULL,
    default_port INT NOT NULL DEFAULT 80,
    spdx_license TEXT NOT NULL,
    license_tier TEXT NOT NULL DEFAULT 'osi_permissive',
    source_code_url TEXT NOT NULL DEFAULT '',
    is_first_party BOOLEAN NOT NULL DEFAULT false,
    allow_managed_commercial BOOLEAN NOT NULL DEFAULT true,
    allow_byo_vps BOOLEAN NOT NULL DEFAULT true,
    min_cpu_cores NUMERIC(4,2) NOT NULL DEFAULT 1.0,
    min_ram_mb INT NOT NULL DEFAULT 1024,
    min_disk_gb INT NOT NULL DEFAULT 10,
    env_schema JSONB NOT NULL DEFAULT '[]'::jsonb,
    volumes_schema JSONB NOT NULL DEFAULT '[]'::jsonb,
    compose_template JSONB NOT NULL DEFAULT '{}'::jsonb,
    featured BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ocd_target_nodes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    node_type TEXT NOT NULL DEFAULT 'external_vps',
    linked_service_id UUID REFERENCES services(id) ON DELETE SET NULL,
    host_ip TEXT NOT NULL,
    ssh_port INT NOT NULL DEFAULT 22,
    ssh_user TEXT NOT NULL DEFAULT 'root',
    encrypted_ssh_key TEXT,
    bootstrap_token_hash TEXT,
    status TEXT NOT NULL DEFAULT 'ready',
    docker_version TEXT NOT NULL DEFAULT '27.3.1',
    last_checked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ocd_target_nodes_customer ON ocd_target_nodes(customer_id);

CREATE TABLE IF NOT EXISTS ocd_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    network_name TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'managed',
    target_node_id UUID REFERENCES ocd_target_nodes(id) ON DELETE SET NULL,
    shared_env JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(customer_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_ocd_groups_customer ON ocd_groups(customer_id);

CREATE TABLE IF NOT EXISTS ocd_migrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    service_ids UUID[] NOT NULL DEFAULT '{}',
    group_ids UUID[] NOT NULL DEFAULT '{}',
    source_target TEXT NOT NULL DEFAULT 'managed',
    destination_type TEXT NOT NULL,
    destination_node_id UUID REFERENCES ocd_target_nodes(id) ON DELETE SET NULL,
    include_volumes BOOLEAN NOT NULL DEFAULT true,
    cutover_ingress BOOLEAN NOT NULL DEFAULT true,
    status TEXT NOT NULL DEFAULT 'queued',
    progress_pct INT NOT NULL DEFAULT 0,
    logs TEXT NOT NULL DEFAULT '',
    bundle_manifest JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_ocd_migrations_customer ON ocd_migrations(customer_id, created_at DESC);

ALTER TABLE services
    ADD COLUMN IF NOT EXISTS ocd_group_id UUID REFERENCES ocd_groups(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS ocd_template_slug TEXT,
    ADD COLUMN IF NOT EXISTS ocd_target_node_id UUID REFERENCES ocd_target_nodes(id) ON DELETE SET NULL;

-- Seed License-Compliant Docker App Store Templates
INSERT INTO ocd_app_templates (
    slug, name, category, description, description_de, image_repo, default_tag, default_port,
    spdx_license, license_tier, source_code_url, is_first_party, allow_managed_commercial, allow_byo_vps,
    min_cpu_cores, min_ram_mb, min_disk_gb, env_schema, volumes_schema, featured
) VALUES
(
    'nextcloud', 'Nextcloud Hub', 'Cloud & WebDAV',
    'Self-hosted file sync, collaborative office documents, calendar, and WebDAV cloud storage.',
    'Self-Hosted Datei-Sync, kollaborative Dokumente, Kalender und WebDAV Cloud-Speicher.',
    'nextcloud', '29-apache', 80,
    'AGPL-3.0-or-later', 'osi_copyleft', 'https://github.com/nextcloud/server', false, true, true,
    2.0, 2048, 25,
    '[{"key":"NEXTCLOUD_ADMIN_USER","label":"Admin Username","default":"admin"},{"key":"NEXTCLOUD_ADMIN_PASSWORD","label":"Admin Password","secret":true},{"key":"NEXTCLOUD_TRUSTED_DOMAINS","label":"Trusted Domains","default":"localhost"}]'::jsonb,
    '[{"name":"nextcloud_data","mount":"/var/www/html"}]'::jsonb, true
),
(
    'vaultwarden', 'Vaultwarden', 'Password Vault',
    'Lightweight Rust-powered Bitwarden-compatible password and passkey manager server.',
    'Leichtgewichtiger Rust-basierter Bitwarden-kompatibler Passwort- und Passkey-Server.',
    'vaultwarden/server', '1.32.5', 80,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/dani-garcia/vaultwarden', false, true, true,
    1.0, 512, 5,
    '[{"key":"SIGNUPS_ALLOWED","label":"Allow Signups","default":"true"},{"key":"ADMIN_TOKEN","label":"Admin Portal Token","secret":true},{"key":"WEBSOCKET_ENABLED","label":"Enable WebSocket","default":"true"}]'::jsonb,
    '[{"name":"vaultwarden_data","mount":"/data"}]'::jsonb, true
),
(
    'immich', 'Immich Photos', 'Photo & AI Backup',
    'High-performance self-hosted photo and video backup with facial recognition and mobile apps.',
    'Hochperformantes Foto- und Video-Backup mit KI-Suche und mobilen Apps.',
    'ghcr.io/immich-app/immich-server', 'v1.118.2', 2283,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/immich-app/immich', false, true, true,
    2.0, 4096, 40,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"},{"key":"IMMICH_TELEMETRY_INCLUDE","label":"Telemetry","default":"none"}]'::jsonb,
    '[{"name":"immich_upload","mount":"/usr/src/app/upload"}]'::jsonb, true
),
(
    'forgejo', 'Forgejo Git', 'Git & Actions CI',
    'Community-governed lightweight Git forge with pull requests, packages, and Forgejo Actions CI/CD.',
    'Leichtgewichtige Git-Plattform mit Pull Requests, Package Registry und Actions CI/CD.',
    'codeberg.org/forgejo/forgejo', '10-rootless', 3000,
    'GPL-3.0-or-later', 'osi_copyleft', 'https://codeberg.org/forgejo/forgejo', false, true, true,
    1.0, 1024, 15,
    '[{"key":"USER_UID","label":"Container UID","default":"1000"},{"key":"FORGEJO__server__ROOT_URL","label":"Public URL","default":"https://git.ocd.vaultscope.de"}]'::jsonb,
    '[{"name":"forgejo_data","mount":"/var/lib/gitea"}]'::jsonb, true
),
(
    'postgres', 'PostgreSQL', 'Relational Database',
    'Enterprise-grade ACID relational database with JSONB, pgvector, and automated point-in-time dumps.',
    'Enterprise-fähige relationale SQL-Datenbank mit JSONB, pgvector und automatisierten Backups.',
    'postgres', '16-alpine', 5432,
    'PostgreSQL', 'osi_permissive', 'https://github.com/postgres/postgres', false, true, true,
    1.0, 1024, 20,
    '[{"key":"POSTGRES_USER","label":"Superuser Name","default":"vaultscope"},{"key":"POSTGRES_PASSWORD","label":"Database Password","secret":true},{"key":"POSTGRES_DB","label":"Default Database","default":"appdb"}]'::jsonb,
    '[{"name":"postgres_data","mount":"/var/lib/postgresql/data"}]'::jsonb, true
),
(
    'uptime-kuma', 'Uptime Kuma', 'Status Monitoring',
    'Self-hosted monitoring tool for HTTP(s), TCP, DNS, Docker containers, and public status pages.',
    'Self-Hosted Monitoring für HTTP(s), TCP, DNS, Docker-Container und öffentliche Statusseiten.',
    'louislam/uptime-kuma', '1.23.15', 3001,
    'MIT', 'osi_permissive', 'https://github.com/louislam/uptime-kuma', false, true, true,
    1.0, 512, 5,
    '[{"key":"UPTIME_KUMA_DISABLE_FRAME_SAMEORIGIN","label":"Allow Status Embed","default":"0"}]'::jsonb,
    '[{"name":"uptime_kuma_data","mount":"/app/data"}]'::jsonb, true
),
(
    'jellyfin', 'Jellyfin Media', 'Media Streaming',
    'Free software media system that puts you in control of managing and streaming your media without tracking.',
    'Freies Mediensystem zur Verwaltung und zum Streaming Ihrer Medien ohne Telemetrie.',
    'jellyfin/jellyfin', '10.10.3', 8096,
    'GPL-2.0-only', 'osi_copyleft', 'https://github.com/jellyfin/jellyfin', false, true, true,
    2.0, 2048, 30,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[{"name":"jellyfin_config","mount":"/config"},{"name":"jellyfin_media","mount":"/media"}]'::jsonb, true
),
(
    'activepieces', 'Activepieces Workflows', 'Workflow Automation',
    '100% MIT-licensed open-source no-code workflow automation and webhook orchestration platform.',
    '100 % MIT-lizenzierte Open-Source Workflow-Automatisierung und Webhook-Orchestrierung.',
    'ghcr.io/activepieces/activepieces', '0.36.3', 80,
    'MIT', 'osi_permissive', 'https://github.com/activepieces/activepieces', false, true, true,
    1.0, 1536, 10,
    '[{"key":"AP_EXECUTION_MODE","label":"Execution Mode","default":"UNSANDBOXED"},{"key":"AP_TELEMETRY_ENABLED","label":"Telemetry","default":"false"}]'::jsonb,
    '[{"name":"activepieces_data","mount":"/root/.activepieces"}]'::jsonb, true
),
(
    'grafana', 'Grafana OSS', 'Observability',
    'Open-source analytics and interactive observability dashboards for Prometheus, Loki, and PostgreSQL.',
    'Open-Source Observability- und Metrik-Dashboards für Prometheus, Loki und PostgreSQL.',
    'grafana/grafana-oss', '11.3.1', 3000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/grafana/grafana', false, true, true,
    1.0, 1024, 10,
    '[{"key":"GF_SECURITY_ADMIN_USER","label":"Admin Username","default":"admin"},{"key":"GF_SECURITY_ADMIN_PASSWORD","label":"Admin Password","secret":true}]'::jsonb,
    '[{"name":"grafana_data","mount":"/var/lib/grafana"}]'::jsonb, true
),
(
    'papermc', 'PaperMC Server', 'Game Server JVM',
    'High-performance Minecraft Java Edition game server with Aikars JVM flags and plugin support.',
    'Hochperformanter Minecraft Java Edition Gameserver mit Aikar-JVM-Tuning und Plugin-Support.',
    'itzg/minecraft-server', 'java21', 25565,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/PaperMC/Paper', false, true, true,
    2.0, 4096, 20,
    '[{"key":"EULA","label":"Accept Minecraft EULA","default":"TRUE"},{"key":"TYPE","label":"Server Type","default":"PAPER"},{"key":"MEMORY","label":"JVM Heap Size","default":"3G"}]'::jsonb,
    '[{"name":"papermc_data","mount":"/data"}]'::jsonb, true
),
(
    'wireguard', 'WireGuard VPN', 'Encrypted Tunnel',
    'Fast, modern, encrypted kernel VPN tunnel with wg-easy web management UI and QR peer generator.',
    'Moderner verschlüsselter WireGuard-VPN-Tunnel mit Web-UI und QR-Code-Generator.',
    'ghcr.io/wg-easy/wg-easy', '14', 51821,
    'MIT', 'osi_permissive', 'https://github.com/wg-easy/wg-easy', false, true, true,
    1.0, 512, 5,
    '[{"key":"WG_HOST","label":"Public VPN Hostname / IP","default":"vpn.ocd.vaultscope.de"},{"key":"PASSWORD_HASH","label":"Admin Web UI Bcrypt Hash","secret":true}]'::jsonb,
    '[{"name":"wireguard_etc","mount":"/etc/wireguard"}]'::jsonb, true
),
(
    'home-assistant', 'Home Assistant', 'Smart Home Core',
    'Open-source home automation platform that puts local control and privacy first.',
    'Open-Source Smart-Home-Automatisierung mit Fokus auf lokale Kontrolle und Datenschutz.',
    'ghcr.io/home-assistant/home-assistant', '2025.1', 8123,
    'Apache-2.0', 'osi_permissive', 'https://github.com/home-assistant/core', false, true, true,
    1.0, 1024, 10,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[{"name":"homeassistant_config","mount":"/config"}]'::jsonb, true
),
(
    'paperless', 'Paperless-ngx', 'Document Archive',
    'Community-supported document management system that transforms physical scans into a searchable OCR archive.',
    'Dokumentenmanagementsystem mit automatischer OCR-Texterkennung und Volltextsuche.',
    'ghcr.io/paperless-ngx/paperless-ngx', '2.13.5', 8000,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/paperless-ngx/paperless-ngx', false, true, true,
    2.0, 2048, 20,
    '[{"key":"PAPERLESS_OCR_LANGUAGE","label":"OCR Languages","default":"deu+eng"},{"key":"PAPERLESS_TIME_ZONE","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[{"name":"paperless_data","mount":"/usr/src/paperless/data"},{"name":"paperless_media","mount":"/usr/src/paperless/media"}]'::jsonb, true
),
(
    'authentik', 'Authentik SSO', 'Identity & OIDC',
    'Flexible open-source Identity Provider supporting OAuth2, OIDC, SAML, LDAP, and SCIM.',
    'Flexibler Open-Source Identity Provider für OAuth2, OIDC, SAML, LDAP und SCIM.',
    'ghcr.io/goauthentik/server', '2024.12', 9000,
    'MIT', 'osi_permissive', 'https://github.com/goauthentik/authentik', false, true, true,
    2.0, 2048, 15,
    '[{"key":"AUTHENTIK_SECRET_KEY","label":"Authentik Secret Key","secret":true},{"key":"AUTHENTIK_ERROR_REPORTING__ENABLED","label":"Error Reporting","default":"false"}]'::jsonb,
    '[{"name":"authentik_media","mount":"/media"},{"name":"authentik_templates","mount":"/templates"}]'::jsonb, true
),
(
    'traefik', 'Traefik Proxy', 'Edge Ingress TLS',
    'Cloud-native edge router and reverse proxy with automatic Let''s Encrypt TLS and Docker label discovery.',
    'Cloud-nativer Edge-Router und Reverse Proxy mit automatischem Let''s Encrypt TLS.',
    'traefik', 'v3.2', 80,
    'MIT', 'osi_permissive', 'https://github.com/traefik/traefik', false, true, true,
    1.0, 512, 5,
    '[{"key":"TRAEFIK_API_DASHBOARD","label":"Enable Dashboard","default":"true"},{"key":"TRAEFIK_PROVIDERS_DOCKER","label":"Docker Provider","default":"true"}]'::jsonb,
    '[{"name":"traefik_letsencrypt","mount":"/letsencrypt"}]'::jsonb, true
),
(
    'prometheus', 'Prometheus', 'Metrics TSDB',
    'CNCF graduated systems monitoring and time-series database with PromQL alerting.',
    'CNCF Time-Series-Datenbank und System-Monitoring mit PromQL-Alerting.',
    'prom/prometheus', 'v3.0.1', 9090,
    'Apache-2.0', 'osi_permissive', 'https://github.com/prometheus/prometheus', false, true, true,
    1.0, 1024, 20,
    '[{"key":"PROMETHEUS_RETENTION_TIME","label":"Retention Duration","default":"15d"}]'::jsonb,
    '[{"name":"prometheus_data","mount":"/prometheus"}]'::jsonb, true
),
(
    'ghost-cms', 'Ghost CMS', 'Headless Publishing',
    'Modern open-source headless Node.js publishing, newsletter, and membership platform.',
    'Moderne Open-Source Node.js Publishing-, Newsletter- und Blog-Plattform.',
    'ghost', '5-alpine', 2368,
    'MIT', 'osi_permissive', 'https://github.com/TryGhost/Ghost', false, true, true,
    1.0, 1024, 15,
    '[{"key":"url","label":"Public Blog URL","default":"https://blog.ocd.vaultscope.de"},{"key":"NODE_ENV","label":"Environment","default":"production"}]'::jsonb,
    '[{"name":"ghost_content","mount":"/var/lib/ghost/content"}]'::jsonb, true
),
(
    'pegasus', 'Pegasus Discord Bot', 'Discord Automation',
    'VaultScope''s official 8-subsystem Discord community management bot & Express API.',
    'Offizieller VaultScope Discord-Community-Bot mit 8 Subsystemen und REST-API.',
    'ghcr.io/semi-constructor/pegasus', 'latest', 2000,
    'PolyForm-Noncommercial-1.0.0', 'first_party', 'https://github.com/semi-constructor/pegasus', true, true, true,
    1.0, 1024, 10,
    '[{"key":"DISCORD_TOKEN","label":"Discord Bot Token","secret":true},{"key":"CLIENT_ID","label":"Discord Application Client ID","default":""},{"key":"API_BEARER_TOKEN","label":"Pegasus API Bearer Secret","secret":true}]'::jsonb,
    '[{"name":"pegasus_data","mount":"/app/data"}]'::jsonb, true
),
(
    'n8n', 'n8n Workflows (BYO VPS Only)', 'Workflow Automation',
    'Node-based workflow automation. Due to the Fair-Code Sustainable Use License, n8n is only available for free unmanaged export/deployment onto your own BYO VPS.',
    'Knotenbasierte Workflow-Automatisierung. Aufgrund der Sustainable-Use-Lizenz nur für kostenlose Bereitstellung auf Ihrem eigenen BYO-VPS verfügbar.',
    'n8nio/n8n', '1.72.1', 5678,
    'Sustainable-Use-1.0', 'byo_only_restricted', 'https://github.com/n8n-io/n8n', false, false, true,
    1.0, 1536, 10,
    '[{"key":"GENERIC_TIMEZONE","label":"Timezone","default":"Europe/Berlin"},{"key":"N8N_SECURE_COOKIE","label":"Secure Cookie","default":"true"}]'::jsonb,
    '[{"name":"n8n_data","mount":"/home/node/.n8n"}]'::jsonb, false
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
    is_first_party = EXCLUDED.is_first_party,
    allow_managed_commercial = EXCLUDED.allow_managed_commercial,
    allow_byo_vps = EXCLUDED.allow_byo_vps,
    env_schema = EXCLUDED.env_schema,
    volumes_schema = EXCLUDED.volumes_schema,
    updated_at = now();

-- Seed default One-Click Deploy (OCD) compute plans in products catalog if none exist
INSERT INTO products (
    name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days
)
SELECT
    'OCD Container Starter', 'odp', 'ocd_engine', 'ocd-starter',
    '{"cpu":"1 vCPU (Shared)","ram":"1 GB RAM","disk":"15 GB NVMe Persistent Volume","runtime":"Pegasus OCD Container Engine","location":"Frankfurt (DE-FRA1)"}'::jsonb,
    1.50, 0.00, 0.00, -1, 0, 'monthly'::billing_cycle, false, 14
WHERE NOT EXISTS (SELECT 1 FROM products WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-starter');

INSERT INTO products (
    name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days
)
SELECT
    'OCD Container Standard', 'odp', 'ocd_engine', 'ocd-standard',
    '{"cpu":"2 vCPU (AMD EPYC)","ram":"4 GB RAM","disk":"40 GB NVMe Persistent Volume","runtime":"Pegasus OCD Container Engine","location":"Frankfurt (DE-FRA1)"}'::jsonb,
    3.50, 5.99, 0.00, -1, 0, 'monthly'::billing_cycle, false, 7
WHERE NOT EXISTS (SELECT 1 FROM products WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-standard');

INSERT INTO products (
    name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days
)
SELECT
    'OCD Container Pro Stack', 'odp', 'ocd_engine', 'ocd-pro',
    '{"cpu":"4 vCPU (AMD EPYC)","ram":"8 GB RAM","disk":"100 GB NVMe Persistent Volume","runtime":"Pegasus OCD Container Engine","location":"Frankfurt (DE-FRA1)"}'::jsonb,
    6.90, 11.99, 0.00, -1, 0, 'monthly'::billing_cycle, false, 0
WHERE NOT EXISTS (SELECT 1 FROM products WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-pro');

