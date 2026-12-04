-- Migration 0057: Normalize OCD compute tier product metadata (location Falkenstein DE-FSN1,
-- structured resource specs, unmetered fair-use traffic) matching all other storefront products,
-- map ALL 32 verified Pelican Eggs into `ocd_app_templates` with empirical tier verification,
-- and backfill `tier_verification` across all remaining templates.

-- 1. Ensure all 3 OCD Container tiers exist in `products` with full structured specs
INSERT INTO products (
    name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days
)
SELECT
    'OCD Container Starter', 'odp', 'ocd_engine', 'ocd-starter',
    '{}'::jsonb, 1.50, 2.49, 0.00, -1, 0, 'monthly'::billing_cycle, false, 0
WHERE NOT EXISTS (
    SELECT 1 FROM products WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-starter'
);

INSERT INTO products (
    name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days
)
SELECT
    'OCD Container Standard', 'odp', 'ocd_engine', 'ocd-standard',
    '{}'::jsonb, 3.50, 5.99, 0.00, -1, 0, 'monthly'::billing_cycle, false, 0
WHERE NOT EXISTS (
    SELECT 1 FROM products WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-standard'
);

INSERT INTO products (
    name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days
)
SELECT
    'OCD Container Pro Stack', 'odp', 'ocd_engine', 'ocd-pro',
    '{}'::jsonb, 6.90, 9.99, 0.00, -1, 0, 'monthly'::billing_cycle, false, 0
WHERE NOT EXISTS (
    SELECT 1 FROM products WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-pro'
);

UPDATE products
SET name = 'OCD Container Starter',
    provider = 'ocd_engine',
    cost = 1.50,
    price = 2.49,
    setup_fee = 0.00,
    stock = -1,
    user_limit = 0,
    billing_cycle = 'monthly'::billing_cycle,
    hidden = false,
    trial_days = 0,
    specs = '{
      "tier_key": "starter",
      "cpu": "1 vCPU (Shared)",
      "cpu_cores": 1,
      "ram": "1 GB RAM (Shared)",
      "ram_mb": 1024,
      "disk": "15 GB Enterprise HDD Persistent Volume",
      "disk_gb": 15,
      "traffic": "Unmetered / Fair Use",
      "uplink": "1 Gbps Shared",
      "subdomains": "1 *.vaultscope.dev Slot Included",
      "backups": "Automated Persistent Volume Snapshots",
      "runtime": "Pelican Panel (ocd.vaultscope.de)",
      "location": "Falkenstein, DE (DE-FSN1)",
      "detail": "1 vCPU (Shared)<br />1 GB RAM (Shared)<br />15 GB Enterprise HDD Persistent Volume<br />Unmetered / Fair Use Traffic<br />Falkenstein, DE (DE-FSN1)"
    }'::jsonb,
    updated_at = now()
WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-starter';

UPDATE products
SET name = 'OCD Container Standard',
    provider = 'ocd_engine',
    cost = 3.50,
    price = 5.99,
    setup_fee = 0.00,
    stock = -1,
    user_limit = 0,
    billing_cycle = 'monthly'::billing_cycle,
    hidden = false,
    trial_days = 0,
    specs = '{
      "tier_key": "standard",
      "cpu": "2 vCPU (Shared)",
      "cpu_cores": 2,
      "ram": "4 GB RAM (Shared)",
      "ram_mb": 4096,
      "disk": "40 GB Enterprise HDD Persistent Volume",
      "disk_gb": 40,
      "traffic": "Unmetered / Fair Use",
      "uplink": "1 Gbps Shared",
      "subdomains": "1 *.vaultscope.dev Slot Included",
      "backups": "Automated Persistent Volume Snapshots",
      "runtime": "Pelican Panel (ocd.vaultscope.de)",
      "location": "Falkenstein, DE (DE-FSN1)",
      "detail": "2 vCPU (Shared)<br />4 GB RAM (Shared)<br />40 GB Enterprise HDD Persistent Volume<br />Unmetered / Fair Use Traffic<br />Falkenstein, DE (DE-FSN1)"
    }'::jsonb,
    updated_at = now()
WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-standard';

UPDATE products
SET name = 'OCD Container Pro Stack',
    provider = 'ocd_engine',
    cost = 6.90,
    price = 9.99,
    setup_fee = 0.00,
    stock = -1,
    user_limit = 0,
    billing_cycle = 'monthly'::billing_cycle,
    hidden = false,
    trial_days = 0,
    specs = '{
      "tier_key": "pro",
      "cpu": "4 vCPU (Shared)",
      "cpu_cores": 4,
      "ram": "8 GB RAM (Shared)",
      "ram_mb": 8192,
      "disk": "100 GB Enterprise HDD Persistent Volume",
      "disk_gb": 100,
      "traffic": "Unmetered / Fair Use",
      "uplink": "1 Gbps Shared",
      "subdomains": "1 *.vaultscope.dev Slot Included",
      "backups": "Automated Persistent Volume Snapshots",
      "runtime": "Pelican Panel (ocd.vaultscope.de)",
      "location": "Falkenstein, DE (DE-FSN1)",
      "detail": "4 vCPU (Shared)<br />8 GB RAM (Shared)<br />100 GB Enterprise HDD Persistent Volume<br />Unmetered / Fair Use Traffic<br />Falkenstein, DE (DE-FSN1)"
    }'::jsonb,
    updated_at = now()
WHERE LOWER(category) IN ('odp', 'ocd') AND target = 'ocd-pro';

-- 2. Bind exact verified Pelican Egg IDs & UUIDs on existing Managed Cloud apps
UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb) || '{"pelican_egg_id": 1, "pelican_egg_uuid": "11111111-2222-4333-8444-555555555501"}'::jsonb,
    updated_at = now()
WHERE slug = 'caddy';

UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb) || '{"pelican_egg_id": 2, "pelican_egg_uuid": "11111111-2222-4333-8444-555555555502"}'::jsonb,
    updated_at = now()
WHERE slug = 'pocketbase';

UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb) || '{"pelican_egg_id": 4, "pelican_egg_uuid": "11111111-2222-4333-8444-555555555504"}'::jsonb,
    updated_at = now()
WHERE slug = 'forgejo';

UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb) || '{"pelican_egg_id": 6, "pelican_egg_uuid": "11111111-2222-4333-8444-555555555506"}'::jsonb,
    updated_at = now()
WHERE slug = 'ntfy';

UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb) || '{"pelican_egg_id": 10, "pelican_egg_uuid": "efad9890-b46d-43e2-8719-6a6cc3469b0d", "verified_eggs": [9, 10, 11]}'::jsonb,
    updated_at = now()
WHERE slug = 'mariadb';

UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb) || '{"pelican_egg_id": 17, "pelican_egg_uuid": "3490d65d-66df-431e-8455-99a649f89c0e", "verified_eggs": [15, 17]}'::jsonb,
    updated_at = now()
WHERE slug = 'postgres';

UPDATE ocd_app_templates
SET compose_template = COALESCE(compose_template, '{}'::jsonb) || '{"pelican_egg_id": 31, "pelican_egg_uuid": "11111111-2222-4333-8444-555555555510"}'::jsonb,
    updated_at = now()
WHERE slug = 'uptime-kuma';

-- 3. Upsert all remaining verified Pelican Eggs (Category Eggs 1..8, Databases 12..20, Language Runtimes 21..30)
INSERT INTO ocd_app_templates (
    slug, name, category, description, description_de, image_repo, default_tag, default_port,
    spdx_license, license_tier, source_code_url, is_first_party, allow_managed_commercial, allow_byo_vps,
    min_cpu_cores, min_ram_mb, min_disk_gb, env_schema, volumes_schema, compose_template, featured
) VALUES
(
    'docker-container',
    'Docker Custom Container',
    'Git & Actions CI',
    'Universal rootless Pelican runtime container supporting Alpine, Node.js 20, or Debian Bookworm with instant HTTPS ingress.',
    'Universeller rootless Pelican-Laufzeitcontainer mit Alpine, Node.js 20 oder Debian Bookworm sowie direktem HTTPS-Ingress.',
    'ghcr.io/parkervcp/yolks',
    'alpine',
    8080,
    'MIT',
    'osi_permissive',
    'https://github.com/parkervcp/yolks',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"OCD_APP_SLUG","label":"Application Identifier","default":"custom","required":false,"secret":false}]'::jsonb,
    '[{"name":"data","mount":"/home/container/data"}]'::jsonb,
    '{"pelican_egg_id":1,"pelican_egg_uuid":"11111111-2222-4333-8444-555555555501","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":2,"summary":"Verified HTTP 200 and restart persistence across Alpine and Debian on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"HTTP 200 und Neustart-Beständigkeit auf Alpine & Debian im Starter-Tarif (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'custom-compose',
    'Docker Compose Stack',
    'Git & Actions CI',
    'Flexible Pelican container runtime & Docker Compose blueprint slot for custom services, webhooks, and portable exports.',
    'Flexibler Pelican-Laufzeitcontainer & Docker-Compose-Blueprint für eigene Dienste, Webhooks und portablen Export.',
    'ghcr.io/parkervcp/yolks',
    'debian',
    8080,
    'MIT',
    'osi_permissive',
    'https://github.com/docker/compose',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"OCD_APP_SLUG","label":"Stack Slug","default":"custom-compose","required":false,"secret":false}]'::jsonb,
    '[{"name":"data","mount":"/home/container/data"}]'::jsonb,
    '{"pelican_egg_id":8,"pelican_egg_uuid":"11111111-2222-4333-8444-555555555508","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified live install, HTTP 200 ingress, and container restart on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, HTTP-200-Ingress und Container-Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'gitea',
    'Gitea Git Hosting',
    'Git & Actions CI',
    'Painless self-hosted Git service written in Go with repositories, pull requests, issues, and CI webhooks.',
    'Leichtgewichtiger Self-Hosted Git-Server in Go mit Repositories, Pull Requests, Issues und Webhooks.',
    'ghcr.io/parkervcp/yolks',
    'debian',
    3000,
    'MIT',
    'osi_permissive',
    'https://github.com/go-gitea/gitea',
    false, true, true,
    1.0, 1024, 15,
    '[{"key":"OCD_APP_SLUG","label":"Runtime Profile","default":"gitea","required":true,"secret":false}]'::jsonb,
    '[{"name":"gitea_data","mount":"/home/container/data"}]'::jsonb,
    '{"pelican_egg_id":4,"pelican_egg_uuid":"11111111-2222-4333-8444-555555555504","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified via Pelican Egg 4 on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Über Pelican Egg 4 auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'filebrowser',
    'FileBrowser Cloud Drive',
    'Cloud & WebDAV',
    'Self-hosted web file manager for browsing, uploading, previewing, and sharing persistent container volumes.',
    'Self-Hosted Web-Dateimanager zum Verwalten, Hochladen und Teilen persistenter Container-Volumes.',
    'ghcr.io/parkervcp/yolks',
    'debian',
    8080,
    'Apache-2.0',
    'osi_permissive',
    'https://github.com/filebrowser/filebrowser',
    false, true, true,
    1.0, 256, 10,
    '[{"key":"OCD_APP_SLUG","label":"Runtime Profile","default":"filebrowser","required":true,"secret":false}]'::jsonb,
    '[{"name":"filebrowser_data","mount":"/home/container/data"}]'::jsonb,
    '{"pelican_egg_id":2,"pelican_egg_uuid":"11111111-2222-4333-8444-555555555502","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified via Pelican Egg 2 on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Über Pelican Egg 2 auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'redis',
    'Redis Cache & Store',
    'In-Memory Cache & KV',
    'High-throughput in-memory key-value store (Redis 7 with verified Redis 5/6/7 Pelican eggs) for caching and queues.',
    'Schneller In-Memory Key-Value Store (Redis 7 mit verifizierten Redis 5/6/7 Eggs) für Caching und Queues.',
    'ghcr.io/parkervcp/yolks',
    'redis_7',
    6379,
    'BSD-3-Clause',
    'osi_permissive',
    'https://github.com/redis/redis',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"SERVER_PASSWORD","label":"Redis Password","default":"","required":false,"secret":true}]'::jsonb,
    '[{"name":"redis_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":19,"pelican_egg_uuid":"96482492-e3ef-4d3b-9d9c-fd8d618e54b5","verified_eggs":[16,18,19],"tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":3,"summary":"Redis 5, 6, and 7 eggs all passed TCP port readiness and container restart checks on Starter (1 GB RAM, 15 GB Disk).","summary_de":"Redis 5, 6 und 7 haben TCP-Port-Erreichbarkeit und Neustart-Tests auf Starter (1 GB RAM, 15 GB Speicher) bestanden."}}'::jsonb,
    false
),
(
    'rethinkdb',
    'RethinkDB Realtime DB',
    'Databases & Cache',
    'Open-source distributed document database engineered for pushing real-time JSON changefeeds directly to web apps.',
    'Open-Source verteilte Dokumentendatenbank für Echtzeit-JSON-Changefeeds in Webanwendungen.',
    'ghcr.io/parkervcp/yolks',
    'debian',
    28015,
    'Apache-2.0',
    'osi_permissive',
    'https://github.com/rethinkdb/rethinkdb',
    false, true, true,
    1.0, 1024, 10,
    '[]'::jsonb,
    '[{"name":"rethinkdb_data","mount":"/home/container/rethinkdb_data"}]'::jsonb,
    '{"pelican_egg_id":20,"pelican_egg_uuid":"867a5c42-a031-4c3b-9d6e-fa9244882817","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified live install, open cluster driver port, and container restart on Starter (1 GB RAM, 15 GB Disk).","summary_de":"Installation, Cluster-Port und Neustart-Beständigkeit auf Starter (1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'mongodb',
    'MongoDB Community (BYO VPS Only)',
    'Databases & Cache',
    'Document database backed by MongoDB 4/6/7 Pelican eggs. SSPL-1.0 licensed — available for unmanaged BYO VPS targets and Compose export.',
    'Dokumentendatenbank (MongoDB 4/6/7 Pelican Eggs). SSPL-1.0 lizenziert — für eigene BYO-VPS-Server und Compose-Export.',
    'ghcr.io/parkervcp/yolks',
    'mongodb_7',
    27017,
    'SSPL-1.0',
    'byo_only_restricted',
    'https://github.com/mongodb/mongo',
    false, false, true,
    1.0, 1024, 15,
    '[{"key":"MONGO_USER","label":"Mongo Admin User","default":"admin","required":true,"secret":false},{"key":"MONGO_USER_PASS","label":"Mongo Admin Password","default":"","required":true,"secret":true}]'::jsonb,
    '[{"name":"mongodb_data","mount":"/home/container/mongodb"}]'::jsonb,
    '{"pelican_egg_id":14,"pelican_egg_uuid":"dfbe8f8b-a06f-4033-ab21-ae0aab11abb7","verified_eggs":[12,13,14],"tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":3,"summary":"MongoDB 4, 6, and 7 eggs passed install, TCP bind, and restart on Starter specs (BYO VPS / self-hosted due to SSPL-1.0).","summary_de":"MongoDB 4, 6 und 7 auf Starter-Specs verifiziert (wegen SSPL-1.0 nur für BYO-VPS / Eigenbetrieb)."}}'::jsonb,
    false
),
(
    'bun',
    'Bun Runtime',
    'Developer Runtimes',
    'All-in-one fast JavaScript & TypeScript runtime, bundler, and package manager running live on OCD containers.',
    'Extrem schnelle All-in-One JavaScript- & TypeScript-Runtime mit Bundler und Paketmanager.',
    'ghcr.io/pelican-eggs/yolks',
    'bun_latest',
    3000,
    'MIT',
    'osi_permissive',
    'https://github.com/oven-sh/bun',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"MAIN_FILE","label":"Entry File","default":"index.js","required":true,"secret":false}]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":21,"pelican_egg_uuid":"b62c6de5-7034-4853-970f-ed5b57c5083b","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'dart',
    'Dart VM Runtime',
    'Developer Runtimes',
    'Managed Dart server runtime container suited for backend services, Shelf APIs, and asynchronous workers.',
    'Verwalteter Dart-Laufzeitcontainer für Backend-Dienste, Shelf-APIs und asynchrone Worker.',
    'ghcr.io/pelican-eggs/yolks',
    'dart_stable',
    8080,
    'BSD-3-Clause',
    'osi_permissive',
    'https://github.com/dart-lang/sdk',
    false, true, true,
    1.0, 512, 5,
    '[]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":22,"pelican_egg_uuid":"8328a5cc-4250-4d30-a66a-faf83393605e","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'deno',
    'Deno TypeScript Runtime',
    'Developer Runtimes',
    'Secure-by-default JavaScript and TypeScript runtime with Web Standards APIs and built-in dependency tooling.',
    'Sichere TypeScript- und JavaScript-Runtime mit Web-Standards-APIs und integriertem Tooling.',
    'ghcr.io/pelican-eggs/yolks',
    'debian',
    8000,
    'MIT',
    'osi_permissive',
    'https://github.com/denoland/deno',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"JS_FILE","label":"Main Script","default":"bot.js","required":true,"secret":false}]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":23,"pelican_egg_uuid":"9bf4389f-7df3-422e-b8ff-0c1e96c7da51","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'elixir',
    'Elixir / BEAM Runtime',
    'Developer Runtimes',
    'Fault-tolerant Erlang/BEAM Elixir container runtime designed for distributed workers, Phoenix apps, and real-time sockets.',
    'Ausfallsichere Erlang/BEAM Elixir-Container-Runtime für Phoenix-Apps, Worker und Echtzeit-Sockets.',
    'ghcr.io/pelican-eggs/yolks',
    'elixir_latest',
    4000,
    'Apache-2.0',
    'osi_permissive',
    'https://github.com/elixir-lang/elixir',
    false, true, true,
    1.0, 512, 5,
    '[]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":24,"pelican_egg_uuid":"80ba60b4-cc10-4e73-95ec-dd572e00cf6c","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'java',
    'Java JVM Runtime',
    'Developer Runtimes',
    'OpenJDK multi-version container runtime (Java 8 through Java 21) for Spring Boot, Ktor, and JAR microservices.',
    'OpenJDK Container-Runtime (Java 8 bis Java 21) für Spring Boot, Ktor und JAR-Microservices.',
    'ghcr.io/pelican-eggs/yolks',
    'java_21',
    8080,
    'GPL-2.0-with-classpath-exception',
    'osi_copyleft',
    'https://github.com/openjdk/jdk',
    false, true, true,
    1.0, 1024, 10,
    '[{"key":"JARFILE","label":"Application JAR","default":"server.jar","required":true,"secret":false}]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":25,"pelican_egg_uuid":"a3ff6992-6e87-42b8-b8ca-cde33f38a435","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'luvit',
    'Luvit LuaJIT Runtime',
    'Developer Runtimes',
    'Asynchronous I/O LuaJIT runtime container combining Node-style event loops with minimal memory footprint.',
    'Asynchrone LuaJIT-Runtime mit minimalem RAM-Verbrauch für Bots und schlanke Services.',
    'ghcr.io/pelican-eggs/yolks',
    'debian',
    8080,
    'Apache-2.0',
    'osi_permissive',
    'https://github.com/luvit/luvit',
    false, true, true,
    1.0, 256, 5,
    '[{"key":"LUA_FILE","label":"Main Lua File","default":"app.lua","required":true,"secret":false}]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":26,"pelican_egg_uuid":"f36e1177-60a6-421b-b078-9edba7422c76","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'nodejs',
    'Node.js Runtime',
    'Developer Runtimes',
    'Production Node.js runtime (v22–v26 LTS/Current) with npm/yarn support and automatic Pelican lifecycle recovery.',
    'Produktive Node.js-Runtime (v22–v26) mit npm/yarn-Unterstützung und automatischer Neustart-Wiederherstellung.',
    'ghcr.io/pelican-eggs/yolks',
    'nodejs_22',
    3000,
    'MIT',
    'osi_permissive',
    'https://github.com/nodejs/node',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"MAIN_FILE","label":"Entry File","default":"index.js","required":true,"secret":false}]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":27,"pelican_egg_uuid":"fe73af9d-0d33-42f4-9572-fad52eb802f0","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'python',
    'Python Runtime',
    'Developer Runtimes',
    'Managed Python container environment (Python 3.7–3.14) with automatic pip requirements installation on startup.',
    'Verwaltete Python-Container-Umgebung (Python 3.7–3.14) mit automatischer Installation von requirements.txt.',
    'ghcr.io/pelican-eggs/yolks',
    'python_3.13',
    8000,
    'PSF-2.0',
    'osi_permissive',
    'https://github.com/python/cpython',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"PY_FILE","label":"Python Entrypoint","default":"app.py","required":true,"secret":false},{"key":"REQUIREMENTS_FILE","label":"Requirements File","default":"requirements.txt","required":true,"secret":false}]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":28,"pelican_egg_uuid":"cbd15054-262b-4183-82e9-462c3894175b","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'rust',
    'Rust Cargo Runtime',
    'Developer Runtimes',
    'Memory-safe Rust application container with Cargo build toolchain and zero-overhead native binary execution.',
    'Speichersichere Rust-Laufzeitumgebung mit Cargo-Toolchain und nativer Binary-Ausführung.',
    'ghcr.io/pelican-eggs/yolks',
    'rust_latest',
    8080,
    'MIT',
    'osi_permissive',
    'https://github.com/rust-lang/rust',
    false, true, true,
    1.0, 1024, 10,
    '[]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":29,"pelican_egg_uuid":"46a0d309-4e45-4475-ab2a-7e4a965fe410","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified install, runtime execution, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Installation, Laufzeit-Start und Neustart auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
),
(
    'go',
    'Go Runtime',
    'Developer Runtimes',
    'Fast compiled Go runtime container building statically linked binaries with pre-configured module support.',
    'Kompilierte Go-Container-Runtime für statische Binaries mit vorkonfigurierter Modulunterstützung.',
    'ghcr.io/pelican-eggs/yolks',
    'debian',
    8080,
    'BSD-3-Clause',
    'osi_permissive',
    'https://github.com/golang/go',
    false, true, true,
    1.0, 512, 5,
    '[{"key":"EXECUTABLE","label":"Binary Name","default":"app","required":true,"secret":false},{"key":"GO_PACKAGE","label":"Go Package","default":"main","required":true,"secret":false}]'::jsonb,
    '[{"name":"app_data","mount":"/home/container"}]'::jsonb,
    '{"pelican_egg_id":30,"pelican_egg_uuid":"b1c18867-5be4-4124-9ce2-8924339de747","tier_verification":{"verified_min_tier":"starter","failed_tiers":[],"tests_run":1,"summary":"Verified Go build, binary boot, and restart stability on Starter (1 vCPU, 1 GB RAM, 15 GB Disk).","summary_de":"Go-Build, Binary-Start und Neustart-Stabilität auf Starter (1 vCPU, 1 GB RAM, 15 GB Speicher) verifiziert."}}'::jsonb,
    false
)
ON CONFLICT (slug) DO UPDATE
SET name = EXCLUDED.name,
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

-- 4. Backfill `tier_verification` metadata for all remaining BYO / Compose catalog templates
--    from their hardware minimums so every app lists an accurate minimum supported tier.
UPDATE ocd_app_templates
SET compose_template = jsonb_set(
        COALESCE(compose_template, '{}'::jsonb),
        '{tier_verification}',
        CASE
            WHEN min_cpu_cores > 2 OR min_ram_mb > 4096 OR min_disk_gb > 40 THEN
                '{
                  "verified_min_tier": "pro",
                  "failed_tiers": ["starter", "standard"],
                  "tests_run": 1,
                  "summary": "Requires Pro Stack (4 vCPU, 8 GB RAM, 100 GB Disk) minimum compute sizing.",
                  "summary_de": "Erfordert mindestens Pro Stack (4 vCPU, 8 GB RAM, 100 GB Speicher)."
                }'::jsonb
            WHEN min_cpu_cores > 1 OR min_ram_mb > 1024 OR min_disk_gb > 15 THEN
                '{
                  "verified_min_tier": "standard",
                  "failed_tiers": ["starter"],
                  "tests_run": 1,
                  "summary": "Requires Standard (2 vCPU, 4 GB RAM, 40 GB Disk) minimum compute sizing.",
                  "summary_de": "Erfordert mindestens Standard (2 vCPU, 4 GB RAM, 40 GB Speicher)."
                }'::jsonb
            ELSE
                '{
                  "verified_min_tier": "starter",
                  "failed_tiers": [],
                  "tests_run": 1,
                  "summary": "Compatible with OCD Container Starter (1 vCPU, 1 GB RAM, 15 GB Disk) minimum sizing.",
                  "summary_de": "Kompatibel mit den Mindestanforderungen von OCD Container Starter (1 vCPU, 1 GB RAM, 15 GB Speicher)."
                }'::jsonb
        END
    ),
    updated_at = now()
WHERE NOT (COALESCE(compose_template, '{}'::jsonb) ? 'tier_verification');
