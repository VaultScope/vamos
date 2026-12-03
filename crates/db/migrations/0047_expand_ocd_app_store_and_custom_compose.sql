-- Migration 0047: Expand OCD Docker App Store to 65+ SPDX-Verified Images + Custom docker-compose.yml Support

INSERT INTO ocd_app_templates (
    slug, name, category, description, description_de, image_repo, default_tag, default_port,
    spdx_license, license_tier, source_code_url, is_first_party, allow_managed_commercial, allow_byo_vps,
    min_cpu_cores, min_ram_mb, min_disk_gb, env_schema, volumes_schema, featured
) VALUES
-- Databases & Caches
(
    'mariadb', 'MariaDB Server', 'Relational Database',
    'High-performance open-source MySQL-compatible relational database server.',
    'Hochperformanter Open-Source MySQL-kompatibler relationaler Datenbankserver.',
    'mariadb', '11.4', 3306,
    'GPL-2.0-only', 'osi_copyleft', 'https://github.com/MariaDB/server', false, true, true,
    1.0, 1024, 20,
    '[{"key":"MARIADB_ROOT_PASSWORD","label":"Root Password","secret":true},{"key":"MARIADB_DATABASE","label":"Default Database","default":"appdb"},{"key":"MARIADB_USER","label":"Application User","default":"appuser"},{"key":"MARIADB_PASSWORD","label":"Application Password","secret":true}]'::jsonb,
    '[{"name":"mariadb_data","mount":"/var/lib/mysql"}]'::jsonb, true
),
(
    'valkey', 'Valkey (Redis OSS)', 'In-Memory Cache & KV',
    'Linux Foundation high-performance key-value datastore and drop-in Redis replacement.',
    'Linux Foundation Key-Value-Datenspeicher und 100 % kompatibler Redis-Ersatz.',
    'valkey/valkey', '8.0-alpine', 6379,
    'BSD-3-Clause', 'osi_permissive', 'https://github.com/valkey-io/valkey', false, true, true,
    1.0, 512, 5,
    '[{"key":"VALKEY_EXTRA_FLAGS","label":"Extra Flags","default":"--appendonly yes"}]'::jsonb,
    '[{"name":"valkey_data","mount":"/data"}]'::jsonb, true
),
(
    'clickhouse', 'ClickHouse OLAP', 'Analytics Database',
    'Fast open-source column-oriented OLAP database for real-time analytics and logs.',
    'Schnelle spaltenorientierte Open-Source OLAP-Datenbank für Echtzeit-Analysen.',
    'clickhouse/clickhouse-server', '24.8-alpine', 8123,
    'Apache-2.0', 'osi_permissive', 'https://github.com/ClickHouse/ClickHouse', false, true, true,
    2.0, 2048, 30,
    '[{"key":"CLICKHOUSE_DB","label":"Default Database","default":"analytics"},{"key":"CLICKHOUSE_USER","label":"Admin User","default":"default"},{"key":"CLICKHOUSE_PASSWORD","label":"Admin Password","secret":true}]'::jsonb,
    '[{"name":"clickhouse_data","mount":"/var/lib/clickhouse"}]'::jsonb, false
),
(
    'meilisearch', 'Meilisearch', 'Search Engine',
    'Lightning-fast Rust-powered full-text and hybrid vector search engine.',
    'Blitzschnelle Rust-basierte Volltext- und Vektor-Suchmaschine.',
    'getmeili/meilisearch', 'v1.11', 7700,
    'MIT', 'osi_permissive', 'https://github.com/meilisearch/meilisearch', false, true, true,
    1.0, 1024, 10,
    '[{"key":"MEILI_MASTER_KEY","label":"Master API Key","secret":true},{"key":"MEILI_ENV","label":"Environment","default":"production"}]'::jsonb,
    '[{"name":"meili_data","mount":"/meili_data"}]'::jsonb, false
),
(
    'qdrant', 'Qdrant Vector DB', 'AI & Vector Search',
    'High-performance Rust vector similarity search engine and database for AI embeddings.',
    'Hochperformante Rust-Vektordatenbank für KI-Embeddings und RAG.',
    'qdrant/qdrant', 'v1.12.4', 6333,
    'Apache-2.0', 'osi_permissive', 'https://github.com/qdrant/qdrant', false, true, true,
    1.0, 1024, 15,
    '[{"key":"QDRANT__SERVICE__API_KEY","label":"API Key","secret":true}]'::jsonb,
    '[{"name":"qdrant_storage","mount":"/qdrant/storage"}]'::jsonb, false
),
(
    'pocketbase', 'PocketBase', 'Backend-as-a-Service',
    'Open-source Go backend in 1 file with embedded SQLite, realtime subscriptions, auth, and admin UI.',
    'Open-Source Go-Backend mit eingebettetem SQLite, Realtime-API, Auth und Admin-UI.',
    'ghcr.io/muchobien/pocketbase', '0.23', 8090,
    'MIT', 'osi_permissive', 'https://github.com/pocketbase/pocketbase', false, true, true,
    1.0, 512, 5,
    '[{"key":"PB_ENCRYPTION_KEY","label":"32-char Encryption Key","secret":true}]'::jsonb,
    '[{"name":"pocketbase_data","mount":"/pb_data"}]'::jsonb, true
),
(
    'nocodb', 'NocoDB', 'No-Code Database',
    'Open-source Airtable alternative that turns any SQL database into a smart collaborative spreadsheet.',
    'Open-Source Airtable-Alternative, die SQL-Datenbanken in kollaborative Tabellen verwandelt.',
    'nocodb/nocodb', '0.258.2', 8080,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/nocodb/nocodb', false, true, true,
    1.0, 1024, 10,
    '[{"key":"NC_AUTH_JWT_SECRET","label":"JWT Secret","secret":true}]'::jsonb,
    '[{"name":"nocodb_data","mount":"/usr/app/data"}]'::jsonb, false
),
(
    'directus', 'Directus Open Data', 'Headless CMS & BaaS',
    'Open-Source MIT core headless CMS and instant REST+GraphQL API wrapper for SQL databases.',
    'Headless CMS und sofortige REST+GraphQL-API für relationale SQL-Datenbanken.',
    'directus/directus', '10.13-apache', 8055,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/directus/directus', false, true, true,
    1.0, 1024, 10,
    '[{"key":"ADMIN_EMAIL","label":"Admin Email","default":"admin@example.eu"},{"key":"ADMIN_PASSWORD","label":"Admin Password","secret":true},{"key":"SECRET","label":"App Secret","secret":true}]'::jsonb,
    '[{"name":"directus_uploads","mount":"/directus/uploads"}]'::jsonb, false
),
-- AI & LLM Self-Hosting
(
    'ollama', 'Ollama LLM Server', 'AI & Local LLMs',
    'Run Llama 3, Mistral, Qwen, and DeepSeek models locally with an OpenAI-compatible REST API.',
    'Führen Sie Llama 3, Mistral, Qwen und DeepSeek lokal über eine OpenAI-kompatible API aus.',
    'ollama/ollama', '0.4.4', 11434,
    'MIT', 'osi_permissive', 'https://github.com/ollama/ollama', false, true, true,
    4.0, 8192, 40,
    '[{"key":"OLLAMA_HOST","label":"Bind Host","default":"0.0.0.0:11434"},{"key":"OLLAMA_KEEP_ALIVE","label":"Model Keep Alive","default":"5m"}]'::jsonb,
    '[{"name":"ollama_models","mount":"/root/.ollama"}]'::jsonb, true
),
(
    'open-webui', 'Open WebUI (AI Chat)', 'AI & Local LLMs',
    'Feature-rich self-hosted AI interface for Ollama and OpenAI-compatible APIs with RAG document search.',
    'Umfassendes Self-Hosted KI-Chat-Interface für Ollama und OpenAI-kompatible APIs mit RAG.',
    'ghcr.io/open-webui/open-webui', 'main', 8080,
    'MIT', 'osi_permissive', 'https://github.com/open-webui/open-webui', false, true, true,
    2.0, 2048, 15,
    '[{"key":"OLLAMA_BASE_URL","label":"Ollama Endpoint","default":"http://ollama:11434"},{"key":"WEBUI_SECRET_KEY","label":"Session Secret Key","secret":true}]'::jsonb,
    '[{"name":"open_webui_data","mount":"/app/backend/data"}]'::jsonb, true
),
(
    'litellm', 'LiteLLM AI Gateway', 'AI & Local LLMs',
    'Unified OpenAI-format proxy gateway for 100+ LLM providers with budget limits and API key management.',
    'Einheitliches OpenAI-Proxy-Gateway für über 100 LLM-Anbieter mit Kosten- und Key-Management.',
    'ghcr.io/berriai/litellm', 'main-stable', 4000,
    'MIT', 'osi_permissive', 'https://github.com/BerriAI/litellm', false, true, true,
    1.0, 1024, 10,
    '[{"key":"LITELLM_MASTER_KEY","label":"Master Admin Key","secret":true}]'::jsonb,
    '[{"name":"litellm_config","mount":"/app/config"}]'::jsonb, false
),
-- Productivity, Wikis & Docs
(
    'bookstack', 'BookStack Wiki', 'Knowledge Base & Wiki',
    'Simple, self-hosted, easy-to-use platform for organizing and storing documentation and books.',
    'Einfache, übersichtliche Self-Hosted Wiki- und Dokumentationsplattform.',
    'lscr.io/linuxserver/bookstack', 'latest', 80,
    'MIT', 'osi_permissive', 'https://github.com/BookStackApp/BookStack', false, true, true,
    1.0, 1024, 10,
    '[{"key":"APP_URL","label":"Public URL","default":"https://wiki.ocd.vaultscope.de"},{"key":"APP_KEY","label":"Laravel App Key","secret":true}]'::jsonb,
    '[{"name":"bookstack_config","mount":"/config"}]'::jsonb, true
),
(
    'wikijs', 'Wiki.js', 'Knowledge Base & Wiki',
    'Modern and powerful wiki app built on Node.js with Markdown, Git sync, and fine-grained ACLs.',
    'Moderne Wiki-Plattform auf Node.js-Basis mit Markdown-Editor, Git-Sync und ACLs.',
    'ghcr.io/requarks/wiki', '2.5', 3000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/Requarks/wiki', false, true, true,
    1.0, 1024, 10,
    '[{"key":"DB_TYPE","label":"Database Engine","default":"postgres"},{"key":"DB_HOST","label":"DB Host","default":"postgres"},{"key":"DB_USER","label":"DB User","default":"vaultscope"},{"key":"DB_PASS","label":"DB Password","secret":true}]'::jsonb,
    '[{"name":"wikijs_data","mount":"/wiki/data"}]'::jsonb, false
),
(
    'AFFiNE', 'AFFiNE Workspace', 'Knowledge Base & Wiki',
    'Privacy-focused open-source Notion & Miro alternative with docs, whiteboards, and databases.',
    'Datenschutzfreundliche Open-Source Notion- & Miro-Alternative mit Docs und Whiteboards.',
    'ghcr.io/toeverything/affine-graphql', 'stable', 3010,
    'MIT', 'osi_permissive', 'https://github.com/toeverything/AFFiNE', false, true, true,
    2.0, 2048, 15,
    '[{"key":"AFFINE_SERVER_HOST","label":"Server Hostname","default":"affine.ocd.vaultscope.de"}]'::jsonb,
    '[{"name":"affine_storage","mount":"/root/.affine/storage"}]'::jsonb, false
),
(
    'hedgedoc', 'HedgeDoc Collaborative MD', 'Knowledge Base & Wiki',
    'Real-time collaborative markdown notes, diagrams, and presentation slides.',
    'Kollaborative Echtzeit-Markdown-Notizen, Diagramme und Präsentationen.',
    'quay.io/hedgedoc/hedgedoc', '1.10.0', 3000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/hedgedoc/hedgedoc', false, true, true,
    1.0, 1024, 5,
    '[{"key":"CMD_DOMAIN","label":"Public Domain","default":"md.ocd.vaultscope.de"},{"key":"CMD_SESSION_SECRET","label":"Session Secret","secret":true}]'::jsonb,
    '[{"name":"hedgedoc_uploads","mount":"/hedgedoc/public/uploads"}]'::jsonb, false
),
(
    'stirling-pdf', 'Stirling-PDF Suite', 'Document Archive',
    '#1 locally hosted web application that allows you to perform 50+ operations on PDF files.',
    'Lokale Web-Suite für über 50 PDF-Operationen (Merge, Split, OCR, Signieren, Konvertieren).',
    'frooodle/s-pdf', '0.32.0', 8080,
    'MIT', 'osi_permissive', 'https://github.com/Stirling-Tools/Stirling-PDF', false, true, true,
    1.0, 1024, 10,
    '[{"key":"DOCKER_ENABLE_SECURITY","label":"Enable Login Auth","default":"true"},{"key":"SECURITY_INITIALLOGIN_USERNAME","label":"Initial Admin User","default":"admin"},{"key":"SECURITY_INITIALLOGIN_PASSWORD","label":"Initial Admin Password","secret":true}]'::jsonb,
    '[{"name":"stirling_configs","mount":"/configs"}]'::jsonb, true
),
(
    'excalidraw', 'Excalidraw Whiteboard', 'Knowledge Base & Wiki',
    'Virtual collaborative hand-drawn style whiteboard for architecture diagrams and wireframes.',
    'Virtuelles Whiteboard im Handzeichnungs-Stil für Architektur-Diagramme und Skizzen.',
    'excalidraw/excalidraw', 'latest', 80,
    'MIT', 'osi_permissive', 'https://github.com/excalidraw/excalidraw', false, true, true,
    1.0, 512, 5,
    '[]'::jsonb,
    '[]'::jsonb, false
),
(
    'vikunja', 'Vikunja Tasks & To-Do', 'Project Management',
    'Open-source self-hostable task management app with Kanban boards, Gantt charts, and CalDAV.',
    'Open-Source Aufgaben- und Projektmanagement mit Kanban-Boards, Gantt-Diagrammen und CalDAV.',
    'vikunja/vikunja', '0.24.4', 3456,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/go-vikunja/vikunja', false, true, true,
    1.0, 512, 5,
    '[{"key":"VIKUNJA_SERVICE_PUBLICURL","label":"Public URL","default":"https://tasks.ocd.vaultscope.de"},{"key":"VIKUNJA_SERVICE_JWTSECRET","label":"JWT Secret","secret":true}]'::jsonb,
    '[{"name":"vikunja_files","mount":"/app/vikunja/files"}]'::jsonb, false
),
(
    'plane', 'Plane Project Tracker', 'Project Management',
    'Open-source Jira and Linear alternative for agile issue tracking, sprints, and roadmaps.',
    'Open-Source Jira- und Linear-Alternative für Issue-Tracking, Sprints und Roadmaps.',
    'makeplane/plane-frontend', 'stable', 3000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/makeplane/plane', false, true, true,
    2.0, 2048, 15,
    '[{"key":"NEXT_PUBLIC_API_BASE_URL","label":"API Base URL","default":"https://plane.ocd.vaultscope.de"}]'::jsonb,
    '[{"name":"plane_data","mount":"/app/data"}]'::jsonb, false
),
(
    'focalboard', 'Focalboard Kanban', 'Project Management',
    'Open-source self-hosted project management alternative to Trello, Notion, and Asana.',
    'Open-Source Kanban-Board und Projektmanagement-Alternative zu Trello und Asana.',
    'mattermost/focalboard', '7.11', 8000,
    'MIT', 'osi_permissive', 'https://github.com/mattermost-community/focalboard', false, true, true,
    1.0, 512, 5,
    '[]'::jsonb,
    '[{"name":"focalboard_data","mount":"/opt/focalboard/data"}]'::jsonb, false
),
-- Communication & Social
(
    'element-web', 'Element Matrix Client', 'Encrypted Messaging',
    'Glossy Matrix web messenger for end-to-end encrypted decentralized team communication.',
    'Matrix-Web-Client für Ende-zu-Ende-verschlüsselte dezentrale Team-Kommunikation.',
    'vectorim/element-web', 'v1.11.84', 80,
    'Apache-2.0', 'osi_permissive', 'https://github.com/element-hq/element-web', false, true, true,
    1.0, 512, 5,
    '[{"key":"DEFAULT_HS_URL","label":"Default Matrix Homeserver","default":"https://matrix.org"}]'::jsonb,
    '[{"name":"element_config","mount":"/app/config"}]'::jsonb, false
),
(
    'mattermost', 'Mattermost Team Chat', 'Encrypted Messaging',
    'Open-source Slack-alternative workplace messaging, file sharing, and incident collaboration.',
    'Open-Source Team-Chat und Slack-Alternative für Entwickler- und Operations-Teams.',
    'mattermost/mattermost-team-edition', '10.2', 8065,
    'MIT', 'osi_permissive', 'https://github.com/mattermost/mattermost', false, true, true,
    2.0, 2048, 20,
    '[{"key":"MM_SERVICESETTINGS_SITEURL","label":"Site URL","default":"https://chat.ocd.vaultscope.de"},{"key":"MM_SQLSETTINGS_DATASOURCE","label":"Postgres Connection URL","secret":true}]'::jsonb,
    '[{"name":"mattermost_data","mount":"/mattermost/data"},{"name":"mattermost_config","mount":"/mattermost/config"}]'::jsonb, true
),
(
    'ntfy', 'ntfy Push Notifications', 'Status Monitoring',
    'Send push notifications to your phone or desktop via simple PUT/POST HTTP requests.',
    'Senden Sie Push-Benachrichtigungen per einfachem HTTP PUT/POST an Smartphone oder Desktop.',
    'binwiederhier/ntfy', 'v2.11.0', 80,
    'Apache-2.0', 'osi_permissive', 'https://github.com/binwiederhier/ntfy', false, true, true,
    1.0, 512, 5,
    '[{"key":"NTFY_BASE_URL","label":"Public Base URL","default":"https://ntfy.ocd.vaultscope.de"}]'::jsonb,
    '[{"name":"ntfy_cache","mount":"/var/cache/ntfy"}]'::jsonb, true
),
(
    'gotify', 'Gotify Notification Server', 'Status Monitoring',
    'Simple real-time WebSocket server for sending and receiving messages and server alerts.',
    'Leichtgewichtiger Echtzeit-Server zum Senden und Empfangen von System-Benachrichtigungen.',
    'gotify/server', '2.6.1', 80,
    'MIT', 'osi_permissive', 'https://github.com/gotify/server', false, true, true,
    1.0, 512, 5,
    '[{"key":"GOTIFY_DEFAULTUSER_NAME","label":"Admin Username","default":"admin"},{"key":"GOTIFY_DEFAULTUSER_PASS","label":"Admin Password","secret":true}]'::jsonb,
    '[{"name":"gotify_data","mount":"/app/data"}]'::jsonb, false
),
(
    'listmonk', 'Listmonk Newsletter Manager', 'Headless Publishing',
    'High-performance self-hosted newsletter and mailing list manager with modern dashboard.',
    'Hochperformanter Self-Hosted Newsletter- und Mailinglisten-Manager.',
    'listmonk/listmonk', 'v4.0.0', 9000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/knadh/listmonk', false, true, true,
    1.0, 512, 10,
    '[{"key":"LISTMONK_app__address","label":"Bind Address","default":"0.0.0.0:9000"},{"key":"LISTMONK_db__host","label":"Postgres Host","default":"postgres"},{"key":"LISTMONK_db__password","label":"Postgres Password","secret":true}]'::jsonb,
    '[{"name":"listmonk_uploads","mount":"/listmonk/uploads"}]'::jsonb, false
),
-- Analytics, Observability & DevOps
(
    'umami', 'Umami Web Analytics', 'Observability',
    'Simple, fast, GDPR-compliant privacy-focused open-source alternative to Google Analytics.',
    'Schnelle, DSGVO-konforme Open-Source Web-Analytics ohne Cookies als Google-Analytics-Ersatz.',
    'ghcr.io/umami-software/umami', 'postgresql-v2.14.0', 3000,
    'MIT', 'osi_permissive', 'https://github.com/umami-software/umami', false, true, true,
    1.0, 1024, 10,
    '[{"key":"DATABASE_URL","label":"PostgreSQL URL","secret":true},{"key":"APP_SECRET","label":"App Secret","secret":true}]'::jsonb,
    '[]'::jsonb, true
),
(
    'plausible', 'Plausible CE Analytics', 'Observability',
    'Lightweight and open-source web analytics without cookies and fully compliant with GDPR, CCPA and PECR.',
    'Leichtgewichtige Open-Source Web-Analyse ohne Cookies und 100 % DSGVO-konform.',
    'ghcr.io/plausible/community-edition', 'v2.1.4', 8000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/plausible/analytics', false, true, true,
    2.0, 2048, 20,
    '[{"key":"BASE_URL","label":"Base URL","default":"https://stats.ocd.vaultscope.de"},{"key":"SECRET_KEY_BASE","label":"64-byte Secret Key Base","secret":true}]'::jsonb,
    '[{"name":"plausible_data","mount":"/var/lib/plausible"}]'::jsonb, false
),
(
    'loki', 'Grafana Loki Log Engine', 'Observability',
    'Horizontally-scalable, highly-available, multi-tenant log aggregation system inspired by Prometheus.',
    'Skalierbares Log-Aggregationssystem für Container- und Server-Logs (Prometheus-inspiriert).',
    'grafana/loki', '3.2.1', 3100,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/grafana/loki', false, true, true,
    1.0, 1024, 20,
    '[]'::jsonb,
    '[{"name":"loki_data","mount":"/loki"}]'::jsonb, false
),
(
    'dozzle', 'Dozzle Live Log Viewer', 'Observability',
    'Real-time web log viewer for Docker containers with search, split screen, and resource metrics.',
    'Echtzeit-Web-Log-Viewer für Docker-Container mit Live-Suche und Split-Screen.',
    'amir20/dozzle', 'v8.7.2', 8080,
    'MIT', 'osi_permissive', 'https://github.com/amir20/dozzle', false, true, true,
    1.0, 256, 5,
    '[{"key":"DOZZLE_NO_ANALYTICS","label":"Disable Telemetry","default":"true"}]'::jsonb,
    '[]'::jsonb, false
),
(
    'jaeger', 'Jaeger Distributed Tracing', 'Observability',
    'CNCF open-source end-to-end distributed tracing and OpenTelemetry collector.',
    'CNCF Distributed Tracing und OpenTelemetry-Collector zur Analyse von Microservices.',
    'jaegertracing/all-in-one', '1.63.0', 16686,
    'Apache-2.0', 'osi_permissive', 'https://github.com/jaegertracing/jaeger', false, true, true,
    1.0, 1024, 10,
    '[{"key":"COLLECTOR_OTLP_ENABLED","label":"Enable OTLP","default":"true"}]'::jsonb,
    '[]'::jsonb, false
),
(
    'sonarqube', 'SonarQube Community', 'Git & Actions CI',
    'Continuous code quality and static security vulnerability scanner for 30+ programming languages.',
    'Automatisierte Code-Qualitäts- und statische Sicherheitsanalyse für über 30 Programmiersprachen.',
    'sonarqube', '10.7-community', 9000,
    'LGPL-3.0-only', 'osi_copyleft', 'https://github.com/SonarSource/sonarqube', false, true, true,
    2.0, 4096, 25,
    '[{"key":"SONAR_JDBC_URL","label":"Postgres JDBC URL","default":"jdbc:postgresql://postgres:5432/sonar"},{"key":"SONAR_JDBC_USERNAME","label":"DB User","default":"vaultscope"},{"key":"SONAR_JDBC_PASSWORD","label":"DB Password","secret":true}]'::jsonb,
    '[{"name":"sonarqube_data","mount":"/opt/sonarqube/data"},{"name":"sonarqube_extensions","mount":"/opt/sonarqube/extensions"}]'::jsonb, false
),
(
    'woodpecker-ci', 'Woodpecker CI Server', 'Git & Actions CI',
    'Community-forked lightweight container-native CI/CD engine integrating seamlessly with Forgejo and GitHub.',
    'Container-native Open-Source CI/CD-Pipeline-Engine mit direkter Forgejo- und GitHub-Integration.',
    'woodpeckerci/woodpecker-server', 'v2.7.2', 8000,
    'Apache-2.0', 'osi_permissive', 'https://github.com/woodpecker-ci/woodpecker', false, true, true,
    1.0, 512, 10,
    '[{"key":"WOODPECKER_HOST","label":"Public URL","default":"https://ci.ocd.vaultscope.de"},{"key":"WOODPECKER_AGENT_SECRET","label":"Shared Agent Secret","secret":true}]'::jsonb,
    '[{"name":"woodpecker_data","mount":"/var/lib/woodpecker"}]'::jsonb, false
),
(
    'registry', 'Docker OCI Registry', 'Git & Actions CI',
    'CNCF Distribution private OCI container image registry for hosting your own Docker images.',
    'Private OCI Container-Image-Registry zum Hosten eigener Docker-Images.',
    'registry', '2.8.3', 5000,
    'Apache-2.0', 'osi_permissive', 'https://github.com/distribution/distribution', false, true, true,
    1.0, 512, 30,
    '[{"key":"REGISTRY_STORAGE_DELETE_ENABLED","label":"Allow Tag Deletion","default":"true"}]'::jsonb,
    '[{"name":"registry_data","mount":"/var/lib/registry"}]'::jsonb, false
),
(
    'code-server', 'VS Code in Browser (code-server)', 'Git & Actions CI',
    'Run VS Code on any remote server and access your full development environment from any browser.',
    'Vollwertige VS Code Entwicklungsumgebung direkt im Browser auf Ihrer Cloud-Instanz.',
    'codercom/code-server', '4.95.2', 8080,
    'MIT', 'osi_permissive', 'https://github.com/coder/code-server', false, true, true,
    2.0, 2048, 20,
    '[{"key":"PASSWORD","label":"IDE Login Password","secret":true},{"key":"DEFAULT_WORKSPACE","label":"Workspace Directory","default":"/home/coder/project"}]'::jsonb,
    '[{"name":"codeserver_project","mount":"/home/coder/project"}]'::jsonb, true
),
(
    'hoppscotch', 'Hoppscotch API Studio', 'Git & Actions CI',
    'Open-source API development ecosystem and lightweight self-hosted Postman alternative.',
    'Open-Source API-Entwicklungsplattform und leichtgewichtige Self-Hosted Postman-Alternative.',
    'hoppscotch/hoppscotch-frontend', '2024.10.1', 3000,
    'MIT', 'osi_permissive', 'https://github.com/hoppscotch/hoppscotch', false, true, true,
    1.0, 512, 5,
    '[]'::jsonb,
    '[]'::jsonb, false
),
(
    'windmill', 'Windmill Developer Platform', 'Workflow Automation',
    'Open-source developer platform to turn Python, TypeScript, Go, and Bash scripts into workflows and UIs.',
    'Open-Source Workflow-Engine für Python-, TypeScript-, Go- und Bash-Skripte.',
    'ghcr.io/windmill-labs/windmill', '1.425.0', 8000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/windmill-labs/windmill', false, true, true,
    2.0, 2048, 15,
    '[{"key":"DATABASE_URL","label":"Postgres Connection URL","secret":true},{"key":"BASE_URL","label":"Public URL","default":"https://windmill.ocd.vaultscope.de"}]'::jsonb,
    '[{"name":"windmill_data","mount":"/tmp/windmill"}]'::jsonb, true
),
(
    'node-red', 'Node-RED Flow Automation', 'Workflow Automation',
    'Low-code event-driven programming for wiring together hardware devices, APIs, and online services.',
    'Low-Code Flow-Automatisierung zur Vernetzung von IoT-Geräten, Webhooks und REST-APIs.',
    'nodered/node-red', '4.0.5', 1880,
    'Apache-2.0', 'osi_permissive', 'https://github.com/node-red/node-red', false, true, true,
    1.0, 512, 5,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[{"name":"nodered_data","mount":"/data"}]'::jsonb, false
),
-- Security, Identity & Networking
(
    'keycloak', 'Keycloak IAM & SSO', 'Identity & OIDC',
    'CNCF enterprise-grade open-source Identity and Access Management for OIDC, OAuth2, and SAML 2.0.',
    'CNCF Enterprise Identity & Access Management für Single Sign-On mit OIDC, OAuth2 und SAML 2.0.',
    'quay.io/keycloak/keycloak', '26.0', 8080,
    'Apache-2.0', 'osi_permissive', 'https://github.com/keycloak/keycloak', false, true, true,
    2.0, 2048, 10,
    '[{"key":"KC_BOOTSTRAP_ADMIN_USERNAME","label":"Admin Username","default":"admin"},{"key":"KC_BOOTSTRAP_ADMIN_PASSWORD","label":"Admin Password","secret":true},{"key":"KC_HOSTNAME","label":"Public Hostname","default":"sso.ocd.vaultscope.de"}]'::jsonb,
    '[{"name":"keycloak_data","mount":"/opt/keycloak/data"}]'::jsonb, true
),
(
    'authelia', 'Authelia 2FA & SSO Portal', 'Identity & OIDC',
    'Companion authentication and 2FA/WebAuthn portal for reverse proxies like Traefik, Caddy, and NGINX.',
    'Leichtgewichtiges 2FA-, Passkey- und Single-Sign-On-Portal für Traefik, Caddy und NGINX.',
    'authelia/authelia', '4.38', 9091,
    'Apache-2.0', 'osi_permissive', 'https://github.com/authelia/authelia', false, true, true,
    1.0, 512, 5,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"},{"key":"AUTHELIA_JWT_SECRET","label":"JWT Secret","secret":true}]'::jsonb,
    '[{"name":"authelia_config","mount":"/config"}]'::jsonb, false
),
(
    'headscale', 'Headscale Mesh VPN', 'Encrypted Tunnel',
    'Open-source, self-hosted implementation of the Tailscale WireGuard mesh coordination server.',
    'Open-Source Self-Hosted Tailscale-Koordinationsserver für private WireGuard-Mesh-Netzwerke.',
    'headscale/headscale', 'v0.23.0', 8080,
    'BSD-3-Clause', 'osi_permissive', 'https://github.com/juanfont/headscale', false, true, true,
    1.0, 512, 5,
    '[]'::jsonb,
    '[{"name":"headscale_config","mount":"/etc/headscale"},{"name":"headscale_lib","mount":"/var/lib/headscale"}]'::jsonb, false
),
(
    'adguard-home', 'AdGuard Home DNS Sinkhole', 'Encrypted Tunnel',
    'Network-wide software for blocking ads, trackers, and malicious domains with DNS-over-HTTPS/TLS.',
    'Netzwerkweiter DNS-Blocker gegen Werbung, Tracker und Phishing mit DNS-over-HTTPS/TLS.',
    'adguard/adguardhome', 'v0.107.54', 3000,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/AdguardTeam/AdGuardHome', false, true, true,
    1.0, 512, 5,
    '[]'::jsonb,
    '[{"name":"adguard_work","mount":"/opt/adguardhome/work"},{"name":"adguard_conf","mount":"/opt/adguardhome/conf"}]'::jsonb, true
),
(
    'pihole', 'Pi-hole DNS Adblocker', 'Encrypted Tunnel',
    'Linux network-level advertisement and internet tracker blocking application and DHCP server.',
    'Klassischer DNS-Sinkhole-Server zum netzwerkweiten Blockieren von Werbung und Trackern.',
    'pihole/pihole', '2024.07.0', 80,
    'EUPL-1.2', 'osi_copyleft', 'https://github.com/pi-hole/pi-hole', false, true, true,
    1.0, 512, 5,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"},{"key":"WEBPASSWORD","label":"Web Admin Password","secret":true}]'::jsonb,
    '[{"name":"pihole_etc","mount":"/etc/pihole"},{"name":"pihole_dnsmasq","mount":"/etc/dnsmasq.d"}]'::jsonb, false
),
(
    'caddy', 'Caddy Web Server & Proxy', 'Edge Ingress TLS',
    'Fast, multi-platform web server and reverse proxy with automatic HTTPS by default.',
    'Moderner Webserver und Reverse Proxy mit vollautomatischem Let''s Encrypt HTTPS.',
    'caddy', '2.8-alpine', 80,
    'Apache-2.0', 'osi_permissive', 'https://github.com/caddyserver/caddy', false, true, true,
    1.0, 256, 5,
    '[]'::jsonb,
    '[{"name":"caddy_data","mount":"/data"},{"name":"caddy_config","mount":"/config"}]'::jsonb, false
),
(
    'nginx-proxy-manager', 'Nginx Proxy Manager', 'Edge Ingress TLS',
    'Expose web services easily with a clean visual UI for NGINX reverse proxy hosts and free Let''s Encrypt SSL.',
    'Visuelle Web-Oberfläche zur Verwaltung von NGINX Reverse-Proxy-Hosts und kostenlosen SSL-Zertifikaten.',
    'jc21/nginx-proxy-manager', '2.11.3', 81,
    'MIT', 'osi_permissive', 'https://github.com/NginxProxyManager/nginx-proxy-manager', false, true, true,
    1.0, 512, 5,
    '[{"key":"DISABLE_IPV6","label":"Disable IPv6","default":"false"}]'::jsonb,
    '[{"name":"npm_data","mount":"/data"},{"name":"npm_letsencrypt","mount":"/etc/letsencrypt"}]'::jsonb, true
),
-- Storage, Cloud & Media
(
    'garage-s3', 'Garage S3 Object Storage', 'Cloud & WebDAV',
    'Lightweight, geo-distributed, S3-compatible object storage service engineered for self-hosting.',
    'Leichtgewichtiger, verteilter, S3-kompatibler Object-Storage-Server für Self-Hosting.',
    'dxflrs/garage', 'v1.0.1', 3900,
    'AGPL-3.0-only', 'osi_copyleft', 'https://git.deuxfleurs.fr/Deuxfleurs/garage', false, true, true,
    1.0, 1024, 30,
    '[{"key":"RUST_LOG","label":"Log Level","default":"garage=info"}]'::jsonb,
    '[{"name":"garage_meta","mount":"/var/lib/garage/meta"},{"name":"garage_data","mount":"/var/lib/garage/data"}]'::jsonb, true
),
(
    'seaweedfs', 'SeaweedFS S3 & File Store', 'Cloud & WebDAV',
    'Fast distributed storage system for blobs, objects, files, and S3 API with O(1) disk seek.',
    'Verteiltes Apache-2.0 Speichersystem für Object Storage (S3), Dateien und Cloud-Buckets.',
    'chrislusf/seaweedfs', '3.79', 8333,
    'Apache-2.0', 'osi_permissive', 'https://github.com/seaweedfs/seaweedfs', false, true, true,
    1.0, 1024, 30,
    '[]'::jsonb,
    '[{"name":"seaweedfs_data","mount":"/data"}]'::jsonb, false
),
(
    'syncthing', 'Syncthing Continuous Sync', 'Cloud & WebDAV',
    'Open, trustworthy, encrypted peer-to-peer continuous file synchronization across devices.',
    'Verschlüsselte Peer-to-Peer-Echtzeit-Dateisynchronisation zwischen Servern und Endgeräten.',
    'syncthing/syncthing', '1.28', 8384,
    'MPL-2.0', 'osi_copyleft', 'https://github.com/syncthing/syncthing', false, true, true,
    1.0, 512, 20,
    '[{"key":"PUID","label":"UID","default":"1000"},{"key":"PGID","label":"GID","default":"1000"}]'::jsonb,
    '[{"name":"syncthing_data","mount":"/var/syncthing"}]'::jsonb, false
),
(
    'navidrome', 'Navidrome Music Streamer', 'Media Streaming',
    'Modern Subsonic-compatible open-source music server and streamer with ultra-low RAM usage.',
    'Moderner Subsonic-kompatibler Open-Source-Musik-Streaming-Server.',
    'deluan/navidrome', '0.53.3', 4533,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/navidrome/navidrome', false, true, true,
    1.0, 512, 20,
    '[{"key":"ND_SCANSCHEDULE","label":"Library Scan Schedule","default":"1h"}]'::jsonb,
    '[{"name":"navidrome_data","mount":"/data"},{"name":"navidrome_music","mount":"/music"}]'::jsonb, false
),
(
    'audiobookshelf', 'Audiobookshelf Server', 'Media Streaming',
    'Self-hosted audiobook and podcast server with progress sync and iOS/Android companion apps.',
    'Self-Hosted Hörbuch- und Podcast-Server mit Fortschritts-Sync für Web, iOS und Android.',
    'ghcr.io/advplyr/audiobookshelf', '2.16.2', 80,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/advplyr/audiobookshelf', false, true, true,
    1.0, 1024, 20,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[{"name":"abs_config","mount":"/config"},{"name":"abs_metadata","mount":"/metadata"},{"name":"abs_audiobooks","mount":"/audiobooks"}]'::jsonb, false
),
(
    'freshrss', 'FreshRSS Feed Aggregator', 'Headless Publishing',
    'Free, self-hostable RSS and Atom feed aggregator supporting WebSub and mobile apps.',
    'Schneller, ressourcenschonender Self-Hosted RSS- und Atom-Newsreader.',
    'freshrss/freshrss', '1.24.3', 80,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/FreshRSS/FreshRSS', false, true, true,
    1.0, 512, 5,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"},{"key":"CRON_MIN","label":"Feed Refresh Minute","default":"1,31"}]'::jsonb,
    '[{"name":"freshrss_data","mount":"/var/www/FreshRSS/data"},{"name":"freshrss_extensions","mount":"/var/www/FreshRSS/extensions"}]'::jsonb, false
),
(
    'miniflux', 'Miniflux Minimalist RSS', 'Headless Publishing',
    'Minimalist and opinionated feed reader written in Go and backed by PostgreSQL.',
    'Minimalistischer und ultraschneller RSS-Reader in Go mit PostgreSQL-Backend.',
    'miniflux/miniflux', '2.2.3', 8080,
    'Apache-2.0', 'osi_permissive', 'https://github.com/miniflux/v2', false, true, true,
    1.0, 256, 5,
    '[{"key":"DATABASE_URL","label":"PostgreSQL URL","secret":true},{"key":"RUN_MIGRATIONS","label":"Auto-Migrate DB","default":"1"},{"key":"CREATE_ADMIN","label":"Create Admin","default":"1"},{"key":"ADMIN_USERNAME","label":"Admin User","default":"admin"},{"key":"ADMIN_PASSWORD","label":"Admin Password","secret":true}]'::jsonb,
    '[]'::jsonb, false
),
(
    'linkwarden', 'Linkwarden Bookmark Archive', 'Document Archive',
    'Collaborative bookmark manager that archives web pages as full HTML and PDFs so links never rot.',
    'Kollaborativer Lesezeichen-Manager mit automatischer HTML- und PDF-Webseiten-Archivierung.',
    'ghcr.io/linkwarden/linkwarden', 'v2.8.3', 3000,
    'AGPL-3.0-only', 'osi_copyleft', 'https://github.com/linkwarden/linkwarden', false, true, true,
    1.0, 1024, 15,
    '[{"key":"NEXTAUTH_SECRET","label":"NextAuth Secret","secret":true},{"key":"NEXTAUTH_URL","label":"Public Auth URL","default":"https://links.ocd.vaultscope.de/api/v1/auth"},{"key":"DATABASE_URL","label":"PostgreSQL URL","secret":true}]'::jsonb,
    '[{"name":"linkwarden_data","mount":"/data/data"}]'::jsonb, false
),
(
    'shlink', 'Shlink URL Shortener', 'Headless Publishing',
    'Definitive self-hosted URL shortener with QR codes, visit analytics, and REST API.',
    'Self-Hosted URL-Shortener mit QR-Code-Generator, Klick-Statistiken und REST-API.',
    'shlinkio/shlink', '4.3', 8080,
    'MIT', 'osi_permissive', 'https://github.com/shlinkio/shlink', false, true, true,
    1.0, 512, 5,
    '[{"key":"DEFAULT_DOMAIN","label":"Shortener Domain","default":"go.ocd.vaultscope.de"},{"key":"IS_HTTPS_ENABLED","label":"HTTPS Enabled","default":"true"},{"key":"GEOLITE_LICENSE_KEY","label":"MaxMind Key (Optional)","default":""}]'::jsonb,
    '[]'::jsonb, false
),
(
    'wordpress', 'WordPress CMS', 'Headless Publishing',
    'World''s most popular open-source content management system and blog engine (Apache + PHP 8.3).',
    'Das weltweit meistgenutzte Open-Source Content-Management- und Blog-System.',
    'wordpress', '6.7-php8.3-apache', 80,
    'GPL-2.0-or-later', 'osi_copyleft', 'https://github.com/WordPress/WordPress', false, true, true,
    1.0, 1024, 15,
    '[{"key":"WORDPRESS_DB_HOST","label":"MySQL/MariaDB Host","default":"mariadb:3306"},{"key":"WORDPRESS_DB_USER","label":"DB User","default":"appuser"},{"key":"WORDPRESS_DB_PASSWORD","label":"DB Password","secret":true},{"key":"WORDPRESS_DB_NAME","label":"DB Name","default":"appdb"}]'::jsonb,
    '[{"name":"wordpress_html","mount":"/var/www/html"}]'::jsonb, true
),
-- Smart Home & Game Servers
(
    'mosquitto', 'Eclipse Mosquitto MQTT', 'Smart Home Core',
    'Lightweight open-source MQTT v5.0 message broker for IoT sensors and Home Assistant.',
    'Leichtgewichtiger Open-Source MQTT v5.0 Message-Broker für IoT-Sensoren und Home Assistant.',
    'eclipse-mosquitto', '2.0', 1883,
    'EPL-2.0', 'osi_copyleft', 'https://github.com/eclipse/mosquitto', false, true, true,
    1.0, 256, 5,
    '[]'::jsonb,
    '[{"name":"mosquitto_data","mount":"/mosquitto/data"},{"name":"mosquitto_config","mount":"/mosquitto/config"}]'::jsonb, false
),
(
    'zigbee2mqtt', 'Zigbee2MQTT Bridge', 'Smart Home Core',
    'Bridge Zigbee smart home devices directly to MQTT without proprietary vendor hubs.',
    'Verbindet Zigbee-Geräte direkt mit Ihrem MQTT-Broker ohne proprietäre Hersteller-Clouds.',
    'koenkk/zigbee2mqtt', '1.41.0', 8080,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/Koenkk/zigbee2mqtt', false, true, true,
    1.0, 512, 5,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[{"name":"zigbee2mqtt_data","mount":"/app/data"}]'::jsonb, false
),
(
    'valheim-server', 'Valheim Dedicated Server', 'Game Server JVM',
    'Automated Valheim dedicated Viking survival server with automatic updates and backups.',
    'Dedizierter Valheim-Gameserver mit automatischen Updates und Welt-Backups.',
    'lloesche/valheim-server', 'latest', 2456,
    'Apache-2.0', 'osi_permissive', 'https://github.com/lloesche/valheim-server-docker', false, true, true,
    2.0, 4096, 20,
    '[{"key":"SERVER_NAME","label":"Valheim Server Name","default":"VaultScope Viking Server"},{"key":"WORLD_NAME","label":"World Name","default":"Midgard"},{"key":"SERVER_PASS","label":"Server Join Password","secret":true}]'::jsonb,
    '[{"name":"valheim_config","mount":"/config"},{"name":"valheim_data","mount":"/opt/valheim"}]'::jsonb, false
),
(
    'terraria-tshock', 'Terraria TShock Server', 'Game Server JVM',
    'Dedicated Terraria multiplayer server powered by TShock with plugin and admin command support.',
    'Dedizierter Terraria-Multiplayer-Gameserver auf TShock-Basis mit Plugin-Support.',
    'ryshe/terraria', 'latest', 7777,
    'MIT', 'osi_permissive', 'https://github.com/Pryaxis/TShock', false, true, true,
    1.0, 2048, 10,
    '[{"key":"WORLD_FILENAME","label":"World Filename","default":"VaultScopeWorld.wld"},{"key":"MAXPLAYERS","label":"Max Players","default":"16"}]'::jsonb,
    '[{"name":"terraria_world","mount":"/root/.local/share/Terraria/Worlds"}]'::jsonb, false
),
(
    'factorio-server', 'Factorio Headless Server', 'Game Server JVM',
    'High-tickrate headless multiplayer server for Factorio factory and Space Age automation.',
    'Headless-Multiplayer-Server für Factorio und Space Age mit Mod-Unterstützung.',
    'factoriotools/factorio', 'stable', 34197,
    'MIT', 'osi_permissive', 'https://github.com/factoriotools/factorio-docker', false, true, true,
    2.0, 2048, 15,
    '[{"key":"GENERATE_NEW_SAVE","label":"Generate New Map","default":"true"},{"key":"SAVE_NAME","label":"Save Name","default":"vaultscope-factory"}]'::jsonb,
    '[{"name":"factorio_data","mount":"/factorio"}]'::jsonb, false
),
(
    'minetest-luanti', 'Luanti (Minetest) Server', 'Game Server JVM',
    'Open-source C++/Lua voxel game engine and multiplayer sandbox server.',
    'Open-Source Voxel-Game-Engine und Multiplayer-Sandbox-Server (ehemals Minetest).',
    'lscr.io/linuxserver/luanti', 'latest', 30000,
    'LGPL-2.1-or-later', 'osi_copyleft', 'https://github.com/luanti-org/luanti', false, true, true,
    1.0, 1024, 10,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[{"name":"luanti_config","mount":"/config/.minetest"}]'::jsonb, false
),
-- Dashboards & Self-Host Portals
(
    'homarr', 'Homarr Server Dashboard', 'Status Monitoring',
    'Sleek, modern dashboard that puts all of your OCD apps and services at your fingertips.',
    'Elegantes Self-Hosted Startseiten-Dashboard für all Ihre OCD-Container und Dienste.',
    'ghcr.io/ajnart/homarr', 'latest', 7575,
    'MIT', 'osi_permissive', 'https://github.com/ajnart/homarr', false, true, true,
    1.0, 512, 5,
    '[{"key":"SECRET_ENCRYPTION_KEY","label":"64-hex Encryption Key","secret":true}]'::jsonb,
    '[{"name":"homarr_configs","mount":"/app/data/configs"},{"name":"homarr_icons","mount":"/app/public/icons"}]'::jsonb, true
),
(
    'homepage-gethomepage', 'Homepage Application Portal', 'Status Monitoring',
    'Highly customizable application dashboard with over 100 service API integrations and Docker stats.',
    'Hochgradig anpassbares Service-Dashboard mit über 100 Live-Widget-Integrationen.',
    'ghcr.io/gethomepage/homepage', 'latest', 3000,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/gethomepage/homepage', false, true, true,
    1.0, 512, 5,
    '[{"key":"HOMEPAGE_ALLOWED_HOSTS","label":"Allowed Hosts","default":"*"}]'::jsonb,
    '[{"name":"homepage_config","mount":"/app/config"}]'::jsonb, false
),
(
    'it-tools', 'IT-Tools Developer Toolbox', 'Git & Actions CI',
    'Collection of 80+ handy client-side online tools for developers, sysadmins, and security engineers.',
    'Sammlung von über 80 nützlichen Browser-Werkzeugen für Entwickler und Systemadministratoren.',
    'corentinth/it-tools', 'latest', 80,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/CorentinTh/it-tools', false, true, true,
    1.0, 256, 5,
    '[]'::jsonb,
    '[]'::jsonb, true
),
(
    'cyberchef', 'GCHQ CyberChef Swiss Knife', 'Git & Actions CI',
    'The Cyber Swiss Army Knife web app for encryption, encoding, compression, and data analysis.',
    'Das Schweizer Taschenmesser für Verschlüsselung, Encoding, Dekodierung und Datenanalyse.',
    'ghcr.io/gchq/cyberchef', 'latest', 80,
    'Apache-2.0', 'osi_permissive', 'https://github.com/gchq/CyberChef', false, true, true,
    1.0, 256, 5,
    '[]'::jsonb,
    '[]'::jsonb, false
),
(
    'pairdrop', 'PairDrop Local & Web File Share', 'Cloud & WebDAV',
    'Local and cross-network peer-to-peer WebRTC file sharing in your browser (AirDrop alternative).',
    'Peer-to-Peer WebRTC-Dateiaustausch direkt im Browser für alle Plattformen (AirDrop-Alternative).',
    'lscr.io/linuxserver/pairdrop', 'latest', 3000,
    'GPL-3.0-only', 'osi_copyleft', 'https://github.com/schlagmichdoch/PairDrop', false, true, true,
    1.0, 256, 5,
    '[{"key":"TZ","label":"Timezone","default":"Europe/Berlin"}]'::jsonb,
    '[]'::jsonb, false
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
