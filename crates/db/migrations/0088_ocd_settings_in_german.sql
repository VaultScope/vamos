-- The settings of apps and game servers in both languages, and clearer descriptions.
--
-- Until now every setting only had an English name, partly in title case. A field of a form can
-- now carry `label_de` and `help_de` (edited in CAMOS under Service Forms); clients that don't
-- know them go on reading `label` and `help`.
--
-- Changes nothing that staff wrote themselves: a name, a help text or a description is replaced
-- only while it is still the one that came with the platform. Keys, types, defaults, limits and
-- the required and secret flags stay as they are.

CREATE TEMP TABLE setting_words (was TEXT PRIMARY KEY, label TEXT NOT NULL, label_de TEXT NOT NULL) ON COMMIT DROP;
INSERT INTO setting_words (was, label, label_de) VALUES
    ('64-byte Secret Key Base', 'Secret key base (64 bytes)', 'Secret Key Base (64 Byte)'),
    ('64-hex Encryption Key', 'Encryption key (64 hex characters)', 'Schlüssel für die Verschlüsselung (64 Hex-Zeichen)'),
    ('API Base URL', 'API base URL', 'Basis-URL der API'),
    ('API Key', 'API key', 'API-Schlüssel'),
    ('Accept Minecraft EULA', 'Accept the Minecraft EULA', 'Minecraft-EULA akzeptieren'),
    ('Admin Email', 'Admin email', 'E-Mail-Adresse des Admins'),
    ('Admin Password', 'Admin password', 'Admin-Passwort'),
    ('Admin Portal Token', 'Admin portal token', 'Token für den Admin-Bereich'),
    ('Admin User', 'Admin user name', 'Admin-Benutzername'),
    ('Admin Username', 'Admin user name', 'Admin-Benutzername'),
    ('Admin Web UI Bcrypt Hash', 'Admin password as a bcrypt hash', 'Admin-Passwort als bcrypt-Hash'),
    ('Allow Signups', 'Allow sign-ups', 'Registrierung erlauben'),
    ('Allow Tag Deletion', 'Allow deleting tags', 'Löschen von Tags erlauben'),
    ('Allowed Hosts', 'Allowed hosts', 'Erlaubte Hosts'),
    ('App Secret', 'App secret', 'App-Secret'),
    ('Application JAR', 'JAR file', 'JAR-Datei'),
    ('Application Password', 'Password', 'Passwort'),
    ('Application User', 'User name', 'Benutzername'),
    ('Authentik Secret Key', 'Authentik secret key', 'Secret Key von Authentik'),
    ('Auto-Migrate DB', 'Migrate the database automatically', 'Datenbank automatisch migrieren'),
    ('Autosaves kept', 'Autosaves kept', 'Anzahl der Autosaves'),
    ('Base URL', 'Base URL', 'Basis-URL'),
    ('Binary Name', 'Name of the binary', 'Name der ausführbaren Datei'),
    ('Bind Address', 'Bind address', 'Bind-Adresse'),
    ('Bind Host', 'Bind host', 'Bind-Host'),
    ('Cfx.re licence key', 'Cfx.re licence key', 'Cfx.re-Lizenzschlüssel'),
    ('Create Admin', 'Create an admin account', 'Admin-Konto anlegen'),
    ('CurseForge project ID', 'CurseForge project ID', 'CurseForge-Projekt-ID'),
    ('DB Host', 'Database host', 'Datenbank-Host'),
    ('DB Password', 'Database password', 'Datenbankpasswort'),
    ('DB User', 'Database user', 'Datenbankbenutzer'),
    ('Database Engine', 'Database engine', 'Datenbanksystem'),
    ('Database Password', 'Database password', 'Datenbankpasswort'),
    ('Database name', 'Database name', 'Datenbankname'),
    ('Database password', 'Database password', 'Datenbankpasswort'),
    ('Database user', 'Database user', 'Datenbankbenutzer'),
    ('Default Database', 'Database name', 'Datenbankname'),
    ('Default Matrix Homeserver', 'Default Matrix homeserver', 'Standard-Homeserver (Matrix)'),
    ('Disable IPv6', 'Disable IPv6', 'IPv6 ausschalten'),
    ('Disable Telemetry', 'Disable telemetry', 'Telemetrie ausschalten'),
    ('Discord Application Client ID', 'Client ID of the Discord application', 'Client-ID der Discord-Anwendung'),
    ('Discord Bot Token', 'Discord bot token', 'Discord-Bot-Token'),
    ('Docker Provider', 'Docker provider', 'Docker-Provider'),
    ('Enable Dashboard', 'Enable the dashboard', 'Dashboard einschalten'),
    ('Enable Login Auth', 'Require sign-in', 'Anmeldung verlangen'),
    ('Enable OTLP', 'Enable OTLP', 'OTLP einschalten'),
    ('Enable WebSocket', 'Enable WebSocket', 'WebSocket einschalten'),
    ('Entry File', 'Entry file', 'Startdatei'),
    ('Environment', 'Environment', 'Umgebung'),
    ('Error Reporting', 'Error reporting', 'Fehlerberichte senden'),
    ('Execution Mode', 'Execution mode', 'Ausführungsmodus'),
    ('Extra Flags', 'Extra flags', 'Zusätzliche Startparameter'),
    ('FTB modpack ID', 'FTB modpack ID', 'FTB-Modpack-ID'),
    ('Fabric loader version', 'Fabric loader version', 'Version des Fabric-Loaders'),
    ('Feed Refresh Minute', 'Refresh feeds at minute', 'Feeds aktualisieren zur Minute'),
    ('File ID (empty = latest)', 'File ID (empty = latest)', 'Datei-ID (leer = neueste)'),
    ('Forge build', 'Forge build', 'Forge-Build'),
    ('GID', 'Group ID (GID)', 'Gruppen-ID (GID)'),
    ('Generate New Map', 'Generate a new map', 'Neue Karte erzeugen'),
    ('Go Package', 'Go package', 'Go-Paket'),
    ('HTTPS Enabled', 'HTTPS', 'HTTPS'),
    ('IDE Login Password', 'Sign-in password', 'Anmeldepasswort'),
    ('Initial Admin Password', 'First admin password', 'Erstes Admin-Passwort'),
    ('Initial Admin User', 'First admin user', 'Erster Admin-Benutzer'),
    ('JVM Heap Size', 'JVM heap size', 'JVM-Heap-Größe'),
    ('JWT Secret', 'JWT secret', 'JWT-Secret'),
    ('Join password (optional)', 'Join password (optional)', 'Serverpasswort (optional)'),
    ('Laravel App Key', 'Laravel app key', 'Laravel-App-Key'),
    ('Library Scan Schedule', 'Library scan schedule', 'Zeitplan für den Bibliotheksscan'),
    ('Log Level', 'Log level', 'Log-Level'),
    ('Main Lua File', 'Main Lua file', 'Lua-Startdatei'),
    ('Main Script', 'Main script', 'Startskript'),
    ('Map seed (empty = random)', 'Map seed (empty = random)', 'Karten-Seed (leer = zufällig)'),
    ('Map size', 'Map size', 'Kartengröße'),
    ('Master API Key', 'Master API key', 'Master-API-Schlüssel'),
    ('Master Admin Key', 'Master admin key', 'Master-Admin-Schlüssel'),
    ('Max Players', 'Max players', 'Maximale Spielerzahl'),
    ('Max players', 'Max players', 'Maximale Spielerzahl'),
    ('MaxMind Key (Optional)', 'MaxMind key (optional)', 'MaxMind-Schlüssel (optional)'),
    ('Minecraft version', 'Minecraft version', 'Minecraft-Version'),
    ('Mod framework', 'Mod framework', 'Mod-Framework'),
    ('Model Keep Alive', 'Keep models loaded for', 'Modelle im Speicher halten für'),
    ('Modpack version', 'Modpack version', 'Modpack-Version'),
    ('Modpack version ID (empty = latest)', 'Modpack version ID (empty = latest)', 'Modpack-Versions-ID (leer = neueste)'),
    ('Modrinth project ID or slug', 'Modrinth project ID or slug', 'Modrinth-Projekt-ID oder -Slug'),
    ('Mongo Admin Password', 'Admin password', 'Admin-Passwort'),
    ('Mongo Admin User', 'Admin user name', 'Admin-Benutzername'),
    ('MySQL/MariaDB host', 'MySQL/MariaDB host', 'MySQL-/MariaDB-Host'),
    ('NextAuth Secret', 'NextAuth secret', 'NextAuth-Secret'),
    ('OCR Languages', 'OCR languages', 'OCR-Sprachen'),
    ('Ollama Endpoint', 'Ollama endpoint', 'Ollama-Endpunkt'),
    ('Or: modpack name', 'Or: modpack name', 'Oder: Name des Modpacks'),
    ('Pegasus API Bearer Secret', 'API bearer token', 'API-Bearer-Token'),
    ('PostgreSQL URL', 'PostgreSQL URL', 'PostgreSQL-URL'),
    ('Postgres Connection URL', 'PostgreSQL URL', 'PostgreSQL-URL'),
    ('Postgres Host', 'PostgreSQL host', 'PostgreSQL-Host'),
    ('Postgres JDBC URL', 'PostgreSQL JDBC URL', 'JDBC-URL für PostgreSQL'),
    ('Postgres Password', 'PostgreSQL password', 'PostgreSQL-Passwort'),
    ('Public Auth URL', 'Public sign-in URL', 'Öffentliche Anmelde-URL'),
    ('Public Blog URL', 'Public blog URL', 'Öffentliche Blog-URL'),
    ('Public Domain', 'Public domain', 'Öffentliche Domain'),
    ('Public Hostname', 'Public hostname', 'Öffentlicher Hostname'),
    ('Public URL', 'Public URL', 'Öffentliche URL'),
    ('Public VPN Hostname / IP', 'Public hostname or IP address of the VPN', 'Öffentlicher Hostname oder IP-Adresse des VPN'),
    ('Python Entrypoint', 'Python entry file', 'Python-Startdatei'),
    ('Redis Password', 'Redis password', 'Redis-Passwort'),
    ('Requirements File', 'Requirements file', 'Requirements-Datei'),
    ('Retention Duration', 'Keep data for', 'Daten aufbewahren für'),
    ('Save Name', 'Save name', 'Name des Spielstands'),
    ('Secure Cookie', 'Secure cookies (HTTPS only)', 'Sichere Cookies (nur über HTTPS)'),
    ('Secure Cookies (0 or 1)', 'Secure cookies (0 or 1)', 'Sichere Cookies (0 oder 1)'),
    ('Server Hostname', 'Server hostname', 'Hostname des Servers'),
    ('Server Join Password', 'Join password', 'Serverpasswort'),
    ('Server Type', 'Server type', 'Servertyp'),
    ('Server name', 'Server name', 'Servername'),
    ('Session Secret', 'Session secret', 'Session-Secret'),
    ('Session Secret Key', 'Session secret', 'Session-Secret'),
    ('Shared Agent Secret', 'Shared agent secret', 'Gemeinsames Agent-Secret'),
    ('Shortener Domain', 'Domain for short links', 'Domain für Kurzlinks'),
    ('Site URL', 'Site URL', 'URL der Website'),
    ('Superuser Name', 'User name (superuser)', 'Benutzername (Superuser)'),
    ('Telemetry', 'Telemetry', 'Telemetrie'),
    ('Timezone', 'Time zone', 'Zeitzone'),
    ('Trusted Domains', 'Trusted domains', 'Vertrauenswürdige Domains'),
    ('Trusted Proxies', 'Trusted proxies', 'Vertrauenswürdige Proxys'),
    ('UID', 'User ID (UID)', 'Benutzer-ID (UID)'),
    ('Valheim Server Name', 'Server name', 'Servername'),
    ('Web Admin Password', 'Admin password', 'Admin-Passwort'),
    ('Workspace Directory', 'Workspace directory', 'Arbeitsverzeichnis'),
    ('World Filename', 'World file name', 'Dateiname der Welt'),
    ('World Name', 'World name', 'Name der Welt');

-- What happens when a password stays empty differs from app to app, so it stands with the app:
-- databases get a generated one, a Palworld server is open to everyone.
CREATE TEMP TABLE setting_helps (slug TEXT NOT NULL, key TEXT NOT NULL, was TEXT NOT NULL, help TEXT NOT NULL, help_de TEXT NOT NULL, PRIMARY KEY (slug, key)) ON COMMIT DROP;
INSERT INTO setting_helps (slug, key, was, help, help_de) VALUES
    ('game-fivem', 'FIVEM_LICENSE', 'Create one for free at portal.cfx.re.', 'Create one for free at portal.cfx.re.', 'Kostenlos erhältlich unter portal.cfx.re.'),
    ('wordpress', 'WORDPRESS_DB_HOST', 'Leave empty to use SQLite on this server. To use MySQL or MariaDB, enter host or host:port.', 'Leave empty to use SQLite on this server. To use MySQL or MariaDB, enter host or host:port.', 'Leer lassen, um SQLite auf diesem Server zu verwenden. Für MySQL oder MariaDB den Host oder Host:Port eintragen.'),
    ('wordpress', 'WORDPRESS_DB_NAME', 'Only used with a MySQL/MariaDB host.', 'Only used with a MySQL/MariaDB host.', 'Nur mit einem MySQL-/MariaDB-Host nötig.'),
    ('wordpress', 'WORDPRESS_DB_USER', 'Only used with a MySQL/MariaDB host.', 'Only used with a MySQL/MariaDB host.', 'Nur mit einem MySQL-/MariaDB-Host nötig.'),
    ('wordpress', 'WORDPRESS_DB_PASSWORD', 'Only used with a MySQL/MariaDB host.', 'Only used with a MySQL/MariaDB host.', 'Nur mit einem MySQL-/MariaDB-Host nötig.'),
    ('mariadb', 'MARIADB_PASSWORD', '', 'Leave it empty, and a safe one is made for you.', 'Leer lassen, dann wird ein sicheres Passwort erzeugt.'),
    ('postgres', 'POSTGRES_PASSWORD', '', 'Leave it empty, and a safe one is made for you.', 'Leer lassen, dann wird ein sicheres Passwort erzeugt.'),
    ('redis', 'SERVER_PASSWORD', '', 'Leave it empty, and a safe one is made for you.', 'Leer lassen, dann wird ein sicheres Passwort erzeugt.'),
    ('game-palworld', 'SERVER_PASSWORD', '', 'Without one, anyone can join.', 'Ohne Passwort kann jeder beitreten.');

-- The forms that staff edit.
UPDATE service_forms f
SET fields = (
        SELECT jsonb_agg(
                   e.value
                   || CASE WHEN w.was IS NOT NULL AND e.value->>'label_de' IS NULL
                           THEN jsonb_build_object('label', w.label, 'label_de', w.label_de) ELSE '{}'::jsonb END
                   || CASE WHEN h.key IS NOT NULL AND e.value->>'help_de' IS NULL
                           THEN jsonb_build_object('help', h.help, 'help_de', h.help_de) ELSE '{}'::jsonb END
                   ORDER BY e.ordinality)
        FROM jsonb_array_elements(f.fields) WITH ORDINALITY e
        LEFT JOIN setting_words w ON w.was = e.value->>'label'
        LEFT JOIN setting_helps h ON h.slug = t.slug AND h.key = e.value->>'variable' AND h.was = COALESCE(e.value->>'help', '')
    ),
    updated_at = now()
FROM ocd_app_templates t
WHERE t.service_form_id = f.id
  AND jsonb_typeof(f.fields) = 'array'
  AND jsonb_array_length(f.fields) > 0;

-- The same words in the list that clients read, as crates/api/src/app_forms.rs writes it.
UPDATE ocd_app_templates t
SET env_schema = (
        SELECT jsonb_agg(
                   e.value
                   || jsonb_strip_nulls(jsonb_build_object(
                          'label', x.field->>'label',
                          'label_de', NULLIF(x.field->>'label_de', ''),
                          'help', NULLIF(x.field->>'help', ''),
                          'help_de', NULLIF(x.field->>'help_de', '')))
                   ORDER BY e.ordinality)
        FROM jsonb_array_elements(t.env_schema) WITH ORDINALITY e
        LEFT JOIN LATERAL (
            SELECT y AS field FROM jsonb_array_elements(f.fields) y WHERE y->>'variable' = e.value->>'key' LIMIT 1
        ) x ON true
    )
FROM service_forms f
WHERE f.id = t.service_form_id
  AND jsonb_typeof(t.env_schema) = 'array'
  AND jsonb_array_length(t.env_schema) > 0;

-- Descriptions: plain words, no internals of the platform, and nothing it doesn't do (the
-- PostgreSQL app never made dumps by itself).
WITH words (slug, was, now_en, was_de, now_de) AS (VALUES
    ('bun', 'All-in-one fast JavaScript & TypeScript runtime, bundler, and package manager running live on OCD containers.', 'JavaScript and TypeScript runtime with a built-in bundler and package manager.', 'Extrem schnelle All-in-One JavaScript- & TypeScript-Runtime mit Bundler und Paketmanager.', 'Laufzeitumgebung für JavaScript und TypeScript mit eingebautem Bundler und Paketmanager.'),
    ('caddy', 'Fast, multi-platform web server and reverse proxy with automatic HTTPS by default.', 'Web server and reverse proxy with automatic HTTPS.', 'Moderner Webserver und Reverse Proxy mit vollautomatischem Let''s Encrypt HTTPS.', 'Webserver und Reverse Proxy mit automatischem HTTPS.'),
    ('dart', 'Managed Dart server runtime container suited for backend services, Shelf APIs, and asynchronous workers.', 'Dart runtime for backend services, Shelf APIs and background workers.', 'Verwalteter Dart-Laufzeitcontainer für Backend-Dienste, Shelf-APIs und asynchrone Worker.', 'Dart-Laufzeitumgebung für Backend-Dienste, Shelf-APIs und Hintergrundprozesse.'),
    ('deno', 'Secure-by-default JavaScript and TypeScript runtime with Web Standards APIs and built-in dependency tooling.', 'Runtime for JavaScript and TypeScript that is secure by default and uses the standard APIs of the web.', 'Sichere TypeScript- und JavaScript-Runtime mit Web-Standards-APIs und integriertem Tooling.', 'Laufzeitumgebung für JavaScript und TypeScript, von Haus aus abgesichert und mit den Standard-APIs des Webs.'),
    ('docker-container', 'Universal rootless Pelican runtime container supporting Alpine, Node.js 20, or Debian Bookworm with instant HTTPS ingress.', 'A bare container with Alpine, Debian Bookworm or Node.js 20 for your own programs. Runs without root rights, reachable over HTTPS.', 'Universeller rootless Pelican-Laufzeitcontainer mit Alpine, Node.js 20 oder Debian Bookworm sowie direktem HTTPS-Ingress.', 'Ein leerer Container mit Alpine, Debian Bookworm oder Node.js 20 für eigene Programme. Läuft ohne Root-Rechte und ist per HTTPS erreichbar.'),
    ('elixir', 'Fault-tolerant Erlang/BEAM Elixir container runtime designed for distributed workers, Phoenix apps, and real-time sockets.', 'Elixir on the Erlang VM, for Phoenix apps, workers and real-time connections.', 'Ausfallsichere Erlang/BEAM Elixir-Container-Runtime für Phoenix-Apps, Worker und Echtzeit-Sockets.', 'Elixir auf der Erlang-VM, für Phoenix-Apps, Worker und Echtzeitverbindungen.'),
    ('filebrowser', 'Self-hosted web file manager for browsing, uploading, previewing, and sharing persistent container volumes.', 'File manager in the browser: upload, preview and share your files.', 'Self-Hosted Web-Dateimanager zum Verwalten, Hochladen und Teilen persistenter Container-Volumes.', 'Dateimanager im Browser: Dateien hochladen, ansehen und teilen.'),
    ('forgejo', 'Community-governed lightweight Git forge with pull requests, packages, and Forgejo Actions CI/CD.', 'Lightweight Git hosting run by its community, with pull requests, packages and CI (Forgejo Actions).', 'Leichtgewichtige Git-Plattform mit Pull Requests, Package Registry und Actions CI/CD.', 'Schlanke, von der Community getragene Git-Plattform mit Pull Requests, Paketen und CI (Forgejo Actions).'),
    ('gitea', 'Painless self-hosted Git service written in Go with repositories, pull requests, issues, and CI webhooks.', 'Git server written in Go, with repositories, pull requests, issues and webhooks.', 'Leichtgewichtiger Self-Hosted Git-Server in Go mit Repositories, Pull Requests, Issues und Webhooks.', 'Git-Server in Go mit Repositories, Pull Requests, Issues und Webhooks.'),
    ('go', 'Fast compiled Go runtime container building statically linked binaries with pre-configured module support.', 'Go environment that builds your module and runs it as a single binary.', 'Kompilierte Go-Container-Runtime für statische Binaries mit vorkonfigurierter Modulunterstützung.', 'Go-Umgebung, die Ihr Modul baut und als einzelnes Programm ausführt.'),
    ('java', 'OpenJDK multi-version container runtime (Java 8 through Java 21) for Spring Boot, Ktor, and JAR microservices.', 'OpenJDK 8 to 21 for Spring Boot, Ktor and other JAR files.', 'OpenJDK Container-Runtime (Java 8 bis Java 21) für Spring Boot, Ktor und JAR-Microservices.', 'OpenJDK 8 bis 21 für Spring Boot, Ktor und andere JAR-Dateien.'),
    ('luvit', 'Asynchronous I/O LuaJIT runtime container combining Node-style event loops with minimal memory footprint.', 'LuaJIT runtime with an event loop like Node.js and little memory use, for bots and small services.', 'Asynchrone LuaJIT-Runtime mit minimalem RAM-Verbrauch für Bots und schlanke Services.', 'LuaJIT-Laufzeitumgebung mit Event-Loop wie in Node.js und geringem Speicherbedarf, für Bots und kleine Dienste.'),
    ('mariadb', 'High-performance open-source MySQL-compatible relational database server.', 'Open-source relational database, compatible with MySQL.', 'Hochperformanter Open-Source MySQL-kompatibler relationaler Datenbankserver.', 'Relationale Open-Source-Datenbank, kompatibel mit MySQL.'),
    ('nodejs', 'Production Node.js runtime (v22–v26 LTS/Current) with npm/yarn support and automatic Pelican lifecycle recovery.', 'Node.js 22 to 26 with npm and yarn. Starts your app again after a crash.', 'Produktive Node.js-Runtime (v22–v26) mit npm/yarn-Unterstützung und automatischer Neustart-Wiederherstellung.', 'Node.js 22 bis 26 mit npm und yarn. Startet Ihre App nach einem Absturz neu.'),
    ('ntfy', 'Send push notifications to your phone or desktop via simple PUT/POST HTTP requests.', 'Push notifications to your phone or computer, sent with a simple HTTP request.', 'Senden Sie Push-Benachrichtigungen per einfachem HTTP PUT/POST an Smartphone oder Desktop.', 'Push-Nachrichten an Smartphone und Computer, verschickt mit einer einfachen HTTP-Anfrage.'),
    ('pocketbase', 'Open-source Go backend in 1 file with embedded SQLite, realtime subscriptions, auth, and admin UI.', 'Backend in a single file, with SQLite, realtime subscriptions, sign-in and an admin interface.', 'Open-Source Go-Backend mit eingebettetem SQLite, Realtime-API, Auth und Admin-UI.', 'Backend in einer einzigen Datei, mit SQLite, Echtzeit-API, Anmeldung und Admin-Oberfläche.'),
    ('postgres', 'Enterprise-grade ACID relational database with JSONB, pgvector, and automated point-in-time dumps.', 'Relational database with JSONB and pgvector.', 'Enterprise-fähige relationale SQL-Datenbank mit JSONB, pgvector und automatisierten Backups.', 'Relationale Datenbank mit JSONB und pgvector.'),
    ('python', 'Managed Python container environment (Python 3.7–3.14) with automatic pip requirements installation on startup.', 'Python 3.7 to 3.14. Installs the packages from your requirements file at every start.', 'Verwaltete Python-Container-Umgebung (Python 3.7–3.14) mit automatischer Installation von requirements.txt.', 'Python 3.7 bis 3.14. Installiert bei jedem Start die Pakete aus Ihrer Requirements-Datei.'),
    ('redis', 'High-throughput in-memory key-value store (Redis 7 with verified Redis 5/6/7 Pelican eggs) for caching and queues.', 'In-memory store for caches, sessions and queues.', 'Schneller In-Memory Key-Value Store (Redis 7 mit verifizierten Redis 5/6/7 Eggs) für Caching und Queues.', 'In-Memory-Datenspeicher für Caches, Sitzungen und Warteschlangen.'),
    ('rust', 'Memory-safe Rust application container with Cargo build toolchain and zero-overhead native binary execution.', 'Rust environment with Cargo that builds and runs your program.', 'Speichersichere Rust-Laufzeitumgebung mit Cargo-Toolchain und nativer Binary-Ausführung.', 'Rust-Umgebung mit Cargo, die Ihr Programm baut und ausführt.'),
    ('uptime-kuma', 'Self-hosted monitoring tool for HTTP(s), TCP, DNS, Docker containers, and public status pages.', 'Monitoring for websites, ports, DNS and containers, with public status pages.', 'Self-Hosted Monitoring für HTTP(s), TCP, DNS, Docker-Container und öffentliche Statusseiten.', 'Überwacht Websites, Ports, DNS und Container und zeigt den Stand auf öffentlichen Statusseiten.'),
    ('wordpress', '', '', 'Das meistgenutzte CMS für Websites und Blogs, auf PHP 8.6 mit FrankenPHP. Läuft eigenständig mit SQLite oder mit Ihrem MySQL/MariaDB-Server. Kostenlose Subdomain mit HTTPS, Core-Updates per Klick.', 'Das meistgenutzte CMS für Websites und Blogs, auf PHP 8.6 mit FrankenPHP. Läuft eigenständig mit SQLite oder mit Ihrem MySQL- oder MariaDB-Server. Kostenlose Subdomain mit HTTPS, Core-Updates per Klick.'),
    ('game-fivem', '', '', 'GTA-V-Multiplayer-Server (FXServer) mit txAdmin. Benötigt deinen kostenlosen Cfx.re-Lizenzschlüssel; mehr als 48 Slots erfordern ein eigenes Cfx.re-Abo.', 'Multiplayer-Server für GTA V (FXServer) mit txAdmin. Sie brauchen dafür Ihren kostenlosen Lizenzschlüssel von Cfx.re, für mehr als 48 Plätze ein eigenes Abo bei Cfx.re.'),
    ('game-minecraft-curseforge', '', '', 'Installiert jedes CurseForge-Server-Modpack per Projekt-ID.', 'Installiert jedes Server-Modpack von CurseForge über seine Projekt-ID.'),
    ('game-minecraft-fabric', '', '', 'Leichtgewichtiger Mod-Loader für Minecraft Java. Unterstützt Fabric-Mods.', 'Schlanker Mod-Loader für Minecraft Java. Läuft mit Fabric-Mods.'),
    ('game-minecraft-forge', '', '', 'Der klassische Minecraft-Mod-Loader. Unterstützt Forge-Mods und Modpacks.', 'Der klassische Mod-Loader für Minecraft. Läuft mit Forge-Mods und Modpacks.'),
    ('game-minecraft-ftb', '', '', 'Installiert ein Feed-The-Beast-Modpack per ID oder Suchbegriff.', 'Installiert ein Modpack von Feed The Beast über seine ID oder einen Suchbegriff.'),
    ('game-minecraft-modrinth', '', '', 'Installiert jedes Modrinth-Server-Modpack per Projekt-ID oder Slug.', 'Installiert jedes Server-Modpack von Modrinth über seine Projekt-ID oder seinen Slug.'),
    ('game-minecraft-neoforge', '', '', 'Moderner Forge-Nachfolger für aktuelle Minecraft-Versionen. Unterstützt NeoForge-Mods.', 'Der moderne Nachfolger von Forge für aktuelle Minecraft-Versionen. Läuft mit NeoForge-Mods.'),
    ('game-minecraft-paper', '', '', 'Leistungsstarker Minecraft-Java-Server mit Plugin-Unterstützung (Bukkit/Spigot/Paper). Die übliche Wahl für Survival- und Community-Server.', 'Schneller Minecraft-Java-Server mit Plugins (Bukkit, Spigot, Paper). Die übliche Wahl für Survival- und Community-Server.'),
    ('game-minecraft-purpur', '', '', 'Ein Paper-Fork mit zusätzlichen Gameplay-Einstellungen. Läuft mit Paper- und Spigot-Plugins.', 'Paper-Variante mit zusätzlichen Einstellungen für das Spiel. Läuft mit Plugins für Paper und Spigot.'),
    ('game-minecraft-vanilla', '', '', 'Der offizielle Minecraft-Java-Server von Mojang, ohne Plugins oder Mods.', 'Der offizielle Minecraft-Java-Server von Mojang, ohne Plugins und Mods.'),
    ('game-palworld', '', '', 'Dedizierter Palworld-Server von Pocketpair mit Crossplay (Steam, Xbox, PS5, Mac). Startet täglich neu, um den Speicherverbrauch niedrig zu halten.', 'Dedizierter Palworld-Server mit Crossplay (Steam, Xbox, PS5, Mac). Startet täglich neu, damit der Speicherbedarf nicht wächst.'),
    ('game-rust', '', '', 'Dedizierter Rust-Server von Facepunch. Vanilla, Oxide (uMod) oder Carbon für Plugins.', 'Dedizierter Rust-Server von Facepunch: Vanilla oder, für Plugins, mit Oxide (uMod) oder Carbon.'),
    ('game-satisfactory', '', '', 'Das Fabrikbau-Spiel von Coffee Stain als dedizierter Server, standardmäßig für bis zu 4 Spieler.', 'Dedizierter Server für das Aufbauspiel von Coffee Stain, standardmäßig für bis zu 4 Spieler.')
)
UPDATE ocd_app_templates t
SET description = CASE WHEN w.was <> '' AND t.description = w.was THEN w.now_en ELSE t.description END,
    description_de = CASE WHEN t.description_de = w.was_de THEN w.now_de ELSE t.description_de END
FROM words w
WHERE t.slug = w.slug;
