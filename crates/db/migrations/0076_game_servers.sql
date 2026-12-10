-- Game servers on the OCD platform (Pelican at ocd.vaultscope.de).
--
-- * `ocd_app_templates.kind`: 'app' (the OCD App Store) or 'game' (the Game Servers page). Game
--   templates carry their port plan and order rules in `compose_template.game`.
-- * Universal game server tiers: one product per RAM size, usable with every game whose minimum
--   it meets. Priced like SparkedHost in EUR (EUR 1.50 per GB). Created hidden.
-- * Port pools managed in CAMOS: OCD apps and game servers draw ports from separate Pelican
--   allocation ranges, and every port a service holds is recorded in `service_ports`.

ALTER TABLE ocd_app_templates ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'app';
ALTER TABLE ocd_app_templates DROP CONSTRAINT IF EXISTS ocd_app_templates_kind_check;
ALTER TABLE ocd_app_templates ADD CONSTRAINT ocd_app_templates_kind_check CHECK (kind IN ('app', 'game'));

-- ---------------------------------------------------------------------------------------
-- Port pools and service ports
-- ---------------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS ocd_port_pools (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id BIGINT NOT NULL,
    ip TEXT NOT NULL,
    port_start INT NOT NULL CHECK (port_start BETWEEN 1024 AND 65535),
    port_end INT NOT NULL CHECK (port_end BETWEEN 1024 AND 65535 AND port_end >= port_start),
    purpose TEXT NOT NULL CHECK (purpose IN ('apps', 'games')),
    label TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (node_id, ip, port_start)
);

CREATE TABLE IF NOT EXISTS service_ports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    pelican_allocation_id BIGINT NOT NULL UNIQUE,
    node_id BIGINT NOT NULL,
    ip TEXT NOT NULL,
    port INT NOT NULL CHECK (port BETWEEN 1 AND 65535),
    -- game | query | rcon | tv | app | reliable | txadmin | web | extra
    role TEXT NOT NULL DEFAULT 'extra',
    -- The egg variable this port was written into (e.g. QUERY_PORT); NULL for the primary port.
    env_variable TEXT,
    is_primary BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (ip, port)
);
CREATE INDEX IF NOT EXISTS idx_service_ports_service ON service_ports(service_id);

-- The OCD node's existing app range, and the game range inside the ports the Proxmox firewall
-- already opens for VM 250 (3000-9000 TCP/UDP).
INSERT INTO ocd_port_pools (node_id, ip, port_start, port_end, purpose, label)
-- Ranges match the allocations that already exist on the node (3000-7999); the Proxmox
-- firewall of VM 250 admits 3000-9000. Wings (8080) and the panel stay outside every pool.
VALUES (1, '176.9.0.167', 3000, 3999, 'apps', 'OCD apps A (FSN1-Node-01)'),
       (1, '176.9.0.167', 4000, 4999, 'apps', 'OCD apps B (FSN1-Node-01)'),
       (1, '176.9.0.167', 5000, 5999, 'apps', 'OCD apps C (FSN1-Node-01)'),
       (1, '176.9.0.167', 6000, 6999, 'games', 'Game servers A (FSN1-Node-01)'),
       (1, '176.9.0.167', 7000, 7999, 'games', 'Game servers B (FSN1-Node-01)')
ON CONFLICT (node_id, ip, port_start) DO NOTHING;

-- ---------------------------------------------------------------------------------------
-- Universal game server tiers (hidden until launch)
-- ---------------------------------------------------------------------------------------

INSERT INTO products (name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days)
SELECT v.name, 'gameserver', 'ocd_engine', v.target,
       jsonb_build_object(
           'tier_key', v.tier_key,
           'ram_mb', v.ram_gb * 1024,
           'ram', v.ram_gb || ' GB RAM',
           'cpu_pct', v.cpu_pct,
           'cpu_cores', v.cpu_pct / 100.0,
           'cpu', (v.cpu_pct / 100) || ' vCPU (Shared, Ryzen 5 3600)',
           'disk_gb', v.disk_gb,
           'disk', v.disk_gb || ' GB Storage',
           'backups', '3 backup slots',
           'traffic', 'Unmetered / Fair Use',
           'uplink', '1 Gbps Shared',
           'location', 'Falkenstein, DE (DE-FSN1)',
           'runtime', 'Pelican Panel (ocd.vaultscope.de)',
           'detail', v.ram_gb || ' GB RAM<br />' || (v.cpu_pct / 100) || ' vCPU (Shared)<br />' || v.disk_gb || ' GB Storage<br />3 backup slots<br />Falkenstein, DE (DE-FSN1)'
       ),
       0.00, v.price, 0.00, -1, 0, 'monthly'::billing_cycle, true, 0
FROM (VALUES
    ('Game Server 2 GB',  'game-2gb',  'g2',   2, 100, 15,  3.00),
    ('Game Server 4 GB',  'game-4gb',  'g4',   4, 200, 25,  6.00),
    ('Game Server 6 GB',  'game-6gb',  'g6',   6, 200, 30,  9.00),
    ('Game Server 8 GB',  'game-8gb',  'g8',   8, 300, 40, 12.00),
    ('Game Server 10 GB', 'game-10gb', 'g10', 10, 300, 50, 15.00),
    ('Game Server 12 GB', 'game-12gb', 'g12', 12, 400, 60, 18.00),
    ('Game Server 16 GB', 'game-16gb', 'g16', 16, 400, 80, 24.00)
) AS v(name, target, tier_key, ram_gb, cpu_pct, disk_gb, price)
WHERE NOT EXISTS (SELECT 1 FROM products p WHERE p.category = 'gameserver' AND p.target = v.target);

-- ---------------------------------------------------------------------------------------
-- Game templates (Pelican community eggs imported into ocd.vaultscope.de as eggs 34-47)
-- ---------------------------------------------------------------------------------------
-- compose_template.game:
--   game        family shown on the storefront (minecraft, rust, ...)
--   variant     server type within the family
--   port_vars   extra allocations: [{"var": "QUERY_PORT", "role": "query"}] (the primary port is
--               always SERVER_PORT, role "game")
--   eula        "minecraft" when the order must confirm the Minecraft EULA
--   min_disk_gb disk the game needs regardless of tier

INSERT INTO ocd_app_templates (
    slug, name, category, kind, description, description_de, image_repo, default_tag, default_port,
    spdx_license, license_tier, source_code_url, is_first_party, allow_managed_commercial, allow_byo_vps,
    min_cpu_cores, min_ram_mb, min_disk_gb, env_schema, volumes_schema, compose_template, featured
)
SELECT v.slug, v.name, 'Game Servers', 'game', v.descr, v.descr_de, v.image_repo, v.default_tag, v.default_port,
       'LicenseRef-Proprietary', 'proprietary_game', '', false, true, false,
       1.0, v.min_ram_mb, v.min_disk_gb, v.env_schema::jsonb, '[]'::jsonb, v.compose::jsonb, false
FROM (VALUES
    ('game-minecraft-paper', 'Minecraft: Paper', 'ghcr.io/pelican-eggs/yolks', 'java_25', 25565, 2048, 15,
     'High-performance Minecraft Java server with plugin support (Bukkit/Spigot/Paper plugins). The usual choice for survival and community servers.',
     'Leistungsstarker Minecraft-Java-Server mit Plugin-Unterstützung (Bukkit/Spigot/Paper). Die übliche Wahl für Survival- und Community-Server.',
     '[{"key":"MINECRAFT_VERSION","label":"Minecraft version","default":"latest"}]',
     '{"pelican_egg_uuid":"5505bf10-f18a-45f5-a4a8-5d086deb974f","pelican_egg_id":42,"game":{"game":"minecraft","variant":"paper","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_25"}}'),
    ('game-minecraft-vanilla', 'Minecraft: Vanilla', 'ghcr.io/pelican-eggs/yolks', 'java_25', 25565, 2048, 15,
     'The official Minecraft Java server from Mojang, without plugins or mods.',
     'Der offizielle Minecraft-Java-Server von Mojang, ohne Plugins oder Mods.',
     '[{"key":"VANILLA_VERSION","label":"Minecraft version","default":"latest"}]',
     '{"pelican_egg_uuid":"12a6f38d-7da7-4d95-aa8c-0fd35beb462a","pelican_egg_id":44,"game":{"game":"minecraft","variant":"vanilla","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_25"}}'),
    ('game-minecraft-purpur', 'Minecraft: Purpur', 'ghcr.io/pelican-eggs/yolks', 'java_25', 25565, 2048, 15,
     'A Paper fork with extra gameplay settings. Runs Paper and Spigot plugins.',
     'Ein Paper-Fork mit zusätzlichen Gameplay-Einstellungen. Läuft mit Paper- und Spigot-Plugins.',
     '[{"key":"MINECRAFT_VERSION","label":"Minecraft version","default":"latest"}]',
     '{"pelican_egg_uuid":"740b91e5-d474-4789-b578-8862604093ff","pelican_egg_id":43,"game":{"game":"minecraft","variant":"purpur","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_25"}}'),
    ('game-minecraft-fabric', 'Minecraft: Fabric', 'ghcr.io/pelican-eggs/yolks', 'java_25', 25565, 2048, 15,
     'Lightweight mod loader for Minecraft Java. Supports Fabric mods.',
     'Leichtgewichtiger Mod-Loader für Minecraft Java. Unterstützt Fabric-Mods.',
     '[{"key":"MC_VERSION","label":"Minecraft version","default":"latest"},{"key":"LOADER_VERSION","label":"Fabric loader version","default":"latest"}]',
     '{"pelican_egg_uuid":"7e77f312-9523-4a45-9602-bab37e24751b","pelican_egg_id":37,"game":{"game":"minecraft","variant":"fabric","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_25"}}'),
    ('game-minecraft-forge', 'Minecraft: Forge', 'ghcr.io/pelican-eggs/yolks', 'java_25', 25565, 4096, 25,
     'The classic Minecraft mod loader. Supports Forge mods and modpacks.',
     'Der klassische Minecraft-Mod-Loader. Unterstützt Forge-Mods und Modpacks.',
     '[{"key":"MC_VERSION","label":"Minecraft version","default":"latest"},{"key":"BUILD_TYPE","label":"Forge build","default":"recommended","options":["recommended","latest"]}]',
     '{"pelican_egg_uuid":"eaf219e7-dd1a-4e58-bed3-40fad3676c47","pelican_egg_id":38,"game":{"game":"minecraft","variant":"forge","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_25"}}'),
    ('game-minecraft-neoforge', 'Minecraft: NeoForge', 'ghcr.io/pelican-eggs/yolks', 'java_25', 25565, 4096, 25,
     'Modern Forge successor for current Minecraft versions. Supports NeoForge mods.',
     'Moderner Forge-Nachfolger für aktuelle Minecraft-Versionen. Unterstützt NeoForge-Mods.',
     '[{"key":"MC_VERSION","label":"Minecraft version","default":"latest"}]',
     '{"pelican_egg_uuid":"e23e092f-b803-4f34-82cf-2d6518c6351a","pelican_egg_id":41,"game":{"game":"minecraft","variant":"neoforge","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_25"}}'),
    ('game-minecraft-modrinth', 'Minecraft: Modrinth modpack', 'ghcr.io/pelican-eggs/yolks', 'java_21', 25565, 4096, 25,
     'Installs any Modrinth server modpack by project ID or slug.',
     'Installiert jedes Modrinth-Server-Modpack per Projekt-ID oder Slug.',
     '[{"key":"PROJECT_ID","label":"Modrinth project ID or slug","required":true},{"key":"VERSION_ID","label":"Modpack version","default":"latest"}]',
     '{"pelican_egg_uuid":"04befa18-37cf-41e9-b04d-89b3578bba6d","pelican_egg_id":40,"game":{"game":"minecraft","variant":"modrinth","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_21"}}'),
    ('game-minecraft-ftb', 'Minecraft: FTB modpack', 'ghcr.io/pelican-eggs/yolks', 'java_21', 25565, 6144, 30,
     'Installs a Feed The Beast modpack by ID or search term.',
     'Installiert ein Feed-The-Beast-Modpack per ID oder Suchbegriff.',
     '[{"key":"FTB_MODPACK_ID","label":"FTB modpack ID"},{"key":"FTB_SEARCH_TERM","label":"Or: modpack name"},{"key":"FTB_MODPACK_VERSION_ID","label":"Modpack version ID (empty = latest)"}]',
     '{"pelican_egg_uuid":"e60a9de8-a0b1-4d97-b4e2-6568f048668d","pelican_egg_id":39,"game":{"game":"minecraft","variant":"ftb","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_21"}}'),
    ('game-minecraft-curseforge', 'Minecraft: CurseForge modpack', 'ghcr.io/pelican-eggs/yolks', 'java_21', 25565, 6144, 30,
     'Installs any CurseForge server modpack by project ID.',
     'Installiert jedes CurseForge-Server-Modpack per Projekt-ID.',
     '[{"key":"PROJECT_ID","label":"CurseForge project ID","required":true},{"key":"VERSION_ID","label":"File ID (empty = latest)"}]',
     '{"pelican_egg_uuid":"d0ea7cc2-24f5-40e1-8d6f-0ea41a097e32","pelican_egg_id":36,"managed_unavailable":"CurseForge downloads need VaultScope''s CurseForge API key, which isn''t set up yet.","game":{"game":"minecraft","variant":"curseforge","port_vars":[],"eula":"minecraft","docker_image":"ghcr.io/pelican-eggs/yolks:java_21"}}'),
    ('game-fivem', 'FiveM', 'ghcr.io/parkervcp/yolks', 'debian', 30120, 4096, 25,
     'GTA V multiplayer server (FXServer) with txAdmin. Needs your free Cfx.re licence key; more than 48 slots need your own Cfx.re subscription.',
     'GTA-V-Multiplayer-Server (FXServer) mit txAdmin. Benötigt deinen kostenlosen Cfx.re-Lizenzschlüssel; mehr als 48 Slots erfordern ein eigenes Cfx.re-Abo.',
     '[{"key":"FIVEM_LICENSE","label":"Cfx.re licence key","required":true,"secret":true,"help":"Create one for free at portal.cfx.re."},{"key":"SERVER_HOSTNAME","label":"Server name","default":"VaultScope FiveM Server"},{"key":"MAX_PLAYERS","label":"Max players","default":"48"}]',
     '{"pelican_egg_uuid":"238b3cb3-6796-4ba2-8403-5eb30faf1c86","pelican_egg_id":35,"game":{"game":"fivem","variant":"fxserver","port_vars":[{"var":"TXHOST_TXA_PORT","role":"txadmin"}]}}'),
    ('game-rust', 'Rust', 'ghcr.io/pelican-eggs/games', 'rust', 28015, 10240, 30,
     'Facepunch Rust dedicated server. Vanilla, Oxide (uMod) or Carbon for plugins.',
     'Dedizierter Rust-Server von Facepunch. Vanilla, Oxide (uMod) oder Carbon für Plugins.',
     '[{"key":"SERVER_HOSTNAME","label":"Server name","default":"VaultScope Rust Server"},{"key":"FRAMEWORK","label":"Mod framework","default":"vanilla","options":["vanilla","oxide","carbon"]},{"key":"WORLD_SIZE","label":"Map size","default":"3000"},{"key":"WORLD_SEED","label":"Map seed (empty = random)"}]',
     '{"pelican_egg_uuid":"43b3ff85-d4ec-4a59-84bb-b78dcf1b8d21","pelican_egg_id":46,"game":{"game":"rust","variant":"vanilla","port_vars":[{"var":"QUERY_PORT","role":"query"},{"var":"RCON_PORT","role":"rcon"},{"var":"APP_PORT","role":"app"}]}}'),
    ('game-satisfactory', 'Satisfactory', 'ghcr.io/parkervcp/steamcmd', 'debian', 7777, 10240, 30,
     'Coffee Stain''s factory-building game, dedicated server for up to 4 players by default.',
     'Das Fabrikbau-Spiel von Coffee Stain als dedizierter Server, standardmäßig für bis zu 4 Spieler.',
     '[{"key":"MAX_PLAYERS","label":"Max players","default":"4"},{"key":"NUM_AUTOSAVES","label":"Autosaves kept","default":"3"}]',
     '{"pelican_egg_uuid":"dafdb96a-e8c1-449f-a6ae-b7ba209c05ff","pelican_egg_id":47,"game":{"game":"satisfactory","variant":"stable","port_vars":[{"var":"RELIABLE_PORT","role":"reliable"}]}}'),
    ('game-palworld', 'Palworld', 'ghcr.io/parkervcp/steamcmd', 'debian', 8211, 8192, 30,
     'Pocketpair''s Palworld dedicated server with crossplay (Steam, Xbox, PS5, Mac). Restarts daily to keep memory use in check.',
     'Dedizierter Palworld-Server von Pocketpair mit Crossplay (Steam, Xbox, PS5, Mac). Startet täglich neu, um den Speicherverbrauch niedrig zu halten.',
     '[{"key":"SERVER_NAME","label":"Server name","default":"VaultScope Palworld Server"},{"key":"SERVER_PASSWORD","label":"Join password (optional)","secret":true},{"key":"MAX_PLAYERS","label":"Max players","default":"32"}]',
     '{"pelican_egg_uuid":"cae7469e-a2ad-457d-bfde-e297f4316c9b","pelican_egg_id":45,"game":{"game":"palworld","variant":"linux","port_vars":[{"var":"RCON_PORT","role":"rcon"}],"public_ip_var":"PUBLIC_IP"}}')
) AS v(slug, name, image_repo, default_tag, default_port, min_ram_mb, min_disk_gb, descr, descr_de, env_schema, compose)
ON CONFLICT (slug) DO NOTHING;
