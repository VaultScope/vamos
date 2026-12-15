-- Every OCD app and game server has its own VaultScope subdomain in ocd_domains, and game
-- servers' names point at the game node instead of the HTTPS ingress.
--
-- routing_mode: 'https' = routed by the ingress (apps); 'game' = A record to the node the game
--               runs on, never put in the ingress config.
-- srv_service:  SRV record a game looks up so players can join without the port
--               (Minecraft Java: _minecraft._tcp).

ALTER TABLE ocd_domains
    ADD COLUMN IF NOT EXISTS routing_mode TEXT NOT NULL DEFAULT 'https',
    ADD COLUMN IF NOT EXISTS srv_service TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ocd_domains_routing_mode_check') THEN
        ALTER TABLE ocd_domains
            ADD CONSTRAINT ocd_domains_routing_mode_check CHECK (routing_mode IN ('https', 'game'));
    END IF;
END
$$;

-- Minecraft Java servers get an SRV record next to their A record.
UPDATE ocd_app_templates
SET compose_template = jsonb_set(compose_template, '{game,srv}', '"_minecraft._tcp"'::jsonb, true),
    updated_at = now()
WHERE kind = 'game'
  AND compose_template->'game'->>'game' = 'minecraft';

-- Game servers' existing subdomain rows (customer-added) become game routes.
UPDATE ocd_domains d
SET routing_mode = 'game',
    srv_service = t.compose_template->'game'->>'srv',
    updated_at = now()
FROM services s
JOIN ocd_app_templates t ON t.slug = s.ocd_template_slug AND t.kind = 'game'
WHERE s.id = d.service_id
  AND d.routing_mode <> 'game';

-- Backfill the automatic subdomain of apps and game servers that never got a row (game servers
-- never did). Game rows start as 'pending_dns': their A record still points at the ingress and
-- is re-pointed at the node the next time DNS is synced for them (Check DNS in the dashboard).
INSERT INTO ocd_domains (
    customer_id, service_id, domain, domain_type, target_port,
    verification_token, verification_record_type, verification_record_name,
    verification_record_value, routing_target, dns_verified, tls_status,
    routing_mode, srv_service, verified_at, last_checked_at
)
SELECT s.customer_id,
       s.id,
       LOWER(s.hostname),
       'vaultscope_subdomain',
       COALESCE(sp.port, NULLIF(s.config->'raw_response'->>'assigned_port', '')::int, 80),
       'vs-auto-' || md5(random()::text || s.id::text),
       CASE WHEN t.kind = 'game' THEN 'A (Cloudflare Auto-DNS, game)' ELSE 'A' END,
       LOWER(s.hostname),
       CASE WHEN t.kind = 'game' THEN COALESCE(sp.ip, '') ELSE '176.9.0.167' END,
       CASE WHEN t.kind = 'game'
            THEN COALESCE(sp.ip || ':' || sp.port, s.ip)
            ELSE 'fsn1.vaultscope.dev:' || COALESCE(sp.port, NULLIF(s.config->'raw_response'->>'assigned_port', '')::int, 80)
       END,
       t.kind IS DISTINCT FROM 'game',
       CASE WHEN t.kind = 'game' THEN 'pending_dns' ELSE 'active' END,
       CASE WHEN t.kind = 'game' THEN 'game' ELSE 'https' END,
       CASE WHEN t.kind = 'game' THEN t.compose_template->'game'->>'srv' END,
       CASE WHEN t.kind = 'game' THEN NULL ELSE now() END,
       now()
FROM services s
JOIN products p ON p.id = s.product_id
LEFT JOIN ocd_app_templates t ON t.slug = s.ocd_template_slug
LEFT JOIN LATERAL (
    SELECT ip, port FROM service_ports
    WHERE service_id = s.id AND is_primary
    ORDER BY created_at
    LIMIT 1
) sp ON true
WHERE s.status <> 'terminated'::service_status
  AND (COALESCE(p.provider, '') = 'ocd_engine' OR LOWER(COALESCE(p.category, '')) IN ('odp', 'ocd'))
  AND LOWER(s.hostname) ~ '^[a-z0-9][a-z0-9-]*\.vaultscope\.dev$'
  AND LOWER(s.hostname) NOT LIKE 'fsn1.%'
  AND NOT EXISTS (SELECT 1 FROM ocd_domains d WHERE d.service_id = s.id AND d.domain_type = 'vaultscope_subdomain')
ON CONFLICT (domain) DO NOTHING;
