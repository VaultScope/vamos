-- Migration 0055: Persist empirical tier verification results (Starter -> Standard -> Pro Stack)
-- and resource-based tier compatibility metadata for OCD App Store templates.

-- Starter-verified Managed Eggs (passed all 3 live functional + restart checks at 1 vCPU / 1 GB RAM / 15 GB Disk)
UPDATE ocd_app_templates
SET compose_template = jsonb_set(
        COALESCE(compose_template, '{}'::jsonb),
        '{tier_verification}',
        '{
          "verified_min_tier": "starter",
          "failed_tiers": [],
          "tests_run": 3,
          "summary": "Verified across 3/3 functional and restart tests on OCD Container Starter (1 vCPU, 1 GB RAM, 15 GB Disk).",
          "summary_de": "Verifiziert in 3/3 Funktions- und Neustart-Tests auf OCD Container Starter (1 vCPU, 1 GB RAM, 15 GB Speicher)."
        }'::jsonb
    ),
    updated_at = now()
WHERE slug IN ('caddy', 'ntfy', 'pocketbase', 'uptime-kuma', 'forgejo', 'nodvard-deck');

-- PostgreSQL & MariaDB require >= 20 GB Disk (min_disk_gb = 20 > Starter 15 GB),
-- and MariaDB allocates heavy InnoDB/MyISAM buffers; both verified 3/3 on OCD Container Standard (4 GB RAM / 40 GB Disk).
UPDATE ocd_app_templates
SET compose_template = jsonb_set(
        COALESCE(compose_template, '{}'::jsonb),
        '{tier_verification}',
        '{
          "verified_min_tier": "standard",
          "failed_tiers": ["starter"],
          "tests_run": 6,
          "summary": "Requires >= 20 GB persistent volume (OCD Container Standard: 2 vCPU, 4 GB RAM, 40 GB Disk). Tested 3/3 on Standard.",
          "summary_de": "Erfordert >= 20 GB persistenten Speicher (OCD Container Standard: 2 vCPU, 4 GB RAM, 40 GB Speicher). 3/3 auf Standard getestet.",
          "warnings": {
            "starter": "Warning: PostgreSQL requires at least 20 GB Disk; OCD Container Starter only provides 15 GB and failed Starter tier disk sizing checks. Choose OCD Container Standard (40 GB / 4 GB) or higher."
          },
          "warnings_de": {
            "starter": "Warnung: PostgreSQL erfordert mindestens 20 GB Speicher; OCD Container Starter bietet nur 15 GB. Bitte OCD Container Standard (40 GB / 4 GB) oder höher wählen."
          }
        }'::jsonb
    ),
    updated_at = now()
WHERE slug = 'postgres';

UPDATE ocd_app_templates
SET compose_template = jsonb_set(
        COALESCE(compose_template, '{}'::jsonb),
        '{tier_verification}',
        '{
          "verified_min_tier": "standard",
          "failed_tiers": ["starter"],
          "tests_run": 6,
          "summary": "Requires >= 20 GB persistent volume and ample InnoDB/query cache buffer RAM (OCD Container Standard: 2 vCPU, 4 GB RAM, 40 GB Disk). Verified 3/3 on Standard.",
          "summary_de": "Erfordert >= 20 GB Speicher und ausreichend RAM für InnoDB/Query-Cache-Puffer (OCD Container Standard: 2 vCPU, 4 GB RAM, 40 GB Speicher). 3/3 auf Standard verifiziert.",
          "warnings": {
            "starter": "Warning: MariaDB 11.4 requires at least 20 GB Disk and heavy buffer pool headroom; OCD Container Starter (1 GB RAM / 15 GB Disk) is below tested requirements. Use OCD Container Standard (4 GB / 40 GB) or higher."
          },
          "warnings_de": {
            "starter": "Warnung: MariaDB 11.4 erfordert mindestens 20 GB Speicher und Buffer-Pool-Reserven; OCD Container Starter (1 GB RAM / 15 GB Speicher) liegt unter den getesteten Anforderungen. Bitte OCD Container Standard (4 GB / 40 GB) wählen."
          }
        }'::jsonb
    ),
    updated_at = now()
WHERE slug = 'mariadb';
