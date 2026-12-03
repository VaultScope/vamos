-- Migration 0051: Ensure vaultscope runtime role has table privileges on OCD domain tables

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vaultscope') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
            ocd_domain_addons,
            ocd_domains,
            ocd_app_templates
        TO vaultscope;
    END IF;
END
$$;
