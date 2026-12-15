-- Migration 0083: Prevent unverified custom_domain squatting by scoping global uniqueness
-- to VaultScope subdomains and DNS-verified custom domains, while keeping (customer_id, domain) unique.

ALTER TABLE ocd_domains
    DROP CONSTRAINT IF EXISTS ocd_domains_domain_key;

DROP INDEX IF EXISTS idx_ocd_domains_verified_unique;
CREATE UNIQUE INDEX idx_ocd_domains_verified_unique
    ON ocd_domains (lower(domain))
    WHERE domain_type = 'vaultscope_subdomain' OR dns_verified = true;

DROP INDEX IF EXISTS idx_ocd_domains_customer_domain_unique;
CREATE UNIQUE INDEX idx_ocd_domains_customer_domain_unique
    ON ocd_domains (customer_id, lower(domain));
