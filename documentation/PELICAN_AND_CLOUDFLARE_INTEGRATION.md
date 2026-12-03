# Pelican Panel, Wings Daemon & Cloudflare DNS Integration (VAMOS)

This document covers the architecture, API endpoints, database tables, and runtime flows of the **VaultScope One-Click Deploy (OCD)** engine (`vaultscope_connectors::ocd_engine::OcdEngine`) in VAMOS.

---

## 1. Architecture Overview

```mermaid
flowchart LR
    SF["Storefront / Customer Dashboard"] --> VAMOS["VAMOS API (Rust / Axum)"]
    CAMOS["CAMOS Admin Panel"] --> VAMOS
    VAMOS --> PG[("PostgreSQL (services, ocd_domains, ocd_domain_addons, settings)")]
    VAMOS --> PEL["Pelican Panel v1.0 Application API (https://ocd.vaultscope.de/api/application)"]
    VAMOS --> WINGS["Pelican Wings Daemon (https://fsn1.ocd.vaultscope.de:8080)"]
    VAMOS --> CF["Cloudflare DNS v4 API & DoH (api.cloudflare.com / cloudflare-dns.com)"]
```

### Infrastructure Node (`FSN1-Node-01`)
- **Pelican Panel URL**: `https://ocd.vaultscope.de`
- **Node #1 (`FSN1-Node-01`)**:
  - Node ID: `1`
  - FQDN: `fsn1.ocd.vaultscope.de`
  - Public IPv4: `176.9.0.167`
  - VM Specs: **8 vCPUs, 32.00 GiB RAM (`32768 MiB`), 200.00 GiB NVMe Bootdisk** (with `qemu-guest-agent` active)
  - Wings Daemon Port: `8080` (`https://fsn1.ocd.vaultscope.de:8080`)
  - SFTP Port: `2022`
  - Port Allocations Pool: **5,001 TCP/UDP ports (`3000–8000`)** on `176.9.0.167` (`alias: fsn1.ocd.vaultscope.de`)

---

## 2. Externally-Managed Pelican Account & Credential Synchronization

VAMOS automatically keeps customer accounts synchronized with Pelican Panel so customers never have to register a separate account on `https://ocd.vaultscope.de`.

### How Sync Works (`OcdEngine::sync_user_credentials`)
- Every customer's Pelican account is created with:
  - `external_id`: `<customer_uuid>`
  - `is_managed_externally`: `true`
  - `username`: sanitized VaultScope username (or email prefix fallback)
  - `email`: customer's VaultScope email address
  - `password`: customer's exact VaultScope password
- **Lifecycle Hooks**:
  1. **Registration (`POST /api/auth/register`)**: Creates the externally-managed Pelican user with the customer's exact username, email, and password.
  2. **Login (`POST /api/auth/login`)**: Lazily creates or syncs the Pelican user with the customer's verified login password.
  3. **Customer Profile Update (`PUT /api/storefront/profile`)**: Updates `username` and `email` on Pelican when changed in VaultScope.
  4. **Password Change (`POST /api/storefront/profile/password`)**: Verifies `current_password`, updates the Argon2id hash in PostgreSQL, and immediately patches the new password onto the customer's Pelican account.
  5. **Admin Customer Update (`PUT /api/admin/customers/{id}`)**: When staff change a customer's email, username, or password in CAMOS, VAMOS syncs those changes directly to Pelican.
  6. **Account Deletion (`DELETE /api/storefront/profile`)**: Calls `delete_user_by_external_id` to remove the non-admin Pelican user.

> [!NOTE]
> **2FA Separation**: Pelican's Application API (`/api/application/users`) does not expose a writable `totp_secret` column (`2fa_enabled` is read-only). VaultScope 2FA protects the Storefront dashboard, while users can optionally enable Pelican 2FA inside `https://ocd.vaultscope.de`.

---

## 3. Container Provisioning & 31 Pelican Eggs (76 Verified Docker Images)

### Egg & Image Catalog on `ocd.vaultscope.de`
All **31 Pelican Eggs** and **76 Docker image variants** on `https://ocd.vaultscope.de` are verified for both installation (`installed = 1`) and runtime startup (`State = running`):
- **Core & Category Eggs (`#1–#8`, `#31`)**:
  - `#1 Docker Container`, `#2 Cloud & Web Apps`, `#3 Databases & Cache`, `#4 Git & DevOps`, `#5 Security & Networking`, `#6 Monitoring & Analytics`, `#7 AI & Media`, `#8 Docker Compose`, `#31 Uptime Kuma`
- **Dedicated Database Eggs (`#9–#20`)**:
  - `#9 MariaDB 10.3`, `#10 MariaDB 11.4`, `#11 MariaDB 11.5`
  - `#12 MongoDB 4`, `#13 MongoDB 6`, `#14 MongoDB 7`
  - `#15 PostgreSQL 14`, `#17 PostgreSQL 16`
  - `#16 Redis 5`, `#18 Redis 6`, `#19 Redis 7`, `#20 RethinkDB`
- **Language & Runtime Eggs (`#21–#30`)**:
  - `#21 Bun`, `#22 Dart`, `#23 Deno`, `#24 Elixir`, `#25 Java` (Java 8/11/16/17/21), `#26 Luvit`, `#27 Node.js` (Node 12..25), `#28 Python` (3.7..3.13), `#29 Rust` (1.60..1.90 + generic), `#30 Go` (1.14..1.23)

### Auto-Merging Egg Defaults (`OcdEngine::provision`)
Pelican v1.0 validates `POST /api/application/servers` strictly against the selected Egg's allowed `docker_images` and required environment variables. During provisioning, `OcdEngine::provision()` automatically:
1. Calls `GET /api/application/eggs/{egg_id}?include=variables` (`get_egg_raw_with_variables`).
2. Selects a valid `docker_image` from the Egg's `docker_images` map if no override was passed.
3. Populates the Egg's default `startup` command and all `relationships.variables.data` default values (`APP_IMAGE`, `Startup_Command`, `MAIN_FILE`, `PY_FILE`, etc.), overlaying any customer `.env` variables on top.
4. Assigns an available port allocation from the `3000–8000` range on Node #1 (`fsn1.ocd.vaultscope.de:<port>`).

---

## 4. Direct Pelican Wings Daemon Integration

In addition to the Pelican Application API, `OcdEngine` communicates directly with the **Pelican Wings Daemon** on the node (`https://fsn1.ocd.vaultscope.de:8080`):
1. Retrieves the node daemon token dynamically via `GET /api/application/nodes/{node_id}/configuration`.
2. **Live Power Actions (`OcdEngine::wings_power_action`)**:
   - Sends `POST https://fsn1.ocd.vaultscope.de:8080/api/servers/{uuid}/power` with `{"action": "start" | "stop" | "restart" | "kill"}`.
3. **Live Container Console Logs (`OcdEngine::fetch_wings_server_logs`)**:
   - Calls `GET https://fsn1.ocd.vaultscope.de:8080/api/servers/{uuid}/logs?size=100` to stream real stdout/stderr container output to the customer's **Container Logs** tab (`GET /api/storefront/ocd/instances/{id}/logs`).

---

## 5. Subdomains, Cloudflare Auto-DNS & Custom Domain Routing

### Quota & Account-Level Add-On Model
- **Base Free Quota**: Every customer receives **1 free VaultScope subdomain (`*.ocd.vaultscope.de`) for each active OCD instance** they own (`free_subdomains_included = active_ocd_count`).
- **Optional Account-Level Domain Add-On (`€1.99 / Month per Account`)**:
  - Stored in `ocd_domain_addons` (one row per `customer_id`, billed **per Account** — not per Service).
  - Unlocks across the entire customer account:
    1. **+5 Additional VaultScope Subdomains (`*.ocd.vaultscope.de`)** (`total_subdomain_limit = active_ocd_count + 5`).
    2. **Unlimited Custom Domains (`domain_type = 'custom_domain'`)** with DNS Record Verification.
  - Automatically billed (`€1.99/mo`) and renewed or canceled at period end by `BillingRunner::process_ocd_domain_addon_renewals()`.

### How VaultScope Subdomains (`*.ocd.vaultscope.de`) Are Auto-Created in Cloudflare
1. **On OCD Provisioning**:
   - `OcdEngine::provision()` generates `<slug>-<short_id>.ocd.vaultscope.de` and calls `OcdEngine::upsert_cloudflare_subdomain_record()`.
   - Calls `POST https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records` to create an `A` record pointing to `cloudflare_target_ip` (`176.9.0.167`, `ttl: 60`, `proxied: false`).
   - `JobRunner` automatically inserts the verified record (including `cloudflare_record_id`) into `ocd_domains` (`dns_verified = true`, `tls_status = 'active'`).
2. **When Adding Extra VaultScope Subdomains (`POST /api/storefront/ocd/domains`)**:
   - Validates that `used_subdomains < total_subdomain_limit` and that the prefix is not reserved (`fsn1`, `ocd`, `panel`, `wings`, `api`, `admin`, etc.).
   - Calls `upsert_cloudflare_subdomain_record("<prefix>.ocd.vaultscope.de")` to create the DNS record in Cloudflare immediately and saves `cloudflare_record_id` in `ocd_domains`.
3. **When Deleting a VaultScope Subdomain (`DELETE /api/storefront/ocd/domains/{domain_id}`)**:
   - Calls `OcdEngine::delete_cloudflare_subdomain_record()` (`DELETE https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}`) so Cloudflare DNS is cleaned up automatically.

### How Custom Domains (`domain_type = 'custom_domain'`) Are Verified
- Requires the **€1.99/mo Account-Level Domain Add-On** (`ocd_domain_addons.status == 'active'`).
- **No Auto-Created Wildcard Subdomains on User Domains**: Every custom domain (`example.com`) or custom subdomain (`app.example.com`) added by a user requires its own explicit setup and DNS verification:
  1. `POST /api/storefront/ocd/domains` generates a unique challenge token `vs-verify-<16hex>` and saves the domain in `ocd_domains` with `dns_verified = false`, `tls_status = 'pending_verification'`.
  2. The customer configures two DNS records at their registrar:
     - `TXT _vaultscope-challenge.<domain>` → `vs-verify=<token>`
     - `CNAME <domain>` → `fsn1.ocd.vaultscope.de` (or `A` → `176.9.0.167`)
  3. Clicking **Verify & Activate Route** (`POST /api/storefront/ocd/domains/{domain_id}/verify`) runs `OcdEngine::verify_custom_domain_dns()`, which queries Cloudflare DNS-over-HTTPS (`https://cloudflare-dns.com/dns-query`) to confirm both the `TXT` challenge and `CNAME`/`A` routing record before setting `dns_verified = true` and `tls_status = 'active'`.

---

## 6. OCD & Domain API Reference

| Method & Path | Auth | Description |
|---|---|---|
| `GET /api/storefront/ocd/apps` | Public | List SPDX-verified Docker App Store templates |
| `POST /api/storefront/ocd/parse-compose` | Public | Parse custom `docker-compose.yml` & auto-detect `${VAR}` variables |
| `GET /api/storefront/ocd/domains` | Customer | List configured domains, subdomain quota, and €1.99/mo Account Add-On status |
| `POST /api/storefront/ocd/domains` | Customer + CSRF | Create VaultScope subdomain (auto-created in Cloudflare) or Custom Domain setup |
| `POST /api/storefront/ocd/domains/{id}/verify` | Customer + CSRF | Verify DNS records (`TXT` + `CNAME`) via DoH and activate domain routing |
| `DELETE /api/storefront/ocd/domains/{id}` | Customer + CSRF | Delete domain route (and remove Cloudflare DNS record for `*.ocd.vaultscope.de`) |
| `POST /api/storefront/ocd/domains/addon` | Customer + CSRF | Activate Account-Level Domain Add-On (`€1.99/mo per Account`) |
| `DELETE /api/storefront/ocd/domains/addon` | Customer + CSRF | Schedule Account-Level Domain Add-On for cancellation at period end |
| `GET /api/storefront/ocd/instances/{id}/pelican` | Customer | Get live Pelican server details & panel URL (`https://ocd.vaultscope.de/server/{id}`) |
| `POST /api/storefront/ocd/instances/{id}/reinstall` | Customer + CSRF | Trigger container reinstall on Pelican Panel |
| `PUT /api/storefront/ocd/instances/{id}/env` | Customer + CSRF | Save `.env` variables & sync live to Pelican (`PATCH /servers/{id}/startup`) |
| `GET /api/storefront/ocd/instances/{id}/logs` | Customer | Fetch live container console output from Pelican Wings daemon |
| `GET /api/storefront/ocd/instances/{id}/databases` | Customer | List Pelican databases attached to the server |
| `POST /api/storefront/ocd/instances/{id}/databases` | Customer + CSRF | Provision a Pelican database for the server |
| `GET /api/admin/ocd/pelican/status` | Admin (`products.view`) | Test Pelican Application API connectivity & list nodes/eggs/servers count |
| `POST /api/admin/ocd/pelican/eggs/import` | Admin (`products.create`) | Import a Pelican Egg JSON definition into `ocd.vaultscope.de` |
