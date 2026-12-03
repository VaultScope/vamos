# VAMOS (VaultScope API Management & Operations System)

[![License](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2021_Edition-orange.svg)](https://www.rust-lang.org)

The backend API and provisioning engine powering the VaultScope ecosystem (**Storefront** and **CAMOS Admin**). Built in Rust with Axum, SQLx, and Tokio, VAMOS handles authentication, product catalog management, automated container & storage provisioning, billing renewals, Pelican Panel & Wings orchestration, and Cloudflare DNS automation.

---

## 🌟 Core Capabilities

- **🔐 Unified Authentication & Credential Sync**:
  - Local email/password authentication (Argon2id) + optional Authentik OIDC federation, TOTP 2FA, and CSRF protection.
  - Strictly separated JWT audiences (`Audience::Storefront` and `Audience::Admin`).
  - Automatic real-time credential synchronization with **Pelican Panel (`ocd.vaultscope.de`)**: creates and updates externally-managed Pelican user accounts (`is_managed_externally: true`) with the customer's exact **Username, Email, and Password** on registration, login, profile update, admin edit, password change, and account deletion.
- **🚀 One-Click Deploy (OCD) & Pelican Panel v1.0 Engine (`ocd_engine`)**:
  - Full integration with **Pelican Panel Application API (`/api/application/*`)** and **Pelican Wings Daemon API (`:8080/api/servers/{uuid}/*`)**.
  - **31 Pelican Eggs & 76 Verified Docker Images** across web apps, databases, AI/LLMs, devops, security, monitoring, and language runtimes.
  - Auto-merges Egg defaults (`GET /api/application/eggs/{id}?include=variables`) during provisioning and allocates ports from the `3000–8000` pool on `FSN1-Node-01` (`fsn1.ocd.vaultscope.de` / `176.9.0.167`).
  - SPDX Open-Source License Compliance Guard (`evaluate_spdx_license_compliance`) enforcing commercial hosting eligibility and AGPLv3 Section 13 source disclosure.
- **🌐 Cloudflare DNS v4 Auto-Subdomains & Custom Domain Verification**:
  - Every OCD instance includes **1 free VaultScope subdomain (`<slug>-<id>.ocd.vaultscope.de`)**, automatically created as an `A` record in **Cloudflare DNS** (`POST /client/v4/zones/{zone_id}/dns_records`) and removed upon deletion.
  - **Optional Account-Level Domain Add-On (`€1.99 / Month per Account`)**: unlocks **+5 additional VaultScope subdomains** (auto-created in Cloudflare DNS) and **Unlimited Custom Domains** across the entire customer account.
  - **Per-Domain DNS Record Verification**: custom domains and custom subdomains require explicit `TXT` (`_vaultscope-challenge.<domain> -> vs-verify=<token>`) and `CNAME` (`-> fsn1.ocd.vaultscope.de`) verification via Cloudflare DNS-over-HTTPS so adding a domain never auto-creates unwanted wildcard subdomains on the user's own domain.
- **📦 Dynamic Product & Catalog Engine**:
  - Full CRUD via CAMOS Admin (`/api/admin/products`) supporting OCD Compute Plans (**Shared vCPU & Shared RAM**), SFTP Cloud Storage quotas, free trial periods, stock tracking, per-user purchase limits, and partner campaign overrides.
- **⚡ Background Job & Billing Runners (`vaultscope-jobs`)**:
  - `JobRunner`: Asynchronous, idempotent execution of `provision`, `power_action`, `reinstall`, `modify`, and `delete` tasks with AES-256-GCM secret encryption.
  - `BillingRunner`: Automated 7-day renewal notices, overdue invoice transitions, service renewals, period-end cancellations, and monthly renewals for the **€1.99/mo Account-Level OCD Domain Add-On**.

---

## 📁 Workspace Structure

```text
VaultScope-API/
├── crates/
│   ├── api/              # Axum HTTP server, routes (/api/auth, /api/storefront, /api/admin), config, mailer
│   ├── db/               # SQLx PostgreSQL models & migrations (0001..0049)
│   ├── jobs/             # Async JobRunner & BillingRunner
│   ├── connectors/       # Provisioning providers (ocd_engine: Pelican + Wings + Cloudflare DNS, sftpgo, etc.)
│   └── common/           # Shared types, AES-256-GCM crypto, and error helpers
├── documentation/        # Detailed technical & operational documentation
│   ├── GETTING_STARTED.md
│   ├── PELICAN_AND_CLOUDFLARE_INTEGRATION.md
│   ├── PRODUCTS_AND_PROVISIONING.md
│   └── INSTALLATION_LIFECYCLE.md
├── docs/
│   └── auth.md           # Authentication & JWT audience specification
└── Cargo.toml            # Rust workspace manifest
```

---

## 🚀 Quick Start

```bash
# 1. Configure environment
cp .env.example .env

# 2. Check workspace compilation
cargo check

# 3. Start VAMOS API (automatically runs SQLx migrations on startup)
cargo run --bin vaultscope-api
```

The API listens on `http://localhost:3000` (OpenAPI spec served under `/api`).

---

## 🔧 Environment Variables & Settings

VAMOS loads configuration from `.env` and dynamically merges runtime overrides from the PostgreSQL `settings` table (configurable in **CAMOS Admin → Global Settings**).

| Variable / Setting Key | Description | Default / Example |
|---|---|---|
| `DATABASE_URL` | PostgreSQL connection URL | `postgres://vaultscope:vaultscope_dev@localhost:5432/vaultscope` |
| `JWT_SECRET` | 64+ char secret for signing Storefront & Admin JWTs | Required |
| `ENCRYPTION_KEY` | 32-byte (64 hex chars) AES-256-GCM key for service secrets | Required |
| `PELICAN_URL` / `pelican_url` | Pelican Panel base URL | `https://ocd.vaultscope.de` |
| `PELICAN_APP_API_KEY` / `pelican_app_api_key` | Pelican Application API Bearer token (`papp_...`) | Configured in `.env` / `settings` |
| `PELICAN_CLIENT_API_KEY` / `pelican_client_api_key` | Optional Pelican Client API token (`peli_...`) | Optional |
| `PELICAN_DEFAULT_EGG_ID` / `pelican_default_egg_id` | Fallback Pelican Egg ID | `1` |
| `PELICAN_DEFAULT_NODE_ID` / `pelican_default_node_id` | Default Pelican Node ID (`FSN1-Node-01`) | `1` |
| `CLOUDFLARE_API_TOKEN` / `cloudflare_api_token` | Cloudflare API Bearer Token (`Zone -> DNS -> Edit` on `vaultscope.de`) | Auto-creates `*.ocd.vaultscope.de` |
| `CLOUDFLARE_ZONE_ID` / `cloudflare_zone_id` | Cloudflare Zone ID for `vaultscope.de` | Auto-discovered if omitted |
| `CLOUDFLARE_TARGET_IP` / `cloudflare_target_ip` | Target IPv4 for `*.ocd.vaultscope.de` `A` records | `176.9.0.167` |
| `SFTPGO_URL`, `SFTPGO_USER`, `SFTPGO_PASS` | SFTPGo admin endpoint & credentials for storage plans | `http://10.20.10.60:8080` |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` | Stripe payment verification & webhook keys | Optional in dev mode |

---

## 📚 Detailed Documentation

- **[Getting Started](documentation/GETTING_STARTED.md)** — Local and production setup, database migrations, and verification.
- **[Pelican Panel, Wings & Cloudflare DNS Integration](documentation/PELICAN_AND_CLOUDFLARE_INTEGRATION.md)** — Complete architecture of the OCD Engine, externally-managed Pelican user sync, 31 Eggs / 76 Docker images, port allocations (`3000–8000`), Cloudflare Auto-DNS for `*.ocd.vaultscope.de`, custom domain DNS verification, and the `€1.99/mo` Account-Level Domain Add-On.
- **[Product Creation & Provisioning Lifecycle](documentation/PRODUCTS_AND_PROVISIONING.md)** — How to create products, structure `specs` JSONB (Shared vCPU & Shared RAM), manage OCD App Store templates, SPDX license compliance, and `JobRunner` provisioning.
- **[Authentication Flow](docs/auth.md)** — JWT audience isolation, local auth, TOTP 2FA, and CSRF protection.

---

## 📄 License & Open-Source Contact

Licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** — see [LICENSE](LICENSE) for full terms.
- **Open-Source Contact**: `opensource@vaultscope.de`

