# Getting Started with VAMOS (VaultScope API)

This guide walks through setting up, configuring, and running **VAMOS** locally and in production.

---

## 1. Prerequisites

1. **Rust 1.75+ (2021 Edition)**
   ```bash
   rustc --version
   cargo --version
   ```
2. **PostgreSQL 14+**
   - Active database (`vaultscope`) reachable via `DATABASE_URL`.
3. **Redis 6+** (optional in local auth mode; used for OIDC state caching and rate limiting).

---

## 2. Environment Configuration (`.env`)

Copy `.env.example` to `.env` in `VaultScope-API/` and configure:

```dotenv
# Database
DATABASE_URL=postgres://vaultscope:vaultscope_dev@localhost:5432/vaultscope
DB_MAX_CONNECTIONS=10

# HTTP Server
HOST=0.0.0.0
PORT=3000
DEV_MODE=true
AUTH_MODE=local

# Security Secrets
JWT_SECRET=<64+ character random secret>
ENCRYPTION_KEY=<64 hex character (32-byte) AES-256-GCM key>

# CORS (Storefront on 5173, CAMOS Admin on 5174)
CORS_ORIGINS=http://localhost:5173,http://localhost:5174,http://127.0.0.1:5173,http://127.0.0.1:5174

# Pelican Panel v1.0 Integration (OCD Container Engine)
PELICAN_URL=https://ocd.vaultscope.de
PELICAN_APP_API_KEY=papp_<your_pelican_application_api_token>
PELICAN_DEFAULT_EGG_ID=1
PELICAN_DEFAULT_NODE_ID=1

# Cloudflare DNS v4 Integration (Auto-Subdomains for *.ocd.vaultscope.de)
CLOUDFLARE_API_TOKEN=<your_cloudflare_zone_dns_edit_token>
CLOUDFLARE_ZONE_ID=<optional_auto_detected_if_omitted>
CLOUDFLARE_TARGET_IP=176.9.0.167

# SFTPGo Cloud Storage Integration
SFTPGO_URL=http://10.20.10.60:8080
SFTPGO_USER=semi
SFTPGO_PASS=<sftpgo_admin_password>
```

> [!TIP]
> All Pelican and Cloudflare settings can also be updated live at runtime via **CAMOS Admin → Global Settings** (`PUT /api/admin/settings`), which persists them in the PostgreSQL `settings` table.

---

## 3. Database Migrations & Startup

VAMOS automatically runs all embedded SQLx migrations (`crates/db/migrations/0001..0049`) on startup:

```bash
# Verify compilation
cargo check

# Run VAMOS API server
cargo run --bin vaultscope-api
```

When startup completes, VAMOS logs:
- `starting VaultScope API on 0.0.0.0:3000`
- `job runner started`
- `billing runner started`

Verify health:
```bash
curl http://localhost:3000/api/health
```

---

## 4. Next Steps

- **[Pelican Panel & Cloudflare DNS Integration](PELICAN_AND_CLOUDFLARE_INTEGRATION.md)** — Configure Pelican Eggs, Wings daemon, Cloudflare Auto-DNS subdomains, and custom domain verification.
- **[Product Creation & Provisioning Lifecycle](PRODUCTS_AND_PROVISIONING.md)** — Create OCD and Storage products and test the provisioning queue.
