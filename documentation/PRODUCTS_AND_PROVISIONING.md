# Product Creation, Catalog Schema & Provisioning Lifecycle (VAMOS)

This guide explains how products are modeled, created, validated, ordered, and provisioned in VAMOS.

---

## 1. Product Data Model (`products` table)

Products are stored in the `products` PostgreSQL table (`vaultscope_db::models::Product`) and managed via the Admin API (`/api/admin/products`).

### Key Fields

| Column | Type | Description |
|---|---|---|
| `id` | `UUID` | Primary key |
| `name` | `TEXT` | Display title (e.g. `OCD Container Standard`) |
| `category` | `TEXT` | Product category: `'odp'` / `'ocd'` (One-Click Deploy), `'storage'` (SFTP Cloud Storage), `'vps'`, `'dedicated'` |
| `provider` | `TEXT` | Provisioning connector target: `'ocd_engine'`, `'sftpgo'`, or `'manual'` |
| `target` | `TEXT` | Provider plan slug (e.g. `'ocd-starter'`, `'ocd-standard'`, `'ocd-pro'`) |
| `specs` | `JSONB` | Hardware & runtime specifications consumed by the Storefront and connectors |
| `cost` | `NUMERIC(10,2)` | Internal monthly cost in EUR (for margin tracking in CAMOS) |
| `price` | `NUMERIC(10,2)` | Monthly net retail price in EUR |
| `setup_fee` | `NUMERIC(10,2)` | One-time setup fee in EUR |
| `stock` | `INT` | `-1` for unlimited stock, `0` for out of stock, or positive integer for stock-controlled plans |
| `user_limit` | `INT` | Maximum active instances per customer account (`0` = unlimited) |
| `billing_cycle` | `billing_cycle` | `'monthly'`, `'quarterly'`, or `'yearly'` |
| `hidden` | `BOOLEAN` | If `true`, hidden from public `/api/storefront/catalog` |
| `trial_days` | `INT` | Free trial duration in days (`0` = no trial) |
| `quota_gb` | `INT` | Storage quota in GiB (for SFTP storage products) |
| `trial_quota_gb` | `INT` | Storage quota during trial period in GiB |

---

## 2. Creating Products via the Admin API (`POST /api/admin/products`)

### A. Creating an OCD Compute Plan (Shared vCPU & Shared RAM)
OCD plans use `category: "odp"` and `provider: "ocd_engine"`. CPU and RAM are marketed and provisioned as **Shared vCPU** and **Shared RAM** on the Pelican Node (`FSN1-Node-01`).

```json
POST /api/admin/products
{
  "name": "OCD Container Standard",
  "category": "odp",
  "provider": "ocd_engine",
  "target": "ocd-standard",
  "price": 5.99,
  "cost": 3.50,
  "setup_fee": 0.00,
  "stock": -1,
  "user_limit": 0,
  "billing_cycle": "monthly",
  "hidden": false,
  "trial_days": 7,
  "specs": {
    "cpu": "2 vCPU (Shared)",
    "cpu_pct": 200,
    "ram": "4 GB RAM (Shared)",
    "ram_mb": 4096,
    "disk": "40 GB NVMe Persistent Volume",
    "disk_mb": 40960,
    "runtime": "Pelican Panel (ocd.vaultscope.de)",
    "location": "Frankfurt (DE-FRA1)",
    "pelican_egg_id": 1
  }
}
```

#### How `OcdEngine::provision()` Parses `specs`:
- **`ram_mb` / `ram`**: Uses `specs.ram_mb` (in MiB) or parses the leading integer from `specs.ram` (e.g. `"4 GB RAM (Shared)"` → `4096 MiB`) and sets Pelican `limits.memory`.
- **`disk_mb` / `disk`**: Uses `specs.disk_mb` (in MiB) or parses the leading integer from `specs.disk` (e.g. `"40 GB NVMe Persistent Volume"` → `40960 MiB`) and sets Pelican `limits.disk`.
- **`cpu_pct` / `cpu`**: Uses `specs.cpu_pct` (`100` = 1 vCPU thread weight in Pelican Wings) or parses the leading number from `specs.cpu` (e.g. `"2 vCPU (Shared)"` → `200%`).
- **`pelican_egg_id`**: Optional default Pelican Egg ID override; if omitted, `OcdEngine` automatically maps the customer's chosen Docker App Store template (`app_slug` / `app_category`) to the matching Pelican Egg (`#1..#31`).

### B. Creating an SFTP Cloud Storage Plan
SFTP storage plans use `category: "storage"` and `provider: "sftpgo"`:

```json
POST /api/admin/products
{
  "name": "VaultStorage 500 GB",
  "category": "storage",
  "provider": "sftpgo",
  "target": "sftp-500gb",
  "price": 4.99,
  "cost": 1.80,
  "setup_fee": 0.00,
  "stock": -1,
  "user_limit": 0,
  "billing_cycle": "monthly",
  "hidden": false,
  "trial_days": 14,
  "quota_gb": 500,
  "trial_quota_gb": 25,
  "specs": {
    "storage_gb": 500,
    "protocol": "SFTP / SSHFS / WebDAV",
    "location": "Frankfurt (DE-FRA1)"
  }
}
```

---

## 3. Managing OCD Docker App Store Templates (`/api/admin/ocd/templates`)

In addition to compute tiers in `products`, VAMOS maintains a catalog of **65+ self-hosted application templates** in `ocd_app_templates`.

### SPDX License Compliance Guard
When creating or updating a template (`POST /api/admin/ocd/templates` or `PUT /api/admin/ocd/templates/{id}`), VAMOS runs `evaluate_spdx_license_compliance(spdx_license, is_first_party, source_code_url)`:
1. **OSI Permissive (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `PostgreSQL`)**: Allowed on commercial managed OCD hosting (`allow_managed_commercial = true`).
2. **OSI Copyleft (`GPL-2.0-only`, `GPL-3.0-only`, `AGPL-3.0-only`, `AGPL-3.0-or-later`, `MPL-2.0`)**: Allowed on commercial managed OCD hosting **only if** a valid `source_code_url` is provided (enforcing AGPLv3 Section 13 upstream source disclosure in the customer dashboard).
3. **First-Party Software (`is_first_party = true`, e.g. Pegasus)**: Allowed on commercial managed OCD hosting.
4. **Restricted / Source-Available (`Sustainable-Use-1.0`, `SSPL-1.0`, `BUSL-1.1`, third-party `PolyForm-Noncommercial`)**: Blocked from commercial managed OCD hosting (`allow_managed_commercial = false`) and restricted to free BYO VPS Docker Compose bundle export.

---

## 4. Order Placement & Provisioning Lifecycle

1. **Order Placement (`POST /api/storefront/orders`)**:
   - Locks the customer and product rows in an atomic SQL transaction.
   - Verifies stock, single-trial limits, per-user product limits, SPDX license compliance, and Stripe `PaymentIntent` (`verify_order_stripe_pi_response`) for paid non-trial orders.
   - Inserts the `services` row (`status = 'pending'`) and paid `invoices` + `invoice_line_items`.
   - Enqueues a `provision` job in the `jobs` table (`target_api = product.provider`).
2. **Asynchronous Provisioning (`JobRunner` in `crates/jobs/src/runner.rs`)**:
   - Polls `jobs` (`status = 'queued'`), invokes `connector.provision(&params)`.
   - Encrypts any generated service password using AES-256-GCM (`ENCRYPTION_KEY`) and strips plaintext passwords from `jobs.response_payload`.
   - Updates `services` to `status = 'running'`, stores `provider_resource_id` (e.g. `pelican-345:1a2b3c4d`), `ip` (`176.9.0.167:<port>`), and `hostname` (`<slug>-<short_id>.ocd.vaultscope.de`).
   - For OCD deployments, automatically inserts the auto-created Cloudflare subdomain into `ocd_domains` (`dns_verified = true`, `tls_status = 'active'`).
