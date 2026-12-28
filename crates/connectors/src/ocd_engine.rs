use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use vaultscope_common::types::{
    PowerAction, ProvisionParams, ProvisionResult, ReinstallParams, ResourceStatus,
};

use crate::{ConnectorResult, ProvisioningProvider};

/// License Compliance Engine for the VaultScope OCD Docker App Store.
///
/// Ensures that commercial managed OCD hosting is only allowed for:
/// 1. OSI-approved Permissive licenses (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `PostgreSQL`)
/// 2. OSI-approved Copyleft licenses (`GPL-2.0-only`, `GPL-3.0-only`, `GPL-3.0-or-later`, `AGPL-3.0-only`, `AGPL-3.0-or-later`, `MPL-2.0`)
///    PROVIDED that a valid `source_code_url` is attached to satisfy AGPLv3 Section 13 network disclosure.
/// 3. First-Party VaultScope software (`is_first_party = true`, e.g., Pegasus under `PolyForm-Noncommercial-1.0.0`).
///
/// Any third-party non-commercial, fair-code, or source-available license (`PolyForm-Noncommercial`, `SSPL-1.0`,
/// `BUSL-1.1`, `Sustainable-Use-1.0`, `Commons-Clause`) is strictly blocked from paid commercial managed tiers
/// (`allow_managed_commercial = false`) and restricted to free unmanaged BYO VPS export/orchestration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseComplianceVerdict {
    pub spdx_license: String,
    pub license_tier: String,
    pub allow_managed_commercial: bool,
    pub allow_byo_vps: bool,
    pub requires_agpl_source_notice: bool,
    pub compliance_note: String,
}

pub fn evaluate_spdx_license_compliance(
    spdx_license: &str,
    is_first_party: bool,
    source_code_url: &str,
) -> Result<LicenseComplianceVerdict, String> {
    evaluate_spdx_license_compliance_with_grant(spdx_license, is_first_party, false, source_code_url)
}

pub fn evaluate_spdx_license_compliance_with_grant(
    spdx_license: &str,
    is_first_party: bool,
    has_commercial_partner_license: bool,
    source_code_url: &str,
) -> Result<LicenseComplianceVerdict, String> {
    let trimmed = spdx_license.trim();
    if trimmed.is_empty() {
        return Err("SPDX license identifier is required".to_string());
    }

    if is_first_party {
        return Ok(LicenseComplianceVerdict {
            spdx_license: trimmed.to_string(),
            license_tier: "first_party".to_string(),
            allow_managed_commercial: true,
            allow_byo_vps: true,
            requires_agpl_source_notice: false,
            compliance_note: "First-party VaultScope software: full commercial & BYO rights held by VaultScope.".to_string(),
        });
    }

    let upper = trimmed.to_ascii_uppercase();

    if has_commercial_partner_license {
        return Ok(LicenseComplianceVerdict {
            spdx_license: trimmed.to_string(),
            license_tier: "licensed_commercial".to_string(),
            allow_managed_commercial: true,
            allow_byo_vps: true,
            requires_agpl_source_notice: upper.contains("AGPL"),
            compliance_note: format!(
                "Special commercial maintainer license held by VaultScope ({}). Authorized for both business and regular managed hosting clients.",
                trimmed
            ),
        });
    }

    // Check restricted / non-commercial / proprietary / fair-code / SSPL licenses first
    if upper.contains("POLYFORM")
        || upper.contains("NONCOMMERCIAL")
        || upper.contains("NON-COMMERCIAL")
        || upper.contains("PROPRIETARY")
        || upper.contains("EULA")
        || upper.contains("SUSTAINABLE-USE")
        || upper.contains("SSPL")
        || upper.contains("BUSL")
        || upper.contains("BSL")
        || upper.contains("COMMONS-CLAUSE")
        || upper.contains("ELASTIC")
        || upper.contains("FSL")
    {
        return Ok(LicenseComplianceVerdict {
            spdx_license: trimmed.to_string(),
            license_tier: "byo_only_restricted".to_string(),
            allow_managed_commercial: false,
            allow_byo_vps: true,
            requires_agpl_source_notice: false,
            compliance_note: format!(
                "License '{}' restricts commercial managed hosting. Blocked on paid VaultScope Managed Cloud; permitted only for unmanaged BYO VPS export.",
                trimmed
            ),
        });
    }

    // Check OSI Copyleft against an exact OSI-approved SPDX allowlist
    let is_osi_copyleft = matches!(
        upper.as_str(),
        "AGPL-3.0-ONLY"
            | "AGPL-3.0-OR-LATER"
            | "AGPL-3.0"
            | "GPL-2.0-ONLY"
            | "GPL-2.0-OR-LATER"
            | "GPL-2.0"
            | "GPL-2.0-WITH-CLASSPATH-EXCEPTION"
            | "GPL-3.0-ONLY"
            | "GPL-3.0-OR-LATER"
            | "GPL-3.0"
            | "LGPL-2.1-ONLY"
            | "LGPL-2.1-OR-LATER"
            | "LGPL-2.1"
            | "LGPL-3.0-ONLY"
            | "LGPL-3.0-OR-LATER"
            | "LGPL-3.0"
            | "MPL-2.0"
            | "EUPL-1.2"
            | "CDDL-1.0"
            | "EPL-2.0"
    );
    if is_osi_copyleft {
        let src = source_code_url.trim();
        if !src.starts_with("https://") {
            return Err(format!(
                "Copyleft license '{}' requires a valid HTTPS source_code_url for AGPLv3/GPLv3 source disclosure compliance.",
                trimmed
            ));
        }
        let is_agpl = upper.starts_with("AGPL-");
        return Ok(LicenseComplianceVerdict {
            spdx_license: trimmed.to_string(),
            license_tier: "osi_copyleft".to_string(),
            allow_managed_commercial: true,
            allow_byo_vps: true,
            requires_agpl_source_notice: is_agpl,
            compliance_note: if is_agpl {
                format!(
                    "OSI Copyleft ({}). AGPLv3 Section 13 compliance active: unmodified upstream source link ({}) is automatically disclosed.",
                    trimmed, src
                )
            } else {
                format!("OSI Copyleft ({}). Commercial hosting & BYO VPS migration permitted.", trimmed)
            },
        });
    }

    // Check OSI Permissive (MIT, Apache-2.0, BSD, ISC, PostgreSQL, Zlib, CC0, Artistic, WTFPL, OFL)
    if matches!(
        upper.as_str(),
        "MIT"
            | "APACHE-2.0"
            | "BSD-2-CLAUSE"
            | "BSD-3-CLAUSE"
            | "ISC"
            | "POSTGRESQL"
            | "ZLIB"
            | "0BSD"
            | "UNLICENSE"
            | "CC0-1.0"
            | "ARTISTIC-2.0"
            | "WTFPL"
            | "OFL-1.1"
            | "PSF-2.0"
    ) {
        return Ok(LicenseComplianceVerdict {
            spdx_license: trimmed.to_string(),
            license_tier: "osi_permissive".to_string(),
            allow_managed_commercial: true,
            allow_byo_vps: true,
            requires_agpl_source_notice: false,
            compliance_note: format!(
                "OSI Permissive ({}). Full commercial managed hosting and BYO VPS migration permitted.",
                trimmed
            ),
        });
    }

    Err(format!(
        "Unrecognized or unverified SPDX license '{}'. Must be an explicit OSI-approved identifier or marked as BYO-only.",
        trimmed
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcdComposeAppSpec {
    pub service_id: String,
    pub container_name: String,
    pub app_slug: String,
    pub app_name: String,
    pub image_repo: String,
    pub image_tag: String,
    pub internal_port: i32,
    pub host_port: i32,
    pub public_hostname: String,
    pub group_slug: String,
    pub network_name: String,
    pub spdx_license: String,
    pub source_code_url: String,
    pub cpu_limit: String,
    pub mem_limit: String,
    pub env: BTreeMap<String, String>,
    pub volumes: Vec<(String, String)>, // (volume_name, mount_path)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableStackBundle {
    pub stack_name: String,
    pub docker_compose_yml: String,
    pub dotenv_content: String,
    pub restore_sh: String,
    pub readme_md: String,
    pub apps_count: usize,
    pub groups: Vec<String>,
}

pub fn sanitize_compose_identifier(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let trimmed = cleaned.trim_matches('-').trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

pub fn sanitize_env_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    let valid = trimmed
        .chars()
        .enumerate()
        .all(|(i, c)| (i == 0 && (c.is_ascii_alphabetic() || c == '_')) || (i > 0 && (c.is_ascii_alphanumeric() || c == '_')));
    if !valid {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DOCKER_HOST"
            | "STARTUP"
            | "PATH"
            | "HOME"
            | "SHELL"
            | "IFS"
            | "ENV"
            | "BASH_ENV"
            | "NODE_OPTIONS"
            | "PYTHONSTARTUP"
    ) || upper.starts_with("P_SERVER_")
        || upper.starts_with("PELICAN_")
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn escape_dotenv_value(val: &str) -> String {
    let clean = val.replace(['\r', '\n', '\0'], "");
    let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$");
    format!("\"{}\"", escaped)
}

fn sanitize_yaml_inline_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn escape_compose_double_quoted_scalar(raw: &str) -> String {
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect();
    let mut out = String::with_capacity(trimmed.len());
    for c in trimmed.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out
}

pub fn validate_compose_mount_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("Volume mount path must be between 1 and 255 characters.".into());
    }
    if !trimmed.starts_with('/') {
        return Err("Volume mount path must be an absolute path starting with '/'.".into());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\'' | '`' | '$' | ':' | '\\'))
    {
        return Err("Volume mount path contains forbidden control or Compose delimiter characters.".into());
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err("Volume mount path must not contain '..' traversal segments.".into());
    }
    Ok(trimmed.to_string())
}

fn sanitize_compose_token(raw: &str, allow_slash_and_colon: bool, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| {
            !c.is_whitespace()
                && !c.is_control()
                && !matches!(*c, '"' | '\'' | '`' | '$')
                && (c.is_ascii_alphanumeric()
                    || matches!(*c, '-' | '_' | '.')
                    || (allow_slash_and_colon && matches!(*c, '/' | ':' | '@')))
        })
        .take(200)
        .collect();
    if cleaned.is_empty() || cleaned.contains("..") {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Generates a portable, zero-lock-in Docker Compose v2 bundle (`docker-compose.yml`, `.env`, `restore.sh`, `README.md`)
/// for a single OCD app, an OCD Group, or a multi-group Stack so the user can migrate it to any VPS.
pub fn generate_portable_stack_bundle(
    stack_name: &str,
    apps: &[OcdComposeAppSpec],
    include_volumes_restore: bool,
) -> PortableStackBundle {
    let safe_stack = sanitize_compose_identifier(stack_name, "vaultscope-ocd-stack");
    let mut compose = String::new();
    compose.push_str("# =============================================================================\n");
    compose.push_str("# VaultScope OCD (One-Click Deploy) Portable Stack Definition\n");
    compose.push_str(&format!("# Stack: {}\n", safe_stack));
    compose.push_str("# Standard Docker Compose v2 — Portable to any VaultScope VPS or External Linux VPS\n");
    compose.push_str("# =============================================================================\n\n");
    compose.push_str(&format!("name: {}\n\n", safe_stack));
    compose.push_str("services:\n");

    let mut dotenv = String::new();
    dotenv.push_str("# VaultScope OCD Portable Environment Configuration\n");
    dotenv.push_str(&format!("OCD_STACK_NAME=\"{}\"\n\n", safe_stack));

    let mut all_networks: BTreeMap<String, String> = BTreeMap::new();
    let mut all_volumes: Vec<String> = Vec::new();
    let mut group_names: Vec<String> = Vec::new();

    for (idx, app) in apps.iter().enumerate() {
        let svc_key = sanitize_compose_identifier(&app.container_name, &format!("ocd-app-{}", idx + 1));
        let net_key = sanitize_compose_identifier(&app.network_name, "vs_ocd_default_net");
        let safe_group = sanitize_compose_identifier(&app.group_slug, "default");
        all_networks.insert(net_key.clone(), safe_group.clone());
        if !group_names.contains(&safe_group) {
            group_names.push(safe_group.clone());
        }

        let safe_app_name = sanitize_yaml_inline_text(&app.app_name);
        let safe_spdx = sanitize_yaml_inline_text(&app.spdx_license).replace(['"', '\\'], "");
        let safe_service_id = sanitize_compose_token(&app.service_id, false, "unknown");
        let safe_app_slug = sanitize_compose_identifier(&app.app_slug, "app");
        let safe_image_repo = sanitize_compose_token(&app.image_repo, true, "alpine");
        let safe_image_tag = sanitize_compose_token(&app.image_tag, false, "latest");
        let safe_source_url = escape_compose_double_quoted_scalar(&app.source_code_url);
        let safe_hostname = sanitize_compose_token(&app.public_hostname, false, "");
        let safe_cpu_limit = sanitize_compose_token(&app.cpu_limit, false, "1.0");
        let safe_mem_limit = sanitize_compose_token(&app.mem_limit, false, "512M");

        let env_prefix = svc_key.to_ascii_uppercase().replace('-', "_");
        dotenv.push_str(&format!("# --- {} ({} — SPDX: {}) ---\n", safe_app_name, svc_key, safe_spdx));

        compose.push_str(&format!("  {}:\n", svc_key));
        compose.push_str(&format!("    image: {}:{}\n", safe_image_repo, safe_image_tag));
        compose.push_str(&format!("    container_name: {}\n", svc_key));
        compose.push_str("    restart: unless-stopped\n");
        compose.push_str("    labels:\n");
        compose.push_str(&format!("      - \"vaultscope.ocd.service_id={}\"\n", safe_service_id));
        compose.push_str(&format!("      - \"vaultscope.ocd.app={}\"\n", safe_app_slug));
        compose.push_str(&format!("      - \"vaultscope.ocd.group={}\"\n", safe_group));
        compose.push_str(&format!("      - \"vaultscope.ocd.spdx_license={}\"\n", safe_spdx));
        if !safe_source_url.is_empty() {
            compose.push_str(&format!("      - \"vaultscope.ocd.source_url={}\"\n", safe_source_url));
        }
        if !safe_hostname.is_empty() {
            compose.push_str(&format!("      - \"caddy={}\"\n", safe_hostname));
            compose.push_str(&format!("      - \"caddy.reverse_proxy={{{{upstreams {}}}}}\"\n", app.internal_port));
        }

        compose.push_str("    ports:\n");
        compose.push_str(&format!("      - \"{}:{}\"\n", app.host_port, app.internal_port));

        if !app.env.is_empty() {
            compose.push_str("    environment:\n");
            for (k, v) in &app.env {
                if let Some(clean_k) = sanitize_env_key(k) {
                    let dotenv_var = format!("{}_{}", env_prefix, clean_k);
                    dotenv.push_str(&format!("{}={}\n", dotenv_var, escape_dotenv_value(v)));
                    compose.push_str(&format!("      {}: ${{{}}}\n", clean_k, dotenv_var));
                }
            }
        }
        dotenv.push('\n');

        if !app.volumes.is_empty() {
            compose.push_str("    volumes:\n");
            for (vol_name, mount_path) in &app.volumes {
                let safe_vol = sanitize_compose_identifier(vol_name, &format!("{}_data", svc_key));
                let safe_mount = validate_compose_mount_target(mount_path)
                    .unwrap_or_else(|_| "/data".to_string());
                let quoted_mount = escape_compose_double_quoted_scalar(&safe_mount);
                if !all_volumes.contains(&safe_vol) {
                    all_volumes.push(safe_vol.clone());
                }
                compose.push_str(&format!("      - \"{}:{}\"\n", safe_vol, quoted_mount));
            }
        }

        compose.push_str("    networks:\n");
        compose.push_str(&format!("      - {}\n", net_key));
        compose.push_str("    deploy:\n");
        compose.push_str("      resources:\n");
        compose.push_str("        limits:\n");
        compose.push_str(&format!("          cpus: '{}'\n", safe_cpu_limit));
        compose.push_str(&format!("          memory: {}\n\n", safe_mem_limit));
    }

    if !all_networks.is_empty() {
        compose.push_str("networks:\n");
        for (net_key, grp_slug) in &all_networks {
            compose.push_str(&format!("  {}:\n", net_key));
            compose.push_str("    driver: bridge\n");
            compose.push_str(&format!("    name: vs_ocd_{}\n", sanitize_compose_identifier(grp_slug, net_key)));
        }
        compose.push('\n');
    }

    if !all_volumes.is_empty() {
        compose.push_str("volumes:\n");
        for vol in &all_volumes {
            compose.push_str(&format!("  {}:\n", vol));
            compose.push_str("    driver: local\n");
        }
    }

    let mut restore_sh = String::new();
    restore_sh.push_str("#!/usr/bin/env bash\n");
    restore_sh.push_str("set -euo pipefail\n\n");
    restore_sh.push_str("echo \"==> [VaultScope OCD] Starting Stack Migration & Restore for: ");
    restore_sh.push_str(&safe_stack);
    restore_sh.push_str("\"\n\n");
    restore_sh.push_str("if ! command -v docker >/dev/null 2>&1; then\n");
    restore_sh.push_str("  echo \"==> Docker not found. Installing official Docker Engine & Compose plugin...\"\n");
    restore_sh.push_str("  curl -fsSL https://get.docker.com | sh\n");
    restore_sh.push_str("  systemctl enable --now docker\n");
    restore_sh.push_str("fi\n\n");
    restore_sh.push_str(&format!("TARGET_DIR=\"/opt/vaultscope-ocd/{}\"\n", safe_stack));
    restore_sh.push_str("mkdir -p \"$TARGET_DIR\"\n");
    restore_sh.push_str("cp -f docker-compose.yml .env \"$TARGET_DIR/\" 2>/dev/null || true\n");
    if include_volumes_restore && !all_volumes.is_empty() {
        restore_sh.push_str("\nif [ -d \"./volumes\" ]; then\n");
        restore_sh.push_str("  echo \"==> Restoring persistent Docker volume snapshots...\"\n");
        for vol in &all_volumes {
            restore_sh.push_str(&format!("  if [ -f \"./volumes/{}.tar.zst\" ]; then\n", vol));
            restore_sh.push_str(&format!("    docker volume create \"{}_{}\" >/dev/null || true\n", safe_stack, vol));
            restore_sh.push_str(&format!(
                "    docker run --rm -v \"{}_{}:/volume\" -v \"$(pwd)/volumes:/backup:ro\" alpine:3.20 sh -c \"apk add --no-cache zstd tar >/dev/null && tar --zstd -xf /backup/{}.tar.zst -C /volume\"\n",
                safe_stack, vol, vol
            ));
            restore_sh.push_str("  fi\n");
        }
        restore_sh.push_str("fi\n");
    }
    restore_sh.push_str("\ncd \"$TARGET_DIR\"\n");
    restore_sh.push_str("echo \"==> Pulling container images...\"\n");
    restore_sh.push_str("docker compose pull\n");
    restore_sh.push_str("echo \"==> Launching OCD stack...\"\n");
    restore_sh.push_str("docker compose up -d --remove-orphans\n");
    restore_sh.push_str("docker compose ps\n");
    restore_sh.push_str("echo \"==> [VaultScope OCD] Migration complete!\"\n");

    let mut readme = String::new();
    readme.push_str(&format!("# VaultScope OCD Portable Stack — `{}`\n\n", safe_stack));
    readme.push_str("This bundle contains your portable VaultScope One-Click Deploy (OCD) stack. You can run or migrate it onto **any VaultScope Cloud VPS, Dedicated Server, or external Linux VPS** with zero vendor lock-in.\n\n");
    readme.push_str("## Included Applications & Open-Source License Disclosure\n\n");
    readme.push_str("| Container | Application | Image | Group | SPDX License | Upstream Source Code |\n");
    readme.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
    let escape_md_cell = |raw: &str| -> String {
        raw.replace(['\r', '\n', '\0'], " ")
            .replace('|', "\\|")
            .replace('`', "'")
            .trim()
            .to_string()
    };
    for app in apps {
        let src_url = if app.source_code_url.is_empty() {
            "—".to_string()
        } else {
            escape_md_cell(&app.source_code_url)
        };
        readme.push_str(&format!(
            "| `{}` | {} | `{}:{}` | `{}` | `{}` | {} |\n",
            escape_md_cell(&app.container_name),
            escape_md_cell(&app.app_name),
            escape_md_cell(&app.image_repo),
            escape_md_cell(&app.image_tag),
            escape_md_cell(&app.group_slug),
            escape_md_cell(&app.spdx_license),
            src_url
        ));
    }
    readme.push_str("\n## 1-Command VPS Restore / Migration\n\n");
    readme.push_str("```bash\nchmod +x restore.sh\nsudo ./restore.sh\n```\n");

    PortableStackBundle {
        stack_name: safe_stack,
        docker_compose_yml: compose,
        dotenv_content: dotenv,
        restore_sh,
        readme_md: readme,
        apps_count: apps.len(),
        groups: group_names,
    }
}

async fn https_ready_at(domain: &str, ingress: std::net::SocketAddr) -> bool {
    let client = reqwest::Client::builder()
        .resolve(domain, ingress)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(std::time::Duration::from_secs(4))
        .build();
    match client {
        Ok(client) => client.head(format!("https://{domain}:{}/", ingress.port())).send().await.is_ok(),
        Err(_) => false,
    }
}

#[derive(Clone)]
pub struct OcdEngine {
    pub cluster_region: String,
    pub base_domain: String,
    pub pelican_url: String,
    pub pelican_app_api_key: Option<String>,
    pub pelican_client_api_key: Option<String>,
    pub default_egg_id: i64,
    pub default_node_id: Option<i64>,
    pub cloudflare_api_token: Option<String>,
    pub cloudflare_zone_id: Option<String>,
    pub cloudflare_target_ip: String,
    pub(crate) client: reqwest::Client,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedComposeVariable {
    pub key: String,
    pub default_value: String,
    pub required: bool,
    pub secret: bool,
    pub source: String, // "interpolation" | "environment"
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedCustomComposeSpec {
    pub valid: bool,
    pub services: Vec<String>,
    pub images: Vec<String>,
    pub ports: Vec<String>,
    pub volumes: Vec<String>,
    pub detected_variables: Vec<DetectedComposeVariable>,
    pub warnings: Vec<String>,
}

fn is_probable_secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("PASSWORD")
        || upper.contains("PASS")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("API_KEY")
        || upper.contains("MASTER_KEY")
        || upper.contains("ENCRYPTION_KEY")
        || upper.contains("HASH")
}

/// Parses a user-supplied custom `docker-compose.yml` string and automatically detects:
/// 1. `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:?err}` variable interpolations anywhere in the YAML
/// 2. `environment:` list items (`- KEY=VALUE` or `- KEY`) and map entries (`KEY: VALUE`)
/// 3. Declared `services:`, `image:` tags, `ports:`, and `volumes:`
/// 4. Security warnings (e.g., privileged containers or sensitive host bind mounts like `/var/run/docker.sock` or `/etc`)
pub fn parse_custom_compose_yaml(raw_yaml: &str) -> ParsedCustomComposeSpec {
    let mut services = Vec::new();
    let mut images = Vec::new();
    let mut ports = Vec::new();
    let mut volumes = Vec::new();
    let mut warnings = Vec::new();
    let mut vars_map: BTreeMap<String, DetectedComposeVariable> = BTreeMap::new();

    let mut in_services = false;
    let mut current_service: Option<String> = None;
    let mut in_env_block = false;
    let mut env_indent = 0usize;
    let mut in_ports_block = false;
    let mut ports_indent = 0usize;
    let mut in_volumes_block = false;
    let mut volumes_indent = 0usize;

    for raw_line in raw_yaml.lines() {
        let trimmed_comment = match raw_line.find('#') {
            Some(idx) => &raw_line[..idx],
            None => raw_line,
        };
        let trimmed = trimmed_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();

        // 1. Scan for ${VAR...} interpolations anywhere on the active line
        let mut rest = trimmed;
        while let Some(start) = rest.find("${") {
            let after_start = &rest[start + 2..];
            if let Some(end) = after_start.find('}') {
                let expr = &after_start[..end];
                let (raw_key, def_val, is_req) = if let Some((k, d)) = expr.split_once(":-") {
                    (k, d.to_string(), false)
                } else if let Some((k, _)) = expr.split_once(":?") {
                    (k, String::new(), true)
                } else if let Some((k, d)) = expr.split_once('-') {
                    (k, d.to_string(), false)
                } else if let Some((k, _)) = expr.split_once('?') {
                    (k, String::new(), true)
                } else {
                    (expr, String::new(), true)
                };

                if let Some(clean_key) = sanitize_env_key(raw_key) {
                    let secret = is_probable_secret_key(&clean_key);
                    vars_map
                        .entry(clean_key.clone())
                        .and_modify(|existing| {
                            if existing.default_value.is_empty() && !def_val.is_empty() {
                                existing.default_value = def_val.clone();
                                existing.required = false;
                            }
                        })
                        .or_insert(DetectedComposeVariable {
                            key: clean_key,
                            default_value: def_val,
                            required: is_req,
                            secret,
                            source: "interpolation".to_string(),
                            service_name: current_service.clone(),
                        });
                }
                rest = &after_start[end + 1..];
            } else {
                break;
            }
        }

        // Security checks (case-insensitive + unquoted keys/values)
        if let Some((raw_yaml_k, raw_yaml_v)) = trimmed.split_once(':') {
            let norm_key = raw_yaml_k
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            let norm_val = raw_yaml_v
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            if norm_key == "privileged" && norm_val == "true" {
                warnings.push(format!(
                    "Service '{}' requests `privileged: true` (allowed only on your own BYO/VaultScope VPS, blocked on shared Managed OCD nodes).",
                    current_service.as_deref().unwrap_or("unknown")
                ));
            }
            if matches!(norm_key.as_str(), "network_mode" | "pid" | "ipc") && norm_val == "host" {
                warnings.push(format!(
                    "Compose uses `{}: host` (recommended to run on a dedicated VPS target).",
                    norm_key
                ));
            }
            if matches!(norm_key.as_str(), "cap_add" | "devices") {
                warnings.push(format!(
                    "Service '{}' configures `{}` (kernel capabilities / host devices require deploying onto your own VPS target).",
                    current_service.as_deref().unwrap_or("unknown"),
                    norm_key
                ));
            }
        }
        let lower_trimmed = trimmed.to_ascii_lowercase();
        if lower_trimmed.contains("/var/run/docker.sock") || lower_trimmed.contains("/run/docker.sock") {
            warnings.push(
                "Compose mounts `/var/run/docker.sock` (host Docker socket access requires deploying onto your own VPS target).".to_string()
            );
        }

        // Top-level section transitions
        if indent == 0 {
            in_env_block = false;
            in_ports_block = false;
            in_volumes_block = false;
            current_service = None;
            in_services = trimmed == "services:";
            continue;
        }

        if in_services && indent == 2 && trimmed.ends_with(':') && !trimmed.starts_with('-') {
            let svc_name = trimmed.trim_end_matches(':').trim().to_string();
            if !svc_name.is_empty() {
                services.push(svc_name.clone());
                current_service = Some(svc_name);
            }
            in_env_block = false;
            in_ports_block = false;
            in_volumes_block = false;
            continue;
        }

        if in_services && current_service.is_some() {
            if indent <= 4 {
                if trimmed == "environment:" {
                    in_env_block = true;
                    env_indent = indent;
                    in_ports_block = false;
                    in_volumes_block = false;
                    continue;
                } else if trimmed == "ports:" {
                    in_ports_block = true;
                    ports_indent = indent;
                    in_env_block = false;
                    in_volumes_block = false;
                    continue;
                } else if trimmed == "volumes:" {
                    in_volumes_block = true;
                    volumes_indent = indent;
                    in_env_block = false;
                    in_ports_block = false;
                    continue;
                } else if trimmed.ends_with(':') {
                    in_env_block = false;
                    in_ports_block = false;
                    in_volumes_block = false;
                }
            }

            if let Some(img_val) = trimmed.strip_prefix("image:") {
                let clean_img = img_val.trim().trim_matches('"').trim_matches('\'').to_string();
                if !clean_img.is_empty() && !images.contains(&clean_img) {
                    images.push(clean_img);
                }
            }

            if in_env_block && indent > env_indent {
                let entry = trimmed.strip_prefix('-').map(str::trim).unwrap_or(trimmed);
                let (raw_k, raw_v) = if let Some((k, v)) = entry.split_once('=') {
                    (k.trim(), v.trim())
                } else if let Some((k, v)) = entry.split_once(':') {
                    (k.trim(), v.trim())
                } else {
                    (entry.trim(), "")
                };

                if let Some(clean_key) = sanitize_env_key(raw_k) {
                    let unquoted_v = raw_v.trim_matches('"').trim_matches('\'');
                    // If the value is itself an interpolation like ${FOO:-bar}, the interpolation scanner already handled it
                    if !unquoted_v.starts_with("${") {
                        let secret = is_probable_secret_key(&clean_key);
                        vars_map
                            .entry(clean_key.clone())
                            .or_insert(DetectedComposeVariable {
                                key: clean_key,
                                default_value: unquoted_v.to_string(),
                                required: unquoted_v.is_empty(),
                                secret,
                                source: "environment".to_string(),
                                service_name: current_service.clone(),
                            });
                    }
                }
            }

            if in_ports_block && indent > ports_indent {
                if let Some(p) = trimmed.strip_prefix('-') {
                    let clean_p = p.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !clean_p.is_empty() {
                        ports.push(clean_p);
                    }
                }
            }

            if in_volumes_block && indent > volumes_indent {
                if let Some(v) = trimmed.strip_prefix('-') {
                    let clean_v = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    if !clean_v.is_empty() {
                        if let Some((host_src, _)) = clean_v.split_once(':') {
                            let hs = host_src.trim();
                            if hs == "/"
                                || matches!(hs, "/etc" | "/proc" | "/sys" | "/root" | "/var/run" | "/run")
                                || hs.starts_with("/etc/")
                                || hs.starts_with("/proc/")
                                || hs.starts_with("/sys/")
                                || hs.starts_with("/root/")
                                || hs.starts_with("/var/run/")
                                || hs.starts_with("/run/")
                            {
                                warnings.push(format!(
                                    "Compose mounts sensitive host path `{}` (blocked on Managed OCD; deploy only onto your own VPS target).",
                                    hs
                                ));
                            }
                        }
                        volumes.push(clean_v);
                    }
                }
            }
        }
    }

    let valid = !services.is_empty() && !images.is_empty();
    if services.is_empty() {
        warnings.push("No `services:` block detected in YAML.".to_string());
    } else if images.is_empty() {
        warnings.push("No container `image:` definitions detected under services.".to_string());
    }

    ParsedCustomComposeSpec {
        valid,
        services,
        images,
        ports,
        volumes,
        detected_variables: vars_map.into_values().collect(),
        warnings,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanListResponse<T> {
    pub object: String,
    pub data: Vec<PelicanObject<T>>,
    #[serde(default)]
    pub meta: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanObject<T> {
    pub object: String,
    pub attributes: T,
    #[serde(default)]
    pub meta: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanUserAttributes {
    pub id: i64,
    pub external_id: Option<String>,
    #[serde(default)]
    pub is_managed_externally: bool,
    pub uuid: String,
    pub username: String,
    pub email: String,
    pub language: Option<String>,
    #[serde(default)]
    pub root_admin: bool,
    #[serde(rename = "2fa_enabled", default)]
    pub two_fa_enabled: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanServerAttributes {
    pub id: i64,
    pub external_id: Option<String>,
    pub uuid: String,
    pub identifier: String,
    pub name: String,
    pub description: Option<String>,
    pub status: Option<serde_json::Value>,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub limits: serde_json::Value,
    #[serde(default)]
    pub feature_limits: serde_json::Value,
    pub user: i64,
    pub node: i64,
    pub allocation: Option<i64>,
    pub egg: i64,
    #[serde(default)]
    pub container: serde_json::Value,
    pub updated_at: Option<String>,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanEggAttributes {
    pub id: i64,
    pub uuid: String,
    pub name: String,
    pub author: Option<String>,
    pub description: Option<String>,
    pub docker_image: Option<String>,
    #[serde(default)]
    pub docker_images: serde_json::Value,
    pub startup: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanAllocationAttributes {
    pub id: i64,
    pub ip: String,
    pub alias: Option<String>,
    pub port: i64,
    pub notes: Option<String>,
    pub assigned: bool,
}

/// A port range on a node that one kind of service draws from (`apps` or `games`), managed in
/// CAMOS and passed in with each order as `extra.port_pools`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortPool {
    pub node_id: i64,
    pub ip: String,
    pub port_start: i64,
    pub port_end: i64,
}

impl PortPool {
    pub fn contains(&self, ip: &str, port: i64) -> bool {
        self.ip == ip && (self.port_start..=self.port_end).contains(&port)
    }
}

/// Extra ports a game needs besides its main port (`compose_template.game.port_vars`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GamePortVar {
    pub var: String,
    pub role: String,
}

/// Puts each extra port into its egg variable (and the node IP where the game needs it), so two
/// servers of the same game on one IP never share a query or RCON port.
pub fn apply_game_ports(
    env: &mut serde_json::Map<String, serde_json::Value>,
    port_vars: &[GamePortVar],
    allocations: &[PelicanAllocationAttributes],
    public_ip_var: Option<&str>,
) {
    for (pv, alloc) in port_vars.iter().zip(allocations.iter().skip(1)) {
        env.insert(pv.var.clone(), serde_json::Value::String(alloc.port.to_string()));
    }
    if let (Some(var), Some(primary)) = (public_ip_var, allocations.first()) {
        env.insert(var.to_string(), serde_json::Value::String(primary.ip.clone()));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanDatabaseHostAttributes {
    pub id: i64,
    pub name: String,
    pub host: String,
    pub port: i64,
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanServerDatabaseAttributes {
    pub id: i64,
    pub server: i64,
    pub host: i64,
    pub database: String,
    pub username: String,
    pub remote: String,
    pub max_connections: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PelicanWebhookAttributes {
    pub id: i64,
    pub name: Option<String>,
    pub description: Option<String>,
    pub scope: String,
    pub server_id: Option<i64>,
    #[serde(rename = "type")]
    pub webhook_type: Option<String>,
    pub endpoint: String,
    #[serde(default)]
    pub events: serde_json::Value,
}

impl OcdEngine {
    pub fn new(cluster_region: String, base_domain: String) -> Self {
        Self::with_pelican(
            cluster_region,
            base_domain.clone(),
            format!("https://{}", base_domain.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/')),
            None,
            None,
            1,
            None,
        )
    }

    pub fn with_pelican(
        cluster_region: String,
        base_domain: String,
        pelican_url: String,
        pelican_app_api_key: Option<String>,
        pelican_client_api_key: Option<String>,
        default_egg_id: i64,
        default_node_id: Option<i64>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let normalized_url = pelican_url
            .trim()
            .trim_end_matches('/')
            .trim_end_matches("/api/application")
            .trim_end_matches("/api/client")
            .trim_end_matches('/')
            .to_string();
        Self {
            cluster_region,
            base_domain,
            // Empty means "not configured"; the caller decides any production fallback.
            pelican_url: normalized_url,
            pelican_app_api_key: pelican_app_api_key
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            pelican_client_api_key: pelican_client_api_key
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            default_egg_id: default_egg_id.max(1),
            default_node_id,
            cloudflare_api_token: None,
            cloudflare_zone_id: None,
            cloudflare_target_ip: "176.9.0.167".to_string(),
            client,
        }
    }

    /// Pins DNS resolution for the Pelican hostname to pre-validated public socket addresses,
    /// eliminating DNS-rebinding TOCTOU windows.
    pub fn with_pinned_pelican_addrs(
        mut self,
        host: &str,
        addrs: &[std::net::SocketAddr],
    ) -> Self {
        if !host.is_empty() && !addrs.is_empty() {
            if let Ok(pinned) = reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .resolve_to_addrs(host, addrs)
                .build()
            {
                self.client = pinned;
            }
        }
        self
    }

    pub fn with_cloudflare(
        mut self,
        api_token: Option<String>,
        zone_id: Option<String>,
        target_ip: Option<String>,
    ) -> Self {
        self.cloudflare_api_token = api_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.cloudflare_zone_id = zone_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ip) = target_ip.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.cloudflare_target_ip = ip;
        }
        self
    }

    pub fn is_cloudflare_configured(&self) -> bool {
        self.cloudflare_api_token.is_some()
    }

    /// A Pelican panel is configured: both its URL and an application API key are set.
    /// Whether the ingress already serves a valid certificate for this address. Asks the ingress
    /// itself, whatever the name points at. An app that is stopped still counts: only TLS matters.
    pub async fn https_ready(&self, domain: &str) -> bool {
        let Ok(ip) = self.cloudflare_target_ip.parse::<std::net::IpAddr>() else {
            return false;
        };
        https_ready_at(domain, std::net::SocketAddr::new(ip, 443)).await
    }

    pub fn is_live_pelican(&self) -> bool {
        !self.pelican_url.is_empty() && self.pelican_app_api_key.is_some()
    }

    fn app_token(&self) -> ConnectorResult<&str> {
        if self.pelican_url.is_empty() {
            return Err(crate::ConnectorError::BadConfig);
        }
        self.pelican_app_api_key
            .as_deref()
            .ok_or(crate::ConnectorError::BadConfig)
    }

    pub async fn app_request_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> ConnectorResult<T> {
        let token = self.app_token()?;
        let url = format!(
            "{}/api/application/{}",
            self.pelican_url,
            path.trim_start_matches('/')
        );
        for attempt in 0..3u64 {
            let mut req = self
                .client
                .request(method.clone(), &url)
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", token));

            if let Some(b) = body {
                req = req.json(b);
            }

            let resp = req.send().await?;
            let status = resp.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                if attempt < 2 {
                    let retry_secs = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(2 * (attempt + 1))
                        .clamp(1, 10);
                    tokio::time::sleep(std::time::Duration::from_secs(retry_secs)).await;
                    continue;
                }
                return Err(crate::ConnectorError::RateLimited);
            }
            if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
                let err_text = resp.text().await.unwrap_or_default();
                if err_text.contains("detail") {
                    return Err(crate::ConnectorError::Api(format!(
                        "Pelican API {} ({}): {}",
                        status, path, err_text
                    )));
                }
                return Err(crate::ConnectorError::AuthFailed);
            }
            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(crate::ConnectorError::NotFound(path.to_string()));
            }
            if !status.is_success() {
                let err_text = resp.text().await.unwrap_or_default();
                return Err(crate::ConnectorError::Api(format!(
                    "Pelican Application API {} {}: {}",
                    status, path, err_text
                )));
            }

            let parsed = resp.json::<T>().await?;
            return Ok(parsed);
        }
        Err(crate::ConnectorError::RateLimited)
    }

    pub async fn app_request_no_content(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> ConnectorResult<()> {
        let token = self.app_token()?;
        let url = format!(
            "{}/api/application/{}",
            self.pelican_url,
            path.trim_start_matches('/')
        );
        for attempt in 0..3u64 {
            let mut req = self
                .client
                .request(method.clone(), &url)
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", token));

            if let Some(b) = body {
                req = req.json(b);
            }

            let resp = req.send().await?;
            let status = resp.status();
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                if attempt < 2 {
                    let retry_secs = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .unwrap_or(2 * (attempt + 1))
                        .clamp(1, 10);
                    tokio::time::sleep(std::time::Duration::from_secs(retry_secs)).await;
                    continue;
                }
                return Err(crate::ConnectorError::RateLimited);
            }
            if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
                let err_text = resp.text().await.unwrap_or_default();
                if err_text.contains("detail") {
                    return Err(crate::ConnectorError::Api(format!(
                        "Pelican API {} ({}): {}",
                        status, path, err_text
                    )));
                }
                return Err(crate::ConnectorError::AuthFailed);
            }
            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(crate::ConnectorError::NotFound(path.to_string()));
            }
            if !status.is_success() {
                let err_text = resp.text().await.unwrap_or_default();
                return Err(crate::ConnectorError::Api(format!(
                    "Pelican Application API {} {}: {}",
                    status, path, err_text
                )));
            }
            return Ok(());
        }
        Err(crate::ConnectorError::RateLimited)
    }

    /// Sends a power signal (`start`, `stop`, `restart`, `kill`) via the Pelican Client API
    /// (`POST /api/client/servers/{identifier}/power`) if `pelican_client_api_key` is configured,
    /// or falls back to Application API suspend/unsuspend/reinstall.
    pub async fn client_power_signal(
        &self,
        server_identifier: &str,
        signal: &str,
    ) -> ConnectorResult<()> {
        let clean_id = server_identifier.trim();
        if clean_id.is_empty()
            || clean_id.len() > 64
            || !clean_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(crate::ConnectorError::Api(
                "Invalid Pelican server identifier".into(),
            ));
        }
        let Some(token) = self
            .pelican_client_api_key
            .as_deref()
            .or(self.pelican_app_api_key.as_deref())
        else {
            return Err(crate::ConnectorError::BadConfig);
        };
        if self.pelican_url.is_empty() {
            return Err(crate::ConnectorError::BadConfig);
        }
        let url = format!("{}/api/client/servers/{}/power", self.pelican_url, clean_id);
        let resp = self
            .client
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", token))
            .json(&serde_json::json!({ "signal": signal }))
            .send()
            .await?;

        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            Err(crate::ConnectorError::Api(format!(
                "Pelican Client API power signal '{}' failed ({}): {}",
                signal, status, txt
            )))
        }
    }

    // =========================================================================
    // Pelican Application API — Users (`/api/application/users`)
    // =========================================================================

    async fn app_request_paginated_list<T: serde::de::DeserializeOwned>(
        &self,
        base_path: &str,
    ) -> ConnectorResult<Vec<T>> {
        let mut all = Vec::new();
        let mut page = 1i64;
        loop {
            let sep = if base_path.contains('?') { '&' } else { '?' };
            let path = format!("{}{}per_page=100&page={}", base_path, sep, page);
            let val: serde_json::Value = self
                .app_request_json(reqwest::Method::GET, &path, None)
                .await?;
            if let Some(arr) = val.get("data").and_then(|d| d.as_array()) {
                for item in arr {
                    if let Some(attr) = item.get("attributes") {
                        if let Ok(parsed) = serde_json::from_value::<T>(attr.clone()) {
                            all.push(parsed);
                        }
                    }
                }
            }
            let total_pages = val
                .get("meta")
                .and_then(|m| m.get("pagination"))
                .and_then(|p| p.get("total_pages"))
                .and_then(|tp| tp.as_i64())
                .unwrap_or(1);
            if page >= total_pages || page >= 100 {
                break;
            }
            page += 1;
        }
        Ok(all)
    }

    pub async fn list_users(&self) -> ConnectorResult<Vec<PelicanUserAttributes>> {
        self.app_request_paginated_list("/users").await
    }

    pub async fn get_user_by_external_id(
        &self,
        external_id: &str,
    ) -> ConnectorResult<Option<PelicanUserAttributes>> {
        let encoded: String = external_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if encoded.is_empty() {
            return Ok(None);
        }
        match self
            .app_request_json::<PelicanObject<PelicanUserAttributes>>(
                reqwest::Method::GET,
                &format!("/users/external/{}", encoded),
                None,
            )
            .await
        {
            Ok(obj) => Ok(Some(obj.attributes)),
            Err(crate::ConnectorError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn sync_user_credentials(
        &self,
        external_id: &str,
        email: &str,
        username: &str,
        plaintext_password: Option<&str>,
        language: Option<&str>,
    ) -> ConnectorResult<PelicanUserAttributes> {
        let mut safe_username = sanitize_compose_identifier(username, "vsuser").replace('-', "_");
        if safe_username.eq_ignore_ascii_case("admin")
            || safe_username.eq_ignore_ascii_case("root")
            || safe_username.eq_ignore_ascii_case("system")
        {
            let suffix = vaultscope_common::crypto::generate_random_secret(4).to_ascii_lowercase();
            safe_username = format!("vs_{}_{}", safe_username, suffix);
        }

        // Match only by our own `external_id`. Matching by email (or username) would let a
        // customer with an unverified address take over a panel account created by hand,
        // because the password sync below overwrites its password.
        let existing = self.get_user_by_external_id(external_id).await?;

        if let Some(user) = existing {
            if user.root_admin
                || (user.external_id.is_some()
                    && user.external_id.as_deref() != Some(external_id))
            {
                return Err(crate::ConnectorError::Api(
                    "Refusing to modify privileged or foreign Pelican user account".into(),
                ));
            }
            let mut patch_body = serde_json::json!({
                "email": email,
                "external_id": external_id,
                "is_managed_externally": true,
                "username": safe_username,
                "language": language.unwrap_or("en"),
                "timezone": "Europe/Berlin"
            });
            if let Some(pw) = plaintext_password.filter(|s| !s.is_empty()) {
                if let Some(obj) = patch_body.as_object_mut() {
                    obj.insert("password".to_string(), serde_json::Value::String(pw.to_string()));
                }
            }
            let updated: PelicanObject<PelicanUserAttributes> = self
                .app_request_json(
                    reqwest::Method::PATCH,
                    &format!("/users/{}", user.id),
                    Some(&patch_body),
                )
                .await?;
            return Ok(updated.attributes);
        }

        // A random password unless one is given: the panel password is the SFTP password,
        // which the customer sets from the dashboard.
        let initial_password = plaintext_password
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| vaultscope_common::crypto::generate_random_secret(32));
        let create_body = serde_json::json!({
            "email": email,
            "external_id": external_id,
            "is_managed_externally": true,
            "username": safe_username,
            "password": initial_password,
            "language": language.unwrap_or("en"),
            "timezone": "Europe/Berlin"
        });
        self.create_user_or_fetch_existing(external_id, &create_body).await
    }

    /// Creates a panel user, or returns the one another request just created for the same
    /// `external_id`. Two orders from a new customer arrive at the same time often enough that
    /// the second `POST /users` hits Pelican's unique constraint (a 500), which used to fail
    /// that order's provisioning.
    async fn create_user_or_fetch_existing(
        &self,
        external_id: &str,
        body: &serde_json::Value,
    ) -> ConnectorResult<PelicanUserAttributes> {
        static CREATE_USER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = CREATE_USER_LOCK.lock().await;
        if let Some(existing) = self.get_user_by_external_id(external_id).await? {
            return Ok(existing);
        }
        match self
            .app_request_json::<PelicanObject<PelicanUserAttributes>>(
                reqwest::Method::POST,
                "/users",
                Some(body),
            )
            .await
        {
            Ok(created) => Ok(created.attributes),
            Err(e) => match self.get_user_by_external_id(external_id).await {
                Ok(Some(existing)) => Ok(existing),
                _ => Err(e),
            },
        }
    }

    /// Sets the panel roles of a user: exactly `role_ids`, every other role is taken away
    /// (`PATCH /users/{id}/roles/assign`). The panel refuses the root admin role here.
    pub async fn set_user_roles(&self, user_id: i64, role_ids: &[i64]) -> ConnectorResult<()> {
        self.app_request_no_content(
            reqwest::Method::PATCH,
            &format!("/users/{user_id}/roles/assign"),
            Some(&serde_json::json!({ "roles": role_ids })),
        )
        .await
    }

    pub async fn delete_user_by_external_id(&self, external_id: &str) -> ConnectorResult<()> {
        if let Ok(Some(user)) = self.get_user_by_external_id(external_id).await {
            if !user.root_admin {
                let _ = self
                    .app_request_no_content(
                        reqwest::Method::DELETE,
                        &format!("/users/{}", user.id),
                        None,
                    )
                    .await;
            }
        }
        Ok(())
    }

    pub async fn ensure_user(
        &self,
        external_id: &str,
        email: &str,
        username: &str,
        password: Option<&str>,
        language: Option<&str>,
    ) -> ConnectorResult<PelicanUserAttributes> {
        // Only our own `external_id` identifies the customer's panel account (see
        // `sync_user_credentials` for why email matching is not allowed).
        if let Some(existing) = self.get_user_by_external_id(external_id).await? {
            return Ok(existing);
        }

        let mut safe_username = sanitize_compose_identifier(username, "vsuser").replace('-', "_");
        if safe_username.eq_ignore_ascii_case("admin")
            || safe_username.eq_ignore_ascii_case("root")
            || safe_username.eq_ignore_ascii_case("system")
        {
            let suffix = vaultscope_common::crypto::generate_random_secret(4).to_ascii_lowercase();
            safe_username = format!("vs_{}_{}", safe_username, suffix);
        }
        let payload = serde_json::json!({
            "email": email,
            "external_id": external_id,
            "is_managed_externally": true,
            "username": safe_username,
            "password": password
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| vaultscope_common::crypto::generate_random_secret(32)),
            "language": language.unwrap_or("en"),
            "timezone": "Europe/Berlin"
        });

        self.create_user_or_fetch_existing(external_id, &payload).await
    }

    // =========================================================================
    // Pelican Application API — Nodes & Allocations (`/api/application/nodes`)
    // =========================================================================

    pub async fn get_node_configuration(
        &self,
        node_id: i64,
    ) -> ConnectorResult<serde_json::Value> {
        self.app_request_json(
            reqwest::Method::GET,
            &format!("/nodes/{}/configuration", node_id),
            None,
        )
        .await
    }

    pub async fn get_node(&self, node_id: i64) -> ConnectorResult<serde_json::Value> {
        let res: PelicanObject<serde_json::Value> = self
            .app_request_json(reqwest::Method::GET, &format!("/nodes/{}", node_id), None)
            .await?;
        Ok(res.attributes)
    }

    async fn resolve_wings_connection(
        &self,
        server_id: i64,
    ) -> ConnectorResult<(String, String, i64, String, String)> {
        let srv = self.get_server(server_id).await?;
        let node = self.get_node(srv.node).await?;
        let node_cfg = self.get_node_configuration(srv.node).await?;

        let fqdn = node
            .get("fqdn")
            .and_then(|v| v.as_str())
            .unwrap_or("fsn1.ocd.vaultscope.de")
            .to_string();
        let scheme = node
            .get("scheme")
            .and_then(|v| v.as_str())
            .unwrap_or("https")
            .to_string();
        let port = node
            .get("daemon_listen")
            .and_then(|v| v.as_i64())
            .unwrap_or(8080);
        let wings_token = node_cfg
            .get("token")
            .and_then(|v| v.as_str())
            .ok_or(crate::ConnectorError::AuthFailed)?
            .to_string();

        Ok((scheme, fqdn, port, srv.uuid, wings_token))
    }

    /// Queries the Pelican Wings daemon directly (`https://<node_fqdn>:<daemon_listen>/api/servers/<uuid>/logs?size=100`)
    /// using the node token from `/api/application/nodes/{node}/configuration`.
    pub async fn fetch_wings_server_logs(&self, server_id: i64) -> ConnectorResult<Vec<String>> {
        let (scheme, fqdn, port, srv_uuid, wings_token) =
            self.resolve_wings_connection(server_id).await?;

        let url = format!(
            "{}://{}:{}/api/servers/{}/logs?size=100",
            scheme, fqdn, port, srv_uuid
        );
        let resp = self
            .client
            .get(&url)
            .header("Accept", "application/json")
            .header("Authorization", format!("Bearer {}", wings_token))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        let val: serde_json::Value = resp.json().await?;
        let lines = val
            .get("data")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(lines)
    }

    /// Queries the live container state (`running`, `starting`, `stopping`, `offline`)
    /// directly from Pelican Wings (`GET https://<node_fqdn>:<daemon_listen>/api/servers/<uuid>`).
    pub async fn get_wings_server_state(&self, server_id: i64) -> ConnectorResult<String> {
        let (scheme, fqdn, port, srv_uuid, wings_token) =
            self.resolve_wings_connection(server_id).await?;

        let url = format!("{}://{}:{}/api/servers/{}", scheme, fqdn, port, srv_uuid);
        let resp = self
            .client
            .get(&url)
            .header("Accept", "application/json")
            .header("Authorization", format!("Bearer {}", wings_token))
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(crate::ConnectorError::Api(format!(
                "Pelican Wings status check failed ({}): {}",
                status, txt
            )));
        }
        let val: serde_json::Value = resp.json().await?;
        let state = val
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("offline")
            .to_string();
        Ok(state)
    }

    /// Sends a live power action (`start`, `stop`, `restart`, `kill`) directly to the Pelican Wings daemon
    /// (`POST https://<node_fqdn>:<daemon_listen>/api/servers/<uuid>/power`) using the node daemon token.
    pub async fn wings_power_action(&self, server_id: i64, action: &str) -> ConnectorResult<()> {
        let (scheme, fqdn, port, srv_uuid, wings_token) =
            self.resolve_wings_connection(server_id).await?;

        let url = format!(
            "{}://{}:{}/api/servers/{}/power",
            scheme, fqdn, port, srv_uuid
        );
        let resp = self
            .client
            .post(&url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", wings_token))
            .json(&serde_json::json!({ "action": action, "wait_seconds": 5 }))
            .send()
            .await?;

        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            Err(crate::ConnectorError::Api(format!(
                "Pelican Wings power action '{}' failed ({}): {}",
                action, status, txt
            )))
        }
    }

    /// Reads a small text file from a server's volume through Wings
    /// (`GET /api/servers/<uuid>/files/contents?file=`). `Ok(None)` when the file doesn't exist.
    pub async fn wings_read_small_file(&self, server_id: i64, path: &str) -> ConnectorResult<Option<String>> {
        let (scheme, fqdn, port, srv_uuid, wings_token) =
            self.resolve_wings_connection(server_id).await?;
        let url = format!("{}://{}:{}/api/servers/{}/files/contents", scheme, fqdn, port, srv_uuid);
        let resp = self
            .client
            .get(&url)
            .query(&[("file", path)])
            .header("Authorization", format!("Bearer {}", wings_token))
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(crate::ConnectorError::Api(format!(
                "Pelican Wings file read failed ({})",
                resp.status()
            )));
        }
        // The customer controls this file, so read at most 4 KB of it instead of the whole body.
        const MAX: usize = 4096;
        let mut resp = resp;
        let mut buf: Vec<u8> = Vec::with_capacity(512);
        while buf.len() < MAX {
            match resp.chunk().await? {
                Some(chunk) => buf.extend_from_slice(&chunk[..chunk.len().min(MAX - buf.len())]),
                None => break,
            }
        }
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    }

    pub async fn list_nodes(&self) -> ConnectorResult<Vec<serde_json::Value>> {
        let res: PelicanListResponse<serde_json::Value> = self
            .app_request_json(reqwest::Method::GET, "/nodes", None)
            .await?;
        Ok(res.data.into_iter().map(|d| d.attributes).collect())
    }

    pub async fn get_deployable_nodes(
        &self,
        memory_mb: i64,
        disk_mb: i64,
        cpu_pct: Option<i64>,
    ) -> ConnectorResult<Vec<serde_json::Value>> {
        let mut query = format!(
            "/nodes/deployable?memory={}&disk={}",
            memory_mb.max(0),
            disk_mb.max(0)
        );
        if let Some(c) = cpu_pct {
            query.push_str(&format!("&cpu={}", c.max(0)));
        }
        let res: PelicanListResponse<serde_json::Value> = self
            .app_request_json(reqwest::Method::GET, &query, None)
            .await?;
        Ok(res.data.into_iter().map(|d| d.attributes).collect())
    }

    pub async fn list_node_allocations(
        &self,
        node_id: i64,
    ) -> ConnectorResult<Vec<PelicanAllocationAttributes>> {
        self.app_request_paginated_list(&format!("/nodes/{}/allocations", node_id))
            .await
    }

    /// Walks allocation pages one at a time and stops as soon as an unassigned allocation is found,
    /// avoiding 50+ redundant requests when nodes hold thousands of allocations.
    pub async fn find_first_free_node_allocation(
        &self,
        node_id: i64,
    ) -> ConnectorResult<Option<PelicanAllocationAttributes>> {
        let mut page = 1i64;
        loop {
            let path = format!("/nodes/{}/allocations?per_page=100&page={}", node_id, page);
            let val: serde_json::Value = self
                .app_request_json(reqwest::Method::GET, &path, None)
                .await?;
            if let Some(arr) = val.get("data").and_then(|d| d.as_array()) {
                for item in arr {
                    if let Some(attr) = item.get("attributes") {
                        if let Ok(parsed) = serde_json::from_value::<PelicanAllocationAttributes>(attr.clone()) {
                            if !parsed.assigned {
                                return Ok(Some(parsed));
                            }
                        }
                    }
                }
            }
            let total_pages = val
                .get("meta")
                .and_then(|m| m.get("pagination"))
                .and_then(|p| p.get("total_pages"))
                .and_then(|tp| tp.as_i64())
                .unwrap_or(1);
            if page >= total_pages || page >= 100 {
                break;
            }
            page += 1;
        }
        Ok(None)
    }

    /// Free allocations inside the given port pools (see `PortPool`), lowest port first.
    /// One paged listing of the node, so a game that needs four ports costs no extra requests.
    pub async fn find_free_allocations_in_pools(
        &self,
        node_id: i64,
        pools: &[PortPool],
        count: usize,
    ) -> ConnectorResult<Vec<PelicanAllocationAttributes>> {
        let pools: Vec<&PortPool> = pools.iter().filter(|p| p.node_id == node_id).collect();
        if pools.is_empty() || count == 0 {
            return Ok(Vec::new());
        }
        let mut free: Vec<PelicanAllocationAttributes> = self
            .list_node_allocations(node_id)
            .await?
            .into_iter()
            .filter(|a| !a.assigned && pools.iter().any(|p| p.contains(&a.ip, a.port)))
            .collect();
        free.sort_by_key(|a| a.port);
        free.truncate(count);
        Ok(free)
    }

    /// Gives a server to another user of the panel. Returns whose it was.
    pub async fn set_server_owner(&self, server_id: i64, user_id: i64) -> ConnectorResult<i64> {
        let path = format!("/servers/{server_id}");
        let now = self.app_request_json::<PelicanObject<PelicanServerAttributes>>(reqwest::Method::GET, &path, None).await?.attributes;
        // The panel empties what is left out.
        let body = serde_json::json!({ "user": user_id, "name": now.name, "external_id": now.external_id, "description": now.description });
        self.app_request_json::<serde_json::Value>(reqwest::Method::PATCH, &format!("{path}/details"), Some(&body)).await?;
        Ok(now.user)
    }

    /// Adds and/or removes allocations on a server, keeping its current limits. Pelican's build
    /// endpoint needs the full build, so it is read first. The allocation limit follows the
    /// number of allocations the server ends up with.
    pub async fn change_server_allocations(
        &self,
        server_id: i64,
        add: &[i64],
        remove: &[i64],
    ) -> ConnectorResult<PelicanServerAttributes> {
        let raw = self
            .app_request_json::<serde_json::Value>(
                reqwest::Method::GET,
                &format!("/servers/{}?include=allocations", server_id),
                None,
            )
            .await?;
        let attrs = raw.get("attributes").cloned().unwrap_or_default();
        let current: Vec<i64> = attrs
            .pointer("/relationships/allocations/data")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.pointer("/attributes/id").and_then(|v| v.as_i64())).collect())
            .unwrap_or_default();
        let primary = attrs.get("allocation").and_then(|v| v.as_i64());
        if remove.iter().any(|r| Some(*r) == primary) {
            return Err(crate::ConnectorError::Api("The primary port of a server can't be removed.".into()));
        }
        let after = current.iter().filter(|id| !remove.contains(id)).count() + add.len();
        let limits = attrs.get("limits").cloned().unwrap_or_default();
        let feature = attrs.get("feature_limits").cloned().unwrap_or_default();
        let body = serde_json::json!({
            "allocation": primary,
            "oom_killer": true,
            "limits": {
                "memory": limits.get("memory").and_then(|v| v.as_i64()).unwrap_or(1024),
                "swap": limits.get("swap").and_then(|v| v.as_i64()).unwrap_or(0),
                "io": limits.get("io").and_then(|v| v.as_i64()).unwrap_or(500),
                "cpu": limits.get("cpu").and_then(|v| v.as_i64()).unwrap_or(100),
                "disk": limits.get("disk").and_then(|v| v.as_i64()).unwrap_or(10240),
            },
            "feature_limits": {
                "databases": feature.get("databases").and_then(|v| v.as_i64()).unwrap_or(0),
                "allocations": after as i64,
                "backups": feature.get("backups").and_then(|v| v.as_i64()).unwrap_or(3),
            },
            "add_allocations": add,
            "remove_allocations": remove,
        });
        let res: PelicanObject<PelicanServerAttributes> = self
            .app_request_json(reqwest::Method::PATCH, &format!("/servers/{}/build", server_id), Some(&body))
            .await?;
        Ok(res.attributes)
    }

    pub async fn delete_node_allocation(&self, node_id: i64, allocation_id: i64) -> ConnectorResult<()> {
        self.app_request_no_content(
            reqwest::Method::DELETE,
            &format!("/nodes/{}/allocations/{}", node_id, allocation_id),
            None,
        )
        .await
    }

    pub async fn create_node_allocations(
        &self,
        node_id: i64,
        ip: &str,
        alias: Option<&str>,
        ports: &[String],
    ) -> ConnectorResult<()> {
        let body = serde_json::json!({
            "ip": ip,
            "alias": alias,
            "ports": ports,
        });
        self.app_request_no_content(
            reqwest::Method::POST,
            &format!("/nodes/{}/allocations", node_id),
            Some(&body),
        )
        .await
    }

    // =========================================================================
    // Pelican Application API — Eggs (`/api/application/eggs`)
    // =========================================================================

    pub async fn list_eggs(&self) -> ConnectorResult<Vec<PelicanEggAttributes>> {
        self.app_request_paginated_list("/eggs").await
    }

    pub async fn resolve_egg_id_by_uuid(&self, egg_uuid: &str) -> Option<i64> {
        let target = egg_uuid.trim();
        if target.is_empty() {
            return None;
        }
        let eggs = self.list_eggs().await.ok()?;
        eggs.into_iter()
            .find(|e| e.uuid.eq_ignore_ascii_case(target))
            .map(|e| e.id)
    }

    pub async fn get_egg(&self, egg_id: i64) -> ConnectorResult<PelicanEggAttributes> {
        let res: PelicanObject<PelicanEggAttributes> = self
            .app_request_json(reqwest::Method::GET, &format!("/eggs/{}", egg_id), None)
            .await?;
        Ok(res.attributes)
    }

    pub async fn get_egg_raw_with_variables(&self, egg_id: i64) -> ConnectorResult<serde_json::Value> {
        let res: PelicanObject<serde_json::Value> = self
            .app_request_json(
                reqwest::Method::GET,
                &format!("/eggs/{}?include=variables", egg_id),
                None,
            )
            .await?;
        Ok(res.attributes)
    }

    /// Queries DNS-over-HTTPS (`https://cloudflare-dns.com/dns-query`) to verify that a custom domain
    /// has either the required TXT verification record (`_vaultscope-challenge.<domain>`) OR a CNAME/A
    /// record pointing to `fsn1.vaultscope.dev` / `176.9.0.167`.
    pub async fn verify_custom_domain_dns(
        &self,
        domain: &str,
        verification_record_name: &str,
        expected_txt_value: &str,
        expected_target_host: &str,
    ) -> (bool, Vec<String>) {
        let mut details = Vec::new();
        let mut txt_ok = false;
        let mut route_ok = false;

        // 1. Check TXT record on `_vaultscope-challenge.<domain>`
        if let Ok(resp) = self
            .client
            .get("https://cloudflare-dns.com/dns-query")
            .query(&[("name", verification_record_name), ("type", "TXT")])
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(answers) = val.get("Answer").and_then(|v| v.as_array()) {
                    for ans in answers {
                        if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
                            let cleaned = data.trim().trim_matches('"');
                            details.push(format!("TXT {} -> {}", verification_record_name, cleaned));
                            if cleaned == expected_txt_value
                                || cleaned
                                    .split_whitespace()
                                    .any(|part| part.trim_matches('"') == expected_txt_value)
                            {
                                txt_ok = true;
                            }
                        }
                    }
                }
            }
        }

        // 2. Check CNAME or A record on `<domain>`
        for qtype in ["CNAME", "A"] {
            if let Ok(resp) = self
                .client
                .get("https://cloudflare-dns.com/dns-query")
                .query(&[("name", domain), ("type", qtype)])
                .header("Accept", "application/dns-json")
                .send()
                .await
            {
                if let Ok(val) = resp.json::<serde_json::Value>().await {
                    if let Some(answers) = val.get("Answer").and_then(|v| v.as_array()) {
                        for ans in answers {
                            if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
                                let cleaned = data.trim().trim_end_matches('.').to_ascii_lowercase();
                                details.push(format!("{} {} -> {}", qtype, domain, cleaned));
                                if cleaned == expected_target_host.to_ascii_lowercase()
                                    || cleaned == "176.9.0.167"
                                    || cleaned.ends_with(".ocd.vaultscope.de")
                                    || cleaned.ends_with(&format!(".{}", self.base_domain.to_ascii_lowercase()))
                                {
                                    route_ok = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        (txt_ok && route_ok, details)
    }

    // =========================================================================
    // Cloudflare DNS v4 API (`https://api.cloudflare.com/client/v4/zones`)
    // Auto-creates and deletes `*.vaultscope.dev` (and legacy `.ocd.vaultscope.de`) DNS records
    // =========================================================================

    pub fn extract_cloudflare_zone_name(fqdn: &str, default_base: &str) -> String {
        let clean = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let fallback_base = default_base
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty() {
            return if fallback_base.is_empty() {
                "vaultscope.dev".to_string()
            } else {
                fallback_base
            };
        }
        if clean == "vaultscope.dev" || clean.ends_with(".vaultscope.dev") {
            return "vaultscope.dev".to_string();
        }
        if clean == "vaultscope.de" || clean.ends_with(".vaultscope.de") {
            return "vaultscope.de".to_string();
        }
        if !fallback_base.is_empty()
            && (clean == fallback_base || clean.ends_with(&format!(".{}", fallback_base)))
        {
            return fallback_base;
        }
        let parts: Vec<&str> = clean.split('.').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2 {
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
        } else {
            clean
        }
    }

    pub async fn resolve_cloudflare_zone_id_for_domain(&self, fqdn: &str) -> ConnectorResult<String> {
        let token = self
            .cloudflare_api_token
            .as_deref()
            .ok_or(crate::ConnectorError::BadConfig)?;

        let zone_name = Self::extract_cloudflare_zone_name(fqdn, &self.base_domain);

        // Auto-discover Zone ID matching the target domain's registrable zone (e.g. vaultscope.dev or vaultscope.de)
        let resp = self
            .client
            .get("https://api.cloudflare.com/client/v4/zones")
            .query(&[("name", zone_name.as_str()), ("status", "active")])
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", "application/json")
            .send()
            .await?;

        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));
        if status.is_success() && body.get("success").and_then(|v| v.as_bool()) != Some(false) {
            if let Some(zone_id) = body
                .get("result")
                .and_then(|r| r.as_array())
                .and_then(|arr| arr.first())
                .and_then(|z| z.get("id"))
                .and_then(|id| id.as_str())
            {
                return Ok(zone_id.to_string());
            }
        } else if (status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::UNAUTHORIZED)
            && self
                .cloudflare_zone_id
                .as_deref()
                .is_some_and(|z| !z.is_empty())
            && zone_name == Self::extract_cloudflare_zone_name(&self.base_domain, &self.base_domain)
        {
            // Token scoped strictly to DNS:Edit without Zone:Read can still use explicit CLOUDFLARE_ZONE_ID
            return Ok(self.cloudflare_zone_id.clone().unwrap_or_default());
        } else if !status.is_success() {
            return Err(crate::ConnectorError::Api(format!(
                "Cloudflare zone lookup for '{}' failed ({}): {}",
                zone_name, status, body
            )));
        }

        Err(crate::ConnectorError::Api(format!(
            "Unable to resolve active Cloudflare Zone ID for '{}' — ensure the zone exists in Cloudflare and CLOUDFLARE_API_TOKEN has access",
            zone_name
        )))
    }

    pub async fn resolve_cloudflare_zone_id(&self) -> ConnectorResult<String> {
        self.resolve_cloudflare_zone_id_for_domain(&self.base_domain)
            .await
    }

    /// Automatically creates or updates an `A` record in Cloudflare DNS for `<subdomain>.vaultscope.dev`
    /// pointing to `self.cloudflare_target_ip` (`176.9.0.167`). Returns the Cloudflare DNS `record_id`.
    pub async fn upsert_cloudflare_subdomain_record(
        &self,
        fqdn: &str,
    ) -> ConnectorResult<Option<String>> {
        let target = self.cloudflare_target_ip.clone();
        self.upsert_cloudflare_a_record(fqdn, &target).await
    }

    /// DNS for a game server's subdomain: an `A` record to the node the game runs on (players
    /// connect to it directly, not through the HTTPS ingress) and, for games that look one up
    /// (Minecraft: `_minecraft._tcp`), an `SRV` record so players can join without the port.
    /// Returns the `A` record's id.
    pub async fn upsert_game_dns_records(
        &self,
        fqdn: &str,
        game_ip: &str,
        port: u16,
        srv_service: Option<&str>,
    ) -> ConnectorResult<Option<String>> {
        let target = game_dns_ipv4(game_ip).unwrap_or_else(|| self.cloudflare_target_ip.clone());
        let record_id = self.upsert_cloudflare_a_record(fqdn, &target).await?;
        if let Some(service) = srv_service.filter(|s| is_valid_srv_service(s)) {
            self.upsert_cloudflare_srv_record(fqdn, service, port).await?;
        }
        Ok(record_id)
    }

    /// Creates or updates `<service>.<fqdn>` SRV -> `<fqdn>:<port>`.
    async fn upsert_cloudflare_srv_record(&self, fqdn: &str, service: &str, port: u16) -> ConnectorResult<()> {
        let Some(token) = self.cloudflare_api_token.as_deref() else {
            return Ok(());
        };
        let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let name = format!("{}.{}", service, clean_fqdn);
        let zone_id = self.resolve_cloudflare_zone_id_for_domain(&clean_fqdn).await?;
        let base = format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records", zone_id);
        let payload = serde_json::json!({
            "type": "SRV",
            "name": name,
            "data": { "priority": 0, "weight": 5, "port": port, "target": clean_fqdn },
            "ttl": 60,
            "comment": "VaultScope game server",
        });
        let existing = self
            .client
            .get(&base)
            .query(&[("type", "SRV"), ("name", name.as_str())])
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", "application/json")
            .send()
            .await
            .ok();
        let existing_id = match existing {
            Some(resp) => resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|v| v.pointer("/result/0/id").and_then(|id| id.as_str()).map(str::to_string)),
            None => None,
        };
        let req = match existing_id {
            Some(id) => self.client.put(format!("{}/{}", base, id)),
            None => self.client.post(&base),
        };
        let resp = req
            .header("Authorization", format!("Bearer {}", token))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));
        if !status.is_success() || body.get("success").and_then(|v| v.as_bool()) == Some(false) {
            return Err(crate::ConnectorError::Api(format!("Cloudflare SRV record failed for {}: {}", name, body)));
        }
        Ok(())
    }

    /// Creates or updates `<fqdn>` A -> `ip`. Returns the record id; `None` without a Cloudflare token.
    async fn upsert_cloudflare_a_record(&self, fqdn: &str, ip: &str) -> ConnectorResult<Option<String>> {
        let Some(token) = self.cloudflare_api_token.as_deref() else {
            return Ok(None);
        };
        let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let zone_id = self.resolve_cloudflare_zone_id_for_domain(&clean_fqdn).await?;

        // Check if record already exists in Cloudflare
        let list_url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
            zone_id
        );
        if let Ok(resp) = self
            .client
            .get(&list_url)
            .query(&[("type", "A"), ("name", clean_fqdn.as_str())])
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", "application/json")
            .send()
            .await
        {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(existing_id) = val
                    .get("result")
                    .and_then(|r| r.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|rec| rec.get("id"))
                    .and_then(|id| id.as_str())
                {
                    let update_url = format!(
                        "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
                        zone_id, existing_id
                    );
                    let payload = serde_json::json!({
                        "type": "A",
                        "name": clean_fqdn,
                        "content": ip,
                        "ttl": 60,
                        "proxied": false,
                        "comment": "VaultScope OCD Auto-Provisioned Subdomain"
                    });
                    let put_resp = self
                        .client
                        .put(&update_url)
                        .header("Authorization", format!("Bearer {}", token))
                        .header("Content-Type", "application/json")
                        .json(&payload)
                        .send()
                        .await?;
                    let put_status = put_resp.status();
                    let put_body: serde_json::Value =
                        put_resp.json().await.unwrap_or_else(|_| serde_json::json!({}));
                    if !put_status.is_success()
                        || put_body.get("success").and_then(|v| v.as_bool()) == Some(false)
                    {
                        return Err(crate::ConnectorError::Api(format!(
                            "Cloudflare DNS record update failed for {}: {}",
                            clean_fqdn, put_body
                        )));
                    }
                    return Ok(Some(existing_id.to_string()));
                }
            }
        }

        // Create new DNS record in Cloudflare
        let create_url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
            zone_id
        );
        let payload = serde_json::json!({
            "type": "A",
            "name": clean_fqdn,
            "content": ip,
            "ttl": 60,
            "proxied": false,
            "comment": "VaultScope OCD Auto-Provisioned Subdomain"
        });
        let resp = self
            .client
            .post(&create_url)
            .header("Authorization", format!("Bearer {}", token))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await?;

        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));
        if !status.is_success() || body.get("success").and_then(|v| v.as_bool()) == Some(false) {
            return Err(crate::ConnectorError::Api(format!(
                "Cloudflare DNS record creation failed for {}: {}",
                clean_fqdn, body
            )));
        }

        let record_id = body
            .get("result")
            .and_then(|r| r.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        Ok(record_id)
    }

    /// Deletes a VaultScope subdomain record from Cloudflare DNS by `record_id` or `fqdn`.
    pub async fn delete_cloudflare_subdomain_record(
        &self,
        fqdn: &str,
        record_id: Option<&str>,
    ) -> ConnectorResult<()> {
        let Some(token) = self.cloudflare_api_token.as_deref() else {
            return Ok(());
        };
        let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let Ok(zone_id) = self.resolve_cloudflare_zone_id_for_domain(&clean_fqdn).await else {
            return Ok(());
        };

        if let Some(rid) = record_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            let del_url = format!(
                "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
                zone_id, rid
            );
            let _ = self
                .client
                .delete(&del_url)
                .header("Authorization", format!("Bearer {}", token))
                .send()
                .await;
            self.delete_srv_records_under(&zone_id, &clean_fqdn, token).await;
            return Ok(());
        }

        let list_url = format!(
            "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
            zone_id
        );
        if let Ok(resp) = self
            .client
            .get(&list_url)
            .query(&[("name", clean_fqdn.as_str())])
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", "application/json")
            .send()
            .await
        {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(arr) = val.get("result").and_then(|r| r.as_array()) {
                    for rec in arr {
                        if let Some(rid) = rec.get("id").and_then(|v| v.as_str()) {
                            let del_url = format!(
                                "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
                                zone_id, rid
                            );
                            let _ = self
                                .client
                                .delete(&del_url)
                                .header("Authorization", format!("Bearer {}", token))
                                .send()
                                .await;
                        }
                    }
                }
            }
        }
        self.delete_srv_records_under(&zone_id, &clean_fqdn, token).await;
        Ok(())
    }

    /// Removes the SRV records of a game subdomain (`_minecraft._tcp.<fqdn>` and the like).
    async fn delete_srv_records_under(&self, zone_id: &str, fqdn: &str, token: &str) {
        let base = format!("https://api.cloudflare.com/client/v4/zones/{}/dns_records", zone_id);
        let suffix = format!(".{}", fqdn);
        let Ok(resp) = self
            .client
            .get(&base)
            .query(&[("type", "SRV"), ("name.endswith", suffix.as_str())])
            .header("Authorization", format!("Bearer {}", token))
            .header("Accept", "application/json")
            .send()
            .await
        else {
            return;
        };
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            return;
        };
        for rec in val.get("result").and_then(|r| r.as_array()).into_iter().flatten() {
            let (Some(id), Some(name)) = (rec.get("id").and_then(|v| v.as_str()), rec.get("name").and_then(|v| v.as_str())) else {
                continue;
            };
            // Only `_service._proto.<fqdn>`, never another customer's name.
            if !name.to_ascii_lowercase().ends_with(&suffix) || !name.starts_with('_') {
                continue;
            }
            let _ = self
                .client
                .delete(format!("{}/{}", base, id))
                .header("Authorization", format!("Bearer {}", token))
                .send()
                .await;
        }
    }

    pub async fn import_egg(
        &self,
        egg_payload: &serde_json::Value,
    ) -> ConnectorResult<PelicanEggAttributes> {
        let res: PelicanObject<PelicanEggAttributes> = self
            .app_request_json(reqwest::Method::POST, "/eggs/import", Some(egg_payload))
            .await?;
        Ok(res.attributes)
    }

    // =========================================================================
    // Pelican Application API — Servers (`/api/application/servers`)
    // =========================================================================

    pub async fn list_servers(
        &self,
        search: Option<&str>,
    ) -> ConnectorResult<Vec<PelicanServerAttributes>> {
        let path = match search.map(str::trim).filter(|s| !s.is_empty()) {
            Some(q) => {
                let safe: String = q
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                    .take(100)
                    .collect();
                format!("/servers?search={}", safe)
            }
            None => "/servers".to_string(),
        };
        let res: PelicanListResponse<PelicanServerAttributes> = self
            .app_request_json(reqwest::Method::GET, &path, None)
            .await?;
        Ok(res.data.into_iter().map(|d| d.attributes).collect())
    }

    pub async fn get_server(&self, server_id: i64) -> ConnectorResult<PelicanServerAttributes> {
        let res: PelicanObject<PelicanServerAttributes> = self
            .app_request_json(
                reqwest::Method::GET,
                &format!("/servers/{}", server_id),
                None,
            )
            .await?;
        Ok(res.attributes)
    }

    pub async fn get_server_by_external_id(
        &self,
        external_id: &str,
    ) -> ConnectorResult<Option<PelicanServerAttributes>> {
        let safe: String = external_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if safe.is_empty() {
            return Ok(None);
        }
        match self
            .app_request_json::<PelicanObject<PelicanServerAttributes>>(
                reqwest::Method::GET,
                &format!("/servers/external/{}", safe),
                None,
            )
            .await
        {
            Ok(obj) => Ok(Some(obj.attributes)),
            Err(crate::ConnectorError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn update_server_startup(
        &self,
        server_id: i64,
        startup: Option<&str>,
        environment: &BTreeMap<String, String>,
        egg_id: i64,
        docker_image: Option<&str>,
    ) -> ConnectorResult<PelicanServerAttributes> {
        // `skip_scripts` is stored on the server: `true` would make every later reinstall skip
        // the egg's install script (reinstall and version updates would then do nothing).
        let mut body = serde_json::json!({
            "environment": environment,
            "egg": egg_id,
            "skip_scripts": false,
        });
        if let Some(obj) = body.as_object_mut() {
            if let Some(st) = startup.filter(|s| !s.is_empty()) {
                obj.insert("startup".to_string(), serde_json::Value::String(st.to_string()));
            }
            if let Some(img) = docker_image.filter(|s| !s.is_empty()) {
                obj.insert("image".to_string(), serde_json::Value::String(img.to_string()));
            }
        }
        let res: PelicanObject<PelicanServerAttributes> = self
            .app_request_json(
                reqwest::Method::PATCH,
                &format!("/servers/{}/startup", server_id),
                Some(&body),
            )
            .await?;
        Ok(res.attributes)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_server_build(
        &self,
        server_id: i64,
        allocation_id: Option<i64>,
        memory_mb: i64,
        disk_mb: i64,
        cpu_pct: i64,
        databases_limit: i64,
        allocations_limit: i64,
        backups_limit: i64,
    ) -> ConnectorResult<PelicanServerAttributes> {
        let body = serde_json::json!({
            "allocation": allocation_id,
            "oom_killer": true,
            "limits": {
                "memory": memory_mb,
                "swap": 0,
                "io": 500,
                "cpu": cpu_pct,
                "disk": disk_mb
            },
            "feature_limits": {
                "databases": databases_limit,
                "allocations": allocations_limit,
                "backups": backups_limit
            }
        });
        let res: PelicanObject<PelicanServerAttributes> = self
            .app_request_json(
                reqwest::Method::PATCH,
                &format!("/servers/{}/build", server_id),
                Some(&body),
            )
            .await?;
        Ok(res.attributes)
    }

    pub async fn suspend_server(&self, server_id: i64) -> ConnectorResult<()> {
        self.app_request_no_content(
            reqwest::Method::POST,
            &format!("/servers/{}/suspend", server_id),
            None,
        )
        .await
    }

    pub async fn unsuspend_server(&self, server_id: i64) -> ConnectorResult<()> {
        self.app_request_no_content(
            reqwest::Method::POST,
            &format!("/servers/{}/unsuspend", server_id),
            None,
        )
        .await
    }

    pub async fn reinstall_server(&self, server_id: i64) -> ConnectorResult<()> {
        // Servers changed by older versions may have install scripts switched off, which turns
        // a reinstall into a plain restart. Switch them back on first (same environment).
        let current = self.get_server(server_id).await?;
        let env: BTreeMap<String, String> = current
            .container
            .get("environment")
            .and_then(|e| e.as_object())
            .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
            .unwrap_or_default();
        self.update_server_startup(server_id, None, &env, current.egg, None).await?;
        self.app_request_no_content(
            reqwest::Method::POST,
            &format!("/servers/{}/reinstall", server_id),
            None,
        )
        .await
    }

    pub async fn transfer_server(
        &self,
        server_id: i64,
        target_node_id: i64,
        target_allocation_id: i64,
        additional_allocations: Option<Vec<i64>>,
    ) -> ConnectorResult<()> {
        let body = serde_json::json!({
            "node_id": target_node_id,
            "allocation_id": target_allocation_id,
            "allocation_additional": additional_allocations,
        });
        self.app_request_no_content(
            reqwest::Method::POST,
            &format!("/servers/{}/transfer", server_id),
            Some(&body),
        )
        .await
    }

    pub async fn delete_server(&self, server_id: i64, force: bool) -> ConnectorResult<()> {
        let path = if force {
            format!("/servers/{}/force", server_id)
        } else {
            format!("/servers/{}", server_id)
        };
        match self
            .app_request_no_content(reqwest::Method::DELETE, &path, None)
            .await
        {
            Ok(()) | Err(crate::ConnectorError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    // =========================================================================
    // Pelican Application API — Databases (`/api/application/servers/{server}/databases`)
    // =========================================================================

    pub async fn list_database_hosts(&self) -> ConnectorResult<Vec<PelicanDatabaseHostAttributes>> {
        let res: PelicanListResponse<PelicanDatabaseHostAttributes> = self
            .app_request_json(reqwest::Method::GET, "/database-hosts", None)
            .await?;
        Ok(res.data.into_iter().map(|d| d.attributes).collect())
    }

    pub async fn list_server_databases(
        &self,
        server_id: i64,
    ) -> ConnectorResult<Vec<PelicanServerDatabaseAttributes>> {
        let res: PelicanListResponse<PelicanServerDatabaseAttributes> = self
            .app_request_json(
                reqwest::Method::GET,
                &format!("/servers/{}/databases", server_id),
                None,
            )
            .await?;
        Ok(res.data.into_iter().map(|d| d.attributes).collect())
    }

    pub async fn create_server_database(
        &self,
        server_id: i64,
        database_name: &str,
        remote: &str,
        host_id: i64,
    ) -> ConnectorResult<PelicanServerDatabaseAttributes> {
        let clean_db: String = database_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
            .take(48)
            .collect();
        let body = serde_json::json!({
            "database": if clean_db.is_empty() { "ocd_db" } else { &clean_db },
            "remote": if remote.trim().is_empty() { "%" } else { remote.trim() },
            "host": host_id,
        });
        let res: PelicanObject<PelicanServerDatabaseAttributes> = self
            .app_request_json(
                reqwest::Method::POST,
                &format!("/servers/{}/databases", server_id),
                Some(&body),
            )
            .await?;
        Ok(res.attributes)
    }

    /// The password of a managed database. The panel leaves it out unless it is asked for.
    pub async fn server_database_password(
        &self,
        server_id: i64,
        database_id: i64,
    ) -> ConnectorResult<Option<String>> {
        let res: serde_json::Value = self
            .app_request_json(
                reqwest::Method::GET,
                &format!("/servers/{}/databases/{}?include=password", server_id, database_id),
                None,
            )
            .await?;
        Ok(res
            .pointer("/attributes/relationships/password/attributes/password")
            .and_then(serde_json::Value::as_str)
            .filter(|p| !p.is_empty())
            .map(str::to_string))
    }

    pub async fn reset_server_database_password(
        &self,
        server_id: i64,
        database_id: i64,
    ) -> ConnectorResult<()> {
        self.app_request_no_content(
            reqwest::Method::POST,
            &format!(
                "/servers/{}/databases/{}/reset-password",
                server_id, database_id
            ),
            None,
        )
        .await
    }

    pub async fn delete_server_database(
        &self,
        server_id: i64,
        database_id: i64,
    ) -> ConnectorResult<()> {
        self.app_request_no_content(
            reqwest::Method::DELETE,
            &format!("/servers/{}/databases/{}", server_id, database_id),
            None,
        )
        .await
    }

    // =========================================================================
    // Pelican Application API — Webhooks (`/api/application/webhooks`)
    // =========================================================================

    pub async fn list_webhooks(&self) -> ConnectorResult<Vec<PelicanWebhookAttributes>> {
        let res: PelicanListResponse<PelicanWebhookAttributes> = self
            .app_request_json(reqwest::Method::GET, "/webhooks", None)
            .await?;
        Ok(res.data.into_iter().map(|d| d.attributes).collect())
    }

    pub fn parse_pelican_server_id(&self, resource_id: &str) -> Option<i64> {
        let trimmed = resource_id.trim();
        if let Ok(id) = trimmed.parse::<i64>() {
            return Some(id);
        }
        if let Some(rest) = trimmed.strip_prefix("pelican-") {
            if let Some((num_part, _)) = rest.split_once(':') {
                if let Ok(id) = num_part.parse::<i64>() {
                    return Some(id);
                }
            }
            if let Ok(id) = rest.parse::<i64>() {
                return Some(id);
            }
        }
        None
    }

    pub fn parse_pelican_identifier<'a>(&self, resource_id: &'a str) -> Option<&'a str> {
        let trimmed = resource_id.trim();
        if let Some(rest) = trimmed.strip_prefix("pelican-") {
            if let Some((_, ident)) = rest.split_once(':') {
                if !ident.is_empty() {
                    return Some(ident);
                }
            }
        }
        None
    }
}

#[async_trait]
impl ProvisioningProvider for OcdEngine {
    fn name(&self) -> &'static str {
        "ocd_engine"
    }

    async fn test_connection(&self) -> ConnectorResult<()> {
        if self.is_live_pelican() {
            let _ = self.list_nodes().await?;
        }
        Ok(())
    }

    async fn provision(&self, params: &ProvisionParams) -> ConnectorResult<ProvisionResult> {
        let base_suffix = format!(".{}", self.base_domain.to_ascii_lowercase());
        let raw_name = params.name.trim();
        let trimmed_host = raw_name
            .strip_suffix(&base_suffix)
            .or_else(|| {
                let lower = raw_name.to_ascii_lowercase();
                if lower.ends_with(&base_suffix) {
                    Some(&raw_name[..raw_name.len() - base_suffix.len()])
                } else {
                    None
                }
            })
            .unwrap_or(raw_name);
        let slug = sanitize_compose_identifier(trimmed_host, "ocd-app");
        let short_id = vaultscope_common::crypto::generate_random_secret(8).to_ascii_lowercase();
        let auto_subdomain = format!("{}-{}.{}", slug, short_id, self.base_domain);
        let default_node_endpoint = format!("fsn1.{}", self.base_domain);

        // If Pelican Application API token is configured, provision a real container on https://ocd.vaultscope.de
        if self.is_live_pelican() {
            let customer_id = params
                .extra
                .get("customer_id")
                .and_then(|v| v.as_str())
                .unwrap_or("vs-customer");
            let customer_email = params
                .extra
                .get("customer_email")
                .and_then(|v| v.as_str())
                .unwrap_or("customer@vaultscope.de");
            let customer_username = params
                .extra
                .get("customer_username")
                .and_then(|v| v.as_str())
                .unwrap_or(&slug);
            let generated_pw = vaultscope_common::crypto::generate_random_secret(20);

            // 1. Ensure customer user exists on Pelican Panel (`/api/application/users`)
            let pelican_user = self
                .ensure_user(
                    customer_id,
                    customer_email,
                    customer_username,
                    Some(&generated_pw),
                    Some("en"),
                )
                .await?;

            // 2. Determine resource limits from product specs (memory in MiB, disk in MiB, CPU where 100 = 1 core)
            let specs = params.extra.get("specs").cloned().unwrap_or_else(|| serde_json::json!({}));
            let memory_mb = specs
                .get("ram_mb")
                .and_then(|v| v.as_i64())
                .or_else(|| {
                    specs
                        .get("ram")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(|n| n.parse::<i64>().ok())
                        .map(|gb| if gb < 64 { gb * 1024 } else { gb })
                })
                .unwrap_or(2048);
            let disk_mb = specs
                .get("disk_mb")
                .and_then(|v| v.as_i64())
                .or_else(|| {
                    specs
                        .get("disk")
                        .or_else(|| specs.get("storage_gb"))
                        .and_then(|v| {
                            v.as_i64().or_else(|| {
                                v.as_str()
                                    .and_then(|s| s.split_whitespace().next())
                                    .and_then(|n| n.parse::<i64>().ok())
                            })
                        })
                        .map(|gb| gb * 1024)
                })
                .unwrap_or(20 * 1024);
            let game_meta = params.extra.get("game").filter(|g| g.is_object()).cloned();
            // Some games need more disk than the tier's RAM size implies (large Steam games).
            let disk_mb = game_meta
                .as_ref()
                .and_then(|g| g.get("min_disk_gb"))
                .and_then(|v| v.as_i64())
                .map(|gb| disk_mb.max(gb * 1024))
                .unwrap_or(disk_mb);
            let cpu_pct = specs
                .get("cpu_pct")
                .and_then(|v| v.as_i64())
                .or_else(|| {
                    specs
                        .get("cpu")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(|n| n.parse::<f64>().ok())
                        .map(|cores| (cores * 100.0) as i64)
                })
                .unwrap_or(100);

            // 3. Extract Docker image, egg ID, startup command, and environment variables
            let cfg = params.extra.get("config").cloned().unwrap_or_else(|| serde_json::json!({}));
            let app_category = params
                .extra
                .get("app_category")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let app_slug = cfg
                .get("app_slug")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("");

            let has_custom_compose = cfg
                .get("custom_compose_yaml")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty());

            let resolved_category_egg_id = if app_slug == "custom-compose" || has_custom_compose {
                8
            } else {
                match app_slug {
                    "nodvard-deck" | "deck" => 32,
                    "uptime-kuma" => 31,
                    "go" | "go-runtime" => 30,
                    "rust" | "rust-runtime" => 29,
                    "python" | "python-runtime" => 28,
                    "nodejs" | "node-runtime" => 27,
                    "luvit" | "luvit-runtime" => 26,
                    "java" | "java-runtime" => 25,
                    "elixir" | "elixir-runtime" => 24,
                    "deno" | "deno-runtime" => 23,
                    "dart" | "dart-runtime" => 22,
                    "bun" | "bun-runtime" => 21,
                    "rethinkdb" => 20,
                    "redis" | "redis-7" | "valkey" => 19,
                    "redis-6" => 18,
                    "redis-5" => 16,
                    "postgres" | "postgresql-16" => 17,
                    "postgresql-14" => 15,
                    "mongodb" | "mongodb-7" => 14,
                    "mongodb-6" => 13,
                    "mongodb-4" => 12,
                    "mariadb-11.5" => 11,
                    "mariadb" | "mariadb-11.4" => 10,
                    "mariadb-10.3" => 9,
                    "forgejo" | "gitea" => 4,
                    "docker-container" | "custom" => 1,
                    _ => {
                        let cat_lower = app_category.to_ascii_lowercase();
                        if cat_lower.contains("cloud")
                            || cat_lower.contains("web")
                            || cat_lower.contains("wiki")
                            || cat_lower.contains("cms")
                            || cat_lower.contains("office")
                            || cat_lower.contains("document")
                            || cat_lower.contains("photo")
                        {
                            2
                        } else if cat_lower.contains("database")
                            || cat_lower.contains("cache")
                            || cat_lower.contains("search")
                            || cat_lower.contains("object storage")
                        {
                            3
                        } else if cat_lower.contains("git")
                            || cat_lower.contains("ci")
                            || cat_lower.contains("devops")
                            || cat_lower.contains("developer")
                            || cat_lower.contains("code")
                        {
                            4
                        } else if cat_lower.contains("security")
                            || cat_lower.contains("password")
                            || cat_lower.contains("identity")
                            || cat_lower.contains("sso")
                            || cat_lower.contains("vpn")
                            || cat_lower.contains("proxy")
                            || cat_lower.contains("dns")
                            || cat_lower.contains("network")
                        {
                            5
                        } else if cat_lower.contains("monitor")
                            || cat_lower.contains("observability")
                            || cat_lower.contains("analytics")
                            || cat_lower.contains("logging")
                            || cat_lower.contains("metrics")
                        {
                            6
                        } else if cat_lower.contains("ai")
                            || cat_lower.contains("llm")
                            || cat_lower.contains("automation")
                            || cat_lower.contains("media")
                            || cat_lower.contains("audio")
                            || cat_lower.contains("messaging")
                            || cat_lower.contains("notification")
                        {
                            7
                        } else {
                            self.default_egg_id
                        }
                    }
                }
            };

            // Trust server-resolved template/product metadata (`params.extra` & `specs`) over user-supplied `cfg`.
            let explicit_egg_uuid = params
                .extra
                .get("pelican_egg_uuid")
                .and_then(|v| v.as_str())
                .or_else(|| specs.get("pelican_egg_uuid").and_then(|v| v.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| match app_slug {
                    "nodvard-deck" | "deck" => {
                        Some("a891236f-5c8c-46ba-ba10-e2cf071739d1".to_string())
                    }
                    _ => None,
                });

            let mut egg_id = params
                .extra
                .get("pelican_egg_id")
                .and_then(|v| v.as_i64())
                .or_else(|| specs.get("pelican_egg_id").and_then(|v| v.as_i64()))
                .unwrap_or(resolved_category_egg_id);

            if let Some(ref egg_uuid) = explicit_egg_uuid {
                if let Some(resolved_id) = self.resolve_egg_id_by_uuid(egg_uuid).await {
                    egg_id = resolved_id;
                }
            }

            // Fetch Egg metadata + variables from Pelican so docker_image, startup, and required env variables are always valid
            let egg_raw = self.get_egg_raw_with_variables(egg_id).await.ok();
            let egg_allowed_images: Vec<String> = egg_raw
                .as_ref()
                .and_then(|e| e.get("docker_images"))
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.values()
                        .filter_map(|val| val.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let template_image = params
                .extra
                .get("docker_image")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty());

            let requested_yolk = specs
                .get("pelican_yolk_image")
                .and_then(|v| v.as_str())
                .or_else(|| cfg.get("pelican_yolk_image").and_then(|v| v.as_str()))
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let prefers_debian_runtime = matches!(
                app_slug,
                "forgejo" | "gitea" | "pocketbase" | "filebrowser" | "minio" | "ntfy" | "caddy" | "wordpress"
            );

            // The image map is keyed by label, so its first entry is alphabetical, not the newest
            // or the egg's default. Prefer an explicitly requested image, then the catalog image,
            // then the egg's own default (see `egg_env::choose_egg_image`).
            let docker_image = match requested_yolk {
                Some(ref img) if egg_allowed_images.contains(img) => Some(img.clone()),
                _ if prefers_debian_runtime => egg_allowed_images
                    .iter()
                    .find(|img| img.contains("debian"))
                    .cloned()
                    .or_else(|| egg_raw.as_ref().and_then(|e| crate::egg_env::choose_egg_image(e, None))),
                _ => egg_raw
                    .as_ref()
                    .and_then(|e| crate::egg_env::choose_egg_image(e, template_image)),
            };

            let cfg_env_map = cfg.get("env").and_then(|v| v.as_object());
            let mdb_user = sanitize_sql_ident(
                cfg_env_map
                    .and_then(|m| m.get("MARIADB_USER"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("vaultscope"),
                "vaultscope",
            );
            let mdb_db = sanitize_sql_ident(
                cfg_env_map
                    .and_then(|m| m.get("MARIADB_DATABASE"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("vaultscope"),
                "vaultscope",
            );
            let mdb_pass = sanitize_sql_secret(
                cfg_env_map
                    .and_then(|m| m.get("MARIADB_PASSWORD"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&generated_pw),
                &generated_pw,
            );

            // Single-binary apps start through the egg's own `entrypoint.sh`, which knows the app
            // and its installed version, so only MariaDB needs a startup of its own (it creates
            // the customer's login on first boot).
            let app_runtime_startup = match app_slug {
                "mariadb" | "mariadb-11.4" | "mariadb-11.5" | "mariadb-10.3" => {
                    Some(build_mariadb_startup_command(&mdb_user, &mdb_pass, &mdb_db))
                }
                _ => None,
            };

            let startup_cmd = app_runtime_startup.or_else(|| {
                egg_raw
                    .as_ref()
                    .and_then(|e| e.get("startup"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });

            let env_obj = build_egg_environment(
                egg_raw.as_ref(),
                app_slug,
                cfg.get("env").and_then(|v| v.as_object()),
                template_image,
                &generated_pw,
            );
            let mut env_obj = env_obj;
            if let Some(ref raw) = egg_raw {
                // The installed release is chosen by VaultScope (the catalog's latest), never by
                // the order, so nobody can pin a server to an old, vulnerable release.
                if crate::egg_env::egg_variables(raw).iter().any(|v| v.env_variable == "APP_VERSION") {
                    let version = params
                        .extra
                        .get("app_version")
                        .and_then(|v| v.as_str())
                        .map(|v| v.trim().trim_start_matches('v'))
                        .filter(|v| crate::egg_env::is_valid_app_version(v))
                        .unwrap_or("");
                    env_obj.insert("APP_VERSION".into(), serde_json::Value::String(version.to_string()));
                }
            }
            if let Some(ref raw) = egg_raw {
                let vars = crate::egg_env::egg_variables(raw);
                crate::egg_env::validate_egg_environment(&vars, &env_obj).map_err(|msg| {
                    crate::ConnectorError::Api(format!("Invalid app configuration: {}", msg))
                })?;
            }

            let external_id = params
                .extra
                .get("idempotency_key")
                .and_then(|v| v.as_str())
                .unwrap_or(&short_id)
                .to_string();

            // Check idempotency via external_id first
            if let Ok(Some(existing_srv)) = self.get_server_by_external_id(&external_id).await {
                let res_id = format!("pelican-{}:{}", existing_srv.id, existing_srv.identifier);
                return Ok(ProvisionResult {
                    resource_id: res_id,
                    ip: default_node_endpoint.clone(),
                    hostname: default_node_endpoint.clone(),
                    raw_response: serde_json::json!({
                        "pelican_server_id": existing_srv.id,
                        "pelican_uuid": existing_srv.uuid,
                        "pelican_identifier": existing_srv.identifier,
                        "pelican_user_id": existing_srv.user,
                        "panel_url": format!("{}/server/{}", self.pelican_url, existing_srv.identifier),
                        "hostname": default_node_endpoint,
                        "region": self.cluster_region,
                        "runtime": "Pelican Panel (ocd.vaultscope.de)",
                    }),
                });
            }

            static PELICAN_ALLOC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
            let _alloc_guard = PELICAN_ALLOC_LOCK.lock().await;

            // Resolve an available allocation (ports 3000-8000) or use Pelican's `deploy` auto-allocator
            let mut allocation_block: Option<serde_json::Value> = None;
            let mut assigned_endpoint = default_node_endpoint.clone();
            let mut assigned_ip_port = String::from("176.9.0.167");
            let mut assigned_port: Option<i64> = None;
            // Every app needs a port: without an allocation Pelican hands the container
            // SERVER_PORT=0 and apps that listen on it refuse to start. With no configured node
            // the panel's only node is used; a server is never created without an allocation.
            let node_for_alloc = match self.default_node_id {
                Some(n) => Some(n),
                None => {
                    let nodes = self.list_nodes().await?;
                    let ids: Vec<i64> = nodes
                        .iter()
                        .filter_map(|n| n.get("id").and_then(|v| v.as_i64()))
                        .collect();
                    if ids.len() == 1 { Some(ids[0]) } else { None }
                }
            };
            // Ports come from the CAMOS port pool for this kind of service when the order names
            // one (games and apps never share a range); older pending orders fall back to the
            // node's first free port.
            let port_pools: Vec<PortPool> = params
                .extra
                .get("port_pools")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let game_port_vars: Vec<GamePortVar> = game_meta
                .as_ref()
                .and_then(|g| g.get("port_vars"))
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let mut assigned_allocs: Vec<PelicanAllocationAttributes> = Vec::new();
            if let Some(node_id) = node_for_alloc {
                if !port_pools.is_empty() {
                    let need = 1 + game_port_vars.len();
                    assigned_allocs = self.find_free_allocations_in_pools(node_id, &port_pools, need).await?;
                    if assigned_allocs.len() < need {
                        return Err(crate::ConnectorError::Api(
                            "Not enough free ports are available on the node right now. Please try again later or contact support.".into(),
                        ));
                    }
                } else if let Some(free_alloc) = self.find_first_free_node_allocation(node_id).await? {
                    assigned_allocs = vec![free_alloc];
                }
            }
            if let Some(free_alloc) = assigned_allocs.first() {
                let host_alias = free_alloc
                    .alias
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&free_alloc.ip);
                assigned_endpoint = format!("{}:{}", host_alias, free_alloc.port);
                assigned_ip_port = format!("{}:{}", free_alloc.ip, free_alloc.port);
                assigned_port = Some(free_alloc.port);
                allocation_block = Some(serde_json::json!({
                    "default": free_alloc.id,
                    "additional": assigned_allocs.iter().skip(1).map(|a| a.id).collect::<Vec<_>>(),
                }));
            }
            let is_game = game_meta.is_some();
            if let Some(ref g) = game_meta {
                apply_game_ports(
                    &mut env_obj,
                    &game_port_vars,
                    &assigned_allocs,
                    g.get("public_ip_var").and_then(|v| v.as_str()),
                );
            }
            let port_records: Vec<serde_json::Value> = assigned_allocs
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    let pv = if i == 0 { None } else { game_port_vars.get(i - 1) };
                    serde_json::json!({
                        "allocation_id": a.id,
                        "ip": a.ip,
                        "port": a.port,
                        "is_primary": i == 0,
                        "role": pv.map(|p| p.role.as_str()).unwrap_or(if i == 0 { if is_game { "game" } else { "web" } } else { "extra" }),
                        "env_variable": pv.map(|p| p.var.clone()),
                    })
                })
                .collect();

            let mut create_body = serde_json::json!({
                "external_id": external_id,
                "name": params.name,
                "description": format!("VaultScope OCD Instance ({})", assigned_endpoint),
                "user": pelican_user.id,
                "egg": egg_id,
                "environment": env_obj,
                "skip_scripts": false,
                "oom_killer": true,
                "limits": {
                    "memory": memory_mb,
                    "swap": 0,
                    "disk": disk_mb,
                    "io": 500,
                    "cpu": cpu_pct
                },
                "feature_limits": {
                    "databases": if is_game { 0 } else { 2 },
                    "allocations": if is_game { assigned_allocs.len().max(1) as i64 } else { 2 },
                    "backups": 3
                },
                "start_on_completion": true
            });

            if let Some(obj) = create_body.as_object_mut() {
                if let Some(img) = docker_image {
                    obj.insert("docker_image".to_string(), serde_json::Value::String(img));
                }
                if let Some(st) = startup_cmd {
                    obj.insert("startup".to_string(), serde_json::Value::String(st));
                }
                match allocation_block {
                    Some(alloc) => {
                        obj.insert("allocation".to_string(), alloc);
                    }
                    None => {
                        return Err(crate::ConnectorError::Api(
                            "No free port is available on the OCD node right now. Please try again later or contact support.".into(),
                        ));
                    }
                }
            }

            let created: PelicanObject<PelicanServerAttributes> = self
                .app_request_json(reqwest::Method::POST, "/servers", Some(&create_body))
                .await?;
            drop(_alloc_guard);
            let srv = created.attributes;
            let resource_id = format!("pelican-{}:{}", srv.id, srv.identifier);

            // Auto-create the service's 1 free VaultScope subdomain (`<slug>-<short_id>.vaultscope.dev`) in Cloudflare DNS.
            // Apps go through the HTTPS ingress; a game server's name points straight at its node,
            // plus an SRV record for games that use one (Minecraft), so players join without a port.
            let srv_service = game_meta
                .as_ref()
                .and_then(|g| g.get("srv"))
                .and_then(|v| v.as_str())
                .filter(|s| is_valid_srv_service(s))
                .map(str::to_string);
            let game_ip = assigned_allocs.first().map(|a| a.ip.clone()).unwrap_or_default();
            let cf_record_id = if is_game {
                self.upsert_game_dns_records(
                    &auto_subdomain,
                    &game_ip,
                    assigned_port.and_then(|p| u16::try_from(p).ok()).unwrap_or(0),
                    srv_service.as_deref(),
                )
                .await
            } else {
                self.upsert_cloudflare_subdomain_record(&auto_subdomain).await
            }
            .ok()
            .flatten();

            return Ok(ProvisionResult {
                resource_id: resource_id.clone(),
                ip: assigned_ip_port,
                hostname: auto_subdomain.clone(),
                raw_response: serde_json::json!({
                    "container_id": resource_id,
                    "pelican_server_id": srv.id,
                    "pelican_uuid": srv.uuid,
                    "pelican_identifier": srv.identifier,
                    "pelican_user_id": srv.user,
                    "pelican_node_id": srv.node,
                    "pelican_allocation_id": srv.allocation,
                    "assigned_port": assigned_port,
                    "node_allocation_endpoint": assigned_endpoint,
                    "ports": port_records,
                    "is_game": is_game,
                    "game_ip": if is_game { Some(game_ip.clone()) } else { None },
                    "srv_service": srv_service,
                    "auto_subdomain": auto_subdomain,
                    "cloudflare_record_id": cf_record_id,
                    "panel_url": format!("{}/server/{}", self.pelican_url, srv.identifier),
                    "password": generated_pw,
                    "hostname": auto_subdomain,
                    "region": self.cluster_region,
                    "runtime": "Pelican Panel (ocd.vaultscope.de)",
                }),
            });
        }

        let cf_record_id = self
            .upsert_cloudflare_subdomain_record(&auto_subdomain)
            .await
            .ok()
            .flatten();

        let resource_id = format!("ocd-{}-{}", slug, short_id);
        Ok(ProvisionResult {
            resource_id: resource_id.clone(),
            ip: default_node_endpoint.clone(),
            hostname: auto_subdomain.clone(),
            raw_response: serde_json::json!({
                "container_id": resource_id,
                "panel_url": format!("{}/", self.pelican_url),
                "auto_subdomain": auto_subdomain,
                "cloudflare_record_id": cf_record_id,
                "hostname": auto_subdomain,
                "region": self.cluster_region,
                "runtime": "Pelican Panel (ocd.vaultscope.de)",
            }),
        })
    }

    async fn power_action(&self, resource_id: &str, action: PowerAction) -> ConnectorResult<()> {
        if self.is_live_pelican() {
            let signal = match action {
                PowerAction::Start => "start",
                PowerAction::Stop => "stop",
                PowerAction::Restart => "restart",
                PowerAction::Reset => "kill",
            };
            if let Some(server_id) = self.parse_pelican_server_id(resource_id) {
                if self.wings_power_action(server_id, signal).await.is_ok() {
                    return Ok(());
                }
            }
            if let Some(ident) = self.parse_pelican_identifier(resource_id) {
                if self.client_power_signal(ident, signal).await.is_ok() {
                    return Ok(());
                }
            }
            if let Some(server_id) = self.parse_pelican_server_id(resource_id) {
                match action {
                    PowerAction::Start => self.unsuspend_server(server_id).await?,
                    PowerAction::Stop => self.suspend_server(server_id).await?,
                    PowerAction::Restart | PowerAction::Reset => {
                        self.unsuspend_server(server_id).await?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn set_suspended(&self, resource_id: &str, suspended: bool) -> ConnectorResult<()> {
        if self.is_live_pelican() {
            if let Some(server_id) = self.parse_pelican_server_id(resource_id) {
                if suspended {
                    self.suspend_server(server_id).await?;
                } else {
                    self.unsuspend_server(server_id).await?;
                }
            }
        }
        Ok(())
    }

    async fn status(&self, resource_id: &str) -> ConnectorResult<ResourceStatus> {
        if self.is_live_pelican() {
            if let Some(server_id) = self.parse_pelican_server_id(resource_id) {
                let srv = self.get_server(server_id).await?;
                if srv.suspended {
                    return Ok(ResourceStatus::Stopped);
                }
                return Ok(ResourceStatus::Running);
            }
        }
        Ok(ResourceStatus::Running)
    }

    async fn delete(&self, resource_id: &str) -> ConnectorResult<()> {
        if self.is_live_pelican() {
            if let Some(server_id) = self.parse_pelican_server_id(resource_id) {
                self.delete_server(server_id, true).await?;
            }
        }
        Ok(())
    }

    async fn release_dns_records(&self, records: &[(String, Option<String>)]) -> ConnectorResult<()> {
        for (fqdn, record_id) in records {
            if let Err(e) = self.delete_cloudflare_subdomain_record(fqdn, record_id.as_deref()).await {
                tracing::warn!(fqdn = %fqdn, error = %e, "could not remove DNS record of a deleted OCD app");
            }
        }
        Ok(())
    }

    async fn reinstall(&self, resource_id: &str, _params: &ReinstallParams) -> ConnectorResult<()> {
        if self.is_live_pelican() {
            if let Some(server_id) = self.parse_pelican_server_id(resource_id) {
                self.reinstall_server(server_id).await?;
            }
        }
        Ok(())
    }

    async fn modify(&self, resource_id: &str, params: &serde_json::Value) -> ConnectorResult<()> {
        if self.is_live_pelican() {
            if let Some(server_id) = self.parse_pelican_server_id(resource_id) {
                let current = self.get_server(server_id).await?;
                if let Some(env_obj) = params.get("env").and_then(|v| v.as_object()) {
                    let mut env_map = BTreeMap::new();
                    for (k, v) in env_obj {
                        if let Some(s) = v.as_str() {
                            env_map.insert(k.clone(), s.to_string());
                        }
                    }
                    let image = params.get("docker_image").and_then(|v| v.as_str());
                    let startup = params.get("startup").and_then(|v| v.as_str());
                    self.update_server_startup(
                        server_id,
                        startup,
                        &env_map,
                        current.egg,
                        image,
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }

    async fn console(&self, resource_id: &str) -> ConnectorResult<serde_json::Value> {
        let ident = self
            .parse_pelican_identifier(resource_id)
            .unwrap_or(resource_id);
        Ok(serde_json::json!({
            "url": format!("{}/server/{}", self.pelican_url, ident),
            "panel_url": self.pelican_url,
            "provider": "pelican"
        }))
    }
}

/// Encode raw bytes as standard ASCII base64 for embedding SQL scripts in Pelican shell commands.
fn encode_base64_ascii(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TBL[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn sanitize_sql_ident(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(48)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn sanitize_sql_secret(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '!' | '@' | '#' | '^'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Build Pelican MariaDB startup command that seeds remote `@'%'` access and forwards `shutdown` on stdin fd 3.
/// Customer env keys that may never be forwarded to Pelican.
fn is_reserved_pelican_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    key.is_empty()
        || matches!(
            upper.as_str(),
            "APP_IMAGE"
                | "OCD_APP_SLUG"
                | "STARTUP"
                | "STARTUP_COMMAND"
                | "LD_PRELOAD"
                | "LD_LIBRARY_PATH"
                | "DOCKER_HOST"
                | "APP_VERSION"
        )
        || upper.starts_with("VAULTSCOPE_")
        || upper.starts_with("P_SERVER_")
        || upper.starts_with("PELICAN_")
}

/// Builds the `environment` for a new Pelican server: the egg's defaults, then the customer's
/// values, then catalog aliases, and finally replaces every secret that is empty-but-required
/// or still the egg's published default. Shared by provisioning and the order-time check so
/// both see exactly the same values.
pub fn build_egg_environment(
    egg_raw: Option<&serde_json::Value>,
    app_slug: &str,
    cfg_env: Option<&serde_json::Map<String, serde_json::Value>>,
    template_image: Option<&str>,
    generated_pw: &str,
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value;
    let vars = egg_raw.map(crate::egg_env::egg_variables).unwrap_or_default();
    let mut env = serde_json::Map::new();

    // 1. Egg defaults, with sensible values for empty required file names.
    for v in &vars {
        let value = if v.default_value.is_empty() {
            match v.env_variable.as_str() {
                "APP_IMAGE" => template_image.unwrap_or("alpine:latest").to_string(),
                "Startup_Command" => "echo \"VaultScope OCD Container Ready\"".to_string(),
                "MAIN_FILE" => "index.js".to_string(),
                "PY_FILE" => "app.py".to_string(),
                "JARFILE" | "SERVER_JARFILE" => "server.jar".to_string(),
                "EXECUTABLE" => "app".to_string(),
                "GO_PACKAGE" => "main".to_string(),
                "LUA_FILE" => "app.lua".to_string(),
                "JS_FILE" => "bot.js".to_string(),
                "COMPOSE_SERVICES" => app_slug.to_string(),
                _ => String::new(),
            }
        } else {
            v.default_value.clone()
        };
        env.insert(v.env_variable.clone(), Value::String(value));
    }

    // 2. The customer's values. Empty secrets are skipped so step 4 can generate one instead
    //    of sending "" (which fails `required` and used to break MongoDB orders).
    if let Some(map) = cfg_env {
        for (k, v) in map {
            let key = k.trim();
            if is_reserved_pelican_env_key(key) {
                continue;
            }
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(_) | Value::Bool(_) => v.to_string(),
                _ => continue,
            };
            if s.is_empty() && crate::egg_env::is_secret_variable(key) {
                continue;
            }
            env.insert(key.to_string(), Value::String(s));
        }
    }

    // 3. Catalog image for generic eggs, app slug, and catalog-to-egg aliases. The aliases
    //    follow the egg's variables, not the app slug, so every route to a Postgres egg is
    //    covered.
    if let Some(img) = template_image {
        if env.contains_key("APP_IMAGE") {
            env.insert("APP_IMAGE".into(), Value::String(img.to_string()));
        }
    }
    if !app_slug.is_empty() {
        env.insert("OCD_APP_SLUG".into(), Value::String(app_slug.to_string()));
    }
    let defines = |name: &str| vars.iter().any(|v| v.env_variable == name);
    for (egg_key, catalog_key) in [("PGUSER", "POSTGRES_USER"), ("PGPASSWORD", "POSTGRES_PASSWORD")] {
        if defines(egg_key) {
            if let Some(val) = env
                .get(catalog_key)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            {
                env.insert(egg_key.into(), Value::String(val));
            }
        }
    }

    // 4. No secret may keep an empty-required or published default value.
    crate::egg_env::harden_egg_secrets(&vars, &mut env, generated_pw, &|len| {
        vaultscope_common::crypto::generate_random_secret(len)
    });
    env
}

fn build_mariadb_startup_command(user: &str, password: &str, database: &str) -> String {
    let u = sanitize_sql_ident(user, "vaultscope");
    let p = sanitize_sql_secret(password, "vaultscope");
    let db = sanitize_sql_ident(database, "vaultscope");
    let init_sql = format!(
        "CREATE DATABASE IF NOT EXISTS {db};\n\
         GRANT ALL PRIVILEGES ON *.* TO 'container'@'localhost' WITH GRANT OPTION;\n\
         CREATE USER IF NOT EXISTS '{u}'@'%' IDENTIFIED BY '{p}';\n\
         ALTER USER '{u}'@'%' IDENTIFIED BY '{p}';\n\
         GRANT ALL PRIVILEGES ON *.* TO '{u}'@'%' WITH GRANT OPTION;\n\
         FLUSH PRIVILEGES;\n"
    );
    let b64 = encode_base64_ascii(init_sql.as_bytes());
    format!(
        "sh -c 'set -f; exec 3<&0; mkdir -p /home/container/run/mariadbd /home/container/log/mariadb; rm -f /home/container/run/mariadbd/mariadbd.pid; echo {b64} | base64 -d > /home/container/vs-init.sql; /usr/sbin/mariadbd --defaults-file=/home/container/.my.cnf --bind-address=0.0.0.0 --port={{{{SERVER_PORT}}}} --init-file=/home/container/vs-init.sql & MPID=$!; (while IFS= read -r cmd <&3; do case \"$cmd\" in *shutdown*) kill -TERM $MPID 2>/dev/null || true; break;; esac; done) & WPID=$!; wait $MPID; ST=$?; kill $WPID 2>/dev/null || true; exit $ST'"
    )
}


/// The address a game subdomain's A record points to: the allocation's IPv4 when it is a
/// public one, else `None` (the caller falls back to the ingress IP).
pub fn game_dns_ipv4(ip: &str) -> Option<String> {
    let host = ip.split(':').next().unwrap_or(ip).trim();
    let addr: std::net::Ipv4Addr = host.parse().ok()?;
    if addr.is_unspecified() || addr.is_loopback() || addr.is_private() || addr.is_link_local() {
        return None;
    }
    Some(addr.to_string())
}

/// `_service._tcp` / `_service._udp`, as an SRV record name starts.
pub fn is_valid_srv_service(s: &str) -> bool {
    let mut parts = s.split('.');
    let (Some(svc), Some(proto), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let label_ok = |l: &str| {
        l.len() >= 2 && l.len() <= 32 && l.starts_with('_') && l[1..].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    label_ok(svc) && (proto == "_tcp" || proto == "_udp")
}

#[cfg(test)]
mod tests {
    #[test]
    fn game_dns_targets_and_srv_names() {
        assert_eq!(game_dns_ipv4("203.0.113.50"), Some("203.0.113.50".into()));
        assert_eq!(game_dns_ipv4("203.0.113.50:25565"), Some("203.0.113.50".into()));
        assert_eq!(game_dns_ipv4("10.0.0.5"), None);
        assert_eq!(game_dns_ipv4("0.0.0.0"), None);
        assert_eq!(game_dns_ipv4("node1.example.org"), None);
        assert!(is_valid_srv_service("_minecraft._tcp"));
        assert!(is_valid_srv_service("_ts3._udp"));
        assert!(!is_valid_srv_service("_minecraft"));
        assert!(!is_valid_srv_service("minecraft._tcp"));
        assert!(!is_valid_srv_service("_minecraft._tcp.evil"));
        assert!(!is_valid_srv_service("_mine craft._tcp"));
    }

    use super::*;

    fn alloc(id: i64, port: i64) -> PelicanAllocationAttributes {
        PelicanAllocationAttributes { id, ip: "176.9.0.167".into(), alias: None, port, notes: None, assigned: false }
    }

    #[test]
    fn port_pool_contains_only_its_ip_and_range() {
        let pool = PortPool { node_id: 1, ip: "176.9.0.167".into(), port_start: 6000, port_end: 6999 };
        assert!(pool.contains("176.9.0.167", 6000));
        assert!(pool.contains("176.9.0.167", 6999));
        assert!(!pool.contains("176.9.0.167", 5999));
        assert!(!pool.contains("176.9.0.167", 7000));
        assert!(!pool.contains("10.0.0.1", 6500));
    }

    #[test]
    fn game_ports_fill_egg_variables_from_extra_allocations() {
        let vars = vec![
            GamePortVar { var: "QUERY_PORT".into(), role: "query".into() },
            GamePortVar { var: "RCON_PORT".into(), role: "rcon".into() },
        ];
        let allocs = vec![alloc(1, 6000), alloc(2, 6001), alloc(3, 6002)];
        let mut env = serde_json::Map::new();
        // A customer-supplied port value must never survive: the server's own ports win.
        env.insert("RCON_PORT".into(), serde_json::Value::String("25575".into()));
        apply_game_ports(&mut env, &vars, &allocs, Some("PUBLIC_IP"));
        assert_eq!(env["QUERY_PORT"], "6001");
        assert_eq!(env["RCON_PORT"], "6002");
        assert_eq!(env["PUBLIC_IP"], "176.9.0.167");
    }

    #[test]
    fn game_ports_without_public_ip_var_leave_ip_unset() {
        let mut env = serde_json::Map::new();
        apply_game_ports(&mut env, &[], &[alloc(1, 6000)], None);
        assert!(env.is_empty());
    }

    #[test]
    fn test_license_compliance_engine_rules() {
        // 1. OSI Permissive (MIT / Apache-2.0) -> Allowed on Managed Cloud & BYO VPS
        let mit = evaluate_spdx_license_compliance("MIT", false, "https://github.com/louislam/uptime-kuma").unwrap();
        assert_eq!(mit.license_tier, "osi_permissive");
        assert!(mit.allow_managed_commercial);
        assert!(mit.allow_byo_vps);

        // 2. OSI Copyleft (AGPL-3.0) -> Allowed on Managed Cloud ONLY if valid HTTPS source_code_url is provided
        let agpl = evaluate_spdx_license_compliance("AGPL-3.0-only", false, "https://github.com/immich-app/immich").unwrap();
        assert_eq!(agpl.license_tier, "osi_copyleft");
        assert!(agpl.allow_managed_commercial);
        assert!(agpl.requires_agpl_source_notice);

        // Missing source URL on AGPL must fail compliance check
        assert!(evaluate_spdx_license_compliance("AGPL-3.0-only", false, "").is_err());

        // 3. Third-party Non-Commercial / Fair-Code (n8n Sustainable-Use, SSPL, third-party PolyForm) -> Blocked from paid Managed Cloud
        let n8n = evaluate_spdx_license_compliance("Sustainable-Use-1.0", false, "https://github.com/n8n-io/n8n").unwrap();
        assert_eq!(n8n.license_tier, "byo_only_restricted");
        assert!(!n8n.allow_managed_commercial);
        assert!(n8n.allow_byo_vps);

        let third_party_polyform = evaluate_spdx_license_compliance("PolyForm-Noncommercial-1.0.0", false, "https://example.com").unwrap();
        assert!(!third_party_polyform.allow_managed_commercial);

        // 4. First-Party VaultScope app (Pegasus) under PolyForm-Noncommercial -> Allowed on Managed Cloud
        let pegasus = evaluate_spdx_license_compliance("PolyForm-Noncommercial-1.0.0", true, "https://github.com/semi-constructor/pegasus").unwrap();
        assert_eq!(pegasus.license_tier, "first_party");
        assert!(pegasus.allow_managed_commercial);

        // 5. Special Commercial Maintainer License (Nodvard Deck) under PolyForm-Noncommercial -> Allowed for Business & Regular Clients
        let nodvard = evaluate_spdx_license_compliance_with_grant("PolyForm-Noncommercial-1.0.0", false, true, "https://nodvard.de").unwrap();
        assert_eq!(nodvard.license_tier, "licensed_commercial");
        assert!(nodvard.allow_managed_commercial);

        // 6. Proprietary / EULA / BSL-1.1 -> Blocked from Managed Cloud
        let bsl = evaluate_spdx_license_compliance("BSL-1.1", false, "https://github.com/directus/directus").unwrap();
        assert_eq!(bsl.license_tier, "byo_only_restricted");
        assert!(!bsl.allow_managed_commercial);
    }

    #[test]
    fn test_portable_stack_compose_generation_for_group_and_stack() {
        let mut env = BTreeMap::new();
        env.insert("ADMIN_TOKEN".to_string(), "super$ecret\"123".to_string());

        let apps = vec![
            OcdComposeAppSpec {
                service_id: "srv-1".to_string(),
                container_name: "vaultwarden-prod".to_string(),
                app_slug: "vaultwarden".to_string(),
                app_name: "Vaultwarden".to_string(),
                image_repo: "vaultwarden/server".to_string(),
                image_tag: "1.32.5".to_string(),
                internal_port: 80,
                host_port: 8101,
                public_hostname: "vw.vaultscope.dev".to_string(),
                group_slug: "security-group".to_string(),
                network_name: "vs_group_security".to_string(),
                spdx_license: "GPL-3.0-only".to_string(),
                source_code_url: "https://github.com/dani-garcia/vaultwarden".to_string(),
                cpu_limit: "1.0".to_string(),
                mem_limit: "512M".to_string(),
                env,
                volumes: vec![("vaultwarden_data".to_string(), "/data".to_string())],
            },
            OcdComposeAppSpec {
                service_id: "srv-2".to_string(),
                container_name: "postgres-db".to_string(),
                app_slug: "postgres".to_string(),
                app_name: "PostgreSQL".to_string(),
                image_repo: "postgres".to_string(),
                image_tag: "16-alpine".to_string(),
                internal_port: 5432,
                host_port: 5432,
                public_hostname: "".to_string(),
                group_slug: "security-group".to_string(),
                network_name: "vs_group_security".to_string(),
                spdx_license: "PostgreSQL".to_string(),
                source_code_url: "https://github.com/postgres/postgres".to_string(),
                cpu_limit: "1.0".to_string(),
                mem_limit: "1024M".to_string(),
                env: BTreeMap::new(),
                volumes: vec![("postgres_data".to_string(), "/var/lib/postgresql/data".to_string())],
            },
        ];

        let bundle = generate_portable_stack_bundle("my-security-stack", &apps, true);
        assert_eq!(bundle.apps_count, 2);
        assert!(bundle.docker_compose_yml.contains("vaultwarden-prod:"));
        assert!(bundle.docker_compose_yml.contains("postgres-db:"));
        assert!(bundle.docker_compose_yml.contains("vs_ocd_security-group"));
        assert!(bundle.dotenv_content.contains("VAULTWARDEN_PROD_ADMIN_TOKEN=\"super\\$ecret\\\"123\""));
        assert!(bundle.restore_sh.contains("docker compose up -d"));
        assert!(bundle.readme_md.contains("https://github.com/dani-garcia/vaultwarden"));
    }

    #[test]
    fn test_custom_compose_yaml_auto_variable_detection() {
        let custom_yml = r#"
services:
  outline:
    image: docker.getoutline.com/outlinewiki/outline:${OUTLINE_VERSION:-0.80.0}
    ports:
      - "3000:3000"
    environment:
      NODE_ENV: production
      SECRET_KEY: ${OUTLINE_SECRET_KEY}
      UTILS_SECRET: ${UTILS_SECRET:?err}
      DATABASE_URL: postgres://user:${DB_PASS:-changeme}@postgres:5432/outline
      FORCE_HTTPS: "true"
    volumes:
      - outline_data:/var/lib/outline/data
  postgres:
    image: postgres:16-alpine
    environment:
      - POSTGRES_USER=outline
      - POSTGRES_PASSWORD=${DB_PASS:-changeme}
"#;

        let parsed = parse_custom_compose_yaml(custom_yml);
        assert!(parsed.valid);
        assert_eq!(parsed.services, vec!["outline", "postgres"]);
        assert_eq!(parsed.images.len(), 2);

        let keys: Vec<&str> = parsed.detected_variables.iter().map(|v| v.key.as_str()).collect();
        assert!(keys.contains(&"OUTLINE_VERSION"));
        assert!(keys.contains(&"OUTLINE_SECRET_KEY"));
        assert!(keys.contains(&"UTILS_SECRET"));
        assert!(keys.contains(&"DB_PASS"));
        assert!(keys.contains(&"NODE_ENV"));
        assert!(keys.contains(&"POSTGRES_USER"));

        let secret_var = parsed.detected_variables.iter().find(|v| v.key == "OUTLINE_SECRET_KEY").unwrap();
        assert!(secret_var.secret);
        assert!(secret_var.required);

        let version_var = parsed.detected_variables.iter().find(|v| v.key == "OUTLINE_VERSION").unwrap();
        assert_eq!(version_var.default_value, "0.80.0");
        assert!(!version_var.required);
    }

    #[test]
    fn test_extract_cloudflare_zone_name_handles_dev_and_legacy_de() {
        assert_eq!(
            OcdEngine::extract_cloudflare_zone_name("my-app.vaultscope.dev", "vaultscope.dev"),
            "vaultscope.dev"
        );
        assert_eq!(
            OcdEngine::extract_cloudflare_zone_name("legacy-app.ocd.vaultscope.de.", "vaultscope.dev"),
            "vaultscope.de"
        );
        assert_eq!(
            OcdEngine::extract_cloudflare_zone_name("custom.example.com", "vaultscope.dev"),
            "example.com"
        );
    }

    fn pg_egg() -> serde_json::Value {
        serde_json::json!({"relationships":{"variables":{"data":[
            {"attributes":{"name":"Superuser","env_variable":"PGUSER","default_value":"pelican","rules":["required","string","max:20"]}},
            {"attributes":{"name":"Superuser Password","env_variable":"PGPASSWORD","default_value":"Pl3453Ch4n63M3!","rules":["required","string","max:20"]}}
        ]}}})
    }

    #[test]
    fn egg_environment_never_keeps_a_published_default_password() {
        let pw = "Abcdefghij0123456789";
        // Egg chosen by id with no catalog slug: this is how `pg-live` kept the default.
        let env = build_egg_environment(Some(&pg_egg()), "", None, None, pw);
        assert_eq!(env["PGPASSWORD"], serde_json::json!(pw));
        assert_eq!(env["PGUSER"], serde_json::json!("pelican"));

        // Storefront sends secrets as "" when the customer leaves them blank.
        let mut cfg = serde_json::Map::new();
        cfg.insert("POSTGRES_USER".into(), serde_json::json!("vaultscope"));
        cfg.insert("POSTGRES_PASSWORD".into(), serde_json::json!(""));
        let env = build_egg_environment(Some(&pg_egg()), "postgres", Some(&cfg), None, pw);
        assert_eq!(env["PGPASSWORD"], serde_json::json!(pw));
        assert_eq!(env["PGUSER"], serde_json::json!("vaultscope"));

        // A password the customer typed is kept.
        cfg.insert("POSTGRES_PASSWORD".into(), serde_json::json!("typed-by-me-42"));
        let env = build_egg_environment(Some(&pg_egg()), "postgres", Some(&cfg), None, pw);
        assert_eq!(env["PGPASSWORD"], serde_json::json!("typed-by-me-42"));
    }

    #[test]
    fn egg_environment_fills_required_empty_secret_and_flags_overlong_values() {
        let mongo = serde_json::json!({"relationships":{"variables":{"data":[
            {"attributes":{"name":"Mongo Admin Password","env_variable":"MONGO_USER_PASS","default_value":"","rules":["required","string"]}}
        ]}}});
        let mut cfg = serde_json::Map::new();
        cfg.insert("MONGO_USER_PASS".into(), serde_json::json!(""));
        let env = build_egg_environment(Some(&mongo), "mongodb", Some(&cfg), None, "Abcdefghij0123456789");
        assert_eq!(env["MONGO_USER_PASS"], serde_json::json!("Abcdefghij0123456789"));

        let mut cfg = serde_json::Map::new();
        cfg.insert("POSTGRES_PASSWORD".into(), serde_json::json!("x".repeat(28)));
        let env = build_egg_environment(Some(&pg_egg()), "postgres", Some(&cfg), None, "Abcdefghij0123456789");
        let vars = crate::egg_env::egg_variables(&pg_egg());
        let err = crate::egg_env::validate_egg_environment(&vars, &env).unwrap_err();
        assert!(err.contains("Superuser Password") && err.contains("20"), "{err}");
    }

    /// The shipped VaultScope Apps egg accepts a WordPress server, with and without a MySQL host,
    /// and never invents a database password when none is set.
    #[test]
    fn vaultscope_apps_egg_accepts_wordpress() {
        let export: serde_json::Value = serde_json::from_str(include_str!(
            "../../../deploy/pelican/eggs/egg-vaultscope-apps.json"
        ))
        .expect("egg JSON");
        // The panel API returns the export's variables under relationships.variables.data[].attributes.
        let mut egg = export.clone();
        egg["relationships"] = serde_json::json!({ "variables": { "data":
            export["variables"].as_array().expect("variables").iter()
                .map(|v| serde_json::json!({ "attributes": v })).collect::<Vec<_>>() } });
        let vars = crate::egg_env::egg_variables(&egg);
        assert_eq!(vars.len(), 6);

        let env = build_egg_environment(Some(&egg), "wordpress", None, None, "Abcdefghij0123456789");
        assert_eq!(env["OCD_APP_SLUG"], serde_json::json!("wordpress"));
        assert_eq!(env["WORDPRESS_DB_HOST"], serde_json::json!(""));
        assert_eq!(env["WORDPRESS_DB_PASSWORD"], serde_json::json!(""));
        crate::egg_env::validate_egg_environment(&vars, &env).expect("SQLite WordPress env is valid");

        let mut cfg = serde_json::Map::new();
        for (k, v) in [
            ("WORDPRESS_DB_HOST", "db.example:3306"),
            ("WORDPRESS_DB_NAME", "wp"),
            ("WORDPRESS_DB_USER", "wp"),
            ("WORDPRESS_DB_PASSWORD", "s3cret-pass"),
        ] {
            cfg.insert(k.into(), serde_json::json!(v));
        }
        let env = build_egg_environment(Some(&egg), "wordpress", Some(&cfg), None, "pw");
        assert_eq!(env["WORDPRESS_DB_HOST"], serde_json::json!("db.example:3306"));
        assert_eq!(env["WORDPRESS_DB_PASSWORD"], serde_json::json!("s3cret-pass"));
        crate::egg_env::validate_egg_environment(&vars, &env).expect("MySQL WordPress env is valid");

        assert!(
            evaluate_spdx_license_compliance("GPL-2.0-or-later", false, "https://github.com/WordPress/WordPress").is_ok(),
            "WordPress's licence is allowed on managed hosting"
        );

        let script = egg["scripts"]["installation"]["script"].as_str().unwrap_or_default();
        assert!(script.contains("  wordpress)"), "install script handles wordpress");
        assert_eq!(
            script,
            include_str!("../../../deploy/pelican/eggs/src/install.sh").replace("\r\n", "\n"),
            "egg JSON embeds deploy/pelican/eggs/src/install.sh"
        );
    }

    #[test]
    fn egg_environment_drops_reserved_keys() {
        let mut cfg = serde_json::Map::new();
        for k in ["STARTUP", "P_SERVER_UUID", "LD_PRELOAD", "OCD_APP_SLUG", "PELICAN_X"] {
            cfg.insert(k.into(), serde_json::json!("evil"));
        }
        let env = build_egg_environment(None, "caddy", Some(&cfg), None, "pw");
        assert_eq!(env.len(), 1);
        assert_eq!(env["OCD_APP_SLUG"], serde_json::json!("caddy"));
    }

    #[test]
    fn test_mariadb_startup_command_encodes_init_sql_and_shutdown() {
        let cmd = build_mariadb_startup_command("vs_app'; DROP", "VsTest!@123'", "app_db;");
        assert!(cmd.contains("set -f; exec 3<&0;"));
        assert!(cmd.contains("--bind-address=0.0.0.0 --port={{SERVER_PORT}} --init-file=/home/container/vs-init.sql"));
        assert!(cmd.contains("read -r cmd <&3"));
        assert!(cmd.contains("*shutdown*"));

        // Sanitized identifiers/secrets must strip SQL injection characters (`'`, `;`, spaces)
        let expected_sql = "CREATE DATABASE IF NOT EXISTS app_db;\n\
             GRANT ALL PRIVILEGES ON *.* TO 'container'@'localhost' WITH GRANT OPTION;\n\
             CREATE USER IF NOT EXISTS 'vs_appDROP'@'%' IDENTIFIED BY 'VsTest!@123';\n\
             ALTER USER 'vs_appDROP'@'%' IDENTIFIED BY 'VsTest!@123';\n\
             GRANT ALL PRIVILEGES ON *.* TO 'vs_appDROP'@'%' WITH GRANT OPTION;\n\
             FLUSH PRIVILEGES;\n";
        let expected_b64 = encode_base64_ascii(expected_sql.as_bytes());
        assert!(cmd.contains(&expected_b64));
    }

    #[test]
    fn test_spdx_strict_allowlist_and_compose_security_checks() {
        assert!(evaluate_spdx_license_compliance("Fair-AGPL-Custom", false, "https://github.com/org/repo").is_err());
        assert!(evaluate_spdx_license_compliance("GPL-3.0-With-Custom-NonOSI", false, "https://github.com/org/repo").is_err());
        let proprietary_dual = evaluate_spdx_license_compliance("GPL-3.0-Custom-Proprietary", false, "https://github.com/org/repo").unwrap();
        assert!(!proprietary_dual.allow_managed_commercial);
        assert!(evaluate_spdx_license_compliance("GPL-2.0-with-classpath-exception", false, "https://github.com/openjdk/jdk").is_ok());

        let evil_yml = r#"
services:
  escape:
    image: alpine:latest
    "privileged": "true"
    pid: host
    cap_add:
      - SYS_ADMIN
    volumes:
      - /etc:/host_etc:ro
      - /run/docker.sock:/run/docker.sock
"#;
        let parsed = parse_custom_compose_yaml(evil_yml);
        let joined = parsed.warnings.join("\n");
        assert!(joined.contains("privileged"), "Expected privileged warning: {joined}");
        assert!(joined.contains("pid: host"), "Expected pid: host warning: {joined}");
        assert!(joined.contains("cap_add"), "Expected cap_add warning: {joined}");
        assert!(joined.contains("/etc"), "Expected /etc bind mount warning: {joined}");
        assert!(joined.contains("docker.sock"), "Expected docker.sock warning: {joined}");

        let bad_bundle = generate_portable_stack_bundle(
            "test-stack",
            &[OcdComposeAppSpec {
                service_id: "srv-1".to_string(),
                container_name: "app".to_string(),
                app_slug: "app".to_string(),
                app_name: "Evil\nNETWORK: evil".to_string(),
                image_repo: "alpine\nprivileged: true".to_string(),
                image_tag: "latest".to_string(),
                internal_port: 80,
                host_port: 8080,
                public_hostname: "evil.vaultscope.dev\n  privileged: true".to_string(),
                group_slug: "grp".to_string(),
                network_name: "net".to_string(),
                spdx_license: "MIT\nFOO=bar".to_string(),
                source_code_url: "https://example.com/repo?ref=main&tab=readme$1".to_string(),
                cpu_limit: "1.0".to_string(),
                mem_limit: "512M".to_string(),
                env: BTreeMap::new(),
                volumes: vec![
                    ("v1".to_string(), "/data\n    privileged: true".to_string()),
                    ("v2".to_string(), "/mnt/my app data".to_string()),
                ],
            }],
            false,
        );
        assert!(!bad_bundle.docker_compose_yml.contains("privileged: true"));
        assert!(!bad_bundle.dotenv_content.contains("\nFOO=bar"));
        assert!(bad_bundle.docker_compose_yml.contains(
            "\"vaultscope.ocd.source_url=https://example.com/repo?ref=main&tab=readme$$1\""
        ));
        assert!(bad_bundle.docker_compose_yml.contains("- \"v1:/data\""));
        assert!(bad_bundle.docker_compose_yml.contains("- \"v2:/mnt/my app data\""));
        assert!(validate_compose_mount_target("/data/../etc").is_err());
        assert!(validate_compose_mount_target("relative/path").is_err());
        assert!(validate_compose_mount_target("/data:ro").is_err());
    }

    /// Without a certificate for the name, Caddy ends the handshake. That is not ready.
    #[tokio::test]
    async fn an_address_without_a_certificate_is_not_ready() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move { while let Ok((stream, _)) = listener.accept().await { drop(stream) } });
        assert!(!https_ready_at("app.example.com", at).await);
    }
}
