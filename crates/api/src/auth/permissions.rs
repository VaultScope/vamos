//! Fine-grained permission model (RBAC) for customer API keys.
//!
//! A key stores a list of *grants*. A grant is either a granular permission
//! (`services:power`, `orders:ocd`, ...) or one of the legacy bundle scopes
//! (`read`, `services`, `support`, `full`) that existed before granular
//! permissions. Bundles expand to granular permissions at check time, so keys
//! created with the old scopes keep their exact behaviour.
//!
//! Separately, a key carries a list of *channels* (`api`, `mcp`) that controls
//! whether it may be used directly against the REST API, through the hosted
//! VaultScope MCP server, or both.

use axum::http::Method;
use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::error::ApiError;

/// Granular permissions a customer can grant to an API key. The place in this list is the
/// permission's bit in the `permissions` number of links such as
/// `/dashboard/api?action=new_key&permissions=262`, so only ever add at the end.
pub const GRANULAR_PERMISSIONS: &[&str] = &[
    "account:read",
    "services:read",
    "services:power",
    "services:manage",
    "ocd:read",
    "ocd:manage",
    "orders:ocd",
    "orders:create",
    "billing:read",
    "billing:pay",
    "tickets:read",
    "tickets:write",
];

/// These permissions as the number that stands in a link.
pub fn as_number(permissions: &[String]) -> u32 {
    GRANULAR_PERMISSIONS.iter().enumerate().filter(|(_, p)| permissions.iter().any(|q| q == *p)).fold(0, |sum, (bit, _)| sum | (1 << bit))
}

/// Legacy bundle scopes, still accepted on create and on existing keys.
pub const LEGACY_SCOPES: &[&str] = &["read", "services", "support", "full"];

/// Channels a key may be used through.
pub const API_KEY_CHANNELS: &[&str] = &["api", "mcp"];

/// Header the hosted MCP server sends to prove a request was relayed by it.
pub const MCP_GATEWAY_HEADER: &str = "x-vaultscope-mcp-gateway";

/// Header in which the hosted MCP server names the program it relays for ("claude-code/2.1").
pub const MCP_CLIENT_HEADER: &str = "x-vaultscope-mcp-client";

/// Expands stored grants (granular permissions and legacy bundles) into the
/// set of granular permissions they confer.
pub fn expand_grants(grants: &[String]) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    for g in grants {
        match g.as_str() {
            "full" => out.extend(GRANULAR_PERMISSIONS.iter().copied()),
            "read" => out.extend([
                "account:read",
                "services:read",
                "ocd:read",
                "billing:read",
                "tickets:read",
            ]),
            "services" => out.extend([
                "account:read",
                "services:read",
                "services:power",
                "services:manage",
                "ocd:read",
                "ocd:manage",
                "billing:read",
                "tickets:read",
            ]),
            "support" => out.extend(["tickets:read", "tickets:write", "services:read"]),
            other => {
                if let Some(p) = GRANULAR_PERMISSIONS.iter().find(|p| **p == other) {
                    out.insert(*p);
                }
            }
        }
    }
    out
}

/// Validates, deduplicates and canonicalises requested grants.
/// `None` means "no restriction requested" and yields `full`.
pub fn normalize_grants(requested: Option<&[String]>) -> Result<Vec<String>, ApiError> {
    let Some(raw) = requested else {
        return Ok(vec!["full".to_string()]);
    };
    if raw.is_empty() {
        return Err(ApiError::BadRequest(
            "Select at least one permission for the API key".into(),
        ));
    }
    let mut normalized: Vec<String> = Vec::new();
    for r in raw {
        let s = r.trim().to_ascii_lowercase();
        if !GRANULAR_PERMISSIONS.contains(&s.as_str()) && !LEGACY_SCOPES.contains(&s.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "Unsupported API key permission '{}'. Allowed: {}, or the bundles {}",
                r.trim(),
                GRANULAR_PERMISSIONS.join(", "),
                LEGACY_SCOPES.join(", ")
            )));
        }
        if !normalized.contains(&s) {
            normalized.push(s);
        }
    }
    if normalized.iter().any(|s| s == "full") {
        return Ok(vec!["full".to_string()]);
    }
    normalized.sort();
    Ok(normalized)
}

/// Validates requested channels. `None` means both channels.
pub fn normalize_channels(requested: Option<&[String]>) -> Result<Vec<String>, ApiError> {
    let Some(raw) = requested else {
        return Ok(API_KEY_CHANNELS.iter().map(|s| s.to_string()).collect());
    };
    let mut out: Vec<String> = Vec::new();
    for r in raw {
        let s = r.trim().to_ascii_lowercase();
        if !API_KEY_CHANNELS.contains(&s.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "Unsupported API key channel '{}'. Allowed: api, mcp",
                r.trim()
            )));
        }
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.is_empty() {
        return Err(ApiError::BadRequest(
            "Select at least one channel (api or mcp) for the API key".into(),
        ));
    }
    out.sort();
    Ok(out)
}

/// What a storefront route requires from an API key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteRule {
    /// Never available to API keys (interactive-only or secret-revealing).
    Deny,
    /// Any valid key may call it (public catalog data, key self-inspection).
    AnyKey,
    /// The key needs at least one of these permissions.
    AnyOf(&'static [&'static str]),
}

fn starts(sub: &str, prefix: &str) -> bool {
    sub == prefix || sub.starts_with(&format!("{prefix}/"))
}

/// Routes of a service that hand out a login, or let somebody in by adding one.
pub fn reveals_a_login(sub: &str) -> bool {
    let Some((_, part)) = sub.strip_prefix("/services/").and_then(|rest| rest.split_once('/')) else { return false };
    matches!(
        part.trim_end_matches('/'),
        "credentials" | "ipmi" | "console" | "server/access" | "server/rescue" | "server/root-password" | "storage/password" | "storage/keys" | "server-backup/password"
    )
}

/// Maps a storefront request (method + path below `/api/storefront`) to the
/// permission it needs. Unknown routes are denied.
pub fn route_rule(method: &Method, storefront_subpath: &str) -> RouteRule {
    let sub = storefront_subpath
        .strip_prefix("/api/storefront")
        .unwrap_or(storefront_subpath);
    let sub = sub.trim_end_matches('/');
    let sub = if sub.is_empty() { "/" } else { sub };
    let is_read = *method == Method::GET || *method == Method::HEAD;

    // Key self-inspection: every key may see its own name, permissions and channels.
    if sub == "/api-keys/self" && is_read {
        return RouteRule::AnyKey;
    }
    // Where the account is signed in is shown to a person only.
    if starts(sub, "/sessions") {
        return RouteRule::Deny;
    }
    // Whether an app may use the account is asked of a person.
    if starts(sub, "/api-keys/request") || starts(sub, "/api-keys/approvals") {
        return RouteRule::Deny;
    }
    // Keys never mint/revoke keys or change account and security settings.
    if starts(sub, "/api-keys") && !is_read {
        return RouteRule::Deny;
    }
    if starts(sub, "/profile") && !is_read {
        return RouteRule::Deny;
    }
    // Whoever gets the alerts reads along.
    if starts(sub, "/alerts") {
        return RouteRule::Deny;
    }
    if starts(sub, "/transfers") || sub.ends_with("/transfer") {
        return RouteRule::Deny;
    }
    // A key on a server lets somebody in, and a script runs there as root.
    if (starts(sub, "/ssh-keys") && !is_read) || starts(sub, "/scripts") {
        return RouteRule::Deny;
    }
    // Secret-revealing or out-of-band access stays interactive-only.
    if reveals_a_login(sub) {
        return RouteRule::Deny;
    }
    if sub.starts_with("/ocd/instances/")
        && sub.contains("/databases/")
        && (sub.ends_with("/password") || sub.ends_with("/reset-password"))
    {
        return RouteRule::Deny;
    }
    // Who else gets at a server is up to a person, and so is what others did there.
    if starts(sub, "/ocd/shared") || starts(sub, "/ocd/moves") || (sub.starts_with("/ocd/instances/") && (sub.contains("/guests") || sub.ends_with("/panel-activity") || sub.ends_with("/web-login"))) {
        return RouteRule::Deny;
    }
    // It names every service, also those that a key may not see.
    if sub == "/services/events" {
        return RouteRule::Deny;
    }
    // Checkout links are completed by a person in the browser.
    if starts(sub, "/orders/checkouts") {
        return RouteRule::Deny;
    }

    // Public catalog data.
    if is_read
        && (starts(sub, "/catalog")
            || starts(sub, "/config")
            || starts(sub, "/options")
            || starts(sub, "/blog")
            || starts(sub, "/forum")
            || starts(sub, "/partners")
            || starts(sub, "/ps")
            || starts(sub, "/meta")
            || starts(sub, "/ocd/apps")
            || starts(sub, "/ocd/games")
            || starts(sub, "/orders/form")
            || (sub.starts_with("/dedicated/products/") && sub.ends_with("/options")))
    {
        return RouteRule::AnyKey;
    }

    // Only the customer agrees to something, maybe at a price.
    if sub.starts_with("/tickets/") && sub.contains("/offers/") {
        return RouteRule::Deny;
    }
    // The command runs on the server as root.
    if sub.starts_with("/services/") && sub.ends_with("/server-backup") && !is_read {
        return RouteRule::Deny;
    }
    // The names of files, and links that open them.
    if sub.starts_with("/services/") && (sub.ends_with("/storage/files") || sub.contains("/storage/shares")) {
        return RouteRule::AnyOf(&["services:manage"]);
    }

    if is_read {
        if starts(sub, "/services") || starts(sub, "/firewalls") {
            return RouteRule::AnyOf(&["services:read"]);
        }
        if sub == "/ocd/export" || starts(sub, "/ocd/migrations") {
            return RouteRule::AnyOf(&["ocd:manage"]);
        }
        // Files hold the same secrets as the environment, and so can the commands of schedules.
        if sub.starts_with("/ocd/instances/") && (sub.ends_with("/files") || sub.contains("/files/") || sub.ends_with("/schedules") || sub.ends_with("/variables")) {
            return RouteRule::AnyOf(&["ocd:manage"]);
        }
        if starts(sub, "/ocd") {
            return RouteRule::AnyOf(&["ocd:read"]);
        }
        if starts(sub, "/invoices") || starts(sub, "/billing") {
            return RouteRule::AnyOf(&["billing:read"]);
        }
        if starts(sub, "/tickets") {
            return RouteRule::AnyOf(&["tickets:read"]);
        }
        if starts(sub, "/profile") || starts(sub, "/ssh-keys") || starts(sub, "/api-keys") || starts(sub, "/activity") || starts(sub, "/notices") {
            return RouteRule::AnyOf(&["account:read"]);
        }
        return RouteRule::Deny;
    }

    // ── Writes ────────────────────────────────────────────────────────────
    if let Some(rest) = sub.strip_prefix("/services/") {
        let action = rest.rsplit('/').next().unwrap_or("");
        let has_action = rest.contains('/');
        if has_action && matches!(action, "start" | "stop" | "restart" | "kill") {
            return RouteRule::AnyOf(&["services:power"]);
        }
        if has_action && matches!(action, "reinstall" | "cancel" | "uncancel") {
            return RouteRule::AnyOf(&["services:manage"]);
        }
        let part = rest.split_once('/').map_or("", |(_, part)| part);
        if matches!(part, "server/reverse-dns" | "server/iso" | "server/firewall") || starts(part, "server/snapshots") {
            return RouteRule::AnyOf(&["services:manage"]);
        }
        if !has_action && (*method == Method::DELETE || *method == Method::PATCH) {
            return RouteRule::AnyOf(&["services:manage"]);
        }
        return RouteRule::Deny;
    }
    if starts(sub, "/firewalls") {
        return RouteRule::AnyOf(&["services:manage"]);
    }
    if sub == "/ocd/parse-compose" {
        return RouteRule::AnyOf(&["ocd:read", "ocd:manage", "orders:ocd", "orders:create"]);
    }
    if starts(sub, "/ocd/domains/addon") {
        return RouteRule::AnyOf(&["billing:pay"]);
    }
    if starts(sub, "/ocd") {
        return RouteRule::AnyOf(&["ocd:manage"]);
    }
    if starts(sub, "/tickets") {
        return RouteRule::AnyOf(&["tickets:write"]);
    }
    if sub == "/orders/create-payment-intent" {
        // Paid orders from keys become checkout links that a person pays in the browser.
        return RouteRule::Deny;
    }
    if sub == "/orders" {
        // The handler narrows `orders:ocd` to OCD products and refuses payment intents.
        return RouteRule::AnyOf(&["orders:create", "orders:ocd"]);
    }
    if sub == "/orders/coupon-preview" {
        // Read-only price check for a code; reserves nothing.
        return RouteRule::AnyOf(&["orders:create", "orders:ocd"]);
    }
    if sub.starts_with("/dedicated/products/") && sub.ends_with("/quote") {
        return RouteRule::AnyOf(&["orders:create"]);
    }
    if sub.starts_with("/invoices/") && (sub.ends_with("/create-payment-intent") || sub.ends_with("/pay")) {
        return RouteRule::AnyOf(&["billing:pay"]);
    }
    RouteRule::Deny
}

/// True when the request is allowed for a key with these grants.
pub fn is_authorized(method: &Method, storefront_subpath: &str, grants: &[String]) -> bool {
    match route_rule(method, storefront_subpath) {
        RouteRule::Deny => false,
        RouteRule::AnyKey => true,
        RouteRule::AnyOf(needed) => {
            let perms = expand_grants(grants);
            needed.iter().any(|p| perms.contains(p))
        }
    }
}

/// True when the key's grants allow ordering this product category.
/// `orders:create` allows any product; `orders:ocd` only OCD products.
/// Redacts values a key without `ocd:manage` must not read: OCD environment
/// variable values (often passwords and tokens) and inline Compose files.
/// Variable names stay visible so read-only tooling can still describe the app.
pub fn redact_service_config_for_key(config: &mut serde_json::Value, grants: &[String]) {
    if expand_grants(grants).contains("ocd:manage") {
        return;
    }
    let Some(obj) = config.as_object_mut() else {
        return;
    };
    if let Some(env) = obj.get_mut("env").and_then(|v| v.as_object_mut()) {
        for value in env.values_mut() {
            *value = serde_json::Value::String("[redacted]".into());
        }
    }
    if obj.contains_key("custom_compose_yaml") {
        obj.insert(
            "custom_compose_yaml".into(),
            serde_json::Value::String("[redacted: needs ocd:manage]".into()),
        );
    }
}

/// Redacts shared environment values on an OCD group for callers without `ocd:manage`
/// (including `ocd:read`-only API keys and impersonating staff).
pub fn redact_ocd_group_shared_env(shared_env: &mut serde_json::Value) {
    if let Some(obj) = shared_env.as_object_mut() {
        for value in obj.values_mut() {
            *value = serde_json::Value::String("[redacted]".into());
        }
    }
}

pub fn may_order_category(grants: &[String], product_category: &str, product_provider: &str) -> bool {
    let perms = expand_grants(grants);
    if perms.contains("orders:create") {
        return true;
    }
    perms.contains("orders:ocd") && is_ocd_product(product_category, product_provider)
}

/// OCD products are catalogued under the `odp` category (provider `ocd_engine`/`pelican`).
pub fn is_ocd_product(category: &str, provider: &str) -> bool {
    let c = category.to_ascii_lowercase();
    let p = provider.to_ascii_lowercase();
    c == "odp" || c == "ocd" || p == "ocd_engine" || p == "pelican" || p == "odp"
}

fn gateway_secret() -> Option<&'static str> {
    static SECRET: OnceLock<Option<String>> = OnceLock::new();
    SECRET
        .get_or_init(|| {
            std::env::var("MCP_GATEWAY_SECRET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| s.len() >= 32)
        })
        .as_deref()
}

/// Whether the hosted MCP server can prove itself. Tokens for MCP clients work nowhere else, so
/// without it nobody can get one.
pub fn mcp_gateway_ready() -> bool {
    gateway_secret().is_some()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True when the request carries the hosted MCP server's gateway secret.
/// Without a configured `MCP_GATEWAY_SECRET` (32+ chars) no request counts as MCP.
pub fn is_mcp_gateway_request(header_value: Option<&str>) -> bool {
    is_mcp_gateway_request_with(header_value, gateway_secret())
}

pub fn is_mcp_gateway_request_with(header_value: Option<&str>, secret: Option<&str>) -> bool {
    match (header_value.map(str::trim), secret) {
        (Some(v), Some(s)) if !v.is_empty() => constant_time_eq(v.as_bytes(), s.as_bytes()),
        _ => false,
    }
}

/// True when a key with these channels may be used on this request.
pub fn channel_allowed(channels: &[String], via_mcp: bool) -> bool {
    let want = if via_mcp { "mcp" } else { "api" };
    channels.iter().any(|c| c == want)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn legacy_bundles_keep_their_behaviour() {
        let read = g(&["read"]);
        assert!(is_authorized(&Method::GET, "/services", &read));
        assert!(is_authorized(&Method::GET, "/profile", &read));
        assert!(is_authorized(&Method::GET, "/api-keys", &read));
        assert!(!is_authorized(&Method::GET, "/ocd/export", &read));
        assert!(!is_authorized(&Method::GET, "/ocd/instances/1/files", &read));
        assert!(!is_authorized(&Method::GET, "/ocd/instances/1/variables", &read));
        assert!(!is_authorized(&Method::GET, "/ocd/instances/1/schedules", &read));
        assert!(!is_authorized(&Method::GET, "/ocd/instances/1/files/content", &read));
        assert!(!is_authorized(&Method::POST, "/services/1/start", &read));
        assert!(!is_authorized(&Method::POST, "/orders", &read));

        let services = g(&["services"]);
        assert!(is_authorized(&Method::GET, "/billing", &services));
        assert!(is_authorized(&Method::GET, "/ocd/export", &services));
        assert!(is_authorized(&Method::GET, "/ocd/instances/1/files", &services));
        assert!(is_authorized(&Method::POST, "/services/1/start", &services));
        assert!(is_authorized(&Method::PUT, "/ocd/instances/1/env", &services));
        assert!(!is_authorized(&Method::POST, "/ocd/domains/addon", &services));
        assert!(!is_authorized(&Method::POST, "/tickets", &services));
        assert!(!is_authorized(&Method::POST, "/orders", &services));

        let support = g(&["support"]);
        assert!(is_authorized(&Method::GET, "/tickets", &support));
        assert!(is_authorized(&Method::POST, "/tickets/1/messages", &support));
        assert!(!is_authorized(&Method::GET, "/profile", &support));
        assert!(!is_authorized(&Method::GET, "/billing", &support));

        let full = g(&["full"]);
        assert!(is_authorized(&Method::POST, "/orders", &full));
        assert!(is_authorized(&Method::POST, "/ocd/domains/addon", &full));
        assert!(!is_authorized(&Method::GET, "/services/1/credentials", &full));
        assert!(!is_authorized(&Method::POST, "/services/1/ipmi", &full));
        for (method, part) in [
            (Method::GET, "server/access"),
            (Method::POST, "server/rescue"),
            (Method::DELETE, "server/rescue"),
            (Method::POST, "server/root-password"),
            (Method::POST, "storage/password"),
            (Method::PUT, "storage/keys"),
        ] {
            assert!(!is_authorized(&method, &format!("/services/1/{part}"), &full), "{part}");
        }
        assert!(is_authorized(&Method::PUT, "/services/1/server/reverse-dns", &full));
        assert!(is_authorized(&Method::DELETE, "/services/1/server/snapshots/7", &full));
        assert!(is_authorized(&Method::GET, "/services/1/server", &full));
        for (method, part) in [(Method::GET, "files"), (Method::GET, "shares"), (Method::POST, "shares"), (Method::DELETE, "shares/2")] {
            let sub = format!("/services/1/storage/{part}");
            assert!(is_authorized(&method, &sub, &g(&["services:manage"])), "{part}");
            assert!(!is_authorized(&method, &sub, &g(&["services:read", "services:power"])), "{part}");
        }
        assert!(!is_authorized(&Method::POST, "/api-keys", &full));
        assert!(!is_authorized(&Method::PUT, "/profile", &full));
        assert!(!is_authorized(&Method::GET, "/orders/checkouts/1", &full));
        assert!(!is_authorized(
            &Method::POST,
            "/ocd/instances/1/databases/2/reset-password",
            &full
        ));
        assert!(!is_authorized(&Method::GET, "/ocd/instances/1/databases/2/password", &full));
        for (method, sub) in [(Method::GET, "/ocd/shared"), (Method::POST, "/ocd/shared/1"), (Method::GET, "/ocd/instances/1/guests"), (Method::PUT, "/ocd/instances/1/guests/2"), (Method::GET, "/ocd/instances/1/panel-activity"), (Method::PUT, "/ocd/instances/1/web-login"), (Method::GET, "/services/events"), (Method::POST, "/ocd/moves")] {
            assert!(!is_authorized(&method, sub, &full), "{sub}");
        }
        assert!(is_authorized(&Method::GET, "/ocd/instances/1/databases", &full));
    }

    #[test]
    fn numbers_in_links_never_change() {
        let bits = [
            ("account:read", 1), ("services:read", 2), ("services:power", 4), ("services:manage", 8),
            ("ocd:read", 16), ("ocd:manage", 32), ("orders:ocd", 64), ("orders:create", 128),
            ("billing:read", 256), ("billing:pay", 512), ("tickets:read", 1024), ("tickets:write", 2048),
        ];
        for (name, bit) in bits {
            assert_eq!(as_number(&g(&[name])), bit, "{name}");
        }
        assert_eq!(as_number(&g(&["billing:read", "services:read", "services:power"])), 262);
        assert_eq!(as_number(&g(&["nonsense"])), 0);
    }

    #[test]
    fn only_a_person_lets_an_app_in() {
        let full = g(&["full"]);
        for (method, path) in [(Method::GET, "/api-keys/request"), (Method::POST, "/api-keys/request/allow"), (Method::POST, "/api-keys/request/refuse")] {
            assert!(!is_authorized(&method, path, &full), "{path}");
        }
    }

    #[test]
    fn granular_permissions_are_least_privilege() {
        let order_ocd = g(&["orders:ocd"]);
        assert!(is_authorized(&Method::POST, "/orders", &order_ocd));
        assert!(is_authorized(&Method::GET, "/catalog", &order_ocd));
        assert!(is_authorized(&Method::GET, "/ocd/apps/postgres", &order_ocd));
        // Public catalog routes stay public for every key, whatever its permissions.
        assert!(is_authorized(&Method::GET, "/ocd/games", &g(&["tickets:read"])));
        assert!(is_authorized(&Method::POST, "/ocd/parse-compose", &order_ocd));
        assert!(!is_authorized(&Method::GET, "/services", &order_ocd));
        assert!(!is_authorized(&Method::POST, "/services/1/stop", &order_ocd));
        assert!(!is_authorized(&Method::POST, "/dedicated/products/1/quote", &order_ocd));

        let power = g(&["services:power"]);
        assert!(is_authorized(&Method::POST, "/services/1/restart", &power));
        assert!(is_authorized(&Method::POST, "/services/1/kill", &power));
        assert!(!is_authorized(&Method::POST, "/services/1/reinstall", &power));
        assert!(!is_authorized(&Method::DELETE, "/services/1", &power));
        assert!(!is_authorized(&Method::GET, "/services", &power));

        let manage = g(&["services:manage"]);
        assert!(is_authorized(&Method::POST, "/services/1/cancel", &manage));
        assert!(is_authorized(&Method::DELETE, "/services/1", &manage));
        assert!(is_authorized(&Method::PATCH, "/services/1", &manage));
        assert!(!is_authorized(&Method::PATCH, "/services/1", &power));
        assert!(!is_authorized(&Method::PATCH, "/services/1", &g(&["services:read"])));

        let none_needed = g(&["tickets:read"]);
        assert!(is_authorized(&Method::GET, "/api-keys/self", &none_needed));
        assert!(is_authorized(&Method::POST, "/orders/coupon-preview", &g(&["orders:ocd"])));
        assert!(!is_authorized(&Method::POST, "/orders/coupon-preview", &g(&["services:read"])));
        assert!(!is_authorized(&Method::GET, "/api-keys", &none_needed));
        assert!(!is_authorized(&Method::GET, "/unknown-route", &g(&["full"])));
    }

    #[test]
    fn keys_cannot_start_order_payments() {
        let full = vec!["full".to_string()];
        assert!(!is_authorized(&Method::POST, "/api/storefront/orders/create-payment-intent", &full));
        assert!(is_authorized(&Method::POST, "/api/storefront/orders", &full));
    }

    #[test]
    fn env_values_are_redacted_without_ocd_manage() {
        let mut cfg = serde_json::json!({
            "app_slug": "ghost",
            "env": { "DB_PASSWORD": "hunter2", "URL": "https://x" },
            "custom_compose_yaml": "services: {}"
        });
        redact_service_config_for_key(&mut cfg, &["services:read".to_string()]);
        assert_eq!(cfg["env"]["DB_PASSWORD"], "[redacted]");
        assert_eq!(cfg["env"]["URL"], "[redacted]");
        assert_eq!(cfg["app_slug"], "ghost");
        assert!(cfg["custom_compose_yaml"].as_str().unwrap().starts_with("[redacted"));

        let mut cfg2 = serde_json::json!({ "env": { "DB_PASSWORD": "hunter2" } });
        redact_service_config_for_key(&mut cfg2, &["ocd:manage".to_string()]);
        assert_eq!(cfg2["env"]["DB_PASSWORD"], "hunter2");
        let mut cfg3 = cfg2.clone();
        redact_service_config_for_key(&mut cfg3, &["full".to_string()]);
        assert_eq!(cfg3["env"]["DB_PASSWORD"], "hunter2");
    }

    #[test]
    fn order_category_narrowing() {
        assert!(may_order_category(&g(&["orders:ocd"]), "odp", "ocd_engine"));
        assert!(!may_order_category(&g(&["orders:ocd"]), "dedicated", "reliablesite"));
        assert!(!may_order_category(&g(&["orders:ocd"]), "storage", "sftpgo"));
        assert!(may_order_category(&g(&["orders:create"]), "dedicated", "reliablesite"));
        assert!(may_order_category(&g(&["full"]), "storage", "sftpgo"));
        assert!(!may_order_category(&g(&["services"]), "odp", "ocd_engine"));
    }

    #[test]
    fn normalization_and_channels() {
        assert_eq!(normalize_grants(None).unwrap(), vec!["full"]);
        assert_eq!(
            normalize_grants(Some(&g(&["orders:ocd", "OCD:READ", "orders:ocd"]))).unwrap(),
            vec!["ocd:read", "orders:ocd"]
        );
        assert_eq!(normalize_grants(Some(&g(&["read", "full"]))).unwrap(), vec!["full"]);
        assert!(normalize_grants(Some(&[])).is_err());
        assert!(normalize_grants(Some(&g(&["admin"]))).is_err());

        assert_eq!(normalize_channels(None).unwrap(), vec!["api", "mcp"]);
        assert_eq!(normalize_channels(Some(&g(&["MCP"]))).unwrap(), vec!["mcp"]);
        assert!(normalize_channels(Some(&[])).is_err());
        assert!(normalize_channels(Some(&g(&["ssh"]))).is_err());

        assert!(channel_allowed(&g(&["mcp"]), true));
        assert!(!channel_allowed(&g(&["mcp"]), false));
        assert!(!channel_allowed(&g(&["api"]), true));
    }

    #[test]
    fn gateway_secret_comparison() {
        let s = "0123456789abcdef0123456789abcdef";
        assert!(is_mcp_gateway_request_with(Some(s), Some(s)));
        assert!(!is_mcp_gateway_request_with(Some("wrong"), Some(s)));
        assert!(!is_mcp_gateway_request_with(None, Some(s)));
        assert!(!is_mcp_gateway_request_with(Some(s), None));
        assert!(!is_mcp_gateway_request_with(Some(""), Some("")));
    }
}
