use serde::Serialize;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "VaultScope API (VAMOS)",
        version = "0.1.0",
        description = "VaultScope backend REST API covering authentication, customer storefront portal, webhooks, and CAMOS administration."
    ),
    modifiers(&SecurityAddon)
)]
pub struct ApiDoc;

pub struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(
                    Http::builder()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT or vs_live_ API Key")
                        .description(Some(
                            "Authenticate with an interactive JWT or a scoped customer API key (vs_live_...).",
                        ))
                        .build(),
                ),
            );
            components.add_security_scheme(
                "csrf_token",
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("x-csrf-token"))),
            );
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Serialize, ToSchema)]
pub struct OkResponse {
    pub ok: bool,
}

#[derive(Serialize, ToSchema)]
pub struct OkMessageResponse {
    pub ok: bool,
    pub message: String,
}

#[derive(Serialize, ToSchema)]
pub struct DeletedResponse {
    pub deleted: bool,
}

#[derive(Serialize, ToSchema)]
pub struct SuccessResponse {
    pub success: bool,
}

#[derive(Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
}

#[derive(Serialize, ToSchema)]
pub struct CsrfTokenResponse {
    pub token: String,
}

#[allow(dead_code)]
#[derive(ToSchema)]
pub struct BinaryFileUpload {
    #[schema(value_type = String, format = Binary)]
    pub file: Vec<u8>,
}

// ── Public customer API spec ────────────────────────────────────────────────

/// Where the public customer API spec is served, in every environment.
pub const PUBLIC_SPEC_PATH: &str = "/api/openapi/storefront.json";

const PUBLIC_SPEC_DESCRIPTION: &str = "The VaultScope customer REST API. \
Authenticate with `Authorization: Bearer vs_live_...`; create keys at https://vaultscope.de/dashboard/api. \
Each operation lists the key permission it needs in `x-required-permission` \
(`none` = public, `any key` = any valid key). Routes a key can never call \
(credentials, IPMI, console, account and key changes) are left out. \
Guides: https://vaultscope.de/docs/api";

fn http_method(name: &str) -> Option<axum::http::Method> {
    use axum::http::Method;
    Some(match name {
        "get" => Method::GET,
        "post" => Method::POST,
        "put" => Method::PUT,
        "patch" => Method::PATCH,
        "delete" => Method::DELETE,
        "head" => Method::HEAD,
        "options" => Method::OPTIONS,
        _ => return None,
    })
}

/// Storefront routes that exist but are not part of the key-callable public API.
fn is_internal_storefront_path(path: &str) -> bool {
    let sub = path.strip_prefix("/api/storefront").unwrap_or(path);
    sub == "/meta"
        || sub.starts_with("/meta/")
        || sub.starts_with("/ocd/domains/ingress-sync")
        || sub.starts_with("/ocd/domains/tls-ask")
        // SSE streams authenticate with a single-use browser ticket, not a key.
        || sub.ends_with("/events")
}

fn collect_refs(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if k == "$ref" {
                    if let Some(s) = v.as_str() {
                        out.push(s.to_string());
                    }
                } else {
                    collect_refs(v, out);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_refs(v, out)),
        _ => {}
    }
}

/// Derives the public customer API spec from the full spec: only `/api/storefront/*`
/// operations an API key may call (per `permissions::route_rule`), each tagged with the
/// permission it needs, and only the components those operations reference. Admin, auth and
/// internal routes, and every schema only they use, are dropped.
pub fn public_storefront_spec(full: &serde_json::Value) -> serde_json::Value {
    use crate::auth::permissions::{route_rule, RouteRule};
    use serde_json::{json, Map, Value};
    use std::collections::BTreeSet;

    let mut paths = Map::new();
    let mut tags_used = BTreeSet::new();
    if let Some(src) = full.get("paths").and_then(Value::as_object) {
        for (path, item) in src {
            if !path.starts_with("/api/storefront/") || is_internal_storefront_path(path) {
                continue;
            }
            let Some(item) = item.as_object() else { continue };
            let mut kept = Map::new();
            let mut has_operation = false;
            for (key, op) in item {
                let Some(method) = http_method(key) else {
                    // Path-level fields such as shared `parameters`.
                    kept.insert(key.clone(), op.clone());
                    continue;
                };
                let rule = route_rule(&method, path);
                if rule == RouteRule::Deny {
                    continue;
                }
                let mut op = op.clone();
                if let Some(o) = op.as_object_mut() {
                    let authenticated = o.contains_key("security");
                    let permission = match rule {
                        _ if !authenticated => "none".to_string(),
                        RouteRule::AnyOf(p) => p.join(" | "),
                        _ => "any key".to_string(),
                    };
                    if authenticated {
                        // Keys skip the CSRF check, so only the bearer scheme applies.
                        o.insert("security".into(), json!([{ "bearer_auth": [] }]));
                    }
                    o.insert("x-required-permission".into(), json!(permission));
                    if let Some(tags) = o.get("tags").and_then(Value::as_array) {
                        tags_used.extend(tags.iter().filter_map(Value::as_str).map(str::to_string));
                    }
                }
                kept.insert(key.clone(), op);
                has_operation = true;
            }
            if has_operation {
                paths.insert(path.clone(), Value::Object(kept));
            }
        }
    }

    // Keep only components reachable from the kept operations.
    let src_components = full.get("components").cloned().unwrap_or_else(|| json!({}));
    let mut components = Map::new();
    let mut pending = Vec::new();
    collect_refs(&Value::Object(paths.clone()), &mut pending);
    let mut seen = BTreeSet::new();
    while let Some(reference) = pending.pop() {
        if !seen.insert(reference.clone()) {
            continue;
        }
        let Some(rest) = reference.strip_prefix("#/components/") else { continue };
        let Some((kind, name)) = rest.split_once('/') else { continue };
        let Some(def) = src_components.get(kind).and_then(|k| k.get(name)) else { continue };
        collect_refs(def, &mut pending);
        if let Some(bucket) = components
            .entry(kind.to_string())
            .or_insert_with(|| json!({}))
            .as_object_mut()
        {
            bucket.insert(name.to_string(), def.clone());
        }
    }
    components.insert(
        "securitySchemes".into(),
        json!({
            "bearer_auth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "vs_live_ API key",
                "description": "A customer API key (vs_live_...). The key's permissions decide which operations it may call."
            }
        }),
    );

    let tags: Vec<Value> = full
        .get("tags")
        .and_then(Value::as_array)
        .map(|all| {
            all.iter()
                .filter(|t| t.get("name").and_then(Value::as_str).is_some_and(|n| tags_used.contains(n)))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let mut spec = json!({
        "openapi": full.get("openapi").cloned().unwrap_or_else(|| json!("3.1.0")),
        "info": {
            "title": "VaultScope Customer API",
            "version": full.pointer("/info/version").cloned().unwrap_or_else(|| json!("0.1.0")),
            "description": PUBLIC_SPEC_DESCRIPTION,
        },
        "servers": [{ "url": "https://api.vaultscope.de", "description": "Production" }],
        "paths": paths,
        "components": components,
    });
    if !tags.is_empty() {
        spec["tags"] = Value::Array(tags);
    }
    spec
}

#[cfg(test)]
mod public_spec_tests {
    use super::*;
    use serde_json::json;

    fn full_spec() -> serde_json::Value {
        json!({
            "openapi": "3.1.0",
            "info": { "title": "x", "version": "9.9.9" },
            "tags": [{ "name": "Storefront Services" }, { "name": "Admin" }],
            "paths": {
                "/api/admin/customers": { "get": { "tags": ["Admin"], "security": [{ "bearer_auth": [] }] } },
                "/api/auth/login": { "post": {} },
                "/api/storefront/catalog": { "get": { "responses": {} } },
                "/api/storefront/services/{id}": {
                    "get": {
                        "tags": ["Storefront Services"],
                        "security": [{ "bearer_auth": [] }, { "csrf_token": [] }],
                        "responses": { "200": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Service" } } } } }
                    },
                    "delete": { "security": [{ "bearer_auth": [] }] }
                },
                "/api/storefront/services/{id}/credentials": { "get": { "security": [{ "bearer_auth": [] }] } },
                "/api/storefront/ocd/domains/ingress-sync": { "get": {} },
                "/api/storefront/tickets/{id}/events": { "get": { "security": [{ "bearer_auth": [] }] } },
                "/api/storefront/api-keys": { "post": { "security": [{ "bearer_auth": [] }] } }
            },
            "components": {
                "schemas": {
                    "Service": { "properties": { "plan": { "$ref": "#/components/schemas/Plan" } } },
                    "Plan": { "type": "object" },
                    "AdminOnly": { "type": "object" }
                }
            }
        })
    }

    #[test]
    fn keeps_only_key_callable_storefront_operations() {
        let spec = public_storefront_spec(&full_spec());
        let paths = spec["paths"].as_object().unwrap();
        let mut names: Vec<_> = paths.keys().cloned().collect();
        names.sort();
        assert_eq!(names, vec!["/api/storefront/catalog", "/api/storefront/services/{id}"]);

        let svc = &paths["/api/storefront/services/{id}"];
        assert_eq!(svc["get"]["x-required-permission"], "services:read");
        assert_eq!(svc["delete"]["x-required-permission"], "services:manage");
        assert_eq!(svc["get"]["security"], json!([{ "bearer_auth": [] }]));
        assert_eq!(paths["/api/storefront/catalog"]["get"]["x-required-permission"], "none");
        assert!(paths["/api/storefront/catalog"]["get"].get("security").is_none());
    }

    #[test]
    fn prunes_unreferenced_components_and_tags() {
        let spec = public_storefront_spec(&full_spec());
        let schemas = spec["components"]["schemas"].as_object().unwrap();
        assert!(schemas.contains_key("Service"));
        assert!(schemas.contains_key("Plan"), "transitive refs are kept");
        assert!(!schemas.contains_key("AdminOnly"));
        assert!(spec["components"]["securitySchemes"].get("csrf_token").is_none());
        assert_eq!(spec["tags"], json!([{ "name": "Storefront Services" }]));
        assert_eq!(spec["info"]["version"], "9.9.9");
    }
}
