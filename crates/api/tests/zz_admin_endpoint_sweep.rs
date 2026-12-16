//! LOCAL ONLY. Calls every CAMOS (`/api/admin/*`) GET endpoint listed in the OpenAPI spec as an
//! Owner, against the demo database `vaultscope_camos_dev` (see `zz_dev_seed.rs` and
//! `zz_dev_showcase.rs`), and reports every response that is a 5xx or not JSON. Path parameters are
//! filled with real ids from that database. Run:
//!   cargo test -p vaultscope-api --test zz_admin_endpoint_sweep -- --ignored --nocapture

mod common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use chrono::Utc;
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

const DB_URL: &str = "postgres://postgres:postgres@localhost:5432/vaultscope_camos_dev";

async fn first_id(pool: &sqlx::PgPool, sql: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>(sql).fetch_optional(pool).await.ok().flatten()
}

/// Keys of a JSON response, nested one level into objects and the first item of arrays.
fn shape(v: &Value, depth: usize) -> String {
    let pad = "  ".repeat(depth + 1);
    match v {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| {
                let kind = match v {
                    Value::Null => "null".to_string(),
                    Value::Bool(_) => "bool".into(),
                    Value::Number(_) => "num".into(),
                    Value::String(_) => "str".into(),
                    Value::Array(a) => format!("array[{}]", a.len()),
                    Value::Object(_) => "object".into(),
                };
                let nested = match v {
                    Value::Object(_) if depth < 2 => format!("\n{}", shape(v, depth + 1)),
                    Value::Array(a) if depth < 2 && a.first().is_some_and(|f| f.is_object()) => format!("\n{}", shape(&a[0], depth + 1)),
                    _ => String::new(),
                };
                format!("{pad}{k}: {kind}{nested}")
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Array(a) => match a.first() {
            Some(first) => format!("{pad}[{} items]\n{}", a.len(), shape(first, depth)),
            None => format!("{pad}[]"),
        },
        other => format!("{pad}{other}"),
    }
}

#[tokio::test]
#[ignore]
async fn sweep_admin_get_endpoints() {
    let pool = sqlx::PgPool::connect(DB_URL).await.expect("seed vaultscope_camos_dev first");
    vaultscope_db::run_migrations(&pool).await.unwrap();
    let mut config = common::test_config();
    config.database_url = DB_URL.into();
    let (ticket_bus, _) = tokio::sync::broadcast::channel(16);
    let state = vaultscope_api::state::AppState {
        db: pool.clone(),
        config: Arc::new(config),
        csrf_config: axum_csrf::CsrfConfig::default(),
        redis: None,
        ticket_bus,
        sse_tickets: vaultscope_api::state::new_sse_tickets(),
        impersonation_codes: vaultscope_api::state::new_impersonation_codes(),
    };

    let (staff_id, auth_version): (Uuid, i64) = sqlx::query_as(
        "SELECT s.id, s.auth_version FROM staff s JOIN roles r ON r.id = s.role_id
         WHERE '*' = ANY(r.permissions) ORDER BY s.created_at LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("an Owner staff row");
    let token = jwt::sign(
        &Claims {
            sub: staff_id,
            email: "owner@camos.local".into(),
            role: "admin".into(),
            audience: Audience::Admin,
            iat: Utc::now().timestamp(),
            exp: jwt::new_expiry(),
            auth_version: Some(auth_version),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap();
    let app = vaultscope_api::routes::build_router(state.clone());

    let spec_resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/openapi.json").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let spec: Value = serde_json::from_slice(&to_bytes(spec_resp.into_body(), 1 << 24).await.unwrap()).unwrap();

    // Real ids per table, picked by path parameter context.
    let ids: Vec<(&str, Option<String>)> = vec![
        ("customers", first_id(&pool, "SELECT id::text FROM customers ORDER BY created_at DESC LIMIT 1").await),
        ("services", first_id(&pool, "SELECT id::text FROM services ORDER BY created_at DESC LIMIT 1").await),
        ("invoices", first_id(&pool, "SELECT id::text FROM invoices ORDER BY created_at DESC LIMIT 1").await),
        ("tickets", first_id(&pool, "SELECT id::text FROM tickets ORDER BY created_at DESC LIMIT 1").await),
        ("blog", first_id(&pool, "SELECT id::text FROM blog_posts LIMIT 1").await),
        ("coupons", first_id(&pool, "SELECT id::text FROM coupons LIMIT 1").await),
        ("products", first_id(&pool, "SELECT id::text FROM products LIMIT 1").await),
        ("partners", first_id(&pool, "SELECT id::text FROM partners LIMIT 1").await),
        ("staff", Some(staff_id.to_string())),
        ("jobs", first_id(&pool, "SELECT id::text FROM jobs LIMIT 1").await),
        ("departments", first_id(&pool, "SELECT id::text FROM departments LIMIT 1").await),
        ("email-templates", first_id(&pool, "SELECT id::text FROM email_templates LIMIT 1").await),
        ("email-logs", first_id(&pool, "SELECT id::text FROM email_log LIMIT 1").await),
        ("mailboxes", first_id(&pool, "SELECT id::text FROM mailboxes LIMIT 1").await),
        ("tax-rates", first_id(&pool, "SELECT id::text FROM tax_rates LIMIT 1").await),
        ("service-forms", first_id(&pool, "SELECT id::text FROM service_forms LIMIT 1").await),
        ("internal-tools", first_id(&pool, "SELECT id::text FROM internal_tools LIMIT 1").await),
        ("templates", first_id(&pool, "SELECT id::text FROM ocd_app_templates LIMIT 1").await),
        ("webhooks", first_id(&pool, "SELECT id::text FROM webhooks LIMIT 1").await),
        ("providers", first_id(&pool, "SELECT id::text FROM providers LIMIT 1").await),
        ("pricing-changes", first_id(&pool, "SELECT id::text FROM pricing_changes LIMIT 1").await),
    ];
    let product_id = ids.iter().find(|(k, _)| *k == "products").and_then(|(_, v)| v.clone());

    let mut paths: Vec<String> = spec["paths"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(p, ops)| p.starts_with("/api/admin") && ops.get("get").is_some())
        .map(|(p, _)| p.clone())
        .collect();
    paths.sort();

    let mut failures = Vec::new();
    let mut shapes = String::new();
    for path in &paths {
        if path.ends_with("/events") || path.contains("/export") && path.contains("csv") {
            // SSE streams never finish; CSV exports are checked by status only below.
        }
        let mut url = path.clone();
        let segments: Vec<&str> = path.split('/').collect();
        for (i, seg) in segments.iter().enumerate() {
            if seg.starts_with('{') {
                let name = seg.trim_matches(|c| c == '{' || c == '}');
                let parent = if i > 0 { segments[i - 1] } else { "" };
                let value = if name == "product_id" {
                    product_id.clone()
                } else {
                    ids.iter().find(|(k, _)| *k == parent).and_then(|(_, v)| v.clone())
                }
                .unwrap_or_else(|| Uuid::nil().to_string());
                url = url.replacen(seg, &value, 1);
            }
        }
        if path.ends_with("/events") {
            println!("SKIP  {url} (SSE)");
            continue;
        }
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&url)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let ctype = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = to_bytes(resp.into_body(), 1 << 26).await.unwrap_or_default();
        let snippet: String = String::from_utf8_lossy(&body).chars().take(220).collect();
        let tag = if status.is_server_error() { "FAIL" } else if status.is_client_error() { "4xx " } else { "ok  " };
        println!("{tag} {} {url} [{ctype}] {}", status.as_u16(), if status.is_success() { String::new() } else { snippet.clone() });
        if status.is_server_error() {
            failures.push(format!("{} {url}: {snippet}", status.as_u16()));
        }
        if status.is_success() {
            if let Ok(json) = serde_json::from_slice::<Value>(&body) {
                shapes.push_str(&format!("{path}\n{}\n", shape(&json, 0)));
            }
        }
    }
    if let Ok(out) = std::env::var("SWEEP_SHAPES_OUT") {
        std::fs::write(out, &shapes).unwrap();
    }
    println!("\n{} admin GET endpoints, {} server errors", paths.len(), failures.len());
    for f in &failures {
        println!("  {f}");
    }
}

/// Creates the Storefront account `zz_dev_showcase.rs` fills, if the dev database lacks it.
#[tokio::test]
#[ignore]
async fn create_showcase_tester() {
    let pool = sqlx::PgPool::connect(DB_URL).await.unwrap();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, country)
         SELECT $1, 'customer_' || $1::text, 'tester', 'Test Customer', 'tester@vaultscope.de', 'active', true, 'DE'
         WHERE NOT EXISTS (SELECT 1 FROM customers WHERE email = 'tester@vaultscope.de')",
    )
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await
    .unwrap();
}

/// Prints each row of the query in `SWEEP_SQL` (run against the dev database) as JSON.
#[tokio::test]
#[ignore]
async fn run_sql() {
    let pool = sqlx::PgPool::connect(DB_URL).await.unwrap();
    let sql = std::env::var("SWEEP_SQL").expect("SWEEP_SQL");
    let rows: Vec<Value> = sqlx::query_scalar(&format!("SELECT to_jsonb(q) FROM ({sql}) q"))
        .fetch_all(&pool)
        .await
        .unwrap();
    for r in rows {
        println!("ROW {r}");
    }
}
