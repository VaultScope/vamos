//! Game servers' VaultScope subdomains: they point at the game node (A, plus SRV for Minecraft),
//! are never served by the HTTPS ingress, and can be made the server's main address.

mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

fn claims(sub: Uuid, email: &str) -> Claims {
    Claims {
        sub,
        email: email.to_string(),
        role: "customer".to_string(),
        audience: Audience::Storefront,
        iat: chrono::Utc::now().timestamp(),
        exp: jwt::new_expiry(),
        auth_version: Some(1),
        jti: None,
    }
}

async fn csrf(app: &Router) -> (String, String) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    (cookie, body["token"].as_str().unwrap().to_string())
}

async fn send(app: &Router, method: Method, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let (cookie, csrf) = csrf(app).await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn ingress_domains(app: &Router, token: &str) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/storefront/ocd/domains/ingress-sync?format=caddy&on_demand=false")
                .header("x-ingress-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    String::from_utf8(to_bytes(resp.into_body(), 1 << 22).await.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn game_subdomain_points_at_the_node_with_srv_and_skips_ingress() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let ingress_token = match state.config.ocd_ingress_sync_token(Some(&pool)).await {
        Some(t) => t,
        None => {
            std::env::set_var("OCD_INGRESS_SYNC_TOKEN", "game-domain-ingress-token-0123456789");
            "game-domain-ingress-token-0123456789".to_string()
        }
    };
    let secret = state.config.jwt_secret.clone();
    let app = vaultscope_api::routes::build_router(state);

    let cust = Uuid::now_v7();
    let tag = cust.simple().to_string()[20..].to_string();
    let email = format!("gamedns-{tag}@test.local");
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Game DNS', $4, 'active', true, 1)",
    )
    .bind(cust)
    .bind(format!("cust_gamedns_{tag}"))
    .bind(format!("u_gamedns_{tag}"))
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();
    let token = jwt::sign(&claims(cust, &email), &secret).unwrap();

    // The Minecraft templates carry the SRV service (migration 0082).
    let srv_service: Option<String> = sqlx::query_scalar(
        "SELECT compose_template->'game'->>'srv' FROM ocd_app_templates WHERE slug = 'game-minecraft-paper'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(srv_service.as_deref(), Some("_minecraft._tcp"));

    let prod = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'gameserver', 'ocd_engine', 'game', '{}'::jsonb, 1, 6, 0, -1, 0, 'monthly', true)",
    )
    .bind(prod)
    .bind(format!("Game DNS {tag}"))
    .execute(&pool)
    .await
    .unwrap();
    // A port of its own per run: service_ports is unique on (ip, port).
    let alloc_id = i64::from_str_radix(&tag[..8], 16).unwrap() + 900_000_000;
    let port = 20_000 + (alloc_id % 40_000) as i32;
    let endpoint = format!("203.0.113.50:{port}");
    let svc = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, ip, hostname, ocd_template_slug)
         VALUES ($1, $2, $3, 'Survival', 'running', 'pelican-1:abc', 6, now() + interval '20 days',
                 $4, $4, 'game-minecraft-paper')",
    )
    .bind(svc)
    .bind(cust)
    .bind(prod)
    .bind(&endpoint)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO service_ports (service_id, pelican_allocation_id, node_id, ip, port, role, is_primary)
         VALUES ($1, $2, 1, '203.0.113.50', $3, 'game', true)",
    )
    .bind(svc)
    .bind(alloc_id)
    .bind(port)
    .execute(&pool)
    .await
    .unwrap();

    let prefix = format!("mc-{tag}");
    let fqdn = format!("{prefix}.vaultscope.dev");
    let (status, body) = send(
        &app,
        Method::POST,
        "/api/storefront/ocd/domains",
        &token,
        // A requested port is ignored: a game's name always leads to its game port.
        json!({ "service_id": svc, "domain_type": "vaultscope_subdomain", "domain": prefix, "target_port": 8080 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["domain"], fqdn);
    assert_eq!(body["routing_mode"], "game");
    assert_eq!(body["srv_service"], "_minecraft._tcp");
    assert_eq!(body["routing_target"], endpoint);
    assert_eq!(body["target_port"], port);
    let domain_id = body["id"].as_str().unwrap().to_string();

    // Without Cloudflare in tests the records are not created yet, so it can't be the main address.
    let (status, _) = send(&app, Method::POST, &format!("/api/storefront/ocd/domains/{domain_id}/primary"), &token, json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    sqlx::query("UPDATE ocd_domains SET dns_verified = true, tls_status = 'active' WHERE id = $1::uuid")
        .bind(&domain_id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = send(&app, Method::POST, &format!("/api/storefront/ocd/domains/{domain_id}/primary"), &token, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let hostname: String = sqlx::query_scalar("SELECT hostname FROM services WHERE id = $1")
        .bind(svc)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(hostname, fqdn);

    // Verified and routable, but a game name is never put behind the HTTPS ingress.
    assert!(!ingress_domains(&app, &ingress_token).await.contains(&fqdn));

    // Another customer can't touch it.
    let other = Uuid::now_v7();
    let (status, _) = send(
        &app,
        Method::POST,
        &format!("/api/storefront/ocd/domains/{domain_id}/primary"),
        &jwt::sign(&claims(other, "nobody@test.local"), &secret).unwrap(),
        json!({}),
    )
    .await;
    assert!(status == StatusCode::NOT_FOUND || status == StatusCode::UNAUTHORIZED, "{status}");
}
