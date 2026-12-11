mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36";

fn token(state: &vaultscope_api::state::AppState, sub: Uuid, email: &str, admin: bool) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: email.to_string(),
            role: if admin { "admin".into() } else { "customer".into() },
            audience: if admin { Audience::Admin } else { Audience::Storefront },
            iat: chrono::Utc::now().timestamp(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn visit(app: &Router, body: Value, ua: &str, extra: Option<(&str, &str)>) -> StatusCode {
    let mut req = Request::builder()
        .method("POST")
        .uri("/api/analytics/visit")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, ua);
    if let Some((k, v)) = extra {
        req = req.header(k, v);
    }
    app.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap().status()
}

async fn visits(pool: &sqlx::PgPool, source: &str) -> Vec<(String, String, String, i32)> {
    sqlx::query_as("SELECT medium, campaign, landing, visits FROM analytics_visits_daily WHERE day = CURRENT_DATE AND source = $1 ORDER BY landing")
        .bind(source)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn visits_are_counted_anonymously_and_cleaned() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());
    let src = format!("test-{}", &Uuid::now_v7().simple().to_string()[20..]);

    let body = json!({ "utm_source": src.to_uppercase(), "utm_medium": "Email", "utm_campaign": "Spring Sale!",
                       "landing": "/de/game-servers?utm_source=x", "referrer_host": "google.com" });
    assert_eq!(visit(&app, body.clone(), UA, None).await, StatusCode::NO_CONTENT);
    assert_eq!(visit(&app, body.clone(), UA, None).await, StatusCode::NO_CONTENT);
    // Crawlers and "do not track" are not counted.
    assert_eq!(visit(&app, body.clone(), "Googlebot/2.1", None).await, StatusCode::NO_CONTENT);
    assert_eq!(visit(&app, body.clone(), UA, Some(("dnt", "1"))).await, StatusCode::NO_CONTENT);
    assert_eq!(visit(&app, body.clone(), UA, Some(("sec-gpc", "1"))).await, StatusCode::NO_CONTENT);
    // Ids in paths are folded.
    let mut b2 = body.clone();
    b2["landing"] = json!("/blog/0193c9a2-7b1e-7cc2-9b4a-112233445566");
    visit(&app, b2, UA, None).await;

    let rows = visits(&pool, &src).await;
    assert_eq!(
        rows,
        vec![
            ("email".into(), "spring-sale".into(), "/blog/:id".into(), 1),
            ("email".into(), "spring-sale".into(), "/de/game-servers".into(), 2),
        ]
    );

    // Nothing that identifies the visitor is stored.
    let cols: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::text FROM information_schema.columns WHERE table_name = 'analytics_visits_daily' ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(cols, vec!["campaign", "day", "landing", "medium", "source", "visits"]);

    sqlx::query("DELETE FROM analytics_visits_daily WHERE source = $1").bind(&src).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn orders_record_their_campaign_and_the_report_shows_it() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());
    let src = format!("rep-{}", &Uuid::now_v7().simple().to_string()[20..]);

    // A free product, so the order needs no payment.
    let product = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'vps', 'hetzner_cloud', 'cx22', '{}'::jsonb, 0, 0, 0, -1, 0, 'monthly', false)",
    )
    .bind(product)
    .bind(format!("Analytics Test {src}"))
    .execute(&pool)
    .await
    .unwrap();
    let cust = Uuid::now_v7();
    let short = cust.simple().to_string();
    let email = format!("an-{}@test.local", &short[20..]);
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Analytics Test', $4, 'active', true, 1)",
    )
    .bind(cust)
    .bind(format!("cust_an_{short}"))
    .bind(format!("u_an_{}", &short[18..]))
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();

    visit(&app, json!({ "utm_source": src, "utm_medium": "cpc", "landing": "/" }), UA, None).await;

    // Place the order with the remembered campaign.
    let ctok = token(&state, cust, &email, false);
    let csrf_resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = csrf_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let csrf: Value = serde_json::from_slice(&to_bytes(csrf_resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/storefront/orders")
                .header(header::AUTHORIZATION, format!("Bearer {ctok}"))
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf["token"].as_str().unwrap())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "product_id": product, "hostname": "an-test",
                            "attribution": { "source": src, "medium": "CPC", "campaign": "launch" } })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::OK, "{body}");
    let recorded: (String, String, Option<Uuid>) = sqlx::query_as(
        "SELECT medium, campaign, product_id FROM analytics_conversions WHERE customer_id = $1 AND kind = 'order'",
    )
    .bind(cust)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, ("cpc".into(), "launch".into(), Some(product)));

    // CAMOS report: staff with analytics access see it, customers do not.
    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE 'reports.view' = ANY(permissions) OR '*' = ANY(permissions) ORDER BY name LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let staff = Uuid::now_v7();
    let tail = staff.simple().to_string()[20..].to_string();
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(staff)
        .bind(format!("ext_an_{tail}"))
        .bind(format!("an_{tail}"))
        .bind(format!("an_{tail}@vs.test"))
        .bind(role_id)
        .execute(&pool)
        .await
        .unwrap();
    let stok = token(&state, staff, &format!("an_{tail}@vs.test"), true);
    let get = |tok: String, uri: String| {
        let app = app.clone();
        async move {
            let resp = app
                .oneshot(Request::builder().uri(uri).header(header::AUTHORIZATION, format!("Bearer {tok}")).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let s = resp.status();
            (s, serde_json::from_slice::<Value>(&to_bytes(resp.into_body(), 4 << 20).await.unwrap()).unwrap_or(Value::Null))
        }
    };
    let (status, report) = get(stok.clone(), "/api/admin/analytics".into()).await;
    assert_eq!(status, StatusCode::OK, "{report}");
    let row = report["conversions"]["by_source"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["source"] == json!(src))
        .cloned()
        .expect("source in report");
    assert_eq!(row["visits"], json!(1));
    assert_eq!(row["orders"], json!(1));
    assert!(report["traffic"]["daily"].as_array().unwrap().len() == 30);
    assert!(report["products"].as_array().unwrap().iter().any(|p| p["id"] == json!(product)));

    let (status, _) = get(stok.clone(), "/api/admin/analytics?from=2026-12-10&to=2026-12-01".into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(stok, "/api/admin/analytics?from=2020-01-01&to=2026-12-01".into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(ctok, "/api/admin/analytics".into()).await;
    assert!(status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN, "{status}");

    sqlx::query("DELETE FROM analytics_visits_daily WHERE source = $1").bind(&src).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM jobs WHERE customer_id = $1").bind(cust).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM services WHERE customer_id = $1").bind(cust).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM customers WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM staff WHERE id = $1").bind(staff).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM products WHERE id = $1").bind(product).execute(&pool).await.unwrap();
}
