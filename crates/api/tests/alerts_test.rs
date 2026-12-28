//! Alerts customers set up: who may, what is told, and how it is sent.
mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;

fn token(state: &AppState, sub: Uuid, admin: bool, jti: Option<String>) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: "alerts@vs.test".into(),
            role: if admin { "admin".into() } else { "customer".into() },
            audience: if admin { Audience::Admin } else { Audience::Storefront },
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn send(app: &Router, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next().map(str::to_string))
        .collect::<Vec<_>>()
        .join("; ");
    let csrf: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf["token"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/json");
    if !token.is_empty() {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = req.body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 8 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn customer(state: &AppState) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_alert_{tail}"))
    .bind(format!("a_{}", &tail[16..]))
    .bind(format!("{tail}@vs.test"))
    .execute(&state.db)
    .await
    .unwrap();
    (id, token(state, id, false, None))
}

type Got = Arc<Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;

/// Takes everything that is sent to customers' addresses. An address with `/broken` or `/gone` is answered that way.
async fn receiver() -> &'static Got {
    static GOT: tokio::sync::OnceCell<Got> = tokio::sync::OnceCell::const_new();
    GOT.get_or_init(|| async {
        let got: Got = Arc::default();
        let store = got.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        std::env::set_var("ALERT_STAND_IN", format!("http://{}/", listener.local_addr().unwrap()));
        // Every test has its own runtime, and this has to outlive the first.
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let app = Router::new().fallback(move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let store = store.clone();
                    async move {
                        let to = headers.get("x-meant-for").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                        store.lock().unwrap().push((headers, body.to_vec()));
                        match () {
                            _ if to.contains("/broken") => StatusCode::BAD_GATEWAY,
                            _ if to.contains("/gone") => StatusCode::NOT_FOUND,
                            _ => StatusCode::OK,
                        }
                    }
                });
                axum::serve(tokio::net::TcpListener::from_std(listener).unwrap(), app).await.unwrap();
            });
        });
        got
    })
    .await
}

fn got_at(got: &Got, to: &str) -> Vec<(axum::http::HeaderMap, Value)> {
    let all = got.lock().unwrap();
    all.iter()
        .filter(|(h, _)| h.get("x-meant-for").is_some_and(|v| v.to_str().unwrap().contains(to)))
        .map(|(h, b)| (h.clone(), serde_json::from_slice(b).unwrap()))
        .collect()
}

const ALERTS: &str = "/api/storefront/alerts";

#[tokio::test]
async fn a_customer_adds_changes_and_removes_alerts() {
    receiver().await;
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (id, tok) = customer(&state).await;
    let (_, stranger) = customer(&state).await;
    let new = |kind: &str, url: &str, events: Value| Some(json!({ "kind": kind, "url": url, "events": events, "language": "en" }));

    for wrong in [
        new("email", "", json!([])),
        new("email", "", json!(["weather"])),
        new("email", "", json!(["invoice"])),
        new("discord", "https://example.com/api/webhooks/1/a", json!(["crash"])),
        new("ntfy", "https://ntfy.sh/a/b", json!(["crash"])),
        new("webhook", "http://example.com/x", json!(["crash"])),
        new("webhook", "https://127.0.0.1/x", json!(["crash"])),
        new("webhook", "https://localhost/x", json!(["crash"])),
        new("discord_dm", "", json!(["crash"])),
        new("pigeon", "", json!(["crash"])),
        Some(json!({ "kind": "email", "events": ["crash"], "language": "fr" })),
        Some(json!({ "kind": "email", "events": ["storage"], "language": "en", "storage_percent": 20 })),
    ] {
        assert_eq!(send(&app, &tok, "POST", ALERTS, wrong.clone()).await.0, StatusCode::BAD_REQUEST, "{wrong:?}");
    }
    let (status, mail) = send(&app, &tok, "POST", ALERTS, new("email", "", json!(["crash", "storage"]))).await;
    assert_eq!((status, mail["channel"]["events"].clone()), (StatusCode::OK, json!(["storage", "crash"])), "{mail}");
    assert_eq!(send(&app, &tok, "POST", ALERTS, new("email", "", json!(["crash"]))).await.0, StatusCode::BAD_REQUEST, "one is enough");
    let (_, ntfy) = send(&app, &tok, "POST", ALERTS, new("ntfy", "https://ntfy.sh/secret-topic", json!(["crash"]))).await;
    assert_eq!((ntfy["channel"]["hint"].as_str(), ntfy["secret"].is_null()), (Some("ntfy.sh/sec…"), true), "{ntfy}");
    let stored: String = sqlx::query_scalar("SELECT encrypted_url FROM customer_alert_channels WHERE customer_id = $1 AND kind = 'ntfy'").bind(id).fetch_one(&state.db).await.unwrap();
    assert!(stored.starts_with("enc:v1:"));

    let one = format!("{ALERTS}/{}", mail["channel"]["id"].as_str().unwrap());
    for (method, body) in [("PATCH", Some(json!({ "enabled": false }))), ("DELETE", None)] {
        assert_eq!(send(&app, &stranger, method, &one, body).await.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(send(&app, &stranger, "POST", &format!("{one}/test"), None).await.0, StatusCode::NOT_FOUND);
    let (status, changed) = send(&app, &tok, "PATCH", &one, Some(json!({ "events": ["backup"], "enabled": false }))).await;
    assert_eq!((status, changed["events"].clone(), changed["enabled"].as_bool()), (StatusCode::OK, json!(["backup"]), Some(false)));
    assert_eq!(send(&app, &tok, "PATCH", &one, Some(json!({ "events": ["invoice"] }))).await.0, StatusCode::BAD_REQUEST);

    let list = send(&app, &tok, "GET", ALERTS, None).await.1;
    assert_eq!(list["channels"].as_array().unwrap().len(), 2);
    assert!(!list.to_string().contains("secret-topic"), "{list}");
    assert_eq!(send(&app, &tok, "DELETE", &one, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "DELETE", &one, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, "", "GET", ALERTS, None).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn what_is_wrong_is_told_once_and_signed() {
    let got = receiver().await;
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (id, tok) = customer(&state).await;
    let mark = id.simple().to_string();
    let add = |kind: &'static str, url: String, language: &'static str| {
        let (app, tok) = (app.clone(), tok.clone());
        async move { send(&app, &tok, "POST", ALERTS, Some(json!({ "kind": kind, "url": url, "events": ["invoice", "backup"], "language": language }))).await.1 }
    };
    let hook = add("webhook", format!("https://example.com/{mark}"), "en").await;
    let secret = hook["secret"].as_str().unwrap().to_string();
    add("ntfy", format!("https://ntfy.sh/{mark}"), "de").await;
    add("webhook", format!("https://example.com/broken/{mark}"), "en").await;
    add("webhook", format!("https://example.com/gone/{mark}"), "en").await;

    // Due in two days, long overdue, paid, and due in a month: only the first is news.
    let today = Utc::now().date_naive();
    for (i, (status, days)) in [("pending", 2), ("overdue", -40), ("paid", 2), ("pending", 30)].into_iter().enumerate() {
        sqlx::query("INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, total, due_date) VALUES ($1, $2, $3, $4::invoice_status, 5.99, 5.99, $5)")
            .bind(Uuid::now_v7())
            .bind(format!("INV-{i}-{mark}"))
            .bind(id)
            .bind(status)
            .bind(today + Duration::days(days))
            .execute(&state.db)
            .await
            .unwrap();
    }
    for _ in 0..2 {
        vaultscope_api::alerts::look(&state).await.unwrap();
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM customer_alerts a JOIN customer_alert_channels c ON c.id = a.channel_id WHERE c.customer_id = $1").bind(id).fetch_one(&state.db).await.unwrap();
    assert_eq!(count, 4, "one for each channel, however often it looks");
    while vaultscope_api::alerts::send_due(&state).await.unwrap() > 0 {}

    let hooks = got_at(got, &format!("example.com/{mark}"));
    assert_eq!(hooks.len(), 1);
    let (headers, body) = &hooks[0];
    assert_eq!((body["event"].as_str(), body["title"].as_str()), (Some("invoice"), Some(format!("Invoice INV-0-{mark} is due soon").as_str())));
    assert!(body["url"].as_str().unwrap().ends_with("/dashboard/billing"));
    let raw = got.lock().unwrap().iter().find(|(h, _)| h == headers).unwrap().1.clone();
    let at: i64 = headers["x-vaultscope-timestamp"].to_str().unwrap().parse().unwrap();
    assert_eq!(headers["x-vaultscope-signature"].to_str().unwrap(), vaultscope_api::outbound_webhooks::sign(&secret, at, &raw));

    // ntfy takes the topic in the body, and this channel speaks German.
    let pushed: Vec<Value> = got.lock().unwrap().iter().filter_map(|(_, b)| serde_json::from_slice::<Value>(b).ok()).filter(|b| b["topic"] == mark.as_str()).collect();
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0]["title"].as_str(), Some(format!("Rechnung INV-0-{mark} ist bald fällig").as_str()));
    assert!(pushed[0]["message"].as_str().unwrap().contains("5,99 €"), "{}", pushed[0]);
    assert!(pushed[0]["click"].as_str().unwrap().contains("/de/dashboard/billing"));

    // A server that is down is tried again, an address that no longer exists isn't.
    let states: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.state, c.last_problem FROM customer_alerts a JOIN customer_alert_channels c ON c.id = a.channel_id WHERE c.customer_id = $1 AND c.last_problem IS NOT NULL ORDER BY 1",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap();
    assert_eq!(states, [("failed".into(), "gone".into()), ("pending".into(), "unreachable".into())]);

    let test = format!("{ALERTS}/{}/test", hook["channel"]["id"].as_str().unwrap());
    assert_eq!(send(&app, &tok, "POST", &test, None).await.1["sent"], true);
    assert_eq!(send(&app, &tok, "POST", &test, None).await.0, StatusCode::BAD_REQUEST, "not twice in ten seconds");
}

#[tokio::test]
async fn a_storage_is_reported_again_only_after_it_had_room() {
    use vaultscope_api::alerts::{tell, News};
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (id, tok) = customer(&state).await;
    send(&app, &tok, "POST", ALERTS, Some(json!({ "kind": "email", "events": ["storage"], "storage_percent": 80, "language": "en" }))).await;
    let news = News { event: "storage", subject: format!("storage:{id}"), service: None, en: ("a".into(), "b".into()), de: ("c".into(), "d".into()), path: "/".into() };
    assert_eq!(tell(&state.db, id, &news, Some(79)).await.unwrap(), 0);
    assert_eq!(tell(&state.db, id, &news, Some(80)).await.unwrap(), 1);
    assert_eq!(tell(&state.db, id, &news, Some(95)).await.unwrap(), 0, "it is known");
    assert_eq!(tell(&state.db, id, &News { event: "crash", ..news }, None).await.unwrap(), 0, "nobody asked for this");
}

#[tokio::test]
async fn neither_support_nor_an_api_key_may_change_where_alerts_go() {
    use axum::http::Method;
    use vaultscope_api::auth::is_impersonated_route_allowed as support;
    for (method, path) in [(Method::POST, "/alerts"), (Method::PATCH, "/alerts/x"), (Method::DELETE, "/alerts/x"), (Method::POST, "/alerts/x/test")] {
        assert!(!support(&method, path), "{method} {path}");
    }
    assert!(support(&Method::GET, "/alerts"));
}
