//! Variables of the customer's own: a file on the server, and a start command that reads it.
mod common;

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{Request, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::auth::{jwt, Audience, Claims};

struct Server {
    command: String,
    file: Option<String>,
    starts: Vec<Value>,
}
type Shared = Arc<Mutex<Server>>;
const START: &str = "node {{MAIN_FILE}}";

fn attributes(s: &Server) -> Json<Value> {
    Json(json!({ "object": "server", "attributes": {
        "id": 44, "uuid": "1a2b3c4d-0000-4000-8000-000000000044", "identifier": "1a2b3c4d", "name": "Bot", "user": 1, "node": 1, "egg": 3, "allocation": 7, "status": null,
        "limits": { "memory": 1024, "disk": 15360, "cpu": 100 }, "feature_limits": { "backups": 2 },
        "container": { "image": "y:1", "startup_command": s.command, "environment": { "MAIN_FILE": "bot.js" } }
    } }))
}

async fn panel() -> (String, Shared) {
    let s: Shared = Arc::new(Mutex::new(Server { command: START.into(), file: None, starts: vec![] }));
    let egg = json!({ "object": "egg", "attributes": { "id": 3, "uuid": "e", "name": "Node.js", "docker_images": {}, "startup": START, "relationships": { "variables": { "data": [
        { "attributes": { "name": "Entry file", "env_variable": "MAIN_FILE", "default_value": "index.js", "user_viewable": true, "user_editable": true, "rules": ["required"] } }
    ] } } } });
    let app = Router::new()
        .route("/api/application/servers/44", get(|State(s): State<Shared>| async move { attributes(&s.lock().unwrap()) }))
        .route("/api/application/servers/44/startup", patch(|State(s): State<Shared>, Json(b): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Some(c) = b["startup"].as_str() { s.command = c.into() }
            s.starts.push(b);
            attributes(&s)
        }))
        .route("/api/application/eggs/3", get(move || async move { Json(egg) }))
        .route("/api/client/servers/{server}/files/contents", get(|State(s): State<Shared>| async move { s.lock().unwrap().file.clone().ok_or(StatusCode::NOT_FOUND) }))
        .route("/api/client/servers/{server}/files/write", post(|State(s): State<Shared>, Query(q): Query<Value>, b: Bytes| async move {
            assert_eq!(q["file"], "/.vs-variables");
            s.lock().unwrap().file = Some(String::from_utf8(b.to_vec()).unwrap());
            StatusCode::NO_CONTENT
        }))
        .route("/api/client/servers/{server}/files/delete", post(|State(s): State<Shared>, Json(b): Json<Value>| async move {
            assert_eq!(b, json!({ "root": "/", "files": [".vs-variables"] }));
            s.lock().unwrap().file = None;
            StatusCode::NO_CONTENT
        }))
        .with_state(s.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://127.0.0.1:{port}"), s)
}

struct Fixture {
    app: Router,
    server: Shared,
    uri: String,
    token: String,
}

async fn fixture(slug: &str) -> Fixture {
    let mut state = common::test_app_state().await;
    let (url, server) = panel().await;
    let mut config = common::test_config();
    config.pelican_url = url;
    config.pelican_app_api_key = Some("app".into());
    config.pelican_client_api_key = Some("client".into());
    state.config = Arc::new(config);
    sqlx::query("DELETE FROM settings WHERE key LIKE 'pelican%'").execute(&state.db).await.unwrap();
    let (customer, product, service) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let tail = customer.simple().to_string()[20..].to_string();
    sqlx::query("INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version) VALUES ($1, $2, $2, 'Va', $3, 'active', true, 1)")
        .bind(customer).bind(format!("va_{tail}")).bind(format!("va_{tail}@vs.test")).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden) VALUES ($1, $2, 'odp', 'ocd_engine', 'starter', '{}'::jsonb, 1, 2.49, 0, -1, 0, 'monthly', true)")
        .bind(product).bind(format!("Va {tail}")).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, ocd_template_slug) VALUES ($1, $2, $3, 'Bot', 'running', 'pelican-44:1a2b3c4d', 2.49, now() + interval '20 days', $4)")
        .bind(service).bind(customer).bind(product).bind(slug).execute(&state.db).await.unwrap();
    let claims = Claims { sub: customer, email: "va@vs.test".into(), role: "customer".into(), audience: Audience::Storefront, iat: Utc::now().timestamp(), exp: (Utc::now() + Duration::hours(1)).timestamp(), auth_version: Some(1), jti: None };
    let token = jwt::sign(&claims, &state.config.jwt_secret).unwrap();
    Fixture { app: vaultscope_api::routes::build_router(state), server, uri: format!("/api/storefront/ocd/instances/{service}"), token }
}

impl Fixture {
    async fn send(&self, method: &str, what: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder().method(method).uri(format!("{}/{what}", self.uri)).header("content-type", "application/json").header("authorization", format!("Bearer {}", self.token));
        let answer = self.app.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = answer.status();
        (status, serde_json::from_slice(&to_bytes(answer.into_body(), 1 << 20).await.unwrap()).unwrap_or(Value::Null))
    }
    async fn set(&self, variables: Value) -> (StatusCode, Value) {
        self.send("PUT", "variables", json!({ "variables": variables })).await
    }
}

#[tokio::test]
async fn variables_reach_the_app_through_its_start_command() {
    let f = fixture("nodejs").await;
    assert_eq!(f.send("GET", "variables", Value::Null).await, (StatusCode::OK, json!({ "variables": {}, "unavailable": null })));
    // Nothing to load yet, so nothing changes.
    assert_eq!(f.set(json!({})).await.0, StatusCode::OK);
    assert!(f.server.lock().unwrap().starts.is_empty());

    let mine = json!({ "DISCORD_TOKEN": "it's $a", "LEVEL": "debug" });
    assert_eq!(f.set(mine.clone()).await.0, StatusCode::OK);
    {
        let s = f.server.lock().unwrap();
        assert!(s.command.starts_with("if [ -f .vs-variables ]") && s.command.ends_with(START), "{}", s.command);
        assert_eq!(s.starts[0]["environment"], json!({ "MAIN_FILE": "bot.js" }), "the settings of the app stay");
        assert!(s.file.as_ref().unwrap().contains(r"DISCORD_TOKEN='it'\''s $a'"));
    }
    assert_eq!(f.send("GET", "variables", Value::Null).await.1["variables"], mine);
    // The customer sees the command of the app.
    assert_eq!(f.send("GET", "startup", Value::Null).await.1["command"], START);

    // The start command is changed once only.
    assert_eq!(f.set(json!({ "LEVEL": "info" })).await.0, StatusCode::OK);
    assert_eq!(f.server.lock().unwrap().starts.len(), 1);
    assert_eq!(f.send("GET", "variables", Value::Null).await.1["variables"], json!({ "LEVEL": "info" }));
    assert_eq!(f.set(json!({})).await.0, StatusCode::OK);
    assert!(f.server.lock().unwrap().file.is_none());
}

#[tokio::test]
async fn refuses_settings_of_the_app_and_keeps_what_was_written_by_hand() {
    let f = fixture("nodejs").await;
    let (status, why) = f.set(json!({ "MAIN_FILE": "x.js" })).await;
    assert!(status == StatusCode::BAD_REQUEST && why.to_string().contains("setting of this app"), "{why}");
    assert_eq!(f.set(json!({ "PATH": "/x" })).await.0, StatusCode::BAD_REQUEST);
    f.server.lock().unwrap().file = Some("A=$(date)\n".into());
    assert_eq!(f.send("GET", "variables", Value::Null).await.1["unavailable"], "changed_by_hand");
    assert_eq!(f.set(json!({ "A": "1" })).await.0, StatusCode::BAD_REQUEST);
    let s = f.server.lock().unwrap();
    assert!(s.file.as_deref() == Some("A=$(date)\n") && s.command == START);
}

#[tokio::test]
async fn ready_made_apps_take_none() {
    let f = fixture("uptime-kuma").await;
    assert_eq!(f.send("GET", "variables", Value::Null).await.1["unavailable"], "not_for_this_app");
    assert_eq!(f.set(json!({ "A": "1" })).await.0, StatusCode::BAD_REQUEST);
    assert!(f.server.lock().unwrap().file.is_none());
}
