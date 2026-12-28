//! Apps that move to a server of the customer: one command, a fresh copy of the data, and everything as before if it fails.
mod common;

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::routes::storefront::ocd_moves::end_silent;
use vaultscope_api::state::AppState;

#[derive(Default)]
struct Server {
    state: &'static str,
    backups: Vec<Value>,
    calls: Vec<String>,
}
type Shared = Arc<Mutex<Server>>;
const SERVER: &str = "1a2b3c4d-0000-4000-8000-000000000043";

async fn panel() -> (String, Shared) {
    let s: Shared = Arc::new(Mutex::new(Server { state: "running", ..Default::default() }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let node = json!({ "object": "node", "attributes": { "id": 1, "name": "fsn1", "fqdn": "127.0.0.1", "scheme": "http", "daemon_listen": port } });
    let app = Router::new()
        .route("/api/application/servers/43", get(|| async { Json(json!({ "object": "server", "attributes": {
            "id": 43, "uuid": SERVER, "identifier": "1a2b3c4d", "name": "Notes", "user": 1, "node": 1, "egg": 3, "allocation": 7, "status": null,
            "limits": { "memory": 1024, "disk": 15360, "cpu": 100 }, "feature_limits": { "backups": 2 },
            "relationships": { "allocations": { "data": [{ "attributes": { "id": 5, "ip": "10.0.0.1", "port": 8001 } }, { "attributes": { "id": 7, "ip": "10.0.0.1", "port": 8090 } }] } },
            "container": { "image": "y:1", "startup_command": "./notes --port {{SERVER_PORT}}", "environment": { "KEY": "a$b", "SERVER_PORT": "1", "P_SERVER_UUID": "x" } }
        } })) }))
        .route("/api/application/servers/43/databases", get(|| async { Json(json!({ "object": "list", "data": [] })) }))
        .route("/api/application/nodes/1", get(move || async move { Json(node) }))
        .route("/api/application/nodes/1/configuration", get(|| async { Json(json!({ "token": "node" })) }))
        .route("/api/servers/{uuid}", get(|State(s): State<Shared>| async move { Json(json!({ "state": s.lock().unwrap().state, "utilization": { "disk_bytes": 5_000_000 } })) }))
        .route("/api/servers/{uuid}/power", post(|State(s): State<Shared>, Json(b): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            let action = b["action"].as_str().unwrap();
            s.calls.push(action.into());
            s.state = if action == "start" { "running" } else { "offline" };
            StatusCode::ACCEPTED
        }))
        .route("/api/client/servers/{server}/backups", get(|State(s): State<Shared>| async move {
            Json(json!({ "data": s.lock().unwrap().backups.iter().map(|b| json!({ "attributes": b })).collect::<Vec<_>>(), "meta": { "pagination": { "total_pages": 1 } } }))
        }).post(|State(s): State<Shared>| async move {
            let made = json!({ "uuid": Uuid::new_v4(), "name": "m", "bytes": 10, "is_successful": false, "created_at": Utc::now().to_rfc3339() });
            s.lock().unwrap().backups.push(made.clone());
            Json(json!({ "attributes": made }))
        }))
        .route("/api/client/servers/{server}/backups/{backup}", axum::routing::delete(|State(s): State<Shared>, Path((_, id)): Path<(String, String)>| async move {
            s.lock().unwrap().backups.retain(|b| b["uuid"] != id.as_str());
            StatusCode::NO_CONTENT
        }))
        .route("/api/client/servers/{server}/backups/{backup}/download", get(|| async { Json(json!({ "object": "signed_url", "attributes": { "url": "https://node.test/file?token=1" } })) }))
        .with_state(s.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://127.0.0.1:{port}"), s)
}

struct Fixture {
    state: AppState,
    app: Router,
    server: Shared,
    service: Uuid,
    token: String,
}

async fn fixture() -> Fixture {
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
    sqlx::query("INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version) VALUES ($1, $2, $2, 'Mo', $3, 'active', true, 1)")
        .bind(customer).bind(format!("mo_{tail}")).bind(format!("mo_{tail}@vs.test")).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden) VALUES ($1, $2, 'odp', 'ocd_engine', 'starter', '{}'::jsonb, 1, 2.49, 0, -1, 0, 'monthly', true)")
        .bind(product).bind(format!("Mo {tail}")).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, ocd_template_slug) VALUES ($1, $2, $3, 'Notes', 'running', 'pelican-43:1a2b3c4d', 2.49, now() + interval '20 days', 'pocketbase')")
        .bind(service).bind(customer).bind(product).execute(&state.db).await.unwrap();
    let claims = Claims { sub: customer, email: "mo@vs.test".into(), role: "customer".into(), audience: Audience::Storefront, iat: Utc::now().timestamp(), exp: (Utc::now() + Duration::hours(1)).timestamp(), auth_version: Some(1), jti: None };
    let token = jwt::sign(&claims, &state.config.jwt_secret).unwrap();
    Fixture { app: vaultscope_api::routes::build_router(state.clone()), state, server, service, token }
}

impl Fixture {
    async fn send(&self, method: &str, uri: &str, body: String) -> (StatusCode, String) {
        let mut request = Request::builder().method(method).uri(uri).header("content-type", "application/json");
        if uri.starts_with("/api/storefront") {
            request = request.header("authorization", format!("Bearer {}", self.token));
        }
        let answer = self.app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
        let status = answer.status();
        (status, String::from_utf8(to_bytes(answer.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap())
    }
    /// The address the command asks, and the id of the move.
    async fn command(&self, keep: bool) -> (String, String) {
        let (status, answer) = self.send("POST", "/api/storefront/ocd/moves", json!({ "service_ids": [self.service], "keep_running": keep }).to_string()).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let answer: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(answer["apps"][0]["ports"], json!([8090, 8001]));
        let command = answer["command"].as_str().unwrap();
        (format!("/api/m/{}", command.split("/api/m/").nth(1).unwrap().split(' ').next().unwrap()), answer["id"].as_str().unwrap().into())
    }
    async fn last(&self) -> Value {
        serde_json::from_str::<Value>(&self.send("GET", "/api/storefront/ocd/moves", String::new()).await.1).unwrap()[0].clone()
    }
    fn backup_done(&self) {
        let mut s = self.server.lock().unwrap();
        let last = s.backups.last_mut().unwrap();
        (last["is_successful"], last["completed_at"]) = (json!(true), json!(Utc::now().to_rfc3339()));
    }
    async fn settled(&self) {
        for _ in 0..50 {
            if self.server.lock().unwrap().backups.is_empty() { break }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(self.server.lock().unwrap().backups.is_empty(), "the backup made for the move goes");
    }
}

#[tokio::test]
async fn an_app_moves_with_its_data_and_stays_stopped_here() {
    let f = fixture().await;
    let (base, _) = f.command(false).await;
    let data = format!("{base}/data/{}", f.service);
    let none = String::new;

    let (status, script) = f.send("GET", &base, none()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(script.contains(&f.service.to_string()) && !script.contains("@BASE@") && !script.contains("@NEED@") && !script.contains("@APPS@") && !script.contains("@FOLDER@"));
    // Nothing is handed out before the command runs, and it runs on one server only.
    assert_eq!(f.send("GET", &format!("{base}/compose"), none()).await.0, StatusCode::NOT_FOUND);
    assert_eq!(f.send("GET", &data, none()).await.0, StatusCode::NOT_FOUND);
    assert_eq!(f.send("POST", &format!("{base}/start"), "my-box\n".into()).await.0, StatusCode::OK);
    assert_eq!(f.send("POST", &format!("{base}/start"), "other".into()).await.0, StatusCode::NOT_FOUND);
    assert_eq!(f.send("GET", &base, none()).await.0, StatusCode::NOT_FOUND);

    let (_, compose) = f.send("GET", &format!("{base}/compose"), none()).await;
    assert!(compose.contains("\"KEY\": \"a$$b\"") && compose.contains("\"SERVER_PORT\": \"8090\"") && compose.contains("\"STARTUP\": \"./notes --port {{SERVER_PORT}}\"") && !compose.contains("P_SERVER"), "{compose}");

    assert_eq!(f.send("POST", &format!("{base}/step"), format!("copy {}", f.service)).await.0, StatusCode::OK);
    assert_eq!(f.send("POST", &format!("{base}/step"), "dance".into()).await.0, StatusCode::BAD_REQUEST);
    let now = f.last().await;
    assert_eq!((&now["state"], &now["step"], &now["step_service"], &now["server_name"]), (&json!("running"), &json!("copy"), &json!(f.service), &json!("my-box")));

    // Stopped, then copied, then the address of the copy.
    assert_eq!(f.send("GET", &data, none()).await.0, StatusCode::ACCEPTED);
    assert_eq!(f.server.lock().unwrap().calls, ["stop"]);
    assert_eq!(f.send("GET", &data, none()).await.0, StatusCode::ACCEPTED);
    assert_eq!(f.send("GET", &data, none()).await.0, StatusCode::ACCEPTED);
    assert_eq!(f.server.lock().unwrap().backups.len(), 1);
    f.backup_done();
    assert_eq!(f.send("GET", &data, none()).await, (StatusCode::OK, "https://node.test/file?token=1".into()));
    assert_eq!(f.send("GET", &format!("{base}/data/{}", Uuid::new_v4()), none()).await.0, StatusCode::NOT_FOUND);

    assert_eq!(f.send("POST", &format!("{base}/done"), none()).await.0, StatusCode::OK);
    assert_eq!(f.last().await["state"], "done");
    f.settled().await;
    assert_eq!(f.server.lock().unwrap().calls, ["stop"], "it does not run twice");
    assert_eq!(f.send("GET", &format!("{base}/compose"), none()).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_app_runs_here_again_when_the_move_fails() {
    let f = fixture().await;
    // Twice made: only the newer command works.
    let (old, _) = f.command(false).await;
    let (base, _) = f.command(false).await;
    assert_eq!(f.send("GET", &old, String::new()).await.0, StatusCode::NOT_FOUND);
    let data = format!("{base}/data/{}", f.service);
    f.send("POST", &format!("{base}/start"), "box".into()).await;
    assert_eq!(f.send("POST", "/api/storefront/ocd/moves", json!({ "service_ids": [f.service] }).to_string()).await.0, StatusCode::BAD_REQUEST);
    f.send("GET", &data, String::new()).await;
    f.send("GET", &data, String::new()).await;
    assert_eq!(f.send("POST", &format!("{base}/failed"), "port is already allocated\u{7}".into()).await.0, StatusCode::OK);
    assert_eq!((f.last().await["state"].clone(), f.last().await["problem"].clone()), (json!("failed"), json!("port is already allocated")));
    f.settled().await;
    assert_eq!(f.server.lock().unwrap().calls, ["stop", "start"]);

    // The same when nothing is heard of it any more, and when the customer cancels.
    for silent in [true, false] {
        let (base, id) = f.command(false).await;
        f.send("POST", &format!("{base}/start"), "box".into()).await;
        f.send("GET", &format!("{base}/data/{}", f.service), String::new()).await;
        f.server.lock().unwrap().calls.clear();
        if silent {
            sqlx::query("UPDATE ocd_moves SET seen_at = now() - interval '1 hour' WHERE id = $1::uuid").bind(&id).execute(&f.state.db).await.unwrap();
            end_silent(&f.state).await.unwrap();
        } else {
            assert_eq!(f.send("DELETE", &format!("/api/storefront/ocd/moves/{id}"), String::new()).await.0, StatusCode::OK);
            assert_eq!(f.send("DELETE", &format!("/api/storefront/ocd/moves/{id}"), String::new()).await.0, StatusCode::NOT_FOUND);
        }
        assert_eq!(f.last().await["state"], if silent { "failed" } else { "cancelled" });
        for _ in 0..50 {
            if !f.server.lock().unwrap().calls.is_empty() { break }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(f.server.lock().unwrap().calls, ["start"]);
        assert_eq!(f.send("POST", &format!("{base}/step"), "images".into()).await.0, StatusCode::NOT_FOUND);
    }

    // Both slots are used: said before anything is stopped.
    f.server.lock().unwrap().backups = (0..2).map(|_| json!({ "uuid": Uuid::new_v4(), "name": "b", "is_successful": true, "created_at": "2026-12-01T10:00:00+00:00", "completed_at": "2026-12-01T10:00:00+00:00" })).collect();
    let (status, answer) = f.send("POST", "/api/storefront/ocd/moves", json!({ "service_ids": [f.service] }).to_string()).await;
    assert!(status == StatusCode::BAD_REQUEST && answer.contains("Delete a backup first"), "{answer}");
}
