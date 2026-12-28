//! Updates that apps make of themselves: when, with a backup before, and back again if the app doesn't come up.
mod common;

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::routes::storefront::ocd_updates::tick;
use vaultscope_api::state::AppState;

/// What the stand-in for the panel and its node knows of the one server.
#[derive(Default)]
struct Server {
    version: String,
    env: Value,
    image: String,
    status: Option<&'static str>,
    state: &'static str,
    uptime: i64,
    backups: Vec<Value>,
    databases: Vec<Value>,
    calls: Vec<String>,
}
type Shared = Arc<Mutex<Server>>;

const SERVER: &str = "1a2b3c4d-0000-4000-8000-000000000041";

fn attributes(s: &Server) -> Value {
    json!({ "object": "server", "attributes": {
        "id": 41, "uuid": SERVER, "identifier": "1a2b3c4d", "name": "Notes", "user": 1, "node": 1, "egg": 3, "status": s.status,
        "limits": { "memory": 1024, "disk": 15360, "cpu": 100 }, "feature_limits": { "backups": 2 },
        "container": { "image": s.image, "environment": s.env }
    } })
}

async fn panel() -> (String, Shared) {
    let s: Shared = Arc::new(Mutex::new(Server { version: "0.36.0".into(), env: json!({ "APP_VERSION": "0.36.0", "OCD_APP_SLUG": "pocketbase" }), image: "y:old".into(), state: "running", uptime: 9000, ..Default::default() }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let node = json!({ "id": 1, "name": "fsn1", "fqdn": "127.0.0.1", "scheme": "http", "daemon_listen": port });
    let one = node.clone();
    let app = Router::new()
        .route("/api/application/servers/41", get(|State(s): State<Shared>| async move { Json(attributes(&s.lock().unwrap())) }))
        .route("/api/application/servers/41/startup", patch(|State(s): State<Shared>, Json(b): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            s.env = b["environment"].clone();
            if let Some(image) = b["image"].as_str() { s.image = image.into(); }
            Json(attributes(&s))
        }))
        .route("/api/application/servers/41/reinstall", post(|State(s): State<Shared>| async move {
            let mut s = s.lock().unwrap();
            (s.status, s.state) = (Some("installing"), "offline");
            s.calls.push("reinstall".into());
            StatusCode::ACCEPTED
        }))
        .route("/api/application/servers/41/databases", get(|State(s): State<Shared>| async move { Json(json!({ "object": "list", "data": s.lock().unwrap().databases })) }))
        .route("/api/application/nodes", get(move || async move { Json(json!({ "object": "list", "data": [{ "object": "node", "attributes": one }] })) }))
        .route("/api/application/nodes/1", get(move || async move { Json(json!({ "object": "node", "attributes": node })) }))
        .route("/api/application/nodes/1/configuration", get(|| async { Json(json!({ "token": "node" })) }))
        .route("/api/servers/{uuid}", get(|State(s): State<Shared>| async move {
            let s = s.lock().unwrap();
            Json(json!({ "state": s.state, "utilization": { "uptime": s.uptime * 1000, "state": s.state }, "configuration": { "uuid": SERVER } }))
        }))
        .route("/api/servers/{uuid}/files/contents", get(|State(s): State<Shared>| async move { s.lock().unwrap().version.clone() }))
        .route("/api/servers/{uuid}/power", post(|State(s): State<Shared>, Json(b): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            s.calls.push(b["action"].as_str().unwrap().into());
            (s.state, s.uptime) = ("running", 1);
            StatusCode::ACCEPTED
        }))
        .route("/api/client/servers/{server}/backups", get(|State(s): State<Shared>| async move {
            Json(json!({ "data": s.lock().unwrap().backups.iter().map(|b| json!({ "attributes": b })).collect::<Vec<_>>(), "meta": { "pagination": { "total_pages": 1 } } }))
        }).post(|State(s): State<Shared>, Json(b): Json<Value>| async move {
            let made = backup(b["name"].as_str().unwrap(), &Utc::now().to_rfc3339(), false);
            s.lock().unwrap().backups.push(made.clone());
            Json(json!({ "attributes": made }))
        }))
        .route("/api/client/servers/{server}/backups/{backup}", axum::routing::delete(|State(s): State<Shared>, Path((_, id)): Path<(String, String)>| async move {
            s.lock().unwrap().backups.retain(|b| b["uuid"] != id.as_str());
            StatusCode::NO_CONTENT
        }))
        .route("/api/client/servers/{server}/backups/{backup}/restore", post(|State(s): State<Shared>, Path((_, id)): Path<(String, String)>, Json(b): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if !s.backups.iter().any(|b| b["uuid"] == id.as_str()) { return StatusCode::NOT_FOUND.into_response(); }
            assert_eq!(b["truncate"], true);
            (s.status, s.state) = (Some("restoring_backup"), "offline");
            s.calls.push("restore".into());
            StatusCode::NO_CONTENT.into_response()
        }))
        .with_state(s.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://127.0.0.1:{port}"), s)
}

fn backup(name: &str, at: &str, done: bool) -> Value {
    json!({ "uuid": Uuid::new_v4(), "name": name, "bytes": 10, "is_successful": done, "is_locked": false, "created_at": at, "completed_at": done.then_some(at) })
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
    sqlx::query("INSERT INTO ocd_app_versions (slug, latest_version) VALUES ('pocketbase', '0.37.0') ON CONFLICT (slug) DO UPDATE SET latest_version = '0.37.0'").execute(&state.db).await.unwrap();
    let (customer, product, service) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let tail = customer.simple().to_string()[20..].to_string();
    sqlx::query("INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version) VALUES ($1, $2, $2, 'Up', $3, 'active', true, 1)")
        .bind(customer).bind(format!("up_{tail}")).bind(format!("up_{tail}@vs.test")).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden) VALUES ($1, $2, 'odp', 'ocd_engine', 'starter', '{}'::jsonb, 1, 2.49, 0, -1, 0, 'monthly', true)")
        .bind(product).bind(format!("Up {tail}")).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, ocd_template_slug) VALUES ($1, $2, $3, 'Notes', 'running', 'pelican-41:1a2b3c4d', 2.49, now() + interval '20 days', 'pocketbase')")
        .bind(service).bind(customer).bind(product).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO customer_alert_channels (customer_id, kind, events, language) VALUES ($1, 'email', '{update}', 'en')").bind(customer).execute(&state.db).await.unwrap();
    let claims = Claims { sub: customer, email: "up@vs.test".into(), role: "customer".into(), audience: Audience::Storefront, iat: Utc::now().timestamp(), exp: (Utc::now() + Duration::hours(1)).timestamp(), auth_version: Some(1), jti: None };
    let token = jwt::sign(&claims, &state.config.jwt_secret).unwrap();
    Fixture { app: vaultscope_api::routes::build_router(state.clone()), state, server, service, token }
}

impl Fixture {
    async fn send(&self, method: &str, body: Option<Value>) -> (StatusCode, Value) {
        let request = Request::builder().method(method).uri(format!("/api/storefront/ocd/instances/{}/auto-update", self.service)).header("authorization", format!("Bearer {}", self.token)).header("content-type", "application/json");
        let answer = self.app.clone().oneshot(request.body(body.map_or(Body::empty(), |b| Body::from(b.to_string()))).unwrap()).await.unwrap();
        let status = answer.status();
        (status, serde_json::from_slice(&to_bytes(answer.into_body(), 1 << 20).await.unwrap()).unwrap_or_default())
    }
    /// One look, some time after the last one.
    async fn look(&self, minutes: i32) {
        sqlx::query("UPDATE service_auto_updates SET step_at = step_at - make_interval(mins => $2) WHERE service_id = $1").bind(self.service).bind(minutes).execute(&self.state.db).await.unwrap();
        tick(&self.state, Some(self.service)).await.unwrap();
    }
    async fn step(&self) -> Option<String> {
        sqlx::query_scalar("SELECT step FROM service_auto_updates WHERE service_id = $1").bind(self.service).fetch_one(&self.state.db).await.unwrap()
    }
    /// Switches it on for the hours around now.
    async fn on(&self) {
        let hour: i32 = sqlx::query_scalar("SELECT extract(hour FROM now() AT TIME ZONE 'Asia/Tokyo')::int").fetch_one(&self.state.db).await.unwrap();
        // The hour before too, so that the test doesn't depend on the minute.
        let (status, answer) = self.send("PUT", Some(json!({ "days": [1, 2, 3, 4, 5, 6, 7], "from_hour": (hour + 23) % 24, "hours": 4, "time_zone": "Asia/Tokyo", "accept_risks": true }))).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    fn backup_done(&self) {
        let mut s = self.server.lock().unwrap();
        let last = s.backups.last_mut().unwrap();
        (last["is_successful"], last["completed_at"]) = (json!(true), json!(Utc::now().to_rfc3339()));
    }
    async fn told(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT title FROM customer_alerts WHERE service_id = $1 ORDER BY created_at").bind(self.service).fetch_all(&self.state.db).await.unwrap()
    }
}

#[tokio::test]
async fn an_app_updates_itself_in_its_window() {
    let f = fixture().await;
    let good = json!({ "days": [2, 1, 1], "from_hour": 3, "hours": 2, "accept_risks": true });
    let with = |key: &str, value: Value| { let mut b = good.clone(); b[key] = value; Some(b) };
    for wrong in [with("accept_risks", json!(false)), with("days", json!([])), with("days", json!([8])), with("from_hour", json!(24)), with("hours", json!(0)), with("time_zone", json!("Mars/Base"))] {
        assert_eq!(f.send("PUT", wrong.clone()).await.0, StatusCode::BAD_REQUEST, "{wrong:?}");
    }
    // A database of its own isn't in the backups.
    f.server.lock().unwrap().databases = vec![json!({ "object": "server_database", "attributes": { "id": 1, "server": 41, "host": 1, "database": "s41_a", "username": "u", "remote": "%", "max_connections": 0 } })];
    assert_eq!(f.send("PUT", Some(good.clone())).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(f.send("GET", None).await.1["unavailable"], "database");
    f.server.lock().unwrap().databases.clear();

    assert_eq!(f.send("PUT", Some(good)).await.0, StatusCode::OK);
    let now = f.send("GET", None).await.1;
    assert_eq!((&now["on"], &now["days"], &now["time_zone"], &now["unavailable"]), (&json!(true), &json!([1, 2]), &json!("Europe/Berlin"), &Value::Null));
    let next: chrono::DateTime<Utc> = now["next_at"].as_str().unwrap().parse().unwrap();
    assert!(next > Utc::now() && next < Utc::now() + Duration::days(7), "{next}");

    // Off, and it does nothing, whatever the time is.
    f.send("DELETE", None).await;
    f.look(0).await;
    assert_eq!(f.step().await, None);

    // Both slots are used: the older backup makes room.
    f.server.lock().unwrap().backups = vec![backup("Older", "2026-12-01T10:00:00+00:00", true), backup("Newer", "2026-12-02T10:00:00+00:00", true)];
    f.on().await;
    f.look(0).await;
    assert_eq!(f.step().await.as_deref(), Some("backup"));
    let names: Vec<String> = f.server.lock().unwrap().backups.iter().map(|b| b["name"].as_str().unwrap().to_string()).collect();
    assert_eq!(names, ["Newer", "Before 0.37.0"]);
    f.look(5).await;
    assert_eq!(f.step().await.as_deref(), Some("backup"), "it waits for the backup");
    assert!(f.server.lock().unwrap().calls.is_empty());
    f.backup_done();
    f.look(0).await;
    assert_eq!(f.step().await.as_deref(), Some("install"));
    assert_eq!(f.server.lock().unwrap().env["APP_VERSION"], "0.37.0");
    f.look(5).await;
    assert_eq!(f.step().await.as_deref(), Some("install"), "still installing");
    { let mut s = f.server.lock().unwrap(); s.status = None; s.version = "0.37.0".into(); }
    f.look(0).await;
    assert_eq!(f.step().await.as_deref(), Some("check"));
    f.look(1).await;
    assert_eq!(f.step().await.as_deref(), Some("check"), "it hasn't run long enough");
    f.server.lock().unwrap().uptime = 130;
    f.look(1).await;
    assert_eq!(f.step().await, None);
    assert_eq!(f.server.lock().unwrap().calls, ["reinstall", "start"]);
    let last = f.send("GET", None).await.1["last"].clone();
    assert_eq!((&last["result"], &last["from"], &last["to"]), (&json!("updated"), &json!("0.36.0"), &json!("0.37.0")));
    assert_eq!(f.told().await, ["Notes is up to date"]);
    let seen: Vec<String> = sqlx::query_scalar("SELECT action FROM activity_log WHERE target = $1::text AND actor_type = 'system'::actor_type AND actor_id = (SELECT customer_id FROM services WHERE id = $1) ORDER BY created_at").bind(f.service).fetch_all(&f.state.db).await.unwrap();
    assert_eq!(seen, ["auto_update_started", "auto_updated"]);
    // Nothing more in this window.
    f.look(0).await;
    assert_eq!(f.step().await, None);
}

#[tokio::test]
async fn an_app_that_doesnt_come_up_gets_its_old_version_back() {
    let f = fixture().await;
    f.on().await;
    f.look(0).await;
    f.backup_done();
    f.look(0).await;
    { let mut s = f.server.lock().unwrap(); s.status = None; s.version = "0.37.0".into(); }
    f.look(1).await;
    assert_eq!(f.step().await.as_deref(), Some("check"));
    f.server.lock().unwrap().state = "offline";
    f.look(1).await;
    assert_eq!(f.step().await.as_deref(), Some("check"), "the node may still start it again");
    f.look(3).await;
    assert_eq!(f.step().await.as_deref(), Some("undo"));
    { let s = f.server.lock().unwrap(); assert_eq!((s.env["APP_VERSION"].as_str(), s.image.as_str()), (Some("0.36.0"), "y:old")); }
    f.look(3).await;
    assert_eq!(f.step().await.as_deref(), Some("undo"), "still restoring");
    { let mut s = f.server.lock().unwrap(); s.status = None; s.version = "0.36.0".into(); }
    f.look(0).await;
    assert_eq!(f.step().await, None);
    assert_eq!(f.server.lock().unwrap().calls, ["reinstall", "start", "restore", "start"]);
    assert_eq!(f.send("GET", None).await.1["last"]["result"], "undone");
    assert_eq!(f.told().await, ["The update of Notes was undone"]);
    // The next window leaves this version alone.
    sqlx::query("UPDATE service_auto_updates SET looked_at = NULL WHERE service_id = $1").bind(f.service).execute(&f.state.db).await.unwrap();
    f.look(0).await;
    assert_eq!(f.step().await, None);
}

#[tokio::test]
async fn without_a_backup_nothing_is_changed() {
    let f = fixture().await;
    f.on().await;
    f.look(0).await;
    { let mut s = f.server.lock().unwrap(); s.backups[0]["completed_at"] = json!(Utc::now().to_rfc3339()); }
    f.look(1).await;
    let last = f.send("GET", None).await.1["last"].clone();
    assert_eq!((&last["result"], &last["problem"]), (&json!("failed"), &json!("backup")));
    assert!(f.server.lock().unwrap().calls.is_empty());
    // A stopped app is left alone.
    sqlx::query("UPDATE service_auto_updates SET looked_at = NULL WHERE service_id = $1").bind(f.service).execute(&f.state.db).await.unwrap();
    f.server.lock().unwrap().state = "offline";
    f.look(0).await;
    assert_eq!(f.step().await, None);
    assert_eq!(f.server.lock().unwrap().backups.len(), 1);
}
