//! VPS, dedicated servers and storage in the dashboard. Hetzner and the file server are played by a
//! stand-in here: nothing outside this computer is asked.
mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::{to_bytes, Body};
use axum::extract::Request as Asked;
use axum::http::{header, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use chrono::{Datelike, Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;
use vaultscope_connectors::hetzner_robot::HetznerRobot;
use vaultscope_connectors::ProvisioningProvider;
use vaultscope_jobs::runner::{ConnectorRegistry, JobRunner};

// ── The stand-in ────────────────────────────────────────────────────────────

#[derive(Default)]
struct Outside {
    /// Cloud servers by their number.
    servers: HashMap<String, Value>,
    /// Snapshots by the number of their server.
    snapshots: HashMap<String, Vec<Value>>,
    /// Firewalls by their number, with the servers that have them.
    firewalls: HashMap<String, Vec<i64>>,
    /// Users of the file server.
    users: HashMap<String, Value>,
    asked: Vec<(String, String)>,
}

fn outside() -> &'static Mutex<Outside> {
    static ALL: OnceLock<Mutex<Outside>> = OnceLock::new();
    ALL.get_or_init(Default::default)
}

/// What was asked about one server, oldest first.
fn asked(about: &str) -> Vec<(String, String)> {
    outside().lock().unwrap().asked.iter().filter(|(line, _)| line.contains(about)).cloned().collect()
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "error": { "code": code, "message": code } }))).into_response()
}

async fn cloud(path: &str, method: &str, body: Value) -> Response {
    let mut all = outside().lock().unwrap();
    let done = json!({ "id": 7, "status": "success", "progress": 100 });
    let part: Vec<&str> = path.trim_start_matches('/').split(['/', '?']).collect();
    match (method, part.as_slice()) {
        // The list is always behind: it only has the servers that a test puts there.
        ("GET", ["servers", page]) if page.starts_with("per_page") => {
            let listed: Vec<&Value> = all.servers.values().filter(|s| s["listed"] == true).collect();
            Json(json!({ "servers": listed, "meta": {} })).into_response()
        }
        ("GET", ["servers", id, "metrics", ..]) => match all.servers.contains_key(*id) {
            true => Json(json!({ "metrics": { "time_series": {
                "cpu": { "values": [[1766800000, "200"], [1766800600, "50"]] },
                "network.0.bandwidth.out": { "values": [[1766800000, "1000"]] }
            }}}))
            .into_response(),
            false => error(StatusCode::NOT_FOUND, "not_found"),
        },
        ("GET", ["servers", id]) => match all.servers.get(*id) {
            Some(server) => Json(json!({ "server": server })).into_response(),
            None => error(StatusCode::NOT_FOUND, "not_found"),
        },
        ("POST", ["servers", id, "actions", action]) => {
            let Some(server) = all.servers.get_mut(*id) else { return error(StatusCode::NOT_FOUND, "not_found") };
            if server["locked"] == true {
                return error(StatusCode::LOCKED, "locked");
            }
            match *action {
                "enable_rescue" => {
                    server["rescue_enabled"] = json!(true);
                    Json(json!({ "root_password": "rescue-pass", "action": done })).into_response()
                }
                "disable_rescue" => {
                    server["rescue_enabled"] = json!(false);
                    Json(json!({ "action": done })).into_response()
                }
                "reset_password" => Json(json!({ "root_password": "new-root-pass", "action": done })).into_response(),
                "request_console" => {
                    Json(json!({ "wss_url": "wss://console.hetzner.cloud/?server_id=1&token=t", "password": "vnc-pass", "action": done })).into_response()
                }
                "attach_iso" => {
                    server["iso"] = json!({ "name": body["iso"], "description": body["iso"] });
                    Json(json!({ "action": done })).into_response()
                }
                "create_image" => {
                    let shots = all.snapshots.entry(id.to_string()).or_default();
                    let made = json!({ "id": 9000 + shots.len(), "type": "snapshot", "status": "creating",
                                       "description": body["description"], "created": "2026-12-27T10:00:00+00:00", "image_size": null });
                    shots.push(made.clone());
                    Json(json!({ "image": made, "action": done })).into_response()
                }
                "rebuild" => Json(json!({ "root_password": "after-restore", "action": done })).into_response(),
                _ => Json(json!({ "action": done })).into_response(),
            }
        }
        ("GET", ["images", query]) if query.contains("type=snapshot") => {
            let id = query.split("vaultscope_server=").nth(1).and_then(|q| q.split('&').next()).unwrap_or("");
            Json(json!({ "images": all.snapshots.get(id).cloned().unwrap_or_default() })).into_response()
        }
        ("GET", ["images", _]) => Json(json!({ "images": [
            { "name": "debian-13", "description": "Debian 13", "deprecation": null },
            { "name": "alma-9", "description": "AlmaLinux 9", "deprecation": null },
            { "name": "debian-11", "description": "Debian 11", "deprecation": { "announced": "2026-08-31T00:00:00Z" } }
        ]}))
        .into_response(),
        ("GET", ["isos", _]) => Json(json!({ "isos": [
            { "name": "nixos-minimal.iso", "description": "NixOS minimal", "deprecation": null },
            { "name": null, "description": "somebody's own", "deprecation": null }
        ], "meta": { "pagination": { "next_page": null } } }))
        .into_response(),
        ("DELETE", ["images", _]) => StatusCode::NO_CONTENT.into_response(),
        ("POST", ["firewalls"]) => {
            // Never the number of an earlier run, whose rows may still be in the database.
            let id = chrono::Utc::now().timestamp_micros();
            all.firewalls.insert(id.to_string(), Vec::new());
            (StatusCode::CREATED, Json(json!({ "firewall": { "id": id }, "actions": [] }))).into_response()
        }
        ("POST", ["firewalls", id, "actions", action]) => {
            let Some(on) = all.firewalls.get_mut(*id) else { return error(StatusCode::NOT_FOUND, "not_found") };
            let server = |list: &str| body[list][0]["server"]["id"].as_i64().unwrap();
            match *action {
                "apply_to_resources" if on.contains(&server("apply_to")) => return error(StatusCode::CONFLICT, "firewall_already_applied"),
                "apply_to_resources" => on.push(server("apply_to")),
                "remove_from_resources" => on.retain(|s| *s != server("remove_from")),
                _ => {}
            }
            Json(json!({ "actions": [done] })).into_response()
        }
        ("DELETE", ["firewalls", id]) => match all.firewalls.get(*id) {
            Some(on) if !on.is_empty() => error(StatusCode::CONFLICT, "resource_in_use"),
            _ => {
                all.firewalls.insert(id.to_string(), Vec::new());
                StatusCode::NO_CONTENT.into_response()
            }
        },
        _ => error(StatusCode::NOT_FOUND, "not_found"),
    }
}

fn robot(path: &str, method: &str) -> Response {
    let this_month = format!("{:02}", Utc::now().month());
    match (method, path) {
        ("GET", "/server/321") => Json(json!({ "server": {
            "server_ip": "198.51.100.17", "server_number": 321, "product": "AX102", "dc": "FSN1-DC14", "rescue": true,
            "ip": ["198.51.100.17"], "subnet": [{ "ip": "2001:db8:aa:bb::", "mask": "64" }]
        }}))
        .into_response(),
        ("GET", "/reset/321") => Json(json!({ "reset": { "type": ["hw", "power"], "operating_status": "running" } })).into_response(),
        ("GET", p) if p.starts_with("/rdns") => Json(json!([{ "rdns": { "ip": "198.51.100.17", "ptr": "db-01.example.com" } }])).into_response(),
        ("GET", "/boot/321/linux") => Json(json!({ "linux": { "dist": ["Debian 13 base"], "active": false } })).into_response(),
        ("GET", "/boot/321/rescue") => Json(json!({ "rescue": { "active": false } })).into_response(),
        ("POST", "/traffic") => Json(json!({ "traffic": { "data": {
            "198.51.100.17": { "01": { "in": 1.0, "out": 2.5, "sum": 3.5 } }
        }, "month": this_month }}))
        .into_response(),
        ("POST", _) => Json(json!({})).into_response(),
        _ => error(StatusCode::NOT_FOUND, "NOT_FOUND"),
    }
}

fn files(path: &str, method: &str, body: Value) -> Response {
    if path == "/api/v2/token" {
        return Json(json!({ "access_token": "t" })).into_response();
    }
    // What is done as a user: one folder with a video and a page, and shares of them.
    match (method, path.split('?').next().unwrap_or("")) {
        ("POST", "/api/v2/apikeys") => return Json(json!({ "key": "kid.secret" })).into_response(),
        ("DELETE", p) if p.starts_with("/api/v2/apikeys/") || p.starts_with("/api/v2/user/shares/") => return Json(json!({})).into_response(),
        ("GET", "/api/v2/user/dirs") => {
            return match path.split("path=").nth(1) {
                Some("%2F") => Json(json!([{ "name": "clips", "mode": 2_147_484_159_i64 }])).into_response(),
                Some("%2Fclips") => Json(json!([{ "name": "clip ä.mp4", "mode": 420, "size": 10 }, { "name": "page.html", "mode": 420, "size": 4 }])).into_response(),
                _ => error(StatusCode::NOT_FOUND, "not_found"),
            }
        }
        ("POST", "/api/v2/user/shares") => {
            let page = body["paths"][0].as_str().unwrap().ends_with(".html");
            return (StatusCode::CREATED, [("x-object-id", if page { "page" } else { "clip" })], Json(json!({}))).into_response();
        }
        ("GET", "/api/v2/shares/clip") => return ([("content-type", "video/mp4"), ("accept-ranges", "bytes")], "0123456789").into_response(),
        ("GET", "/api/v2/shares/page") => return ([("content-type", "text/html; charset=utf-8")], "<h1>").into_response(),
        _ => {}
    }
    let mut all = outside().lock().unwrap();
    let name = path.trim_start_matches("/api/v2/users/").split('?').next().unwrap_or("").to_string();
    match (method, all.users.get(&name)) {
        ("GET", Some(user)) => {
            let mut shown = user.clone();
            shown.as_object_mut().unwrap().remove("password");
            Json(shown).into_response()
        }
        ("PUT", Some(_)) => {
            all.users.insert(name, body);
            Json(json!({ "message": "User updated" })).into_response()
        }
        _ => error(StatusCode::NOT_FOUND, "not_found"),
    }
}

async fn answer(req: Asked) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path_and_query().map(|p| p.to_string()).unwrap_or_default();
    let raw = to_bytes(req.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    outside().lock().unwrap().asked.push((format!("{method} {path}"), text.clone()));
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    if let Some(path) = path.strip_prefix("/cloud") {
        cloud(path, &method, body).await
    } else if let Some(path) = path.strip_prefix("/robot") {
        robot(path, &method)
    } else {
        files(&path, &method, body)
    }
}

/// One for all tests, on a thread of its own, because every test brings (and ends) its own runtime.
fn stand_in() -> &'static str {
    static ADDRESS: OnceLock<String> = OnceLock::new();
    ADDRESS.get_or_init(|| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, Router::new().fallback(answer)).await.unwrap();
            });
        });
        std::env::set_var("HETZNER_API_URL", format!("{address}/cloud"));
        std::env::set_var("HETZNER_ROBOT_URL", format!("{address}/robot"));
        std::env::set_var("HETZNER_ROBOT_USER", "robot-user");
        std::env::set_var("HETZNER_ROBOT_PASSWORD", "robot-pass");
        address
    })
}

fn add_cloud_server(id: &str, change: Value) {
    let mut server = json!({
        "id": id.parse::<i64>().unwrap(), "status": "running", "locked": false, "rescue_enabled": false,
        "public_net": {
            "ipv4": { "ip": format!("203.0.113.{}", id.len()), "dns_ptr": "static.example.net" },
            "ipv6": { "ip": "2001:db8:12:34::/64", "dns_ptr": [] }
        },
        "server_type": { "cores": 4, "memory": 8.0, "disk": 80, "architecture": "x86" },
        "location": { "city": "Falkenstein", "country": "DE" },
        "image": { "name": "debian-13", "description": "Debian 13" }, "iso": null,
        "ingoing_traffic": 1200, "outgoing_traffic": 3400, "included_traffic": 20000
    });
    for (key, value) in change.as_object().unwrap() {
        server[key] = value.clone();
    }
    outside().lock().unwrap().servers.insert(id.to_string(), server);
}

// ── The dashboard's side ────────────────────────────────────────────────────

async fn app() -> (AppState, Router) {
    app_of("cloud-token").await
}

/// The list of all servers is kept for a few seconds, for each project of Hetzner.
async fn app_of(project: &str) -> (AppState, Router) {
    let address = stand_in();
    let mut state = common::test_app_state().await;
    let mut config = common::test_config();
    config.hetzner_api_token = Some(project.into());
    config.sftpgo_url = Some(address.to_string());
    config.sftpgo_user = Some("admin".into());
    config.sftpgo_pass = Some("pass".into());
    state.config = Arc::new(config);
    let app = vaultscope_api::routes::build_router(state.clone());
    (state, app)
}

fn token(state: &AppState, sub: Uuid, email: &str, admin: bool, jti: Option<&str>) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: email.to_string(),
            role: if admin { "admin".into() } else { "customer".into() },
            audience: if admin { Audience::Admin } else { Audience::Storefront },
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: jti.map(str::to_string),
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
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let csrf: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf["token"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 8 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn staff(state: &AppState) -> String {
    let role: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE '*' = ANY(permissions) ORDER BY name LIMIT 1")
        .fetch_one(&state.db)
        .await
        .expect("a role with all permissions");
    let id = Uuid::now_v7();
    let tail = id.simple().to_string()[20..].to_string();
    let email = format!("srvstaff_{tail}@vs.test");
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(id)
        .bind(format!("ext_srv_{tail}"))
        .bind(format!("srv_{tail}"))
        .bind(&email)
        .bind(role)
        .execute(&state.db)
        .await
        .unwrap();
    token(state, id, &email, true, None)
}

async fn customer(state: &AppState) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string()[18..].to_string();
    let email = format!("srv-{tail}@test.local");
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Server Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_srv_{tail}"))
    .bind(format!("u_srv_{tail}"))
    .bind(&email)
    .execute(&state.db)
    .await
    .unwrap();
    (id, token(state, id, &email, false, None))
}

async fn service(state: &AppState, customer: Uuid, provider: &str, resource: &str) -> Uuid {
    let (product, id) = (Uuid::now_v7(), Uuid::now_v7());
    let category = match provider {
        "hetzner_cloud" => "vps",
        "sftpgo" => "Storage",
        "ocd_engine" => "odp",
        _ => "dedicated",
    };
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, $3, $4, 'x', '{}'::jsonb, 1, 9.99, 0, -1, 0, 'monthly', true)",
    )
    .bind(product)
    .bind(format!("Server Test {}", &product.simple().to_string()[20..]))
    .bind(category)
    .bind(provider)
    .execute(&state.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, ip, hostname, quota_gb)
         VALUES ($1, $2, $3, 'web-prod', 'running', $4, 9.99, now() + interval '20 days', '203.0.113.9', 'web-prod', 100)",
    )
    .bind(id)
    .bind(customer)
    .bind(product)
    .bind(resource)
    .execute(&state.db)
    .await
    .unwrap();
    id
}

async fn finish_jobs(state: &AppState, service: Uuid) {
    sqlx::query("UPDATE jobs SET status = 'completed', completed_at = now() WHERE service_id = $1")
        .bind(service)
        .execute(&state.db)
        .await
        .unwrap();
}

/// The snapshot limit counts for the whole database, so the tests that depend on it take turns.
static SNAPSHOT_LIMIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn path(service: Uuid, part: &str) -> String {
    format!("/api/storefront/services/{service}/{part}")
}

fn names(list: &Value) -> Vec<&str> {
    list.as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect()
}

/// The activity is written in the background.
async fn recorded(state: &AppState, service: Uuid, action: &str) -> bool {
    for _ in 0..40 {
        let found: i64 = sqlx::query_scalar("SELECT count(*) FROM activity_log WHERE target = $1 AND action = $2")
            .bind(service.to_string())
            .bind(action)
            .fetch_one(&state.db)
            .await
            .unwrap();
        if found > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn a_vps_shows_what_it_is_doing() {
    let _turn = SNAPSHOT_LIMIT.lock().await;
    let (state, app) = app().await;
    sqlx::query("DELETE FROM settings WHERE key = 'vps_snapshot_limit'").execute(&state.db).await.unwrap();
    let (me, tok) = customer(&state).await;
    add_cloud_server("710001", json!({}));
    let vps = service(&state, me, "hetzner_cloud", "710001").await;

    let (status, view) = send(&app, &tok, "GET", &path(vps, "server"), None).await;
    assert_eq!((status, &view["state"], &view["unavailable"]), (StatusCode::OK, &json!("running"), &Value::Null));
    assert_eq!((&view["system"], &view["city"], &view["cores"]), (&json!("Debian 13"), &json!("Falkenstein"), &json!(4.0)));
    assert_eq!(view["memory_bytes"], json!(8u64 << 30));
    assert_eq!(view["traffic"], json!({ "received_bytes": 1200, "sent_bytes": 3400, "included_bytes": 20000 }));
    assert_eq!(view["addresses"][0]["names"][0]["name"], "static.example.net");
    let can = names(&view["can"]);
    assert!(can.contains(&"console") && can.contains(&"restart") && can.contains(&"reinstall"));
    // Snapshots cost money: nobody gets them until staff allows them. And nobody set up remote access.
    assert!(!can.contains(&"snapshots") && !can.contains(&"remote_access") && !can.contains(&"start"));

    // 200 of 400 % is half of a server with four cores.
    let (status, usage) = send(&app, &tok, "GET", &path(vps, "server/usage?range=day"), None).await;
    assert_eq!((status, usage["points"][0]["cpu_percent"].as_f64()), (StatusCode::OK, Some(50.0)));
    assert_eq!((usage["points"][0]["network_sent"].as_f64(), &usage["points"][1]["network_sent"]), (Some(1000.0), &Value::Null));
    assert_eq!(send(&app, &tok, "GET", &path(vps, "server/usage?range=year"), None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "GET", &path(vps, "server/traffic"), None).await.0, StatusCode::BAD_REQUEST);

    // Nobody else sees it, and a paused server can't be worked on.
    let (_, other) = customer(&state).await;
    for part in ["server", "server/usage", "server/images", "server/access", "server/snapshots"] {
        assert_eq!(send(&app, &other, "GET", &path(vps, part), None).await.0, StatusCode::NOT_FOUND, "{part}");
    }
    sqlx::query("UPDATE services SET status = 'suspended' WHERE id = $1").bind(vps).execute(&state.db).await.unwrap();
    let (status, view) = send(&app, &tok, "GET", &path(vps, "server"), None).await;
    assert_eq!((status, &view["state"], view["can"].as_array().unwrap().len()), (StatusCode::OK, &json!("running"), 0));
    assert_eq!(send(&app, &tok, "POST", &path(vps, "server/rescue"), None).await.0, StatusCode::BAD_REQUEST);

    // One that Hetzner doesn't know, and one that is no server at all.
    let lost = service(&state, me, "hetzner_cloud", "710999").await;
    assert_eq!(send(&app, &tok, "GET", &path(lost, "server"), None).await.1["unavailable"], "not_connected");
    let odd = service(&state, me, "hetzner_cloud", "srv-1").await;
    assert_eq!(send(&app, &tok, "GET", &path(odd, "server"), None).await.1["unavailable"], "not_connected");
    let game = service(&state, me, "ocd_engine", "pelican-1:abc").await;
    assert_eq!(send(&app, &tok, "GET", &path(game, "server"), None).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_started_vps_never_looks_stopped_again_in_between() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    add_cloud_server("710002", json!({ "status": "off" }));
    let vps = service(&state, me, "hetzner_cloud", "710002").await;
    let look = || async { send(&app, &tok, "GET", &path(vps, "server"), None).await };

    let (_, view) = look().await;
    assert_eq!((&view["state"], names(&view["can"]).contains(&"start")), (&json!("off"), true));
    assert_eq!(send(&app, &tok, "POST", &path(vps, "start"), None).await.0, StatusCode::OK);
    assert_eq!(look().await.1["task"]["state"], "waiting");

    // The button was pressed, but the server still says that it is off.
    finish_jobs(&state, vps).await;
    let (_, view) = look().await;
    assert_eq!((&view["state"], &view["task"]["state"]), (&json!("starting"), &json!("done")));
    assert!(!names(&view["can"]).contains(&"start"));

    // It never came up. After a minute that is said again.
    sqlx::query("UPDATE jobs SET completed_at = now() - interval '2 minutes' WHERE service_id = $1").bind(vps).execute(&state.db).await.unwrap();
    assert_eq!(look().await.1["state"], "off");
}

#[tokio::test]
async fn the_overview_knows_which_vps_runs() {
    let (state, app) = app_of("a project of its own").await;
    let (me, tok) = customer(&state).await;
    add_cloud_server("715001", json!({ "listed": true }));
    add_cloud_server("715002", json!({ "listed": true, "status": "off" }));
    let on = service(&state, me, "hetzner_cloud", "715001").await;
    let off = service(&state, me, "hetzner_cloud", "715002").await;
    let lost = service(&state, me, "hetzner_cloud", "715003").await;
    let (_, other) = customer(&state).await;
    let (status, list) = send(&app, &tok, "GET", "/api/storefront/ocd/glances", None).await;
    let running = |id: Uuid| list.as_array().unwrap().iter().find(|g| g["service_id"] == id.to_string()).map(|g| g["running"].clone());
    assert_eq!((status, running(on), running(off), running(lost)), (StatusCode::OK, Some(json!(true)), Some(json!(false)), None));
    assert_eq!(send(&app, &other, "GET", "/api/storefront/ocd/glances", None).await.1, json!([]));
}

#[tokio::test]
async fn a_single_service_says_what_its_plan_offers() {
    let (state, app) = app().await;
    let (owner, token) = customer(&state).await;
    let id = service(&state, owner, "reliablesite", "ds-4711").await;
    sqlx::query("UPDATE products SET specs = $2 WHERE id = (SELECT product_id FROM services WHERE id = $1)")
        .bind(id)
        .bind(json!({ "cpu": "AMD Epyc 4545P", "ram": "128 GB DDR5", "gpu": null, "reliablesite_product_id": 428, "supplier_cost": "99.00" }))
        .execute(&state.db)
        .await
        .unwrap();

    let (status, one) = send(&app, &token, "GET", &format!("/api/storefront/services/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{one}");
    // What is only for staff stays with staff.
    assert_eq!(one["product_specs"], json!({ "cpu": "AMD Epyc 4545P", "ram": "128 GB DDR5" }));

    let (_, all) = send(&app, &token, "GET", "/api/storefront/services", None).await;
    let listed = all.as_array().unwrap().iter().find(|s| s["id"] == json!(id)).unwrap();
    assert!(listed.get("product_specs").is_none(), "{listed}");
}

#[tokio::test]
async fn rescue_and_root_password_let_the_owner_in_and_nobody_else() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    add_cloud_server("720001", json!({}));
    let vps = service(&state, me, "hetzner_cloud", "720001").await;

    let (status, login) = send(&app, &tok, "POST", &path(vps, "server/rescue"), None).await;
    assert_eq!((status, login), (StatusCode::OK, json!({ "username": "root", "password": "rescue-pass" })));
    let lines: Vec<String> = asked("720001").into_iter().map(|(line, _)| line).collect();
    assert_eq!(lines.last().unwrap(), "POST /cloud/servers/720001/actions/reset");
    assert_eq!(send(&app, &tok, "GET", &path(vps, "server"), None).await.1["rescue"], json!(true));
    // The password of the rescue system isn't the one of the installed system.
    assert_eq!(send(&app, &tok, "GET", &path(vps, "credentials"), None).await.1["password"], Value::Null);

    assert_eq!(send(&app, &tok, "DELETE", &path(vps, "server/rescue"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", &path(vps, "server"), None).await.1["rescue"], json!(false));

    let (status, login) = send(&app, &tok, "POST", &path(vps, "server/root-password"), None).await;
    assert_eq!((status, &login["password"]), (StatusCode::OK, &json!("new-root-pass")));
    assert_eq!(send(&app, &tok, "GET", &path(vps, "credentials"), None).await.1["password"], "new-root-pass");
    let stored: String = sqlx::query_scalar("SELECT encrypted_password FROM services WHERE id = $1").bind(vps).fetch_one(&state.db).await.unwrap();
    assert!(stored.starts_with("enc:v1:") && !stored.contains("new-root-pass"));
    assert!(recorded(&state, vps, "rescue_started").await && recorded(&state, vps, "root_password_changed").await);

    let (status, console) = send(&app, &tok, "POST", &path(vps, "console"), None).await;
    assert_eq!((status, &console["password"]), (StatusCode::OK, &json!("vnc-pass")));

    // An API key and our support get no login, whatever they are allowed otherwise.
    let raw = format!("vs_live_{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO customer_api_keys (customer_id, name, key_prefix, key_hash, scopes, channels) VALUES ($1, 'all', $2, $3, ARRAY['full'], ARRAY['api'])")
        .bind(me)
        .bind(&raw[..16])
        .bind(vaultscope_api::auth::hash_api_key(&raw))
        .execute(&state.db)
        .await
        .unwrap();
    let support = token(&state, me, "srv@test.local", false, Some("impersonate:1"));
    for who in [&raw, &support] {
        for (method, part) in [
            ("POST", "server/rescue"),
            ("POST", "server/root-password"),
            ("GET", "server/access"),
            ("POST", "console"),
            ("POST", "ipmi"),
        ] {
            assert_eq!(send(&app, who, method, &path(vps, part), None).await.0, StatusCode::FORBIDDEN, "{part}");
        }
        assert_eq!(send(&app, who, "GET", &path(vps, "server"), None).await.0, StatusCode::OK);
    }

    // A server that is busy says so, and one that is off has to be started first.
    add_cloud_server("720001", json!({ "locked": true }));
    let (status, body) = send(&app, &tok, "POST", &path(vps, "server/rescue"), None).await;
    assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &json!("Something is still being done to this server. Try again in a minute.")));
    add_cloud_server("720001", json!({ "status": "off" }));
    let (status, body) = send(&app, &tok, "POST", &path(vps, "server/root-password"), None).await;
    assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &json!("Start the server first.")));
}

#[tokio::test]
async fn the_stored_password_can_be_deleted_for_good() {
    let (state, app) = app().await;
    let (owner, session) = customer(&state).await;
    let (_, stranger) = customer(&state).await;
    let id = service(&state, owner, "reliablesite", "ds-forget").await;
    let storage = service(&state, owner, "sftpgo", "box-forget").await;
    let kept = vaultscope_common::crypto::encrypt_secret_string(&state.config.encryption_key_bytes(), "first-password").unwrap();
    for one in [id, storage] {
        sqlx::query("UPDATE services SET encrypted_password = $2, config = '{\"password\":\"old\",\"raw_response\":{\"root_password\":\"old\",\"id\":7}}' WHERE id = $1").bind(one).bind(&kept).execute(&state.db).await.unwrap();
    }
    let uri = |id: Uuid| format!("/api/storefront/services/{id}/credentials");
    assert_eq!(send(&app, &session, "GET", &uri(id), None).await.1["password"], "first-password");
    assert_eq!(send(&app, &stranger, "DELETE", &uri(id), None).await.0, StatusCode::NOT_FOUND);
    // Storage needs its password.
    assert_eq!(send(&app, &session, "DELETE", &uri(storage), None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &session, "DELETE", &uri(id), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &session, "GET", &uri(id), None).await.1["password"], Value::Null);
    let config: Value = sqlx::query_scalar("SELECT config FROM services WHERE id = $1").bind(id).fetch_one(&state.db).await.unwrap();
    assert_eq!(config, json!({ "raw_response": { "id": 7 } }));
    assert!(recorded(&state, id, "credentials_deleted").await);
}

#[tokio::test]
async fn names_and_iso_images_are_checked_before_they_are_sent() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    add_cloud_server("730001", json!({}));
    let vps = service(&state, me, "hetzner_cloud", "730001").await;
    let dns = path(vps, "server/reverse-dns");

    for (address, name) in [
        ("198.51.100.1", "mail.example.com"),
        ("2001:db8:12:35::1", "mail.example.com"),
        ("2001:db8:12:34::/64", "mail.example.com"),
        ("203.0.113.6", "mail"),
        ("203.0.113.6", "mail.example.com/x"),
    ] {
        let (status, _) = send(&app, &tok, "PUT", &dns, Some(json!({ "address": address, "name": name }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address} {name}");
    }
    assert!(!asked("730001").iter().any(|(line, _)| line.contains("change_dns_ptr")));
    for (address, name) in [("203.0.113.6", json!("Mail.Example.com.")), ("2001:0db8:12:34::1", json!(null))] {
        assert_eq!(send(&app, &tok, "PUT", &dns, Some(json!({ "address": address, "name": name }))).await.0, StatusCode::OK);
    }
    let sent: Vec<Value> = asked("730001")
        .iter()
        .filter(|(line, _)| line.contains("change_dns_ptr"))
        .map(|(_, body)| serde_json::from_str(body).unwrap())
        .collect();
    assert_eq!(sent, [
        json!({ "ip": "203.0.113.6", "dns_ptr": "mail.example.com" }),
        json!({ "ip": "2001:db8:12:34::1", "dns_ptr": null })
    ]);

    let (_, images) = send(&app, &tok, "GET", &path(vps, "server/images"), None).await;
    assert_eq!(images["isos"], json!([{ "id": "nixos-minimal.iso", "name": "NixOS minimal" }]));
    let iso = path(vps, "server/iso");
    assert_eq!(send(&app, &tok, "PUT", &iso, Some(json!({ "iso": "somebody's own" }))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "PUT", &iso, Some(json!({ "iso": "nixos-minimal.iso" }))).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", &path(vps, "server"), None).await.1["iso"], "nixos-minimal.iso");
    assert_eq!(send(&app, &tok, "PUT", &iso, Some(json!({ "iso": null }))).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_server_is_installed_with_a_system_that_exists() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    add_cloud_server("740001", json!({}));
    let vps = service(&state, me, "hetzner_cloud", "740001").await;
    let (_, options) = send(&app, &tok, "GET", "/api/storefront/options", None).await;
    assert_eq!(options["osImages"], json!([{ "id": "debian-13", "name": "Debian 13" }, { "id": "alma-9", "name": "AlmaLinux 9" }]));

    // Too old, and unheard of.
    for os in ["debian-11", "windows-95", "9001"] {
        assert_eq!(send(&app, &tok, "POST", &path(vps, "reinstall"), Some(json!({ "os": os }))).await.0, StatusCode::BAD_REQUEST, "{os}");
    }
    let (status, body) = send(&app, &tok, "POST", &path(vps, "reinstall"), Some(json!({ "os": "almalinux-9" }))).await;
    assert_eq!((status, &body["status"]), (StatusCode::OK, &json!("queued")));
    let (target, sent): (String, Value) = sqlx::query_as("SELECT target_api, request_payload FROM jobs WHERE service_id = $1")
        .bind(vps)
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!((target.as_str(), &sent["params"]["image"], &sent["resource_id"]), ("hetzner_cloud", &json!("alma-9"), &json!("740001")));
    let (_, view) = send(&app, &tok, "GET", &path(vps, "server"), None).await;
    assert_eq!((&view["task"]["what"], &view["task"]["state"]), (&json!("reinstall"), &json!("waiting")));

    // Nothing comes in between.
    assert_eq!(send(&app, &tok, "POST", &path(vps, "restart"), None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "POST", &path(vps, "reinstall"), Some(json!({ "os": "debian-13" }))).await.0, StatusCode::BAD_REQUEST);
    finish_jobs(&state, vps).await;
    assert_eq!(send(&app, &tok, "POST", &path(vps, "kill"), None).await.0, StatusCode::OK);
    let (_, view) = send(&app, &tok, "GET", &path(vps, "server"), None).await;
    assert_eq!((&view["task"]["what"], &view["task"]["state"]), (&json!("kill"), &json!("waiting")));
}

#[tokio::test]
async fn staff_connects_a_dedicated_server() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let boss = staff(&state).await;
    let ds = service(&state, me, "hetzner_robot", "").await;
    assert_eq!(send(&app, &tok, "GET", &path(ds, "server"), None).await.1["unavailable"], "not_connected");
    // Earlier runs of this test have used the number too.
    sqlx::query("UPDATE services SET status = 'terminated' WHERE provider_resource_id = '321'").execute(&state.db).await.unwrap();

    let link = format!("/api/admin/services/{ds}/server");
    assert_eq!(send(&app, &boss, "PUT", &link, Some(json!({ "resource_id": "321/../322" }))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "PUT", &link, Some(json!({ "resource_id": "321" }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &boss, "PUT", &link, Some(json!({ "resource_id": "321" }))).await.0, StatusCode::OK);
    let (someone, _) = customer(&state).await;
    let second = service(&state, someone, "hetzner_robot", "").await;
    let (status, body) = send(&app, &boss, "PUT", &format!("/api/admin/services/{second}/server"), Some(json!({ "resource_id": "321" }))).await;
    assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &json!("This server already belongs to the service \"web-prod\".")));

    let (_, view) = send(&app, &tok, "GET", &path(ds, "server"), None).await;
    assert_eq!((&view["state"], &view["city"], &view["unavailable"]), (&json!("running"), &json!("Falkenstein"), &Value::Null));
    assert_eq!(names(&view["can"]), ["restart", "reinstall", "rescue", "stop", "reverse_dns", "traffic", "firewall"]);
    assert_eq!(view["addresses"][0]["names"][0]["name"], "db-01.example.com");

    let (status, traffic) = send(&app, &tok, "GET", &path(ds, "server/traffic"), None).await;
    let days = traffic["days"].as_array().unwrap();
    assert_eq!((status, days.len(), &days[1]["sent_bytes"]), (StatusCode::OK, 2, &json!(2_500_000_000i64)));
    assert_eq!(days[1]["day"], Utc::now().format("%Y-%m-01").to_string());
    let (_, images) = send(&app, &tok, "GET", &path(ds, "server/images"), None).await;
    assert_eq!(images, json!({ "systems": [{ "id": "Debian 13 base", "name": "Debian 13 base" }], "isos": [] }));
    // There is no VNC console for these.
    assert_eq!(send(&app, &tok, "POST", &path(ds, "console"), None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "POST", &path(ds, "restart"), None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_remote_console_login_is_the_one_staff_entered() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let boss = staff(&state).await;
    let ds = service(&state, me, "reliablesite", "ds-1").await;
    let missing = "Remote access isn't set up for this server yet. Write to support and we'll set it up.";
    let (status, body) = send(&app, &tok, "POST", &path(ds, "ipmi"), None).await;
    assert_eq!((status, &body["error"]), (StatusCode::BAD_REQUEST, &json!(missing)));
    assert_eq!(send(&app, &tok, "GET", &path(ds, "server/access"), None).await.0, StatusCode::NOT_FOUND);
    // Nobody knows how to restart these by program, and nobody pretends to.
    assert_eq!(send(&app, &tok, "POST", &path(ds, "restart"), None).await.0, StatusCode::BAD_REQUEST);

    let store = format!("/api/admin/services/{ds}/remote-access");
    let login = json!({ "address": "https://kvm.example.net/7", "username": "customer7", "password": "kvm-pass", "note": "Needs the VPN." });
    for wrong in ["kvm.example.net", "javascript:alert(1)", ""] {
        let mut body = login.clone();
        body["address"] = json!(wrong);
        assert_eq!(send(&app, &boss, "PUT", &store, Some(body)).await.0, StatusCode::BAD_REQUEST, "{wrong}");
    }
    assert_eq!(send(&app, &boss, "PUT", &store, Some(login)).await.0, StatusCode::OK);
    let sealed: String = sqlx::query_scalar("SELECT encrypted_password FROM service_remote_access WHERE service_id = $1").bind(ds).fetch_one(&state.db).await.unwrap();
    assert!(sealed.starts_with("enc:v1:"));

    let (_, view) = send(&app, &tok, "GET", &path(ds, "server"), None).await;
    assert_eq!(names(&view["can"]), ["remote_access"]);
    let (status, access) = send(&app, &tok, "GET", &path(ds, "server/access"), None).await;
    assert_eq!((status, &access["password"], &access["note"]), (StatusCode::OK, &json!("kvm-pass"), &json!("Needs the VPN.")));
    // The apps still ask the old way.
    for part in ["ipmi", "console"] {
        let (status, old) = send(&app, &tok, "POST", &path(ds, part), None).await;
        assert_eq!((status, &old["web_url"], &old["ipmi_host"]), (StatusCode::OK, &json!("https://kvm.example.net/7"), &json!("kvm.example.net")));
        assert_eq!((&old["ipmi_username"], &old["ipmi_password"]), (&json!("customer7"), &json!("kvm-pass")));
    }
    let (_, other) = customer(&state).await;
    assert_eq!(send(&app, &other, "GET", &path(ds, "server/access"), None).await.0, StatusCode::NOT_FOUND);

    // Left empty, the password stays. In the overview for staff it is never shown.
    let changed = json!({ "address": "https://kvm.example.net/8", "username": "customer7" });
    assert_eq!(send(&app, &boss, "PUT", &store, Some(changed)).await.0, StatusCode::OK);
    let (_, link) = send(&app, &boss, "GET", &format!("/api/admin/services/{ds}/server"), None).await;
    assert_eq!((&link["remote_access"]["has_password"], &link["remote_access"]["address"]), (&json!(true), &json!("https://kvm.example.net/8")));
    assert!(!link.to_string().contains("kvm-pass"));
    let (_, seen) = send(&app, &boss, "POST", &format!("/api/admin/services/{ds}/ipmi"), None).await;
    assert_eq!(seen["ipmi_password"], "kvm-pass");
    assert_eq!(send(&app, &boss, "DELETE", &store, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", &path(ds, "server/access"), None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn snapshots_stay_within_their_limit() {
    let _turn = SNAPSHOT_LIMIT.lock().await;
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    add_cloud_server("750001", json!({}));
    let vps = service(&state, me, "hetzner_cloud", "750001").await;
    let shots = path(vps, "server/snapshots");
    let limit = |n: i64| {
        let db = state.db.clone();
        async move {
            sqlx::query("INSERT INTO settings (key, value) VALUES ('vps_snapshot_limit', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
                .bind(json!(n))
                .execute(&db)
                .await
                .unwrap();
        }
    };
    limit(0).await;
    assert_eq!(send(&app, &tok, "POST", &shots, Some(json!({}))).await.0, StatusCode::BAD_REQUEST);
    limit(1).await;
    assert!(names(&send(&app, &tok, "GET", &path(vps, "server"), None).await.1["can"]).contains(&"snapshots"));
    let (status, made) = send(&app, &tok, "POST", &shots, Some(json!({ "name": " before the update " }))).await;
    assert_eq!((status, &made["name"], &made["state"]), (StatusCode::OK, &json!("before the update"), &json!("running")));
    assert_eq!(send(&app, &tok, "POST", &shots, Some(json!({}))).await.0, StatusCode::BAD_REQUEST);
    let (_, list) = send(&app, &tok, "GET", &shots, None).await;
    assert_eq!((list["snapshots"].as_array().unwrap().len(), &list["limit"]), (1, &json!(1)));

    // Another server's snapshot is none of this one's business.
    add_cloud_server("750002", json!({}));
    let mine_too = service(&state, me, "hetzner_cloud", "750002").await;
    for (method, part) in [("DELETE", "server/snapshots/9000"), ("POST", "server/snapshots/9000/restore")] {
        assert_eq!(send(&app, &tok, method, &path(mine_too, part), None).await.0, StatusCode::NOT_FOUND, "{method}");
    }
    assert_eq!(send(&app, &tok, "POST", &format!("{shots}/9000/restore"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", &path(vps, "credentials"), None).await.1["password"], "after-restore");
    assert_eq!(send(&app, &tok, "DELETE", &format!("{shots}/9000"), None).await.0, StatusCode::OK);
    limit(0).await;
}

#[tokio::test]
async fn a_storage_shows_its_use_and_opens_with_keys() {
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let user = format!("vs_{}", &me.simple().to_string()[20..]);
    outside().lock().unwrap().users.insert(
        user.clone(),
        json!({ "username": user, "status": 1, "quota_size": 100, "used_quota_size": 40, "used_quota_files": 2, "last_login": 0 }),
    );
    let box_ = service(&state, me, "sftpgo", &user).await;

    let (status, view) = send(&app, &tok, "GET", &path(box_, "storage"), None).await;
    assert_eq!((status, &view["used_bytes"], &view["quota_bytes"], &view["port"]), (StatusCode::OK, &json!(40), &json!(100), &json!(2022)));
    assert_eq!((&view["last_login_at"], &view["username"]), (&Value::Null, &json!(user)));

    let keys = path(box_, "storage/keys");
    for wrong in ["hello", "-----BEGIN OPENSSH PRIVATE KEY-----"] {
        assert_eq!(send(&app, &tok, "PUT", &keys, Some(json!({ "keys": [wrong] }))).await.0, StatusCode::BAD_REQUEST);
    }
    // The same key twice counts once.
    let (status, view) = send(&app, &tok, "PUT", &keys, Some(json!({ "keys": [format!("{KEY} robin@laptop"), KEY] }))).await;
    assert_eq!((status, view["keys"].as_array().unwrap().len(), &view["keys"][0]["comment"]), (StatusCode::OK, 1, &json!("robin@laptop")));
    assert_eq!(outside().lock().unwrap().users[&user]["public_keys"], json!([format!("{KEY} robin@laptop")]));

    let (status, login) = send(&app, &tok, "POST", &path(box_, "storage/password"), None).await;
    let password = login["password"].as_str().unwrap().to_string();
    assert_eq!((status, password.len()), (StatusCode::OK, 24));
    assert_eq!(outside().lock().unwrap().users[&user]["password"], json!(password));
    assert_eq!(send(&app, &tok, "GET", &path(box_, "credentials"), None).await.1["password"], json!(password));

    let support = token(&state, me, "srv@test.local", false, Some("impersonate:1"));
    assert_eq!(send(&app, &support, "PUT", &keys, Some(json!({ "keys": [] }))).await.0, StatusCode::FORBIDDEN);
    let (_, other) = customer(&state).await;
    assert_eq!(send(&app, &other, "PUT", &keys, Some(json!({ "keys": [] }))).await.0, StatusCode::NOT_FOUND);
    // A VPS is no storage.
    let vps = service(&state, me, "hetzner_cloud", "760001").await;
    assert_eq!(send(&app, &tok, "GET", &path(vps, "storage"), None).await.0, StatusCode::BAD_REQUEST);
}

/// Opens a public link the way a browser or a chat does: without an account.
async fn open(app: &Router, url: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    let uri = &url[url.find("/api/s/").unwrap()..];
    let resp = app.clone().oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, headers, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn a_file_is_shared_until_its_link_ends() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let (_, other) = customer(&state).await;
    let user = format!("vs_{}", &me.simple().to_string()[20..]);
    outside().lock().unwrap().users.insert(user.clone(), json!({ "username": user, "status": 1 }));
    let box_ = service(&state, me, "sftpgo", &user).await;
    let (files, shares) = (path(box_, "storage/files"), path(box_, "storage/shares"));

    let (status, top) = send(&app, &tok, "GET", &files, None).await;
    assert_eq!((status, &top[0]["name"], &top[0]["folder"]), (StatusCode::OK, &json!("clips"), &json!(true)), "{top}");
    assert_eq!(outside().lock().unwrap().users[&user]["filters"]["allow_api_key_auth"], true);
    assert_eq!(send(&app, &tok, "GET", &format!("{files}?path=/nope"), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "GET", &format!("{files}?path=/../x"), None).await.0, StatusCode::BAD_REQUEST);

    for (wrong, why) in [
        (json!({ "path": "/clips/none.mp4" }), StatusCode::NOT_FOUND),
        (json!({ "path": "/" }), StatusCode::BAD_REQUEST),
        (json!({ "path": "/clips/page.html", "expires_at": "2020-01-01T00:00:00Z" }), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(send(&app, &tok, "POST", &shares, Some(wrong.clone())).await.0, why, "{wrong}");
    }
    let tomorrow = Utc::now() + Duration::days(1);
    let (status, clip) = send(&app, &tok, "POST", &shares, Some(json!({ "path": "/clips/clip ä.mp4", "expires_at": tomorrow }))).await;
    assert_eq!((status, &clip["expired"], &clip["folder"]), (StatusCode::OK, &json!(false), &json!(false)), "{clip}");
    let url = clip["url"].as_str().unwrap().to_string();
    assert!(url.ends_with("/clip%20%C3%A4.mp4"), "{url}");

    let (status, head, body) = open(&app, &url).await;
    assert_eq!((status, body.as_str(), &head["content-type"]), (StatusCode::OK, "0123456789", &"video/mp4".parse().unwrap()));
    assert_eq!(head["content-disposition"], "inline; filename=\"clip _.mp4\"; filename*=UTF-8''clip%20%C3%A4.mp4");
    // Chrome plays no video in a sandbox.
    assert!(!head["content-security-policy"].to_str().unwrap().contains("sandbox") && !head.contains_key("x-frame-options"), "{head:?}");

    // A page of a customer is never shown under our address.
    let (_, page) = send(&app, &tok, "POST", &shares, Some(json!({ "path": "/clips/page.html" }))).await;
    let (_, head, _) = open(&app, page["url"].as_str().unwrap()).await;
    assert!(head["content-disposition"].to_str().unwrap().starts_with("attachment;"), "{head:?}");
    assert!(head["content-security-policy"].to_str().unwrap().ends_with("sandbox"), "{head:?}");

    let (_, list) = send(&app, &tok, "GET", &shares, None).await;
    assert_eq!((list.as_array().unwrap().len(), &list[0]["expires_at"], &list[1]["opened"]), (2, &Value::Null, &json!(1)), "{list}");
    assert_eq!(send(&app, &other, "GET", &shares, None).await.0, StatusCode::NOT_FOUND);
    let one = format!("{shares}/{}", clip["id"].as_str().unwrap());
    assert_eq!(send(&app, &other, "DELETE", &one, None).await.0, StatusCode::NOT_FOUND);

    // It ends by itself, with the service, and when it is deleted.
    let set = |sql: &'static str| sqlx::query(sql).bind(box_).execute(&state.db);
    set("UPDATE storage_shares SET expires_at = now() WHERE service_id = $1 AND expires_at IS NOT NULL").await.unwrap();
    assert_eq!(open(&app, &url).await.0, StatusCode::NOT_FOUND);
    set("UPDATE storage_shares SET expires_at = NULL WHERE service_id = $1").await.unwrap();
    set("UPDATE services SET status = 'suspended' WHERE id = $1").await.unwrap();
    assert_eq!(open(&app, &url).await.0, StatusCode::NOT_FOUND);
    set("UPDATE services SET status = 'running' WHERE id = $1").await.unwrap();
    assert_eq!(open(&app, &url).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "DELETE", &one, None).await.0, StatusCode::OK);
    assert_eq!(open(&app, &url).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "DELETE", &one, None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn saved_keys_and_scripts_belong_to_one_customer() {
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    const KEYS: &str = "/api/storefront/ssh-keys";
    const SCRIPTS: &str = "/api/storefront/scripts";
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let (_, other) = customer(&state).await;

    // Left out, the name is what stands behind the key.
    let (status, key) = send(&app, &tok, "POST", KEYS, Some(json!({ "public_key": format!("{KEY} robin@laptop") }))).await;
    assert_eq!((status, &key["name"]), (StatusCode::OK, &json!("robin@laptop")), "{key}");
    for (body, why) in [
        (json!({ "public_key": KEY, "name": "again" }), "already"),
        (json!({ "public_key": "-----BEGIN OPENSSH PRIVATE KEY-----" }), "private key"),
        (json!({ "public_key": "hello" }), "public SSH key"),
    ] {
        let (status, no) = send(&app, &tok, "POST", KEYS, Some(body)).await;
        assert_eq!((status, no["error"].as_str().unwrap().contains(why)), (StatusCode::BAD_REQUEST, true), "{no}");
    }
    let one = format!("{KEYS}/{}", key["id"].as_str().unwrap());
    assert_eq!(send(&app, &tok, "PUT", &one, Some(json!({ "name": "Laptop" }))).await.0, StatusCode::OK);
    let (_, list) = send(&app, &tok, "GET", KEYS, None).await;
    assert_eq!((list.as_array().unwrap().len(), &list[0]["name"]), (1, &json!("Laptop")));

    let script = json!({ "name": "Docker", "content": "#cloud-config\npackages: [docker.io]\npassword: hunter2" });
    let (status, saved) = send(&app, &tok, "POST", SCRIPTS, Some(script.clone())).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let stored: String = sqlx::query_scalar("SELECT content FROM customer_scripts WHERE customer_id = $1").bind(me).fetch_one(&state.db).await.unwrap();
    assert!(stored.starts_with("enc:v1:"));
    assert!(send(&app, &tok, "GET", SCRIPTS, None).await.1[0]["content"].as_str().unwrap().contains("hunter2"));
    assert_eq!(send(&app, &tok, "POST", SCRIPTS, Some(json!({ "name": "x", "content": "packages: []" }))).await.0, StatusCode::BAD_REQUEST);
    let two = format!("{SCRIPTS}/{}", saved["id"].as_str().unwrap());

    // Nobody else finds them, and nobody else's key opens a rescue system.
    for (path, change) in [(&one, json!({ "name": "Mine" })), (&two, script)] {
        assert_eq!(send(&app, &other, "PUT", path, Some(change)).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(&app, &other, "DELETE", path, None).await.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(send(&app, &other, "GET", KEYS, None).await.1, json!([]));
    add_cloud_server("770001", json!({}));
    let (them, theirs) = customer(&state).await;
    let vps = service(&state, them, "hetzner_cloud", "770001").await;
    assert_eq!(send(&app, &theirs, "POST", &path(vps, "server/rescue"), Some(json!({ "ssh_key_ids": [key["id"]] }))).await.0, StatusCode::NOT_FOUND);
    assert!(!asked("770001").iter().any(|(line, _)| line.contains("rescue")));

    // An API key reads the public keys at most. Our support doesn't read what a script says.
    let raw = format!("vs_live_{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO customer_api_keys (customer_id, name, key_prefix, key_hash, scopes, channels) VALUES ($1, 'all', $2, $3, ARRAY['full'], ARRAY['api'])")
        .bind(me)
        .bind(&raw[..16])
        .bind(vaultscope_api::auth::hash_api_key(&raw))
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(send(&app, &raw, "GET", KEYS, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &raw, "DELETE", &one, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &raw, "GET", SCRIPTS, None).await.0, StatusCode::FORBIDDEN);
    let support = token(&state, me, "srv@test.local", false, Some("impersonate:1"));
    assert_eq!(send(&app, &support, "GET", SCRIPTS, None).await.1[0]["content"], json!(""));

    assert_eq!(send(&app, &tok, "DELETE", &one, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "DELETE", &two, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", KEYS, None).await.1, json!([]));
}

struct OnlyRobot;

#[async_trait::async_trait]
impl ConnectorRegistry for OnlyRobot {
    async fn get(&self, provider: &str) -> Option<Arc<dyn ProvisioningProvider>> {
        let robot = HetznerRobot::with_base(String::new(), String::new(), "http://127.0.0.1:9".into());
        (provider == "hetzner_robot").then(|| Arc::new(robot) as Arc<dyn ProvisioningProvider>)
    }
}

/// Runs in a database of its own work: the job is moved to the front of the queue.
#[tokio::test]
async fn an_ordered_dedicated_server_waits_for_staff() {
    let (state, _) = app().await;
    let (me, _) = customer(&state).await;
    let ds = service(&state, me, "hetzner_robot", "").await;
    sqlx::query("UPDATE services SET status = 'pending', order_state = 'payment_received', ip = '' WHERE id = $1").bind(ds).execute(&state.db).await.unwrap();
    let job = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
         VALUES ($1, 'provision', 'hetzner_robot', $2, $3, $4, '2000-01-01')",
    )
    .bind(job)
    .bind(me)
    .bind(ds)
    .bind(json!({ "name": "db-01", "extra": {} }))
    .execute(&state.db)
    .await
    .unwrap();
    let runner = JobRunner::new(state.db.clone(), Arc::new(OnlyRobot), std::time::Duration::from_secs(1));
    for _ in 0..200 {
        let done: String = sqlx::query_scalar("SELECT status::text FROM jobs WHERE id = $1").bind(job).fetch_one(&state.db).await.unwrap();
        if done == "completed" || !runner.run_one_inline().await.unwrap() {
            break;
        }
    }
    let (status, order, number): (String, String, String) =
        sqlx::query_as("SELECT status::text, order_state, provider_resource_id FROM services WHERE id = $1").bind(ds).fetch_one(&state.db).await.unwrap();
    assert_eq!((status.as_str(), order.as_str(), number.as_str()), ("pending", "provisioning", ""));
}

#[tokio::test]
async fn a_server_is_connected_to_its_backup_storage_by_one_command() {
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let (stranger, other) = customer(&state).await;
    let user = format!("vs_{}", &me.simple().to_string()[20..]);
    outside().lock().unwrap().users.insert(user.clone(), json!({ "username": user, "status": 1, "public_keys": ["ssh-rsa AAAA robin@laptop"] }));
    let box_ = service(&state, me, "sftpgo", &user).await;
    let vps = service(&state, me, "hetzner_cloud", "4711").await;
    let theirs = service(&state, stranger, "sftpgo", "vs_someone").await;
    let backup = path(vps, "server-backup");
    let raw = |method: &'static str, url: String, body: &'static str| {
        let app = app.clone();
        async move {
            let at = url.split("/api/b/").nth(1).unwrap().to_string();
            let req = axum::http::Request::builder().method(method).uri(format!("/api/b/{at}")).body(axum::body::Body::from(body)).unwrap();
            let res = tower::ServiceExt::oneshot(app, req).await.unwrap();
            let status = res.status();
            (status, String::from_utf8(axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap())
        }
    };

    assert_eq!(send(&app, &tok, "GET", &backup, None).await, (StatusCode::OK, json!({ "backup": null })));
    for (token, at, storage, why) in [
        (&other, &backup, theirs, StatusCode::NOT_FOUND),
        (&tok, &backup, theirs, StatusCode::NOT_FOUND),
        (&tok, &backup, vps, StatusCode::BAD_REQUEST),
        (&tok, &path(box_, "server-backup"), box_, StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(send(&app, token, "POST", at, Some(json!({ "storage_id": storage }))).await.0, why, "{at} {storage}");
    }
    let make = || async {
        let (status, made) = send(&app, &tok, "POST", &backup, Some(json!({ "storage_id": box_ }))).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        made["command"].as_str().unwrap().split(' ').nth(2).unwrap().to_string()
    };
    let url = make().await;
    let (status, script) = raw("GET", url.clone(), "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(script.starts_with("#!/bin/sh\n") && !script.contains('\r') && script.contains(&format!("sftp:{user}@")), "{script}");
    assert!(!["@USER@", "@HOST@", "@PORT@", "@FOLDER@", "@SETUP@", "@REPORT@", "@COMMENT@", "@PASSWORD@"].iter().any(|p| script.contains(p)), "{script}");
    let report = script.lines().find(|l| l.starts_with("tell()")).unwrap().split('\'').nth(1).unwrap().to_string();
    // Nothing to report before the server is connected.
    assert_eq!(raw("POST", report.clone(), "ok").await.0, StatusCode::NOT_FOUND);

    // The key is added to those that are there, and the command is used up.
    assert_eq!(raw("POST", url.clone(), "-----BEGIN OPENSSH PRIVATE KEY-----").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(raw("POST", url.clone(), KEY).await.0, StatusCode::OK);
    let keys = || outside().lock().unwrap().users[&user]["public_keys"].clone();
    assert_eq!(keys(), json!(["ssh-rsa AAAA robin@laptop", KEY]));
    assert_eq!((raw("GET", url.clone(), "").await.0, raw("POST", url, KEY).await.0), (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND));
    assert_eq!((raw("POST", report.clone(), "maybe").await.0, raw("POST", report, "ok").await.0), (StatusCode::BAD_REQUEST, StatusCode::OK));
    let (_, now) = send(&app, &tok, "GET", &backup, None).await;
    assert!(now["backup"]["last_ok_at"].is_string() && now["backup"]["last_failed_at"].is_null(), "{now}");

    // Its password is the one in the script, and stays when the server is set up again.
    let (_, shown) = send(&app, &tok, "POST", &format!("{backup}/password"), None).await;
    let password = shown["password"].as_str().unwrap();
    assert!(password.len() == 32 && script.contains(password));
    let (_, again) = raw("GET", make().await, "").await;
    assert!(again.contains(password));

    // One that ran out.
    let late = make().await;
    sqlx::query("UPDATE server_backups SET setup_expires_at = now() WHERE service_id = $1").bind(vps).execute(&state.db).await.unwrap();
    assert_eq!(raw("GET", late, "").await.0, StatusCode::NOT_FOUND);

    assert_eq!(send(&app, &other, "DELETE", &backup, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "DELETE", &backup, None).await.0, StatusCode::OK);
    assert_eq!(keys(), json!(["ssh-rsa AAAA robin@laptop"]));
    assert_eq!(send(&app, &tok, "DELETE", &backup, None).await.0, StatusCode::NOT_FOUND);
    // The backups that stay can still be read.
    assert_eq!(send(&app, &tok, "POST", &format!("{backup}/password"), None).await.1["password"], password);
    let (_, back) = raw("GET", make().await, "").await;
    assert!(back.contains(password));
}

// ── Firewalls ───────────────────────────────────────────────────────────────

fn tcp(ports: &str, sources: &[&str]) -> Value {
    json!({ "protocol": "tcp", "ports": ports, "sources": sources, "note": "" })
}

const FIREWALLS: &str = "/api/storefront/firewalls";

#[tokio::test]
async fn one_firewall_goes_onto_several_servers() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let (_, other) = customer(&state).await;
    for id in ["720021", "720022"] {
        add_cloud_server(id, json!({}));
    }
    let (one, two) = (service(&state, me, "hetzner_cloud", "720021").await, service(&state, me, "hetzner_cloud", "720022").await);
    let robot = service(&state, me, "hetzner_robot", "323").await;

    for wrong in [tcp("0", &[]), tcp("80,443", &[]), tcp("22", &["home"]), json!({ "protocol": "gre", "ports": null })] {
        let (status, said) = send(&app, &tok, "POST", FIREWALLS, Some(json!({ "name": "x", "rules": [wrong] }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
    }
    let (status, made) = send(&app, &tok, "POST", FIREWALLS, Some(json!({ "name": " Web ", "rules": [tcp("22", &["203.0.113.7/24"]), tcp("443", &[])] }))).await;
    assert_eq!((status, made["name"].as_str()), (StatusCode::OK, Some("Web")), "{made}");
    assert_eq!(made["rules"][0]["sources"], json!(["203.0.113.0/24"]));
    let id = made["id"].as_str().unwrap().to_string();
    let mine = format!("{FIREWALLS}/{id}");
    let choose = |id: Option<&str>| Some(json!({ "firewall_id": id }));

    // Somebody else can neither use nor change it.
    assert_eq!(send(&app, &other, "PUT", &path(one, "server/firewall"), choose(Some(&id))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &other, "PUT", &mine, Some(json!({ "name": "Mine", "rules": [] }))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &other, "DELETE", &mine, None).await.0, StatusCode::NOT_FOUND);

    for server in [one, two, one, robot] {
        let (status, said) = send(&app, &tok, "PUT", &path(server, "server/firewall"), choose(Some(&id))).await;
        assert_eq!(status, StatusCode::OK, "{said}");
    }
    let cloud: String = sqlx::query_scalar("SELECT cloud_id FROM customer_firewalls WHERE id = $1::uuid").bind(&id).fetch_one(&state.db).await.unwrap();
    assert_eq!(outside().lock().unwrap().firewalls[&cloud], [720021, 720022], "one at Hetzner for both");
    let sent = asked("/robot/firewall/323").pop().unwrap().1;
    for part in ["status=active", "filter_ipv6=true", "tcp_flags%5D=ack", "src_ip%5D=203.0.113.0%2F24", "rules%5Boutput%5D%5B0%5D%5Baction%5D=accept"] {
        assert!(sent.contains(part), "{part} in {sent}");
    }
    let listed = send(&app, &tok, "GET", FIREWALLS, None).await.1;
    assert_eq!(listed[0]["servers"].as_array().unwrap().len(), 3, "{listed}");

    // A change reaches all of them, and one that a dedicated server can't take reaches none.
    let many: Vec<Value> = (0..5).map(|i| tcp(&(9000 + i).to_string(), &[])).collect();
    let changes = |cloud: &str| asked(&format!("/cloud/firewalls/{cloud}/actions/set_rules")).len();
    let (status, said) = send(&app, &tok, "PUT", &mine, Some(json!({ "name": "Web", "rules": many }))).await;
    assert_eq!((status, changes(&cloud)), (StatusCode::BAD_REQUEST, 0), "{said}");
    assert_eq!(send(&app, &tok, "PUT", &mine, Some(json!({ "name": "Web", "rules": [tcp("443", &[])] }))).await.0, StatusCode::OK);
    assert_eq!(changes(&cloud), 1);
    assert!(!asked("/robot/firewall/323").pop().unwrap().1.contains("203.0.113.0"));

    assert_eq!(send(&app, &tok, "DELETE", &mine, None).await.0, StatusCode::BAD_REQUEST, "servers have it");
    for server in [one, two, robot] {
        let (status, said) = send(&app, &tok, "PUT", &path(server, "server/firewall"), choose(None)).await;
        assert_eq!(status, StatusCode::OK, "{said}");
    }
    assert!(asked("/robot/firewall/323").pop().unwrap().1.contains("status=disabled"));
    assert!(outside().lock().unwrap().firewalls[&cloud].is_empty());
    assert!(recorded(&state, one, "firewall_on").await && recorded(&state, one, "firewall_off").await);

    // What no server needs is deleted at Hetzner, but not right away.
    let there = |id: String| async move { sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM customer_firewalls WHERE id = $1::uuid)").bind(id).fetch_one(&common::test_app_state().await.db).await.unwrap() };
    assert_eq!(send(&app, &tok, "DELETE", &mine, None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", FIREWALLS, None).await.1, json!([]));
    vaultscope_api::routes::storefront::firewalls::tidy(&state).await.unwrap();
    assert!(there(id.clone()).await);
    sqlx::query("UPDATE customer_firewalls SET updated_at = now() - interval '1 hour' WHERE id = $1::uuid").bind(&id).execute(&state.db).await.unwrap();
    vaultscope_api::routes::storefront::firewalls::tidy(&state).await.unwrap();
    assert!(!there(id).await);
    assert_eq!(asked(&format!("DELETE /cloud/firewalls/{cloud}")).len(), 1);
}

#[tokio::test]
async fn a_service_without_a_machine_has_no_firewall() {
    let (state, app) = app().await;
    let (me, tok) = customer(&state).await;
    let id = send(&app, &tok, "POST", FIREWALLS, Some(json!({ "name": "Web", "rules": [] }))).await.1["id"].clone();
    for (provider, resource) in [("sftpgo", "vs_x"), ("reliablesite", "ds-1")] {
        let it = service(&state, me, provider, resource).await;
        assert_eq!(send(&app, &tok, "PUT", &path(it, "server/firewall"), Some(json!({ "firewall_id": id }))).await.0, StatusCode::BAD_REQUEST, "{provider}");
    }
}
