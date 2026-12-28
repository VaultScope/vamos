//! What the dashboard shows of apps and game servers: settings from custom forms, live usage, usage
//! history, backups, databases, and the activity of the account.
mod common;

use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::app_forms::env_schema_from_fields;
use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;

fn token(state: &AppState, sub: Uuid, email: &str, admin: bool) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: email.to_string(),
            role: if admin { "admin".into() } else { "customer".into() },
            audience: if admin { Audience::Admin } else { Audience::Storefront },
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn send(app: &Router, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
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
    let email = format!("ocdstaff_{tail}@vs.test");
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(id)
        .bind(format!("ext_ocd_{tail}"))
        .bind(format!("ocd_{tail}"))
        .bind(&email)
        .bind(role)
        .execute(&state.db)
        .await
        .unwrap();
    token(state, id, &email, true)
}

async fn customer(state: &AppState) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string()[18..].to_string();
    let email = format!("ocd-{tail}@test.local");
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'OCD Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_ocd_{tail}"))
    .bind(format!("u_ocd_{tail}"))
    .bind(&email)
    .execute(&state.db)
    .await
    .unwrap();
    (id, token(state, id, &email, false))
}

/// A running app of a customer. `resource` is how the panel knows it.
async fn service(state: &AppState, customer: Uuid, resource: &str) -> Uuid {
    let product = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'odp', 'ocd_engine', 'starter', '{}'::jsonb, 1, 2.49, 0, -1, 0, 'monthly', true)",
    )
    .bind(product)
    .bind(format!("OCD Test {}", &product.simple().to_string()[20..]))
    .execute(&state.db)
    .await
    .unwrap();
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, ip, hostname, ocd_template_slug)
         VALUES ($1, $2, $3, 'Notes', 'running', $4, 2.49, now() + interval '20 days', '203.0.113.9:3000', '203.0.113.9:3000', 'pocketbase')",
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

#[tokio::test]
async fn the_migrated_forms_give_every_app_the_settings_it_has() {
    let state = common::test_app_state().await;
    let apps: Vec<(String, Value, Option<Value>)> = sqlx::query_as(
        "SELECT t.slug, t.env_schema, f.fields
         FROM ocd_app_templates t LEFT JOIN service_forms f ON f.id = t.service_form_id
         WHERE t.slug NOT LIKE 'forms-test-%' ORDER BY t.slug",
    )
    .fetch_all(&state.db)
    .await
    .unwrap();
    let mut with_form = 0;
    for (slug, env, fields) in &apps {
        let settings = env.as_array().map(Vec::len).unwrap_or(0);
        match fields {
            Some(fields) => {
                with_form += 1;
                assert_eq!(&env_schema_from_fields(fields).unwrap_or_else(|e| panic!("{slug}: {e}")), env, "{slug}");
                for field in env.as_array().unwrap() {
                    assert!(field["label_de"].is_string(), "{slug}: {} has no German name", field["key"]);
                    assert_eq!(field["help"].is_string(), field["help_de"].is_string(), "{slug}: {}", field["key"]);
                }
            }
            None => assert_eq!(settings, 0, "{slug} has settings but no form"),
        }
    }
    assert!(with_form >= 20, "only {with_form} of {} apps have a form", apps.len());
}

#[tokio::test]
async fn saving_a_form_in_camos_changes_the_settings_of_its_apps() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let tok = staff(&state).await;
    let (_, customer_token) = customer(&state).await;
    let tail = Uuid::now_v7().simple().to_string()[20..].to_string();

    let (status, form) = send(&app, &tok, "POST", "/api/admin/service-forms", Some(json!({
        "name": format!("Forms test {tail}"), "description": "",
        "fields": [{ "id": "f_1", "label": "Site name", "variable": "SITE_NAME", "type": "text", "required": true, "options": "", "default": "Notes" }]
    }))).await;
    assert_eq!(status, StatusCode::OK, "{form}");
    let form_id = form["id"].as_str().unwrap().to_string();

    let template = |extra: Value| {
        let mut body = json!({
            "name": format!("Forms test {tail}"), "slug": format!("forms-test-{tail}"), "category": "Test", "description": "x",
            "image_repo": "ghcr.io/example/app", "default_tag": "1", "default_port": 8080, "spdx_license": "MIT",
            "source_code_url": "https://example.com"
        });
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        body
    };
    let (status, tpl) = send(&app, &tok, "POST", "/api/admin/ocd/templates", Some(template(json!({})))).await;
    assert_eq!((status, &tpl["env_schema"]), (StatusCode::OK, &json!([])), "{tpl}");
    let tpl_id = tpl["id"].as_str().unwrap().to_string();
    let choose = format!("/api/admin/ocd/templates/{tpl_id}/form");
    let (status, tpl) = send(&app, &tok, "PUT", &choose, Some(json!({ "service_form_id": form_id }))).await;
    assert_eq!(status, StatusCode::OK, "{tpl}");
    assert_eq!(tpl["service_form_id"], form_id.as_str());
    assert_eq!(tpl["env_schema"], json!([{ "key": "SITE_NAME", "label": "Site name", "type": "text", "default": "Notes", "required": true }]));

    // The list says who uses the form; the order page of products doesn't get it.
    let (_, list) = send(&app, &tok, "GET", "/api/admin/service-forms", None).await;
    let mine = list.as_array().unwrap().iter().find(|f| f["id"] == form_id.as_str()).unwrap().clone();
    assert_eq!(mine["used_by"], json!([{ "kind": "app", "id": tpl_id, "name": format!("Forms test {tail}") }]));
    assert_eq!(mine["fields"][0]["variable"], "SITE_NAME");
    let (status, options) = send(&app, &customer_token, "GET", "/api/storefront/options", None).await;
    assert_eq!(status, StatusCode::OK, "{options}");
    assert!(!options.to_string().contains(&form_id), "a form of an app is not an order form of a product");

    // A new field reaches the app at once.
    let uri = format!("/api/admin/service-forms/{form_id}");
    let two = json!([
        { "id": "f_1", "label": "Site name", "variable": "SITE_NAME", "type": "text", "default": "Notes" },
        { "id": "f_2", "label": "Sign-ups", "variable": "SIGNUPS", "type": "checkbox", "default": "false", "advanced": true }
    ]);
    let (status, body) = send(&app, &tok, "PUT", &uri, Some(json!({ "fields": two }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let env = || async {
        sqlx::query_scalar::<_, Value>("SELECT env_schema FROM ocd_app_templates WHERE id = $1::uuid")
            .bind(&tpl_id)
            .fetch_one(&state.db)
            .await
            .unwrap()
    };
    let expected = json!([
        { "key": "SITE_NAME", "label": "Site name", "type": "text", "default": "Notes" },
        { "key": "SIGNUPS", "label": "Sign-ups", "type": "checkbox", "default": "false", "advanced": true, "on": "true", "off": "false" }
    ]);
    assert_eq!(env().await, expected);

    // A mistake changes neither the form nor the app.
    let (status, body) = send(&app, &tok, "PUT", &uri, Some(json!({ "fields": [{ "id": "f_1", "label": "Plan", "variable": "PLAN", "type": "select", "options": "" }] }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("no options"), "{body}");
    assert_eq!(env().await, expected);
    let kept: Value = sqlx::query_scalar("SELECT fields FROM service_forms WHERE id = $1::uuid").bind(&form_id).fetch_one(&state.db).await.unwrap();
    assert_eq!(kept, two);

    // Editing the app keeps its form and settings, even if the client sends settings of its own.
    let app_uri = format!("/api/admin/ocd/templates/{tpl_id}");
    let (status, tpl) = send(&app, &tok, "PUT", &app_uri, Some(template(json!({ "description": "y", "env_schema": [{ "key": "OLD", "label": "Old" }] })))).await;
    assert_eq!(status, StatusCode::OK, "{tpl}");
    assert_eq!((tpl["service_form_id"].as_str(), &tpl["env_schema"]), (Some(form_id.as_str()), &expected));

    // In use: it can't be deleted. Afterwards it can.
    let (status, body) = send(&app, &tok, "DELETE", &uri, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains(&format!("Forms test {tail}")), "{body}");
    let (status, tpl) = send(&app, &tok, "PUT", &choose, Some(json!({ "service_form_id": null }))).await;
    assert_eq!(status, StatusCode::OK, "{tpl}");
    assert_eq!((&tpl["service_form_id"], &tpl["env_schema"]), (&Value::Null, &json!([])));
    let (status, body) = send(&app, &tok, "DELETE", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A form that is gone can't be chosen.
    let (status, _) = send(&app, &tok, "PUT", &choose, Some(json!({ "service_form_id": form_id }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    sqlx::query("DELETE FROM ocd_app_templates WHERE id = $1::uuid").bind(&tpl_id).execute(&state.db).await.unwrap();
}

/// A panel with its node on one local port. It knows one server: number 41, `ident`.
fn database() -> Value {
    json!({ "object": "server_database", "attributes": {
        "id": 7, "server": 41, "host": 1, "database": "s41_notes", "username": "u41_a1b2", "remote": "%", "max_connections": 0
    } })
}

/// A folder with files, as the panel's client API shows it.
fn files() -> Router {
    type Files = Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>;
    let kept: Files = Arc::new(std::sync::Mutex::new([("/.env".to_string(), b"KEY=1".to_vec()), ("/logo.png".to_string(), vec![0xff, 0xd8, 0])].into()));
    let answer = move |axum::extract::Path((_, what)): axum::extract::Path<(String, String)>,
                       axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
                       body: axum::body::Bytes| {
        let kept = kept.clone();
        async move {
            let mut kept = kept.lock().unwrap();
            let json: Value = serde_json::from_slice(&body).unwrap_or_default();
            let of = |name: &str| q.get(name).cloned().unwrap_or_default();
            match what.as_str() {
                "list" if of("directory") == "/" => {
                    let mut data = vec![json!({ "attributes": { "name": "world", "size": 4096, "is_file": false, "is_symlink": false, "mimetype": "inode/directory", "modified_at": "2026-12-01T10:00:00+00:00" } })];
                    data.extend(kept.iter().rev().map(|(path, content)| json!({ "attributes": {
                        "name": path.trim_start_matches('/'), "size": content.len(), "is_file": true, "is_symlink": false,
                        "mimetype": if path.ends_with(".png") { "image/png" } else { "text/plain; charset=utf-8" }, "modified_at": "2026-12-01T10:00:00+00:00"
                    } })));
                    axum::Json(json!({ "data": data })).into_response()
                }
                "contents" => kept.get(&of("file")).map_or(StatusCode::NOT_FOUND.into_response(), |c| c.clone().into_response()),
                "write" => {
                    kept.insert(of("file"), body.to_vec());
                    StatusCode::NO_CONTENT.into_response()
                }
                "delete" => {
                    for name in json["files"].as_array().unwrap() {
                        kept.remove(&format!("/{}", name.as_str().unwrap()));
                    }
                    StatusCode::NO_CONTENT.into_response()
                }
                "decompress" => (StatusCode::BAD_REQUEST, axum::Json(json!({ "errors": [{ "code": "DaemonFileSystemException", "detail": "unknown archive /var/lib/pelican/x" }] }))).into_response(),
                "download" => axum::Json(json!({ "attributes": { "url": "https://node.example.net/download/file?token=1" } })).into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    };
    let command = |body: axum::Json<Value>| async move {
        if body["command"] == "list" { StatusCode::NO_CONTENT } else { StatusCode::BAD_GATEWAY }
    };
    Router::new()
        .route("/api/client/servers/{server}/files/{what}", axum::routing::any(answer))
        .route("/api/client/servers/{server}/command", post(command))
}

/// Accounts of the panel, who is let in to the server, what was done there, and how it starts.
fn people() -> Router {
    let users: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let guests: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let (known, made, all) = (users.clone(), users.clone(), users);
    let (listed, added, changed, removed) = (guests.clone(), guests.clone(), guests.clone(), guests);
    let entry = |id: &str, event: &str, by: &str, about: Value| json!({ "object": "activity_log", "attributes": {
        "id": id, "event": event, "is_api": false, "properties": about, "timestamp": "2026-12-20T10:00:00+00:00",
        "relationships": { "actor": { "object": "user", "attributes": { "username": "x", "email": by } } }
    } });
    Router::new()
        .route(
            "/api/application/users/external/{id}",
            get(move |axum::extract::Path(id): axum::extract::Path<String>| async move {
                match known.lock().unwrap().iter().find(|u| u["external_id"] == id.as_str()) {
                    Some(u) => axum::Json(json!({ "object": "user", "attributes": u })).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/api/application/users",
            post(move |axum::Json(b): axum::Json<Value>| async move {
                let mut all = made.lock().unwrap();
                let user = json!({ "id": all.len() + 2, "external_id": b["external_id"], "uuid": Uuid::now_v7(), "username": b["username"], "email": b["email"], "language": "en", "root_admin": false });
                all.push(user.clone());
                axum::Json(json!({ "object": "user", "attributes": user }))
            }),
        )
        .route(
            "/api/client/servers/{server}/users",
            get(move || async move { axum::Json(json!({ "data": *listed.lock().unwrap() })) }).post(move |axum::Json(b): axum::Json<Value>| async move {
                let uuid = all.lock().unwrap().iter().find(|u| u["email"] == b["email"]).unwrap()["uuid"].clone();
                let guest = json!({ "object": "server_subuser", "attributes": { "uuid": uuid, "email": b["email"], "permissions": b["permissions"] } });
                added.lock().unwrap().push(guest.clone());
                axum::Json(guest)
            }),
        )
        .route(
            "/api/client/servers/{server}/users/{user}",
            post(move |axum::extract::Path((_, user)): axum::extract::Path<(String, String)>, axum::Json(b): axum::Json<Value>| async move {
                changed.lock().unwrap().iter_mut().find(|g| g["attributes"]["uuid"] == user.as_str()).unwrap()["attributes"]["permissions"] = b["permissions"].clone();
                axum::Json(json!({}))
            })
            .delete(move |axum::extract::Path((_, user)): axum::extract::Path<(String, String)>| async move {
                removed.lock().unwrap().retain(|g| g["attributes"]["uuid"] != user.as_str());
                StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/api/client/servers/{server}/activity",
            get(move || async move {
                axum::Json(json!({ "data": [
                    entry("1", "server:console.command", "admin@panel.test", json!({ "command": "list" })),
                    entry("2", "server:startup.edit", "admin@panel.test", json!({ "variable": "TOKEN", "old": "a-secret", "new": "b-secret" })),
                ] }))
            }),
        )
        .route(
            "/api/application/eggs/3",
            get(|| async { axum::Json(json!({ "object": "egg", "attributes": { "id": 3, "docker_images": { "Node.js 22": "y:nodejs_22", "Node.js 24": "y:nodejs_24" } } })) }),
        )
}

async fn panel(ident: String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let uuid = format!("{ident}-0000-4000-8000-000000000041");
    let on_node = json!({
        "state": "running", "is_suspended": false, "configuration": { "uuid": uuid },
        "utilization": { "memory_bytes": 268435456u64, "cpu_absolute": 12.34, "network": { "rx_bytes": 5000, "tx_bytes": 9000 }, "uptime": 60000, "disk_bytes": 1073741824u64 }
    });
    let one = on_node.clone();
    let node = json!({ "id": 1, "name": "fsn1", "fqdn": "127.0.0.1", "scheme": "http", "daemon_listen": port });
    let same = node.clone();
    let server = json!({ "object": "server", "attributes": {
        "id": 41, "uuid": uuid, "identifier": ident, "name": "Notes", "user": 1, "node": 1, "egg": 3,
        "limits": { "memory": 1024, "disk": 15360, "cpu": 100 }, "feature_limits": { "backups": 3 },
        "container": { "startup_command": "node {{MAIN_FILE}}", "image": "y:nodejs_24", "environment": { "MAIN_FILE": "index.js" } }
    } });
    let backup = |name: &str, done: bool| json!({ "object": "backup", "attributes": {
        "uuid": Uuid::now_v7(), "name": name, "bytes": if done { 4096 } else { 0 }, "is_successful": done,
        "created_at": "2026-12-01T10:00:00+00:00", "completed_at": if done { json!("2026-12-01T10:01:00+00:00") } else { Value::Null }
    } });
    let (first, new) = (backup("First", true), backup("Before the update", false));
    let schedules: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let (listed, added, removed) = (schedules.clone(), schedules.clone(), schedules);
    let app = Router::new()
        .route(
            "/api/client/servers/{server}/schedules",
            get(move || async move { axum::Json(json!({ "data": *listed.lock().unwrap() })) }).post(
                move |axum::Json(b): axum::Json<Value>| async move {
                    let made = json!({ "attributes": {
                        "id": 7, "name": b["name"], "is_active": b["is_active"], "next_run_at": "2026-12-27T03:10:00+01:00"
                    } });
                    added.lock().unwrap().push(made.clone());
                    axum::Json(made)
                },
            ),
        )
        .route("/api/client/servers/{server}/schedules/7/tasks", post(|| async { StatusCode::OK }))
        .route(
            "/api/client/servers/{server}/schedules/7",
            axum::routing::delete(move || async move {
                removed.lock().unwrap().clear();
                StatusCode::NO_CONTENT
            }),
        )
        .route("/api/application/servers/41", get(move || async move { axum::Json(server) }))
        .route("/api/application/nodes", get(move || async move { axum::Json(json!({ "object": "list", "data": [{ "object": "node", "attributes": node }] })) }))
        .route("/api/application/nodes/1", get(move || async move { axum::Json(json!({ "object": "node", "attributes": same })) }))
        .route("/api/application/nodes/1/configuration", get(|| async { axum::Json(json!({ "token": "node" })) }))
        .route("/api/servers", get(move || async move { axum::Json(json!([on_node])) }))
        .route("/api/servers/{uuid}", get(move || async move { axum::Json(one) }))
        .route(
            "/api/client/servers/{server}/backups",
            get(move || async move { axum::Json(json!({ "data": [first], "meta": { "pagination": { "total_pages": 1 } } })) })
                .post(move || async move { axum::Json(new) }),
        )
        .route(
            "/api/client/servers/{server}/backups/{backup}/download",
            get(move || async move { axum::Json(json!({ "attributes": { "url": format!("http://127.0.0.1:{port}/a-backup?token=t") } })) }),
        )
        .route("/a-backup", get(|| async { "all files" }))
        .route("/api/client/servers/{server}/backups/{backup}/restore", post(|| async { StatusCode::NO_CONTENT }))
        .route("/api/application/servers/41/databases", get(|| async { axum::Json(json!({ "object": "list", "data": [database()] })) }))
        .route(
            "/api/application/servers/41/databases/7",
            get(|uri: axum::http::Uri| async move {
                let mut db = database();
                if uri.query() == Some("include=password") {
                    db["attributes"]["relationships"] =
                        json!({ "password": { "object": "database_password", "attributes": { "password": "t0p-secret" } } });
                }
                axum::Json(db)
            }),
        );
    let app = app.merge(files()).merge(people());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://127.0.0.1:{port}")
}

#[tokio::test]
async fn usage_and_backups_of_an_app_are_shown_to_its_owner_only() {
    let mut state = common::test_app_state().await;
    let ident = Uuid::new_v4().simple().to_string()[..8].to_string();
    let mut config = common::test_config();
    config.pelican_url = panel(ident.clone()).await;
    config.pelican_app_api_key = Some("app".into());
    config.pelican_client_api_key = Some("client".into());
    state.config = Arc::new(config);
    // Settings from CAMOS win over the environment, and other tests may have left some.
    sqlx::query("DELETE FROM settings WHERE key LIKE 'pelican%'").execute(&state.db).await.unwrap();
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let (_, stranger) = customer(&state).await;
    let id = service(&state, owner, &format!("pelican-41:{ident}")).await;
    let base = format!("/api/storefront/ocd/instances/{id}");

    let (status, stats) = send(&app, &tok, "GET", &format!("{base}/stats"), None).await;
    assert_eq!(status, StatusCode::OK, "{stats}");
    let live = &stats["live"];
    assert_eq!((live["state"].as_str(), live["cpu_percent"].as_f64(), live["cpu_limit_percent"].as_i64()), (Some("running"), Some(12.3), Some(100)));
    assert_eq!((live["memory_bytes"].as_i64(), live["memory_limit_bytes"].as_i64()), (Some(268435456), Some(1073741824)));
    assert_eq!(live["uptime_seconds"], 60);

    // One measurement now, one from an hour ago with a smaller counter, one that is too old.
    assert!(vaultscope_api::routes::storefront::ocd_usage::sample_once(&state).await.unwrap() >= 1);
    for (hours, sent) in [(1, 4000_i64), (30, 100)] {
        sqlx::query("INSERT INTO ocd_usage_samples VALUES ($1, now() - make_interval(hours => $2), 50, 100, 100, 1000, $3)")
            .bind(id)
            .bind(hours)
            .bind(sent)
            .execute(&state.db)
            .await
            .unwrap();
    }
    let (status, day) = send(&app, &tok, "GET", &format!("{base}/usage"), None).await;
    assert_eq!(status, StatusCode::OK, "{day}");
    let points = day["points"].as_array().unwrap();
    assert_eq!((day["range"].as_str(), day["step_seconds"].as_i64(), points.len()), (Some("day"), Some(600), 2));
    assert_eq!(points[1]["network_tx_bytes"], 5000);
    assert_eq!(points[1]["memory_bytes"], 268435456);
    let (_, week) = send(&app, &tok, "GET", &format!("{base}/usage?range=week"), None).await;
    assert_eq!(week["points"].as_array().unwrap().len(), 3);
    let (status, _) = send(&app, &tok, "GET", &format!("{base}/usage?range=year"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The list of services: this app has a figure for the two hours that were measured, others see nothing of it.
    sqlx::query("UPDATE services SET ocd_template_slug = 'gitea' WHERE id = $1").bind(id).execute(&state.db).await.unwrap();
    let port = 20_000 + i32::from(u16::from_str_radix(&ident[..4], 16).unwrap_or(1)) % 20_000;
    sqlx::query(
        "INSERT INTO service_ports (service_id, pelican_allocation_id, node_id, ip, port, role, is_primary)
         VALUES ($1, (SELECT COALESCE(max(pelican_allocation_id), 0) + 1 FROM service_ports), 1, $2, $3, 'web', true)",
    )
        .bind(id)
        .bind(format!("test-{ident}"))
        .bind(port)
        .execute(&state.db)
        .await
        .unwrap();
    let (status, glances) = send(&app, &tok, "GET", "/api/storefront/ocd/glances", None).await;
    assert_eq!(status, StatusCode::OK, "{glances}");
    let hours = glances[0]["cpu_percent"].as_array().unwrap();
    assert_eq!((glances[0]["service_id"].as_str(), hours.len()), (Some(id.to_string().as_str()), 24));
    assert_eq!((hours[23].as_f64().map(f64::round), hours[22].as_f64(), &hours[21]), (Some(12.0), Some(50.0), &Value::Null));
    assert_eq!((&glances[0]["port"], &glances[0]["running"]), (&json!(port), &json!(true)));
    assert_eq!((&glances[0]["memory_bytes"], &glances[0]["traffic_bytes"]), (&json!(268435456), &json!(9000)));
    assert!(glances[0]["measured_at"].as_str().is_some(), "{glances}");
    // The plan's cores say what the figures are a part of. Plans hold them as a number or as text.
    let mut limits = vec![];
    for specs in [json!({}), json!({ "cpu_cores": 2, "ram_mb": 512 }), json!({ "cpu_cores": "3", "ram_mb": "1024" })] {
        sqlx::query("UPDATE products SET specs = $2 WHERE id = (SELECT product_id FROM services WHERE id = $1)")
            .bind(id)
            .bind(specs)
            .execute(&state.db)
            .await
            .unwrap();
        let (_, glances) = send(&app, &tok, "GET", "/api/storefront/ocd/glances", None).await;
        limits.push((glances[0]["cpu_limit_percent"].clone(), glances[0]["memory_limit_bytes"].clone()));
    }
    assert_eq!(limits, [(Value::Null, Value::Null), (json!(200), json!(536870912)), (json!(300), json!(1073741824))]);
    // Stopped, it uses no memory. Measurements that are too old say nothing.
    sqlx::query("UPDATE ocd_usage_samples SET memory_bytes = 0 WHERE service_id = $1").bind(id).execute(&state.db).await.unwrap();
    let (_, glances) = send(&app, &tok, "GET", "/api/storefront/ocd/glances", None).await;
    assert_eq!(glances[0]["running"], false);
    sqlx::query("DELETE FROM ocd_usage_samples WHERE service_id = $1 AND sampled_at > now() - interval '15 minutes'")
        .bind(id)
        .execute(&state.db)
        .await
        .unwrap();
    let (_, glances) = send(&app, &tok, "GET", "/api/storefront/ocd/glances", None).await;
    assert_eq!(glances[0]["running"], Value::Null);
    let (_, none) = send(&app, &stranger, "GET", "/api/storefront/ocd/glances", None).await;
    assert_eq!(none, json!([]));

    // The list and the service itself say which plan and which app it is.
    let (product, template): (String, String) = sqlx::query_as(
        "SELECT p.name, t.name FROM services s JOIN products p ON p.id = s.product_id
         JOIN ocd_app_templates t ON t.slug = s.ocd_template_slug WHERE s.id = $1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await
    .unwrap();
    let (_, mine) = send(&app, &tok, "GET", "/api/storefront/services", None).await;
    let (_, one) = send(&app, &tok, "GET", &format!("/api/storefront/services/{id}"), None).await;
    for service in [&mine[0], &one] {
        assert_eq!((service["product_name"].as_str(), service["app_name"].as_str()), (Some(product.as_str()), Some(template.as_str())));
    }

    let (status, list) = send(&app, &tok, "GET", &format!("{base}/backups"), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!((list["limit"].as_i64(), &list["unavailable"]), (Some(3), &Value::Null));
    assert_eq!((list["backups"][0]["name"].as_str(), list["backups"][0]["state"].as_str()), (Some("First"), Some("done")));
    let first = list["backups"][0]["id"].as_str().unwrap().to_string();
    let (status, made) = send(&app, &tok, "POST", &format!("{base}/backups"), Some(json!({ "name": "Before the update" }))).await;
    assert_eq!((status, made["state"].as_str()), (StatusCode::OK, Some("running")), "{made}");
    let (status, _) = send(&app, &tok, "POST", &format!("{base}/backups"), Some(json!({ "name": "x".repeat(101) }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The backup of every night: off, on, and off again.
    assert_eq!(list["daily"], json!({ "on": false, "next_at": null }));
    let daily = format!("{base}/backups/daily");
    let (status, on) = send(&app, &tok, "PUT", &daily, Some(json!({ "on": true }))).await;
    assert_eq!((status, on), (StatusCode::OK, json!({ "on": true, "next_at": "2026-12-27T03:10:00+01:00" })));
    let (_, list) = send(&app, &tok, "GET", &format!("{base}/backups"), None).await;
    assert_eq!(list["daily"]["on"], true);
    let (status, off) = send(&app, &tok, "PUT", &daily, Some(json!({ "on": false }))).await;
    assert_eq!((status, off["on"].as_bool()), (StatusCode::OK, Some(false)));
    let (status, restored) = send(&app, &tok, "POST", &format!("{base}/backups/{first}/restore"), Some(json!({}))).await;
    assert_eq!((status, restored["starts_again"].as_bool()), (StatusCode::OK, Some(true)), "{restored}");

    for (method, path, body) in [
        ("GET", "stats".to_string(), None),
        ("GET", "usage".to_string(), None),
        ("GET", "backups".to_string(), None),
        ("POST", "backups".to_string(), Some(json!({}))),
        ("PUT", "backups/daily".to_string(), Some(json!({ "on": true }))),
        ("DELETE", format!("backups/{first}"), None),
        ("POST", format!("backups/{first}/restore"), Some(json!({}))),
        ("POST", format!("backups/{first}/download-link"), Some(json!({}))),
    ] {
        let (status, _) = send(&app, &stranger, method, &format!("{base}/{path}"), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
    }

    // The activity entry is written in the background.
    let mut written = 0;
    for _ in 0..40 {
        written = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM activity_log WHERE actor_id = $1 AND action IN ('backup_created', 'backup_restored')")
            .bind(owner)
            .fetch_one(&state.db)
            .await
            .unwrap();
        if written == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(written, 2);
}

#[tokio::test]
async fn a_pause_says_whether_a_payment_ends_it() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let id = service(&state, owner, "docker-abc").await;
    for (status, unpaid, expected) in [("running", false, false), ("suspended", false, false), ("suspended", true, true)] {
        sqlx::query("UPDATE services SET status = $2::service_status, suspended_for_nonpayment = $3 WHERE id = $1")
            .bind(id)
            .bind(status)
            .bind(unpaid)
            .execute(&state.db)
            .await
            .unwrap();
        let (_, one) = send(&app, &tok, "GET", &format!("/api/storefront/services/{id}"), None).await;
        let (_, all) = send(&app, &tok, "GET", "/api/storefront/services", None).await;
        assert_eq!((&one["waits_for_payment"], &all[0]["waits_for_payment"]), (&json!(expected), &json!(expected)), "{status}");
    }
}

#[tokio::test]
async fn without_a_panel_there_is_nothing_to_show_and_no_error() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let id = service(&state, owner, "docker-abc").await;
    let base = format!("/api/storefront/ocd/instances/{id}");
    let (status, stats) = send(&app, &tok, "GET", &format!("{base}/stats"), None).await;
    assert_eq!((status, stats), (StatusCode::OK, json!({ "live": null, "unavailable": "own_server" })));
    let (status, list) = send(&app, &tok, "GET", &format!("{base}/backups"), None).await;
    assert_eq!((status, list), (StatusCode::OK, json!({ "backups": [], "limit": 0, "daily": { "on": false, "next_at": null }, "storage": null, "unavailable": "own_server" })));
    let (status, day) = send(&app, &tok, "GET", &format!("{base}/usage?range=day"), None).await;
    assert_eq!((status, &day["points"]), (StatusCode::OK, &json!([])));
}

/// Every refusal here used to come after the customer had paid.
#[tokio::test]
async fn an_order_that_would_be_refused_is_refused_before_the_payment() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let service_id = service(&state, owner, "own-server").await;
    let plan: Uuid = sqlx::query_scalar(
        "UPDATE products SET hidden = false, user_limit = 2, specs = '{\"ram_mb\": 1024, \"cpu_cores\": 1, \"disk_gb\": 15}'
         WHERE id = (SELECT product_id FROM services WHERE id = $1) RETURNING id",
    )
    .bind(service_id)
    .fetch_one(&state.db)
    .await
    .unwrap();
    let pay = |config: Value| {
        let (app, tok) = (&app, &tok);
        async move {
            let body = json!({ "product_id": plan, "amount": 249, "currency": "eur", "config": config });
            let (status, body) = send(app, tok, "POST", "/api/storefront/orders/create-payment-intent", Some(body)).await;
            (status, body.to_string())
        }
    };

    for (config, reason) in [
        (json!({ "app_slug": "postgres" }), "at least 20 GB disk storage"),
        (json!({ "app_slug": "game-minecraft-paper", "accept_minecraft_eula": true }), "at least 2048 MB RAM"),
        (json!({ "app_slug": "uptime-kuma", "env": { "NOT_A_SETTING": "x", "PATH": "/x" } }), "'"),
        (json!({ "app_slug": "no-such-app" }), "was not found"),
    ] {
        let (status, body) = pay(config).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains(reason), "{body}");
    }

    // The payment itself comes next. Here that means: no Stripe key.
    for config in [json!({ "app_slug": "uptime-kuma", "env": {} }), Value::Null] {
        let (status, body) = pay(config).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    }

    sqlx::query("UPDATE products SET user_limit = 1 WHERE id = $1").bind(plan).execute(&state.db).await.unwrap();
    let (status, body) = pay(json!({ "app_slug": "uptime-kuma" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("purchase limit"), "{body}");
    sqlx::query("UPDATE products SET hidden = true WHERE id = $1").bind(plan).execute(&state.db).await.unwrap();
}

/// The state of a test with a panel behind it that knows server 41 as `ident`.
async fn with_panel(ident: &str) -> AppState {
    let mut state = common::test_app_state().await;
    let mut config = common::test_config();
    config.pelican_url = panel(ident.to_string()).await;
    config.pelican_app_api_key = Some("app".into());
    config.pelican_client_api_key = Some("client".into());
    state.config = Arc::new(config);
    sqlx::query("DELETE FROM settings WHERE key LIKE 'pelican%'").execute(&state.db).await.unwrap();
    state
}

#[tokio::test]
async fn files_are_listed_read_saved_and_deleted_by_their_owner_only() {
    let ident = Uuid::new_v4().simple().to_string()[..8].to_string();
    let state = with_panel(&ident).await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let (_, stranger) = customer(&state).await;
    let id = service(&state, owner, &format!("pelican-41:{ident}")).await;
    let base = format!("/api/storefront/ocd/instances/{id}");

    let (status, list) = send(&app, &tok, "GET", &format!("{base}/files"), None).await;
    assert_eq!((status, &list["directory"], &list["unavailable"]), (StatusCode::OK, &json!("/"), &Value::Null), "{list}");
    let shown: Vec<_> = list["files"].as_array().unwrap().iter().map(|f| (f["name"].as_str().unwrap(), f["folder"] == true, f["editable"] == true)).collect();
    assert_eq!(shown, [("world", true, false), (".env", false, true), ("logo.png", false, false)]);

    let content = |path: &str| format!("{base}/files/content?path={path}");
    let (status, file) = send(&app, &tok, "GET", &content("/.env"), None).await;
    assert_eq!((status, &file["text"]), (StatusCode::OK, &json!("KEY=1")));
    // The body is the file, whatever its type says.
    let (status, _) = send(&app, &tok, "PUT", &content("config%2Fa%20b.json"), Some(json!({ "a": 1 }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", &content("/config/a%20b.json"), None).await.1["text"], "{\"a\":1}");

    for (path, expected) in [("/logo.png", "text file"), ("..%2Fetc%2Fpasswd", "path on this server"), ("/", "Name a file")] {
        let (status, no) = send(&app, &tok, "GET", &content(path), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        assert!(no["error"].as_str().unwrap().contains(expected), "{path}: {no}");
    }
    assert_eq!(send(&app, &tok, "GET", &content("/gone"), None).await.0, StatusCode::NOT_FOUND);
    // What the node says can hold its own paths, so it stays here.
    let (status, no) = send(&app, &tok, "POST", &format!("{base}/files/extract"), Some(json!({ "name": "x.zip" }))).await;
    assert_eq!((status, no.to_string().contains("/var/lib")), (StatusCode::BAD_REQUEST, false), "{no}");

    let (status, link) = send(&app, &tok, "POST", &format!("{base}/files/download-link"), Some(json!({ "path": "/.env" }))).await;
    assert_eq!((status, link["url"].as_str()), (StatusCode::OK, Some("https://node.example.net/download/file?token=1")));

    let delete = format!("{base}/files/delete");
    assert_eq!(send(&app, &tok, "POST", &delete, Some(json!({ "names": ["../x"] }))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "POST", &delete, Some(json!({ "names": [".env"] }))).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", &content("/.env"), None).await.0, StatusCode::NOT_FOUND);

    let command = format!("{base}/command");
    assert_eq!(send(&app, &tok, "POST", &command, Some(json!({ "command": " list " }))).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "POST", &command, Some(json!({ "command": "a\nb" }))).await.0, StatusCode::BAD_REQUEST);
    let (status, off) = send(&app, &tok, "POST", &command, Some(json!({ "command": "say hi" }))).await;
    assert_eq!((status, off["error"].as_str().unwrap().contains("The server is off")), (StatusCode::BAD_REQUEST, true), "{off}");

    for (method, path, body) in [
        ("GET", "files".to_string(), None),
        ("GET", "files/content?path=/logo.png".into(), None),
        ("PUT", "files/content?path=/logo.png".into(), Some(json!({}))),
        ("POST", "files/delete".into(), Some(json!({ "names": ["logo.png"] }))),
        ("POST", "files/download-link".into(), Some(json!({ "path": "/logo.png" }))),
        ("POST", "command".into(), Some(json!({ "command": "list" }))),
    ] {
        assert_eq!(send(&app, &stranger, method, &format!("{base}/{path}"), body).await.0, StatusCode::NOT_FOUND, "{method} {path}");
    }
}

#[tokio::test]
async fn support_looks_without_changing_anything_and_camos_keeps_what_it_did() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (me, _) = customer(&state).await;
    let mail: String = sqlx::query_scalar("SELECT email FROM customers WHERE id = $1").bind(me).fetch_one(&state.db).await.unwrap();
    let id = service(&state, me, "").await;
    let camos = staff(&state).await;
    let open = |body: Option<Value>| {
        let (app, camos) = (app.clone(), camos.clone());
        async move {
            let (status, answer) = send(&app, &camos, "POST", &format!("/api/admin/customers/{me}/impersonate"), body).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            let code = answer["impersonation_url"].as_str().unwrap().split("code=").nth(1).unwrap().to_string();
            let (status, session) = send(&app, "", "POST", "/api/auth/impersonate/exchange", Some(json!({ "code": code }))).await;
            assert_eq!(status, StatusCode::OK, "{session}");
            session["token"].as_str().unwrap().to_string()
        }
    };
    let (look, act) = (open(None).await, open(Some(json!({ "act": true }))).await);
    let service = format!("/api/storefront/services/{id}");
    for token in [&look, &look, &act] {
        assert_eq!(send(&app, token, "GET", &service, None).await.0, StatusCode::OK);
    }
    let rename = Some(json!({ "name": "By support" }));
    let (status, refused) = send(&app, &look, "PATCH", &service, rename.clone()).await;
    assert_eq!((status, refused["error"].as_str().unwrap_or_default().contains("only for looking")), (StatusCode::FORBIDDEN, true), "{refused}");
    assert_eq!(send(&app, &act, "PATCH", &service, rename).await.0, StatusCode::OK);

    let mut kept: Vec<(String, String)> = vec![];
    for _ in 0..50 {
        kept = sqlx::query_as("SELECT action, detail FROM activity_log WHERE actor_type = 'staff' AND target = $1 ORDER BY action").bind(&mail).fetch_all(&state.db).await.unwrap();
        if kept.len() >= 5 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    let count = |action: &str| kept.iter().filter(|(a, _)| a == action).count();
    // Once for each session, however often it was opened.
    assert_eq!((count("impersonated"), count("support_viewed"), count("support_acted")), (2, 2, 1), "{kept:?}");
    assert!(kept.iter().any(|(a, d)| a == "support_acted" && d.contains("By support")), "{kept:?}");
}

#[tokio::test]
async fn others_help_with_a_server_only_while_they_are_invited() {
    let ident = Uuid::new_v4().simple().to_string()[..8].to_string();
    let state = with_panel(&ident).await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let (friend, theirs) = customer(&state).await;
    let (_, stranger) = customer(&state).await;
    let mail: String = sqlx::query_scalar("SELECT email FROM customers WHERE id = $1").bind(friend).fetch_one(&state.db).await.unwrap();
    let id = service(&state, owner, &format!("pelican-41:{ident}")).await;
    let base = format!("/api/storefront/ocd/instances/{id}/guests");
    let panel = |method: &'static str, path: String| {
        let url = format!("{}/api/client/servers/{ident}{path}", state.config.pelican_url);
        async move { reqwest::Client::new().request(method.parse().unwrap(), url).send().await.unwrap().json::<Value>().await.unwrap() }
    };

    // Only the owner invites, and only somebody else, to something.
    for (who, body, expected) in [
        (&stranger, json!({ "email": mail, "rights": ["console"] }), StatusCode::NOT_FOUND),
        (&tok, json!({ "email": mail, "rights": [] }), StatusCode::BAD_REQUEST),
        (&tok, json!({ "email": mail, "rights": ["owner"] }), StatusCode::BAD_REQUEST),
        (&tok, json!({ "email": "nobody", "rights": ["console"] }), StatusCode::BAD_REQUEST),
        (&tok, json!({ "email": mail.to_uppercase(), "rights": ["console", "files"] }), StatusCode::OK),
        (&tok, json!({ "email": mail, "rights": ["console"] }), StatusCode::BAD_REQUEST),
    ] {
        let (status, answer) = send(&app, who, "POST", &base, Some(body.clone())).await;
        assert_eq!(status, expected, "{body} {answer}");
    }
    let (_, list) = send(&app, &tok, "GET", &base, None).await;
    assert_eq!((list[0]["email"].as_str(), &list[0]["accepted_at"]), (Some(mail.as_str()), &Value::Null));
    let guest = list[0]["id"].as_str().unwrap().to_string();
    assert_eq!(panel("GET", "/users".into()).await["data"], json!([]));

    // Whoever was invited sees it, and nobody else can accept it.
    let shared = "/api/storefront/ocd/shared";
    let (_, mine) = send(&app, &theirs, "GET", shared, None).await;
    assert_eq!((mine[0]["id"].as_str(), mine[0]["accepted"].as_bool(), &mine[0]["panel_url"]), (Some(guest.as_str()), Some(false), &Value::Null), "{mine}");
    assert!(mine[0].get("resource").is_none());
    for other in [&stranger, &tok] {
        assert_eq!(send(&app, other, "GET", shared, None).await.1, json!([]));
        assert_eq!(send(&app, other, "POST", &format!("{shared}/{guest}"), None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(send(&app, other, "DELETE", &format!("{shared}/{guest}"), None).await.0, StatusCode::NOT_FOUND);
    }
    // An address that isn't confirmed proves nothing.
    sqlx::query("UPDATE customers SET email_verified = false WHERE id = $1").bind(friend).execute(&state.db).await.unwrap();
    assert_eq!(send(&app, &theirs, "GET", shared, None).await.1, json!([]));
    assert_eq!(send(&app, &theirs, "POST", &format!("{shared}/{guest}"), None).await.0, StatusCode::BAD_REQUEST);
    sqlx::query("UPDATE customers SET email_verified = true WHERE id = $1").bind(friend).execute(&state.db).await.unwrap();

    let (status, answer) = send(&app, &theirs, "POST", &format!("{shared}/{guest}"), None).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, mine) = send(&app, &theirs, "GET", shared, None).await;
    assert!(mine[0]["panel_url"].as_str().unwrap().ends_with(&format!("/server/{ident}")), "{mine}");
    let inside = panel("GET", "/users".into()).await;
    let may = inside["data"][0]["attributes"]["permissions"].to_string();
    assert!(may.contains("control.console") && may.contains("file.sftp") && !may.contains("user.") && !may.contains("backup."), "{may}");
    // The server itself stays with its owner.
    assert_eq!(send(&app, &theirs, "GET", &format!("/api/storefront/services/{id}"), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &theirs, "GET", &base, None).await.1, json!([]));

    // Less access counts in the panel at once.
    let one = format!("{base}/{guest}");
    assert_eq!(send(&app, &theirs, "PUT", &one, Some(json!({ "rights": ["backups"] }))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "PUT", &one, Some(json!({ "rights": ["backups"] }))).await.0, StatusCode::OK);
    let may = panel("GET", "/users".into()).await["data"][0]["attributes"]["permissions"].to_string();
    assert!(may.contains("backup.create") && !may.contains("control.") && !may.contains("backup.delete"), "{may}");

    // The log names nobody but the owner and guests, and no values of settings.
    let (status, log) = send(&app, &tok, "GET", &format!("/api/storefront/ocd/instances/{id}/panel-activity"), None).await;
    assert_eq!(status, StatusCode::OK, "{log}");
    assert_eq!((log[0]["what"].as_str(), &log[0]["by"], log[1]["what"].as_str()), (Some("list"), &Value::Null, Some("TOKEN")));
    assert!(!log.to_string().contains("secret") && !log.to_string().contains("admin@"));

    assert_eq!(send(&app, &stranger, "DELETE", &one, None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "DELETE", &one, None).await.0, StatusCode::OK);
    assert_eq!(panel("GET", "/users".into()).await["data"], json!([]));
    assert_eq!(send(&app, &theirs, "GET", shared, None).await.1, json!([]));

    // Leaving works too.
    send(&app, &tok, "POST", &base, Some(json!({ "email": mail, "rights": ["console"] }))).await;
    let again = send(&app, &theirs, "GET", shared, None).await.1[0]["id"].as_str().unwrap().to_string();
    assert_eq!(send(&app, &theirs, "POST", &format!("{shared}/{again}"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &theirs, "DELETE", &format!("{shared}/{again}"), None).await.0, StatusCode::OK);
    assert_eq!(panel("GET", "/users".into()).await["data"], json!([]));
    assert_eq!(send(&app, &tok, "GET", &base, None).await.1, json!([]));
}

#[tokio::test]
async fn only_what_the_customer_brings_can_run_in_another_version() {
    let ident = Uuid::new_v4().simple().to_string()[..8].to_string();
    let state = with_panel(&ident).await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let id = service(&state, owner, &format!("pelican-41:{ident}")).await;
    let uri = format!("/api/storefront/ocd/instances/{id}/startup");
    for (slug, command, offered) in [("nodejs", true, 2), ("forgejo", true, 0), ("postgres", false, 0)] {
        sqlx::query("UPDATE services SET ocd_template_slug = $2 WHERE id = $1").bind(id).bind(slug).execute(&state.db).await.unwrap();
        let (status, answer) = send(&app, &tok, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!((answer["command"].is_string(), answer["choices"].as_array().unwrap().len()), (command, offered), "{slug} {answer}");
    }
    let (status, _) = send(&app, &tok, "PUT", &uri, Some(json!({ "image": "y:nodejs_22" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    sqlx::query("UPDATE services SET ocd_template_slug = 'nodejs' WHERE id = $1").bind(id).execute(&state.db).await.unwrap();
    let (status, _) = send(&app, &tok, "PUT", &uri, Some(json!({ "image": "evil:latest" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, answer) = send(&app, &tok, "PUT", &uri, Some(json!({ "image": "y:nodejs_24" }))).await;
    assert_eq!((status, answer["restarting"].as_bool()), (StatusCode::OK, Some(false)), "{answer}");
}

#[tokio::test]
async fn the_password_of_a_database_is_only_for_its_owner() {
    let ident = Uuid::new_v4().simple().to_string()[..8].to_string();
    let state = with_panel(&ident).await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let (_, stranger) = customer(&state).await;
    let id = service(&state, owner, &format!("pelican-41:{ident}")).await;
    let path = |db: i64| format!("/api/storefront/ocd/instances/{id}/databases/{db}/password");

    let (status, body) = send(&app, &tok, "GET", &path(7), None).await;
    assert_eq!((status, body["password"].as_str()), (StatusCode::OK, Some("t0p-secret")), "{body}");
    assert_eq!(send(&app, &stranger, "GET", &path(7), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "GET", &path(8), None).await.0, StatusCode::NOT_FOUND);
    // The list says which databases there are, and never a password.
    let (_, list) = send(&app, &tok, "GET", &format!("/api/storefront/ocd/instances/{id}/databases"), None).await;
    assert_eq!(list["databases"][0]["database"], "s41_notes", "{list}");
    assert!(!list.to_string().contains("t0p-secret"), "{list}");
}

#[tokio::test]
async fn saving_settings_keeps_what_the_form_no_longer_has() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let id = service(&state, owner, "ocd-local-1").await;
    sqlx::query("UPDATE services SET ocd_template_slug = 'nodejs', config = $2 WHERE id = $1")
        .bind(id)
        .bind(json!({ "env": { "MAIN_FILE": "index.js", "LOG_LEVEL": "info" } }))
        .execute(&state.db)
        .await
        .unwrap();
    let path = format!("/api/storefront/ocd/instances/{id}/env");

    let (status, body) = send(&app, &tok, "PUT", &path, Some(json!({ "env": { "MAIN_FILE": "server.js" } }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["config"]["env"], json!({ "LOG_LEVEL": "info", "MAIN_FILE": "server.js" }), "{body}");
    let (status, _) = send(&app, &tok, "PUT", &path, Some(json!({ "env": { "MAIN_FILE": "a.js", "LOG_LEVEL": "debug" } }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Entries are written after the answer: ask until there are as many as expected.
async fn activity(app: &Router, tok: &str, query: &str, expected: i64) -> Value {
    let mut body = Value::Null;
    for _ in 0..40 {
        body = send(app, tok, "GET", &format!("/api/storefront/activity?paginate=true&{query}"), None).await.1;
        if body["total"] == expected {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("expected {expected} entries for \"{query}\": {body}");
}

#[tokio::test]
async fn a_picture_answers_a_ticket_without_words() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let ticket = json!({ "subject": "Black screen", "content": "See the picture.", "category": "support", "priority": "normal" });
    let id = send(&app, &tok, "POST", "/api/storefront/tickets", Some(ticket)).await.1["id"].as_str().unwrap().to_string();
    let picture = format!("{}.webp", Uuid::new_v4());
    sqlx::query(
        "INSERT INTO ticket_attachments (id, filename, ticket_id, uploaded_by, uploaded_by_type, is_internal)
         VALUES ($1, $2, $3, $4, 'customer'::actor_type, false)",
    )
    .bind(Uuid::now_v7())
    .bind(&picture)
    .bind(Uuid::parse_str(&id).unwrap())
    .bind(owner)
    .execute(&state.db)
    .await
    .unwrap();

    let uri = format!("/api/storefront/tickets/{id}/messages");
    let with = |name: &str| json!({ "content": "", "attachments": [{ "filename": "screen.png", "url": format!("/api/uploads/tickets/{name}") }] });
    let (status, said) = send(&app, &tok, "POST", &uri, Some(with(&picture))).await;
    assert_eq!((status, said["attachments"][0]["filename"].as_str()), (StatusCode::OK, Some("screen.png")), "{said}");
    assert_eq!(send(&app, &tok, "POST", &uri, Some(json!({ "content": " ", "attachments": [] }))).await.0, StatusCode::BAD_REQUEST);
    // Only pictures that belong to this ticket.
    assert_eq!(send(&app, &tok, "POST", &uri, Some(with("someone-elses.webp"))).await.0, StatusCode::FORBIDDEN);

    // The list says whether support wrote last. Notes among staff don't count.
    for (internal, answered) in [(true, false), (false, true)] {
        sqlx::query("INSERT INTO ticket_messages (ticket_id, author_id, author_type, content, internal) VALUES ($1, $2, 'staff', 'Hello', $3)")
            .bind(Uuid::parse_str(&id).unwrap())
            .bind(Uuid::now_v7())
            .bind(internal)
            .execute(&state.db)
            .await
            .unwrap();
        let list = send(&app, &tok, "GET", "/api/storefront/tickets", None).await.1;
        assert_eq!((list[0]["id"].as_str(), list[0]["answered"].as_bool()), (Some(id.as_str()), Some(answered)), "{list}");
    }

    // Closed by the customer, and only by theirs. A new message opens it again.
    let close = format!("/api/storefront/tickets/{id}/close");
    let (_, stranger) = customer(&state).await;
    assert_eq!(send(&app, &stranger, "POST", &close, None).await.0, StatusCode::NOT_FOUND);
    for _ in 0..2 {
        let (status, ticket) = send(&app, &tok, "POST", &close, None).await;
        assert_eq!((status, ticket["status"].as_str()), (StatusCode::OK, Some("closed")), "{ticket}");
    }
    assert_eq!(activity(&app, &tok, "area=support&search=Closed", 1).await["items"][0]["action"], "ticket_closed");
    assert_eq!(send(&app, &tok, "POST", &uri, Some(json!({ "content": "Still black." }))).await.0, StatusCode::OK);
    assert_eq!(send(&app, &tok, "GET", &format!("/api/storefront/tickets/{id}"), None).await.1["ticket"]["status"], "open");
}

#[tokio::test]
async fn the_email_address_changes_once_its_link_is_opened() {
    use vaultscope_api::routes::storefront::email_change::link_token;
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (id, tok) = customer(&state).await;
    let (other, _) = customer(&state).await;
    sqlx::query("UPDATE customers SET password_hash = $2 WHERE id = $1").bind(id).bind(bcrypt::hash("right-password", 4).unwrap()).execute(&state.db).await.unwrap();
    let address = |id: Uuid| { let db = state.db.clone(); async move { sqlx::query_scalar::<_, String>("SELECT email FROM customers WHERE id = $1").bind(id).fetch_one(&db).await.unwrap() } };
    let (before, taken) = (address(id).await, address(other).await);
    let next = format!("new-{}@test.local", id.simple());

    let ask = |email: &str, password: &str| json!({ "email": email, "current_password": password });
    for (email, password) in [(next.as_str(), "wrong"), (taken.as_str(), "right-password"), (before.as_str(), "right-password"), ("x@yopmail.com", "right-password"), ("nonsense", "right-password")] {
        let (status, said) = send(&app, &tok, "POST", "/api/storefront/profile/email", Some(ask(email, password))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{email}: {said}");
    }
    assert_eq!(send(&app, &tok, "POST", "/api/storefront/profile/email", Some(ask(&next, "right-password"))).await.0, StatusCode::OK);
    activity(&app, &tok, "area=security", 1).await;
    assert_eq!(address(id).await, before, "nothing changes before the link is opened");

    let open = |token: String| send(&app, "", "POST", "/api/auth/verify-email", Some(json!({ "token": token })));
    // Made before the last change of the password.
    assert_eq!(open(link_token(&state, id, &next, 0).unwrap()).await.0, StatusCode::BAD_REQUEST);
    // Someone else took the address meanwhile.
    assert_eq!(open(link_token(&state, id, &taken, 1).unwrap()).await.0, StatusCode::BAD_REQUEST);
    // A sign-in token is no such link.
    assert_eq!(open(tok.clone()).await.0, StatusCode::BAD_REQUEST);

    let link = link_token(&state, id, &next, 1).unwrap();
    let (status, said) = open(link.clone()).await;
    assert_eq!((status, said["email"].as_str()), (StatusCode::OK, Some(next.as_str())), "{said}");
    assert_eq!(address(id).await, next);
    assert_eq!(open(link).await.0, StatusCode::BAD_REQUEST, "it works once");
    assert_eq!(send(&app, &tok, "GET", "/api/storefront/profile", None).await.0, StatusCode::UNAUTHORIZED, "every device is signed out");
}

#[tokio::test]
async fn activity_says_who_did_what_and_can_be_searched() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let (_, stranger) = customer(&state).await;

    // Nothing recorded yet: the account's beginning, and only without filters.
    assert_eq!(activity(&app, &tok, "", 1).await["items"][0]["action"], "Account Initialized");
    activity(&app, &tok, "area=billing", 0).await;

    let id = service(&state, owner, "ocd-local-2").await;
    let uri = format!("/api/storefront/services/{id}");
    let raw = format!("vs_live_{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO customer_api_keys (customer_id, name, key_prefix, key_hash, scopes, channels)
         VALUES ($1, 'Deploy script', $2, $3, ARRAY['services:manage'], ARRAY['api'])",
    )
    .bind(owner)
    .bind(&raw[..16])
    .bind(vaultscope_api::auth::hash_api_key(&raw))
    .execute(&state.db)
    .await
    .unwrap();

    assert_eq!(send(&app, &tok, "PATCH", &uri, Some(json!({ "name": "Shop 100%" }))).await.0, StatusCode::OK);
    // Without the filter, the account's beginning would count as one.
    activity(&app, &tok, "area=services", 1).await;
    assert_eq!(send(&app, &raw, "PATCH", &uri, Some(json!({ "name": "Shop" }))).await.0, StatusCode::OK);
    activity(&app, &tok, "", 2).await;
    let ticket = json!({ "subject": "DNS question", "content": "Hello", "category": "support", "priority": "normal" });
    assert_eq!(send(&app, &tok, "POST", "/api/storefront/tickets", Some(ticket)).await.0, StatusCode::OK);

    let all = activity(&app, &tok, "", 3).await;
    assert_eq!(all["areas"], json!([{ "area": "services", "count": 2 }, { "area": "support", "count": 1 }]), "{all}");
    let (newest, by_key, by_hand) = (&all["items"][0], &all["items"][1], &all["items"][2]);
    assert_eq!((newest["action"].as_str(), newest["target"].as_str()), (Some("ticket_created"), Some("DNS question")));
    // The service has the name it goes by now, in both entries.
    assert_eq!((by_key["api_key"].as_str(), by_key["service_name"].as_str()), (Some("Deploy script"), Some("Shop")));
    assert_eq!((by_hand["api_key"].as_str(), by_hand["service_name"].as_str()), (None, Some("Shop")));
    assert_eq!((by_hand["service_id"].as_str(), by_hand["by_support"].as_bool()), (Some(id.to_string().as_str()), Some(false)));

    // The areas count what the other filters leave, so that a chosen one doesn't hide the rest.
    let support = activity(&app, &tok, "area=support", 1).await;
    assert_eq!(support["areas"], all["areas"]);
    activity(&app, &tok, &format!("service={id}"), 2).await;
    activity(&app, &tok, "search=dns", 1).await;
    // A percent sign is a percent sign: only the first name had one.
    activity(&app, &tok, "search=100%25", 2).await;
    activity(&app, &tok, "search=1%25%25", 0).await;
    activity(&app, &tok, "search=Umbenannt&search_actions=service_renamed,power_start", 2).await;
    // Every word counts, and each may be one of the client's own. The key's name is found as well.
    activity(&app, &tok, "search=shop%20umbenannt&search_actions=;service_renamed", 2).await;
    activity(&app, &tok, "search=deploy%20umbenannt&search_actions=;service_renamed", 1).await;
    activity(&app, &tok, "search=dns%20umbenannt&search_actions=;service_renamed", 0).await;
    activity(&app, &tok, "search=dns&search_actions=;service_renamed", 1).await;
    activity(&app, &tok, "from=2100-01-01T00:00:00Z", 0).await;
    activity(&app, &tok, "to=2100-01-01T00:00:00Z", 3).await;
    // What older clients ask for.
    activity(&app, &tok, "category=support", 1).await;
    activity(&app, &tok, "action=rename", 2).await;
    let (_, list) = send(&app, &tok, "GET", "/api/storefront/activity?limit=2", None).await;
    assert_eq!(list.as_array().map(Vec::len), Some(2));
    let page = send(&app, &tok, "GET", "/api/storefront/activity?page=2&per_page=2", None).await.1;
    assert_eq!((page["items"].as_array().map(Vec::len), page["total_pages"].as_i64()), (Some(1), Some(2)));

    assert_eq!(send(&app, &tok, "GET", "/api/storefront/activity?area=nothing", None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(activity(&app, &stranger, "", 1).await["items"][0]["action"], "Account Initialized");
}

/// A file server that remembers what it was given: path and content.
async fn file_server(quota: i64) -> (String, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    let files: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
    let (put, gone) = (files.clone(), files.clone());
    type Asked = axum::extract::Query<std::collections::HashMap<String, String>>;
    let app = Router::new()
        .route("/api/v2/token", get(|| async { axum::Json(json!({ "access_token": "t" })) }))
        .route(
            "/api/v2/users/{user}",
            get(move || async move { axum::Json(json!({ "username": "vs_box", "status": 1, "quota_size": quota, "used_quota_size": 0, "filters": { "allow_api_key_auth": true } })) }),
        )
        .route("/api/v2/apikeys", post(|| async { axum::Json(json!({ "key": "kid.secret" })) }))
        .route("/api/v2/apikeys/kid", axum::routing::delete(|| async { axum::Json(json!({})) }))
        .route("/api/v2/user/files/upload", post(move |q: Asked, body: String| async move { put.lock().unwrap().push((q["path"].clone(), body)) }))
        .route("/api/v2/user/files", axum::routing::delete(move |q: Asked| async move { gone.lock().unwrap().retain(|f| f.0 != q["path"]) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (address, files)
}

#[tokio::test]
async fn backups_are_copied_to_a_storage_of_the_same_customer() {
    let mut state = common::test_app_state().await;
    let ident = Uuid::new_v4().simple().to_string()[..8].to_string();
    let (address, files) = file_server(1_000_000).await;
    let mut config = common::test_config();
    config.pelican_url = panel(ident.clone()).await;
    config.pelican_app_api_key = Some("app".into());
    config.pelican_client_api_key = Some("client".into());
    config.sftpgo_url = Some(address);
    config.sftpgo_user = Some("admin".into());
    config.sftpgo_pass = Some("pass".into());
    state.config = Arc::new(config);
    sqlx::query("DELETE FROM settings WHERE key LIKE 'pelican%'").execute(&state.db).await.unwrap();
    // Other tests may have left some.
    sqlx::query("DELETE FROM backup_targets").execute(&state.db).await.unwrap();
    let app = vaultscope_api::routes::build_router(state.clone());
    let (owner, tok) = customer(&state).await;
    let (stranger, other) = customer(&state).await;
    let id = service(&state, owner, &format!("pelican-41:{ident}")).await;
    let storage = |of: Uuid| {
        let db = state.db.clone();
        async move {
            let product: Uuid = sqlx::query_scalar("INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden) VALUES ($1, 'Storage', 'storage', 'sftpgo', '', '{}'::jsonb, 1, 1, 0, -1, 0, 'monthly', true) RETURNING id")
                .bind(Uuid::now_v7())
                .fetch_one(&db)
                .await
                .unwrap();
            sqlx::query_scalar::<_, Uuid>("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due) VALUES ($1, $2, $3, 'Box', 'running', 'vs_box', 1, now() + interval '20 days') RETURNING id")
                .bind(Uuid::now_v7())
                .bind(of)
                .bind(product)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    let (mine, theirs) = (storage(owner).await, storage(stranger).await);
    let base = format!("/api/storefront/ocd/instances/{id}/backups");
    let list = || async { send(&app, &tok, "GET", &base, None).await.1 };
    let first = list().await["backups"][0]["id"].as_str().unwrap().to_string();
    let copy = format!("{base}/{first}/copy");
    let settled = || async {
        for _ in 0..50 {
            let now = list().await["backups"][0]["copy"].clone();
            if now["state"] != "running" {
                return now;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the copy never ended")
    };

    // Only one's own backups, and only into one's own storage.
    assert_eq!(send(&app, &tok, "POST", &copy, Some(json!({ "storage_id": theirs }))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &other, "POST", &copy, Some(json!({ "storage_id": theirs }))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &tok, "POST", &copy, Some(json!({ "storage_id": id }))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "PUT", &format!("{base}/storage"), Some(json!({ "storage_id": theirs }))).await.0, StatusCode::NOT_FOUND);
    assert!(files.lock().unwrap().is_empty());

    let (status, answer) = send(&app, &tok, "POST", &copy, Some(json!({ "storage_id": mine }))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let done = settled().await;
    assert_eq!((&done["state"], &done["storage_id"]), (&json!("done"), &json!(mine)), "{done}");
    // 10:00 UTC, in German time.
    assert!(done["path"].as_str().unwrap().ends_with("/2026-12-01_11-00-00.tar.gz"), "{done}");
    assert_eq!(*files.lock().unwrap(), [(done["path"].as_str().unwrap().to_string(), "all files".to_string())]);

    // Every new one by itself: not one from before, and each only once.
    let auto = format!("{base}/storage");
    assert_eq!(send(&app, &tok, "PUT", &auto, Some(json!({ "storage_id": mine, "keep": 0 }))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &tok, "PUT", &auto, Some(json!({ "storage_id": mine, "keep": 1 }))).await.0, StatusCode::OK);
    assert_eq!(list().await["storage"], json!({ "storage_id": mine, "keep": 1 }));
    let run = || vaultscope_api::routes::storefront::backup_copies::copy_new_backups(&state);
    let set = |sql: &'static str| sqlx::query(sql).bind(id).execute(&state.db);
    set("DELETE FROM backup_copies WHERE service_id = $1").await.unwrap();
    files.lock().unwrap().clear();
    assert_eq!(run().await.unwrap(), 0);
    set("UPDATE backup_targets SET since = '2026-11-01' WHERE service_id = $1").await.unwrap();
    assert_eq!((run().await.unwrap(), run().await.unwrap()), (1, 0));
    // One too many: the older copy goes.
    sqlx::query("INSERT INTO backup_copies (service_id, backup_id, storage_id, path, automatic, state, started_at) VALUES ($1, $2, $3, '/backups/old', true, 'done', '2026-11-01')")
        .bind(id)
        .bind(Uuid::now_v7())
        .bind(mine)
        .execute(&state.db)
        .await
        .unwrap();
    files.lock().unwrap().push(("/backups/old".into(), "old".into()));
    assert_eq!(run().await.unwrap(), 0);
    assert_eq!(files.lock().unwrap().iter().map(|f| f.1.as_str()).collect::<Vec<_>>(), ["all files"]);

    assert_eq!(send(&app, &tok, "PUT", &auto, Some(json!({ "storage_id": null }))).await.0, StatusCode::OK);
    assert_eq!(list().await["storage"], Value::Null);

    // No room.
    let (small, kept) = file_server(10).await;
    let mut config = (*state.config).clone();
    config.sftpgo_url = Some(small);
    let mut full = state.clone();
    full.config = Arc::new(config);
    let tight = vaultscope_api::routes::build_router(full);
    assert_eq!(send(&tight, &tok, "POST", &copy, Some(json!({ "storage_id": mine }))).await.0, StatusCode::OK);
    assert_eq!(settled().await["problem"], "full");
    assert!(kept.lock().unwrap().is_empty());
}
