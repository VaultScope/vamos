//! Discord roles against a mock Discord API: linking, linked-role values, bot roles
//! (Verified Customer, Partner), change detection, unlinking and field registration.

mod common;

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::{Form, Path};
use axum::http::{Request, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::discord_roles::{self, SyncOutcome};
use vaultscope_api::routes::build_router;

const APP_ID: &str = "100000000000000001";
const GUILD: &str = "200000000000000002";
const PARTNER_ROLE: &str = "300000000000000003";
const VERIFIED_ROLE: &str = "400000000000000004";
const DISCORD_USER: &str = "500000000000000005";

type Calls = Arc<Mutex<Vec<String>>>;

/// How the mock answers refresh-token requests: "ok", "invalid_client" or "invalid_grant".
static REFRESH_MODE: Mutex<&'static str> = Mutex::new("ok");

async fn mock_discord(calls: Calls, connection: Arc<Mutex<Value>>, metadata: Arc<Mutex<Value>>) -> String {
    let c1 = calls.clone();
    let c2 = calls.clone();
    let c3 = calls.clone();
    let c4 = calls.clone();
    let c5 = calls.clone();
    let c6 = calls.clone();
    let app = Router::new()
        .route(
            "/oauth2/token",
            post(move |Form(f): Form<std::collections::HashMap<String, String>>| {
                let calls = c1.clone();
                async move {
                    let grant = f.get("grant_type").cloned().unwrap_or_default();
                    calls.lock().unwrap().push(format!("token:{grant}"));
                    if grant == "authorization_code" && f.get("code").map(String::as_str) != Some("good-code") {
                        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" })));
                    }
                    if grant == "refresh_token" {
                        match *REFRESH_MODE.lock().unwrap() {
                            "invalid_client" => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))),
                            "invalid_grant" => return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))),
                            _ => {}
                        }
                    }
                    (StatusCode::OK, Json(json!({
                        "access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 604800,
                        "scope": "identify role_connections.write", "token_type": "Bearer"
                    })))
                }
            }),
        )
        .route(
            "/oauth2/token/revoke",
            post(move || {
                let calls = c2.clone();
                async move {
                    calls.lock().unwrap().push("revoke".into());
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/applications/@me",
            get(|| async {
                Json(json!({
                    "id": APP_ID,
                    "role_connections_verification_url": "http://localhost:5173/discord/link",
                    "redirect_uris": ["https://elsewhere.example/cb"],
                }))
            }),
        )
        .route(
            "/guilds/{g}/members/{u}",
            get(|Path((_g, u)): Path<(String, String)>| async move {
                assert_eq!(u, APP_ID, "the bot looks itself up");
                Json(json!({ "roles": ["600000000000000006"] }))
            }),
        )
        .route(
            "/guilds/{g}/roles",
            get(|| async {
                Json(json!([
                    { "id": GUILD, "name": "@everyone", "position": 0, "permissions": "0" },
                    { "id": "600000000000000006", "name": "Vaulty", "position": 5, "permissions": (1u64 << 28).to_string() },
                    { "id": VERIFIED_ROLE, "name": "Verified", "position": 3, "permissions": "0" },
                    { "id": PARTNER_ROLE, "name": "Partner", "position": 9, "permissions": "0" },
                ]))
            }),
        )
        .route("/users/@me", get(|| async { Json(json!({ "id": DISCORD_USER, "username": "tester", "global_name": "Tester" })) }))
        .route(
            "/users/@me/applications/{app}/role-connection",
            put(move |Path(app): Path<String>, Json(body): Json<Value>| {
                let calls = c3.clone();
                let conn = connection.clone();
                async move {
                    assert_eq!(app, APP_ID);
                    calls.lock().unwrap().push("role-connection".into());
                    *conn.lock().unwrap() = body.clone();
                    Json(body)
                }
            }),
        )
        .route(
            "/guilds/{g}/members/{u}/roles/{r}",
            put({
                let calls = c4.clone();
                move |Path((g, u, r)): Path<(String, String, String)>| {
                    let calls = calls.clone();
                    async move {
                        assert_eq!((g.as_str(), u.as_str()), (GUILD, DISCORD_USER));
                        calls.lock().unwrap().push(format!("add:{r}"));
                        StatusCode::NO_CONTENT
                    }
                }
            })
            .delete(move |Path((_g, _u, r)): Path<(String, String, String)>| {
                let calls = c5.clone();
                async move {
                    calls.lock().unwrap().push(format!("remove:{r}"));
                    StatusCode::NO_CONTENT
                }
            }),
        )
        .route(
            "/applications/{app}/role-connections/metadata",
            put(move |Json(body): Json<Value>| {
                let calls = c6.clone();
                let md = metadata.clone();
                async move {
                    calls.lock().unwrap().push("metadata".into());
                    *md.lock().unwrap() = body.clone();
                    Json(body)
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn set_setting(pool: &sqlx::PgPool, key: &str, value: &str) {
    sqlx::query("INSERT INTO settings (key, value) VALUES ($1, to_jsonb($2::text)) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .unwrap();
}

async fn insert_customer(pool: &sqlx::PgPool, verified: bool) -> Uuid {
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified)
         VALUES ($1, $2, $3, 'Discord Test', $4, 'active', $5)",
    )
    .bind(id)
    .bind(format!("cust_dc_{short}"))
    .bind(format!("dc_{}", &short[20..]))
    .bind(format!("dc_{}@test.local", &short[20..]))
    .bind(verified)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn add_service(pool: &sqlx::PgPool, customer: Uuid, category: &str, provider: &str, status: &str) -> (Uuid, Uuid) {
    let prod = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, $3, $4, 'x', '{}'::jsonb, 1, 5, 0, -1, 0, 'monthly', true)",
    )
    .bind(prod)
    .bind(format!("Discord test {category} {}", &prod.simple().to_string()[20..]))
    .bind(category)
    .bind(provider)
    .execute(pool)
    .await
    .unwrap();
    let svc = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due)
         VALUES ($1, $2, $3, 'svc', $4::service_status, '', 5, now() + interval '20 days')",
    )
    .bind(svc)
    .bind(customer)
    .bind(prod)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
    (prod, svc)
}

fn take(calls: &Calls) -> Vec<String> {
    std::mem::take(&mut *calls.lock().unwrap())
}

fn state_param(url: &str) -> String {
    reqwest::Url::parse(url).unwrap().query_pairs().find(|(k, _)| k == "state").unwrap().1.to_string()
}

#[tokio::test]
async fn discord_link_roles_partner_and_unlink() {
    let calls: Calls = Arc::default();
    let connection: Arc<Mutex<Value>> = Arc::default();
    let metadata: Arc<Mutex<Value>> = Arc::default();
    let base = mock_discord(calls.clone(), connection.clone(), metadata.clone()).await;
    std::env::set_var("DISCORD_API_BASE", &base);
    std::env::set_var("DISCORD_AUTHORIZE_URL", format!("{base}/oauth2/authorize"));

    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let _ = sqlx::query("DELETE FROM discord_links WHERE discord_user_id = $1").bind(DISCORD_USER).execute(&pool).await;
    let _ = sqlx::query("DELETE FROM settings WHERE key IN ('discord_metadata_registered_at', 'discord_metadata_client_id')").execute(&pool).await;
    for (k, v) in [
        ("discord_enabled", "true"),
        ("discord_client_id", APP_ID),
        ("discord_client_secret", "client-secret"),
        ("discord_bot_token", "bot-token"),
        ("discord_guild_id", GUILD),
        ("discord_partner_role_id", PARTNER_ROLE),
        ("discord_verified_customer_role_id", VERIFIED_ROLE),
    ] {
        set_setting(&pool, k, v).await;
    }

    let cust = insert_customer(&pool, true).await;
    let mut cleanup = vec![
        add_service(&pool, cust, "odp", "ocd_engine", "running").await,
        add_service(&pool, cust, "odp", "ocd_engine", "running").await,
        add_service(&pool, cust, "vps", "hetzner_cloud", "running").await,
        add_service(&pool, cust, "dedicated", "reliablesite", "suspended").await, // not counted
        add_service(&pool, cust, "Storage", "sftpgo", "running").await,
    ];

    // Start + finish linking.
    let url = discord_roles::start_link(&state, cust).await.unwrap();
    assert!(url.contains("scope=identify+role_connections.write") || url.contains("scope=identify%20role_connections.write"), "{url}");
    assert!(url.contains("dashboard%2Fdiscord%2Fcallback"), "{url}");
    let st = state_param(&url);
    // A state is bound to the customer who started it and works once.
    let other = insert_customer(&pool, true).await;
    assert!(discord_roles::complete_link(&state, other, "good-code", &st).await.is_err());
    assert!(discord_roles::complete_link(&state, cust, "bad-code", &st).await.is_err(), "rejected code");
    let st = state_param(&discord_roles::start_link(&state, cust).await.unwrap());
    discord_roles::complete_link(&state, cust, "good-code", &st).await.unwrap();
    assert!(discord_roles::complete_link(&state, cust, "good-code", &st).await.is_err(), "state reused");

    let log = take(&calls);
    assert!(log.contains(&"role-connection".to_string()), "{log:?}");
    assert!(log.contains(&format!("add:{VERIFIED_ROLE}")), "{log:?}");
    assert!(log.contains(&format!("remove:{PARTNER_ROLE}")), "not a partner: {log:?}");
    let md = connection.lock().unwrap()["metadata"].clone();
    assert_eq!(md, json!({ "ocd": "2", "vps": "1", "dedicated": "0", "sftp": "1", "game_servers": "0" }));
    assert_eq!(connection.lock().unwrap()["platform_name"], "VaultScope");

    // Tokens are stored encrypted.
    let stored: String = sqlx::query_scalar("SELECT access_token_enc FROM discord_links WHERE customer_id = $1").bind(cust).fetch_one(&pool).await.unwrap();
    assert!(!stored.contains("access-1"));

    // Nothing changed: nothing is sent.
    assert_eq!(discord_roles::sync_customer(&state, cust, false).await, SyncOutcome::Unchanged);
    assert!(take(&calls).is_empty());

    // The same Discord account can't be linked to a second VaultScope account.
    let st2 = state_param(&discord_roles::start_link(&state, other).await.unwrap());
    let err = discord_roles::complete_link(&state, other, "good-code", &st2).await.unwrap_err();
    assert!(format!("{err:?}").contains("already linked"), "{err:?}");
    take(&calls);

    // Partner on: only the partner role is touched; off again: removed.
    sqlx::query("UPDATE customers SET is_partner = true WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
    assert_eq!(discord_roles::sync_customer(&state, cust, false).await, SyncOutcome::Synced);
    let log = take(&calls);
    assert!(log.contains(&format!("add:{PARTNER_ROLE}")) && !log.iter().any(|c| c.contains(VERIFIED_ROLE)), "{log:?}");
    sqlx::query("UPDATE customers SET is_partner = false WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
    discord_roles::sync_customer(&state, cust, false).await;
    assert!(take(&calls).contains(&format!("remove:{PARTNER_ROLE}")));

    // A new service changes the counts.
    cleanup.push(add_service(&pool, cust, "game_servers", "pelican", "running").await);
    assert_eq!(discord_roles::sync_customer(&state, cust, false).await, SyncOutcome::Synced);
    assert_eq!(connection.lock().unwrap()["metadata"]["game_servers"], "1");
    take(&calls);

    // Storefront status endpoint.
    let claims = Claims {
        sub: cust,
        email: "x@test.local".into(),
        role: "customer".into(),
        audience: Audience::Storefront,
        iat: Utc::now().timestamp(),
        exp: jwt::new_expiry(),
        auth_version: Some(1),
        jti: None,
    };
    let token = jwt::sign(&claims, &state.config.jwt_secret).unwrap();
    let app = build_router(state.clone());
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/storefront/discord").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(body["available"], true);
    assert_eq!(body["link"]["discord_username"], "Tester");
    assert_eq!(body["link"]["synced"]["ocd"], 2);
    assert!(body.to_string().find("access").is_none(), "no tokens in the response: {body}");

    // Expired access token + wrong client secret: the link stays, the error is recorded.
    let expire = || sqlx::query("UPDATE discord_links SET token_expires_at = now() - interval '1 minute' WHERE customer_id = $1").bind(cust);
    expire().execute(&pool).await.unwrap();
    *REFRESH_MODE.lock().unwrap() = "invalid_client";
    assert!(matches!(discord_roles::sync_customer(&state, cust, true).await, SyncOutcome::Failed(_)));
    let link = discord_roles::get_link(&pool, cust).await.unwrap().expect("link kept on a configuration error");
    assert!(link.last_error.unwrap_or_default().contains("401"));
    // Refresh works again: new token stored, synced.
    *REFRESH_MODE.lock().unwrap() = "ok";
    assert_eq!(discord_roles::sync_customer(&state, cust, true).await, SyncOutcome::Synced);
    assert!(discord_roles::get_link(&pool, cust).await.unwrap().unwrap().token_expires_at > Utc::now());
    take(&calls);

    // Linked-role fields are registered automatically once the settings are complete,
    // and again when the application changes.
    discord_roles::ensure_metadata(&state).await;
    let fields = metadata.lock().unwrap().clone();
    assert_eq!(fields.as_array().unwrap().len(), 5);
    assert!(fields.as_array().unwrap().iter().all(|f| f["type"] == 2));
    assert_eq!(take(&calls), vec!["metadata".to_string()]);
    discord_roles::ensure_metadata(&state).await;
    assert!(take(&calls).is_empty(), "registered once");

    // The setup check reports the real problems with fixes.
    let checks = discord_roles::check_setup(&state).await;
    let get = |id: &str| checks.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("missing {id}: {checks:?}"));
    assert!(get("app").ok && get("secret").ok && get("fields").ok && get("guild").ok && get("manage_roles").ok, "{checks:?}");
    assert!(get("verified_role").ok, "{checks:?}");
    assert!(!get("partner_role").ok && get("partner_role").detail.contains("above \"Partner\""), "{checks:?}");
    assert!(!get("redirect").ok && get("redirect").detail.contains("/dashboard/discord/callback"));
    take(&calls);

    // Revoked on Discord's side: the link is removed and roles taken away.
    expire().execute(&pool).await.unwrap();
    *REFRESH_MODE.lock().unwrap() = "invalid_grant";
    assert_eq!(discord_roles::sync_customer(&state, cust, true).await, SyncOutcome::Revoked);
    *REFRESH_MODE.lock().unwrap() = "ok";
    assert!(discord_roles::get_link(&pool, cust).await.unwrap().is_none());
    assert!(take(&calls).contains(&format!("remove:{VERIFIED_ROLE}")));
    // Link again for the unlink test.
    let st4 = state_param(&discord_roles::start_link(&state, cust).await.unwrap());
    discord_roles::complete_link(&state, cust, "good-code", &st4).await.unwrap();
    take(&calls);

    // Unlink: values cleared, roles removed, token revoked, row gone.
    assert!(discord_roles::unlink(&state, cust).await.unwrap());
    let log = take(&calls);
    assert!(log.contains(&"revoke".to_string()) && log.contains(&format!("remove:{VERIFIED_ROLE}")), "{log:?}");
    assert_eq!(connection.lock().unwrap()["metadata"]["ocd"], "0");
    assert!(discord_roles::get_link(&pool, cust).await.unwrap().is_none());

    // Cleanup.
    for k in ["discord_enabled", "discord_client_id", "discord_client_secret", "discord_bot_token", "discord_guild_id",
              "discord_partner_role_id", "discord_verified_customer_role_id", "discord_metadata_registered_at", "discord_metadata_client_id"] {
        let _ = sqlx::query("DELETE FROM settings WHERE key = $1").bind(k).execute(&pool).await;
    }
    for (prod, svc) in cleanup {
        let _ = sqlx::query("DELETE FROM services WHERE id = $1").bind(svc).execute(&pool).await;
        let _ = sqlx::query("DELETE FROM products WHERE id = $1").bind(prod).execute(&pool).await;
    }
    for c in [cust, other] {
        let _ = sqlx::query("DELETE FROM customers WHERE id = $1").bind(c).execute(&pool).await;
    }
}
