//! Vi and MCP clients get into an account only after its owner said yes, only with what was chosen,
//! and only until the access is removed.
mod common;

use std::sync::Once;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use reqwest::Url;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;

const GATEWAY: &str = "gateway-of-the-test-0123456789abcdef";
const VI: &str = "secret-of-vi-in-the-test-0123456789ab";
const CALLBACK: &str = "http://localhost:3118/callback";
// The pair of RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

async fn app() -> (AppState, Router) {
    static SECRETS: Once = Once::new();
    SECRETS.call_once(|| {
        std::env::set_var("MCP_GATEWAY_SECRET", GATEWAY);
        std::env::set_var("VI_APP_SECRET", VI);
    });
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    (state, app)
}

/// A customer, with a browser session or, given an id for it, a session of our support.
async fn customer(state: &AppState) -> (Uuid, String, String) {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string()[18..].to_string();
    let email = format!("apps_{tail}@vs.test");
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Apps Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(id.to_string())
    .bind(format!("apps_{tail}"))
    .bind(&email)
    .execute(&state.db)
    .await
    .unwrap();
    let session = |jti: Option<&str>| {
        let claims = Claims {
            sub: id,
            email: email.clone(),
            role: "customer".into(),
            audience: Audience::Storefront,
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: jti.map(str::to_string),
        };
        jwt::sign(&claims, &state.config.jwt_secret).unwrap()
    };
    (id, session(None), session(Some("impersonate:test")))
}

/// The dashboard, as a customer's browser calls it.
async fn send(app: &Router, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = resp.headers().get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).map(|s| s.split(';').next().unwrap_or("").trim().to_string()).collect::<Vec<_>>().join("; ");
    let csrf: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf["token"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/143.0")
        .body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty))
        .unwrap();
    answer(app, req).await
}

async fn answer(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// An app, as it calls /api/oauth.
async fn form(app: &Router, uri: &str, fields: &[(&str, &str)]) -> (StatusCode, Value) {
    let mut url = Url::parse("http://x/").unwrap();
    url.query_pairs_mut().extend_pairs(fields);
    let req = Request::builder().method("POST").uri(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(url.query().unwrap().to_string())).unwrap();
    answer(app, req).await
}

/// With an app's key or token; `mcp` is the request of our MCP server for the client of that name.
async fn with(app: &Router, token: &str, uri: &str, mcp: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder().uri(uri).header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(client) = mcp {
        req = req.header("x-vaultscope-mcp-gateway", GATEWAY).header("x-vaultscope-mcp-client", client);
    }
    answer(app, req.body(Body::empty()).unwrap()).await
}

async fn recorded(state: &AppState, customer: Uuid, action: &str) -> bool {
    for _ in 0..40 {
        let found: i64 = sqlx::query_scalar("SELECT count(*) FROM activity_log WHERE actor_id = $1 AND action = $2").bind(customer).bind(action).fetch_one(&state.db).await.unwrap();
        if found > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

async fn keys(state: &AppState, customer: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM customer_api_keys WHERE customer_id = $1").bind(customer).fetch_one(&state.db).await.unwrap()
}

const REQUEST: &str = "/api/storefront/api-keys/request";
const SERVICES: &str = "/api/storefront/services";

// ── Vi ──────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn risky_permissions_need_the_customer_and_not_only_the_session() {
    let (state, app) = app().await;
    let (id, session, _) = customer(&state).await;
    sqlx::query("UPDATE customers SET password_hash = $2 WHERE id = $1").bind(id).bind(bcrypt::hash("right-password", 4).unwrap()).execute(&state.db).await.unwrap();
    let (status, client) = client(&app, "Risky", "http://127.0.0.1:7777/cb").await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    let client = text(&client, "client_id");
    let allow = |confirm: Value| {
        let mut asked = asks(&client);
        asked["redirect_uri"] = json!("http://127.0.0.1:7777/cb");
        json!({ "asked": asked, "permissions": ["services:read", "services:manage"], "confirm": confirm })
    };
    let uri = format!("{REQUEST}/allow");
    for wrong in [json!({}), json!({ "password": "wrong" }), json!({ "code": "123456" })] {
        let (status, body) = send(&app, &session, "POST", &uri, Some(allow(wrong))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, body) = send(&app, &session, "POST", &uri, Some(allow(json!({ "password": "right-password" })))).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // With two-factor sign-in the password alone is not enough. A recovery code works once.
    let (typed, hash) = vaultscope_api::routes::storefront::profile::generate_recovery_codes(1).remove(0);
    sqlx::query("UPDATE customers SET two_factor_enabled = true WHERE id = $1").bind(id).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO customer_mfa_recovery_codes (customer_id, code_hash) VALUES ($1, $2)").bind(id).bind(hash).execute(&state.db).await.unwrap();
    assert_eq!(send(&app, &session, "POST", &uri, Some(allow(json!({ "password": "right-password" })))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &session, "POST", &uri, Some(allow(json!({ "code": typed.to_lowercase() })))).await.0, StatusCode::OK);
    assert_eq!(send(&app, &session, "POST", &uri, Some(allow(json!({ "code": typed })))).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_limited_key_reaches_nothing_else() {
    let (state, app) = app().await;
    let (id, session, _) = customer(&state).await;
    let (stranger, _, _) = customer(&state).await;
    let product = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'odp', 'ocd_engine', 'starter', '{}'::jsonb, 1, 2.49, 0, -1, 0, 'monthly', true)",
    )
    .bind(product).bind(format!("Reach {}", &product.simple().to_string()[20..])).execute(&state.db).await.unwrap();
    let group: Uuid = sqlx::query_scalar("INSERT INTO ocd_groups (customer_id, name, slug, network_name, target_type) VALUES ($1, 'Dev stack', $2, 'n', 'managed') RETURNING id")
        .bind(id).bind(format!("dev-{}", id.simple())).fetch_one(&state.db).await.unwrap();
    let mut made = Vec::new();
    for (owner, name, of) in [(id, "single", None), (id, "grouped", Some(group)), (id, "other", None), (stranger, "foreign", None)] {
        let service = Uuid::now_v7();
        sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due, ocd_template_slug, ocd_group_id) VALUES ($1, $2, $3, $4, 'running', $5, 2.49, now() + interval '20 days', 'pocketbase', $6)")
            .bind(service).bind(owner).bind(product).bind(name).bind(service.to_string()).bind(of).execute(&state.db).await.unwrap();
        sqlx::query("INSERT INTO ocd_domains (id, customer_id, service_id, domain, verification_token, verification_record_name, verification_record_value) VALUES ($1, $2, $3, $4, 't', 'n', 'v')")
            .bind(Uuid::now_v7()).bind(owner).bind(service).bind(format!("{}.vaultscope.dev", service.simple())).execute(&state.db).await.unwrap();
        made.push(service);
    }
    let [single, grouped, other, foreign] = made[..] else { panic!() };
    let new = |scopes: Value, only: Value| json!({ "name": "limited", "scopes": scopes, "only": only });
    let keys_at = "/api/storefront/api-keys";
    for wrong in [
        new(json!(["services:read"]), json!({ "services": [] })),
        new(json!(["services:read"]), json!({ "services": [foreign] })),
        new(json!(["services:read", "billing:read"]), json!({ "services": [single] })),
        new(json!(["full"]), json!({ "services": [single] })),
    ] {
        let (status, body) = send(&app, &session, "POST", keys_at, Some(wrong)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, key) = send(&app, &session, "POST", keys_at, Some(new(json!(["services:read", "services:manage", "ocd:read", "ocd:manage"]), json!({ "services": [single], "groups": [group] })))).await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    let key = text(&key, "token");
    let names = |list: &Value| { let mut all: Vec<String> = list.as_array().unwrap().iter().map(|s| text(s, "name")).collect(); all.sort(); all };

    assert_eq!(names(&with(&app, &key, SERVICES, None).await.1), ["grouped", "single"]);
    assert_eq!(with(&app, &key, "/api/storefront/ocd/domains", None).await.1["domains"].as_array().unwrap().len(), 2);
    assert_eq!(with(&app, &key, "/api/storefront/ocd/glances", None).await.1.as_array().unwrap().len(), 2);
    assert_eq!(names(&with(&app, &key, "/api/storefront/ocd/groups", None).await.1), ["Dev stack"]);
    for (service, expected) in [(single, StatusCode::OK), (grouped, StatusCode::OK), (other, StatusCode::FORBIDDEN), (foreign, StatusCode::FORBIDDEN)] {
        assert_eq!(with(&app, &key, &format!("/api/storefront/services/{service}"), None).await.0, expected);
    }
    assert_eq!(send(&app, &key, "PATCH", &format!("/api/storefront/services/{other}"), Some(json!({ "name": "taken" }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &key, "POST", "/api/storefront/ocd/domains", Some(json!({ "service_id": other, "domain_type": "vaultscope_subdomain", "domain": "taken" }))).await.0, StatusCode::FORBIDDEN);
    let domain: Uuid = sqlx::query_scalar("SELECT id FROM ocd_domains WHERE service_id = $1").bind(other).fetch_one(&state.db).await.unwrap();
    assert_eq!(send(&app, &key, "DELETE", &format!("/api/storefront/ocd/domains/{domain}"), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &key, "POST", &format!("/api/storefront/ocd/instances/{single}/assign-group"), Some(json!({ "group_id": null }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(with(&app, &key, "/api/storefront/ocd/export", None).await.0, StatusCode::FORBIDDEN);
    // A storage that is only named in the body, too.
    let to = json!({ "storage_id": other });
    for (method, path) in [("PUT", format!("ocd/instances/{single}/backups/storage")), ("POST", format!("ocd/instances/{single}/backups/{other}/copy"))] {
        let (status, body) = send(&app, &key, method, &format!("/api/storefront/{path}"), Some(to.clone())).await;
        assert_eq!((status, body.to_string().contains("doesn't cover this storage")), (StatusCode::FORBIDDEN, true), "{path}: {body}");
    }
    let (_, own) = with(&app, &key, "/api/storefront/api-keys/self", None).await;
    assert_eq!(own["only_services"].as_array().unwrap().len(), 2, "{own}");

    // What leaves the group is out of reach at once, and a deleted group opens nothing.
    sqlx::query("UPDATE services SET ocd_group_id = NULL WHERE id = $1").bind(grouped).execute(&state.db).await.unwrap();
    assert_eq!(names(&with(&app, &key, SERVICES, None).await.1), ["single"]);
    sqlx::query("DELETE FROM ocd_groups WHERE id = $1").bind(group).execute(&state.db).await.unwrap();
    sqlx::query("UPDATE services SET status = 'terminated' WHERE id = $1").bind(single).execute(&state.db).await.unwrap();
    let (_, list) = send(&app, &session, "GET", keys_at, None).await;
    assert_eq!(list[0]["only"], json!([]), "{list}");
    assert_eq!(with(&app, &key, &format!("/api/storefront/services/{other}"), None).await.0, StatusCode::FORBIDDEN);

    // The same for an app that asks.
    let (secret, link) = vi_asks(&app, &discord_user()).await;
    let (status, body) = send(&app, &session, "POST", &format!("{REQUEST}/allow"), Some(json!({ "asked": { "request": link }, "permissions": ["services:read"], "only": { "services": [other] } }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let vi = text(&vi_fetches(&app, &secret).await.1, "access_token");
    assert_eq!(names(&with(&app, &vi, SERVICES, None).await.1), ["other"]);
}

#[tokio::test]
async fn a_key_that_asks_first_waits_for_the_customer() {
    let (state, app) = app().await;
    let (id, session, _) = customer(&state).await;
    let (_, stranger, _) = customer(&state).await;
    let product = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'vps', 'manual', 'x', '{}'::jsonb, 1, 5, 0, -1, 0, 'monthly', true)",
    )
    .bind(product).bind(format!("Ask {}", &product.simple().to_string()[20..])).execute(&state.db).await.unwrap();
    let service = Uuid::now_v7();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due) VALUES ($1, $2, $3, 'web-prod', 'running', '', 5, now() + interval '20 days')")
        .bind(service).bind(id).bind(product).execute(&state.db).await.unwrap();
    let make = |ask: bool| json!({ "name": "Claude", "scopes": ["services:read", "services:manage"], "ask_first": ask });
    let (_, key) = send(&app, &session, "POST", "/api/storefront/api-keys", Some(make(true))).await;
    let key = text(&key, "token");
    let cancel = format!("/api/storefront/services/{service}/cancel");
    let list = "/api/storefront/api-keys/approvals";
    let answer = |id: &str, what: &str| format!("{list}/{id}/{what}");
    let cancelled = || async { sqlx::query_scalar::<_, bool>("SELECT cancel_at_period_end FROM services WHERE id = $1").bind(service).fetch_one(&state.db).await.unwrap() };

    let (status, asked) = send(&app, &key, "POST", &cancel, Some(json!({ "mode": "end_of_period" }))).await;
    assert_eq!((status, text(&asked, "code").as_str()), (StatusCode::FORBIDDEN, "approval_required"), "{asked}");
    let first = text(&asked, "approval_id");
    assert!(text(&asked, "approval_url").ends_with(&format!("/dashboard/api?approval={first}")));
    // Asking again is the same question, and nothing has happened.
    assert_eq!(text(&send(&app, &key, "POST", &cancel, Some(json!({ "mode": "end_of_period" }))).await.1, "approval_id"), first);
    assert!(!cancelled().await);
    let (_, waiting) = send(&app, &session, "GET", list, None).await;
    assert_eq!(waiting.as_array().unwrap().len(), 1);
    assert_eq!((text(&waiting[0], "action"), text(&waiting[0], "service_name"), text(&waiting[0], "key_name")), ("cancel".into(), "web-prod".into(), "Claude".into()));

    // Neither the key itself nor another customer can answer or look.
    assert_eq!(send(&app, &key, "POST", &answer(&first, "allow"), Some(json!({}))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &key, "GET", list, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &stranger, "POST", &answer(&first, "allow"), Some(json!({}))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &stranger, "GET", list, None).await.1, json!([]));

    assert_eq!(send(&app, &session, "POST", &answer(&first, "allow"), Some(json!({}))).await.0, StatusCode::OK);
    assert_eq!(send(&app, &session, "POST", &answer(&first, "refuse"), Some(json!({}))).await.0, StatusCode::NOT_FOUND);
    // The yes is for this request only, and only once.
    let (status, other) = send(&app, &key, "POST", &cancel, Some(json!({ "mode": "immediate" }))).await;
    assert_eq!((status, text(&other, "code").as_str()), (StatusCode::FORBIDDEN, "approval_required"), "{other}");
    let (_, both) = send(&app, &session, "GET", list, None).await;
    assert_eq!(text(&both[0], "action"), "cancel_now", "{both}");
    assert!(!cancelled().await);
    let (status, body) = send(&app, &key, "POST", &cancel, Some(json!({ "mode": "end_of_period" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(cancelled().await);
    let (_, again) = send(&app, &key, "POST", &cancel, Some(json!({ "mode": "end_of_period" }))).await;
    assert_eq!(text(&again, "code"), "approval_required");
    assert_ne!(text(&again, "approval_id"), first);

    // A yes for something that is then turned down isn't used up.
    let odd = json!({ "mode": 5 });
    let (_, asked) = send(&app, &key, "POST", &cancel, Some(odd.clone())).await;
    assert_eq!(send(&app, &session, "POST", &answer(&text(&asked, "approval_id"), "allow"), Some(json!({}))).await.0, StatusCode::OK);
    for _ in 0..2 {
        assert_eq!(send(&app, &key, "POST", &cancel, Some(odd.clone())).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // A no holds, and the program is told so.
    assert_eq!(send(&app, &session, "POST", &answer(&text(&again, "approval_id"), "refuse"), Some(json!({}))).await.0, StatusCode::OK);
    let (status, no) = send(&app, &key, "POST", &cancel, Some(json!({ "mode": "end_of_period" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text(&no, "error").contains("refused"), "{no}");
    assert!(recorded(&state, id, "approval_allowed").await && recorded(&state, id, "approval_refused").await);

    // What has no consequences isn't asked about, and a key without the switch works as before.
    assert_eq!(send(&app, &key, "POST", &format!("/api/storefront/services/{service}/uncancel"), Some(json!({}))).await.0, StatusCode::OK);
    let (_, free) = send(&app, &session, "POST", "/api/storefront/api-keys", Some(make(false))).await;
    assert_eq!(send(&app, &text(&free, "token"), "POST", &cancel, Some(json!({ "mode": "end_of_period" }))).await.0, StatusCode::OK);
}

/// Vi asks for a member. Returns what it keeps to itself and the code in the member's link.
async fn vi_asks(app: &Router, user: &str) -> (String, String) {
    let (status, body) = form(app, "/api/oauth/device", &[("client_id", "vi"), ("client_secret", VI), ("scope", "services:read services:power billing:read"), ("user_id", user), ("user_name", "robin_h")]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let link = Url::parse(body["verification_uri_complete"].as_str().unwrap()).unwrap();
    let part = |name: &str| link.query_pairs().find(|(n, _)| n == name).map(|(_, v)| v.to_string()).unwrap_or_default();
    assert_eq!(link.path(), "/dashboard/api");
    assert_eq!((part("action"), part("permissions"), part("key_name"), part("key_application_connected")), ("new_key".into(), "262".into(), "Vi".into(), "true".into()));
    (body["device_code"].as_str().unwrap().into(), part("request"))
}

async fn vi_fetches(app: &Router, secret: &str) -> (StatusCode, Value) {
    form(app, "/api/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("client_id", "vi"), ("client_secret", VI), ("device_code", secret)]).await
}

fn discord_user() -> String {
    // 18 digits, like a real one, and another one in every test.
    format!("{:018}", Uuid::now_v7().as_u128() % 900_000_000_000_000_000 + 100_000_000_000_000_000)
}

#[tokio::test]
async fn vi_gets_a_key_only_after_the_member_said_yes() {
    let (state, app) = app().await;
    let (id, session, support) = customer(&state).await;
    let user = discord_user();

    // Nobody else can ask in Vi's name.
    let (status, body) = form(&app, "/api/oauth/device", &[("client_id", "vi"), ("client_secret", "guessed-guessed-guessed-guessed-guessed"), ("user_id", &user), ("user_name", "x")]).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")));

    let (secret, link) = vi_asks(&app, &user).await;
    let (status, body) = vi_fetches(&app, &secret).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("authorization_pending")));
    assert_eq!(vi_fetches(&app, &secret).await.1["error"], "slow_down");

    // The page says who asks for what. Looking at it creates nothing.
    let (status, question) = send(&app, &session, "GET", &format!("{REQUEST}?request={link}"), None).await;
    assert_eq!(status, StatusCode::OK, "{question}");
    assert_eq!((question["kind"].as_str(), question["name"].as_str(), question["user_name"].as_str()), (Some("bot"), Some("Vi"), Some("robin_h")));
    assert_eq!(question["permissions"], json!(["billing:read", "services:power", "services:read"]));
    assert_eq!(question["linked_user_name"], Value::Null);
    assert_eq!(keys(&state, id).await, 0);

    // Neither our support nor an API key can say yes for the customer, and nobody can add permissions.
    let yes = |permissions: Value| json!({ "asked": { "request": link }, "permissions": permissions, "expires_in_days": 90 });
    let allow = format!("{REQUEST}/allow");
    assert_eq!(send(&app, &support, "POST", &allow, Some(yes(json!(["services:read"])))).await.0, StatusCode::FORBIDDEN);
    let (status, own) = send(&app, &session, "POST", "/api/storefront/api-keys", Some(json!({ "name": "by hand", "scopes": ["full"] }))).await;
    assert_eq!(status, StatusCode::CREATED, "{own}");
    let own = own["token"].as_str().unwrap().to_string();
    assert_eq!(send(&app, &own, "POST", &allow, Some(yes(json!(["services:read"])))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(with(&app, &own, &format!("{REQUEST}?request={link}"), None).await.0, StatusCode::FORBIDDEN);
    for wrong in [json!([]), json!(["services:read", "orders:create"]), json!(["full"])] {
        assert_eq!(send(&app, &session, "POST", &allow, Some(yes(wrong))).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(keys(&state, id).await, 1);

    // Yes, but without the invoices.
    let (status, body) = send(&app, &session, "POST", &allow, Some(yes(json!(["services:read", "services:power"])))).await;
    assert_eq!((status, &body["go_to"]), (StatusCode::OK, &Value::Null), "{body}");
    assert_eq!(send(&app, &session, "GET", &format!("{REQUEST}?request={link}"), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &session, "POST", &allow, Some(yes(json!(["services:read"])))).await.0, StatusCode::NOT_FOUND);

    let (status, body) = vi_fetches(&app, &secret).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "services:power services:read");
    assert!((89 * 86_400..=90 * 86_400).contains(&body["expires_in"].as_i64().unwrap()));
    let key = body["access_token"].as_str().unwrap().to_string();
    assert!(key.starts_with("vs_live_"));
    assert_eq!(vi_fetches(&app, &secret).await.1["error"], "invalid_grant");

    assert_eq!(with(&app, &key, SERVICES, None).await.0, StatusCode::OK);
    assert_eq!(with(&app, &key, "/api/storefront/invoices", None).await.0, StatusCode::FORBIDDEN);

    // The customer sees the connection and can end it.
    let (_, list) = send(&app, &session, "GET", "/api/storefront/api-keys", None).await;
    let entry = list.as_array().unwrap().iter().find(|k| k["app"] != Value::Null).unwrap().clone();
    assert_eq!((entry["name"].as_str(), entry["app"]["kind"].as_str(), entry["app"]["user_name"].as_str()), (Some("Vi"), Some("bot"), Some("robin_h")));
    assert!(recorded(&state, id, "app_connected").await);
    assert_eq!(send(&app, &session, "DELETE", &format!("/api/storefront/api-keys/{}", entry["id"].as_str().unwrap()), None).await.0, StatusCode::OK);
    assert_eq!(with(&app, &key, SERVICES, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(with(&app, &own, SERVICES, None).await.0, StatusCode::OK);
    assert!(recorded(&state, id, "app_removed").await);
}

#[tokio::test]
async fn vi_is_connected_once_and_can_leave() {
    let (state, app) = app().await;
    let (id, session, _) = customer(&state).await;
    let user = discord_user();
    let connect = || async {
        let (secret, link) = vi_asks(&app, &user).await;
        let (status, body) = send(&app, &session, "POST", &format!("{REQUEST}/allow"), Some(json!({ "asked": { "request": link }, "permissions": ["services:read"] }))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = vi_fetches(&app, &secret).await;
        assert_eq!(body["expires_in"], Value::Null);
        body["access_token"].as_str().unwrap().to_string()
    };
    let first = connect().await;
    let second = connect().await;
    assert_eq!(with(&app, &first, SERVICES, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(with(&app, &second, SERVICES, None).await.0, StatusCode::OK);

    // Only the newest link of a member can be answered.
    let (old_secret, old_link) = vi_asks(&app, &user).await;
    let (secret, link) = vi_asks(&app, &user).await;
    assert_eq!(send(&app, &session, "GET", &format!("{REQUEST}?request={old_link}"), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(vi_fetches(&app, &old_secret).await.1["error"], "invalid_grant");

    // The page warns when somebody else's Discord account asks.
    sqlx::query("INSERT INTO discord_links (customer_id, discord_user_id, discord_username, access_token_enc, refresh_token_enc, token_expires_at) VALUES ($1, $2, 'the_real_robin', '', '', now())")
        .bind(id)
        .bind(discord_user())
        .execute(&state.db)
        .await
        .unwrap();
    let (_, question) = send(&app, &session, "GET", &format!("{REQUEST}?request={link}"), None).await;
    assert_eq!(question["linked_user_name"], "the_real_robin");

    // No means no.
    assert_eq!(send(&app, &session, "POST", &format!("{REQUEST}/refuse"), Some(json!({ "asked": { "request": link } }))).await.0, StatusCode::OK);
    assert_eq!(vi_fetches(&app, &secret).await.1["error"], "access_denied");
    assert_eq!(send(&app, &session, "POST", &format!("{REQUEST}/allow"), Some(json!({ "asked": { "request": link }, "permissions": ["services:read"] }))).await.0, StatusCode::NOT_FOUND);

    // A link that nobody answered in time is worth nothing.
    let (secret, link) = vi_asks(&app, &user).await;
    sqlx::query("UPDATE app_grants SET expires_at = now() - interval '1 second' WHERE app_user_id = $1 AND state = 'waiting'").bind(&user).execute(&state.db).await.unwrap();
    assert_eq!(send(&app, &session, "GET", &format!("{REQUEST}?request={link}"), None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(vi_fetches(&app, &secret).await.1["error"], "expired_token");

    // /disconnect gives the key back. Keys made by hand can't be ended that way.
    let (_, own) = send(&app, &session, "POST", "/api/storefront/api-keys", Some(json!({ "name": "by hand", "scopes": ["read"] }))).await;
    let own = own["token"].as_str().unwrap();
    for token in [own, &second, "vs_live_nobody_knows"] {
        assert_eq!(form(&app, "/api/oauth/revoke", &[("token", token)]).await.0, StatusCode::OK);
    }
    assert_eq!(with(&app, own, SERVICES, None).await.0, StatusCode::OK);
    assert_eq!(with(&app, &second, SERVICES, None).await.0, StatusCode::UNAUTHORIZED);
    assert!(recorded(&state, id, "app_left").await);
}

// ── MCP clients ─────────────────────────────────────────────────────────────

async fn client(app: &Router, name: &str, redirect: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri("/api/oauth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "client_name": name, "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"], "token_endpoint_auth_method": "none" }).to_string()))
        .unwrap();
    answer(app, req).await
}

fn asks(client: &str) -> Value {
    json!({
        "client_id": client, "response_type": "code", "redirect_uri": "http://localhost:50777/callback",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256", "state": "a b&c",
        "scope": "services:read offline_access", "resource": "https://mcp.vaultscope.dev/mcp"
    })
}

fn as_query(asked: &Value) -> String {
    let mut url = Url::parse("http://x/").unwrap();
    for (name, value) in asked.as_object().unwrap() {
        url.query_pairs_mut().append_pair(name, value.as_str().unwrap());
    }
    url.query().unwrap().to_string()
}

/// The customer says yes; returns the code that the browser takes to the client.
async fn code(app: &Router, session: &str, client: &str) -> String {
    let (status, body) = send(app, session, "POST", &format!("{REQUEST}/allow"), Some(json!({ "asked": asks(client), "permissions": ["services:read", "tickets:read"] }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let url = Url::parse(body["go_to"].as_str().unwrap()).unwrap();
    assert_eq!((url.scheme(), url.host_str(), url.port(), url.path()), ("http", Some("localhost"), Some(50777), "/callback"));
    let part = |name: &str| url.query_pairs().find(|(n, _)| n == name).map(|(_, v)| v.to_string());
    assert_eq!(part("state").as_deref(), Some("a b&c"));
    assert!(part("iss").is_some());
    part("code").unwrap()
}

async fn exchange(app: &Router, client: &str, code: &str, verifier: &str) -> (StatusCode, Value) {
    form(app, "/api/oauth/token", &[("grant_type", "authorization_code"), ("client_id", client), ("code", code), ("code_verifier", verifier), ("redirect_uri", "http://localhost:50777/callback"), ("resource", "https://mcp.vaultscope.dev/mcp")]).await
}

async fn renew(app: &Router, client: &str, refresh: &str) -> (StatusCode, Value) {
    form(app, "/api/oauth/token", &[("grant_type", "refresh_token"), ("client_id", client), ("refresh_token", refresh)]).await
}

fn text(body: &Value, name: &str) -> String {
    body[name].as_str().unwrap_or_else(|| panic!("{name} in {body}")).to_string()
}

#[tokio::test]
async fn an_mcp_client_signs_in_and_can_be_shut_out() {
    let (state, app) = app().await;
    let (id, session, _) = customer(&state).await;

    let (status, said) = answer(&app, Request::builder().uri("/.well-known/oauth-authorization-server").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let site = state.config.storefront_url.trim_end_matches('/').to_string();
    assert_eq!(said["issuer"], site);
    assert_eq!(said["authorization_endpoint"], format!("{site}/dashboard/api"));
    assert_eq!(said["code_challenge_methods_supported"], json!(["S256"]));

    assert_eq!(client(&app, "Bad", "http://evil.example/cb").await.1["error"], "invalid_redirect_uri");
    let (status, made) = client(&app, "Claude Code (vaultscope)", CALLBACK).await;
    assert_eq!((status, made["client_name"].as_str()), (StatusCode::CREATED, Some("Claude Code")), "{made}");
    let mcp = text(&made, "client_id");

    // The question. The port may differ from the registered one, everything else may not.
    let (status, question) = send(&app, &session, "GET", &format!("{REQUEST}?action=new_key&{}", as_query(&asks(&mcp))), None).await;
    assert_eq!(status, StatusCode::OK, "{question}");
    assert_eq!((question["kind"].as_str(), question["name"].as_str(), question["on_this_computer"].as_bool()), (Some("mcp"), Some("Claude Code"), Some(true)));
    assert_eq!(question["permissions"], json!(["services:read"]));
    assert_eq!(question["described_by"], Value::Null);
    for (part, wrong) in [
        ("redirect_uri", "http://localhost:50777/elsewhere"),
        ("redirect_uri", "https://evil.example/callback"),
        ("resource", "https://mcp.example.com/mcp"),
        ("code_challenge", ""),
        ("code_challenge_method", "plain"),
        ("response_type", "token"),
        ("client_id", "mcp_unknown"),
    ] {
        let mut asked = asks(&mcp);
        asked[part] = json!(wrong);
        assert_eq!(send(&app, &session, "GET", &format!("{REQUEST}?{}", as_query(&asked)), None).await.0, StatusCode::BAD_REQUEST, "{part}={wrong}");
        assert_eq!(send(&app, &session, "POST", &format!("{REQUEST}/allow"), Some(json!({ "asked": asked, "permissions": ["services:read"] }))).await.0, StatusCode::BAD_REQUEST, "{part}={wrong}");
        assert_eq!(send(&app, &session, "POST", &format!("{REQUEST}/refuse"), Some(json!({ "asked": asked }))).await.0, StatusCode::BAD_REQUEST, "{part}={wrong}");
    }
    let (_, no) = send(&app, &session, "POST", &format!("{REQUEST}/refuse"), Some(json!({ "asked": asks(&mcp) }))).await;
    assert!(no["go_to"].as_str().unwrap().starts_with("http://localhost:50777/callback?error=access_denied&state=a+b%26c&iss="), "{no}");
    assert_eq!(keys(&state, id).await, 0);

    // The code is worth nothing without the proof, or to another client.
    let (_, other) = client(&app, "Other", CALLBACK).await;
    let given = code(&app, &session, &mcp).await;
    assert_eq!(keys(&state, id).await, 0);
    assert_eq!(exchange(&app, &mcp, &given, "wrong-wrong-wrong-wrong-wrong-wrong-wrong-wr").await.1["error"], "invalid_grant");
    assert_eq!(exchange(&app, &text(&other, "client_id"), &given, VERIFIER).await.1["error"], "invalid_grant");
    let (status, tokens) = exchange(&app, &mcp, &given, VERIFIER).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!((tokens["token_type"].as_str(), tokens["scope"].as_str(), tokens["expires_in"].as_i64()), (Some("Bearer"), Some("services:read tickets:read"), Some(3600)));
    let (access, refresh) = (text(&tokens, "access_token"), text(&tokens, "refresh_token"));

    // The token opens the account through our MCP server only, and the refresh token opens nothing.
    assert_eq!(with(&app, &access, SERVICES, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(with(&app, &access, SERVICES, Some("claude-code/2.1.0")).await.0, StatusCode::OK);
    assert_eq!(with(&app, &access, "/api/storefront/invoices", Some("claude-code/2.1.0")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(with(&app, &refresh, SERVICES, Some("claude-code/2.1.0")).await.0, StatusCode::UNAUTHORIZED);
    let (_, own) = with(&app, &access, "/api/storefront/api-keys/self", Some("claude-code/2.1.0")).await;
    assert_eq!((own["via"].as_str(), own["name"].as_str()), (Some("mcp"), Some("Claude Code")));

    // The customer sees what is connected, on which system, and which program came last.
    let mut entry = Value::Null;
    for _ in 0..40 {
        let (_, list) = send(&app, &session, "GET", "/api/storefront/api-keys", None).await;
        entry = list[0].clone();
        if entry["clients"][0] != Value::Null {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!((entry["app"]["kind"].as_str(), entry["app"]["device"].as_str(), entry["channels"][0].as_str()), (Some("mcp"), Some("Windows"), Some("mcp")));
    assert_eq!((entry["clients"][0]["name"].as_str(), entry["clients"][0]["version"].as_str()), (Some("claude-code"), Some("2.1.0")));
    assert!(entry.get("key_hash").is_none());

    // Signing in again replaces the old sign-in of the same installation.
    let again = code(&app, &session, &mcp).await;
    let (_, tokens) = exchange(&app, &mcp, &again, VERIFIER).await;
    assert_eq!(with(&app, &access, SERVICES, Some("claude-code/2.1.0")).await.0, StatusCode::UNAUTHORIZED);
    let access = text(&tokens, "access_token");
    assert_eq!(with(&app, &access, SERVICES, Some("claude-code/2.1.0")).await.0, StatusCode::OK);

    // Removing the access counts at once, also for the refresh token.
    let (_, list) = send(&app, &session, "GET", "/api/storefront/api-keys", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(send(&app, &session, "DELETE", &format!("/api/storefront/api-keys/{}", list[0]["id"].as_str().unwrap()), None).await.0, StatusCode::OK);
    assert_eq!(with(&app, &access, SERVICES, Some("claude-code/2.1.0")).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(renew(&app, &mcp, &text(&tokens, "refresh_token")).await.1["error"], "invalid_grant");
    assert_eq!(send(&app, &session, "GET", "/api/storefront/api-keys", None).await.1, json!([]));
}

#[tokio::test]
async fn copied_codes_and_tokens_end_the_connection() {
    let (state, app) = app().await;
    let (id, session, _) = customer(&state).await;
    let mcp = text(&client(&app, "Codex", "http://127.0.0.1/callback").await.1, "client_id");
    let asked = |permissions: Value| {
        let mut asked = asks(&mcp);
        asked["redirect_uri"] = json!("http://127.0.0.1:40404/callback");
        json!({ "asked": asked, "permissions": permissions, "expires_in_days": 30 })
    };
    let sign_in = || async {
        let (_, body) = send(&app, &session, "POST", &format!("{REQUEST}/allow"), Some(asked(json!(["services:read"])))).await;
        let given = Url::parse(body["go_to"].as_str().unwrap()).unwrap().query_pairs().find(|(n, _)| n == "code").unwrap().1.to_string();
        let turn = |code: String| {
            let (app, mcp) = (app.clone(), mcp.clone());
            async move { form(&app, "/api/oauth/token", &[("grant_type", "authorization_code"), ("client_id", &mcp), ("code", &code), ("code_verifier", VERIFIER), ("redirect_uri", "http://127.0.0.1:40404/callback")]).await }
        };
        let (status, tokens) = turn(given.clone()).await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        (given, tokens)
    };
    let works = |token: String| {
        let app = app.clone();
        async move { with(&app, &token, SERVICES, Some("codex-mcp-client/0.9")).await.0 == StatusCode::OK }
    };

    // A code that comes a second time was read by somebody.
    let (given, tokens) = sign_in().await;
    assert!(works(text(&tokens, "access_token")).await);
    assert_eq!(form(&app, "/api/oauth/token", &[("grant_type", "authorization_code"), ("client_id", &mcp), ("code", &given), ("code_verifier", VERIFIER)]).await.1["error"], "invalid_grant");
    assert!(!works(text(&tokens, "access_token")).await);

    // Every renewal gives a new pair. The old refresh token still counts for a moment, because two
    // windows of a client may renew at the same time.
    let (_, tokens) = sign_in().await;
    let first = text(&tokens, "refresh_token");
    let (status, renewed) = renew(&app, &mcp, &first).await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    assert_eq!(renewed["scope"], "services:read");
    assert_ne!(text(&renewed, "refresh_token"), first);
    assert!(works(text(&renewed, "access_token")).await);
    assert_eq!(renew(&app, &mcp, &first).await.0, StatusCode::OK);
    let (_, stranger) = client(&app, "Stranger", CALLBACK).await;
    assert_eq!(renew(&app, &text(&stranger, "client_id"), &text(&renewed, "refresh_token")).await.1["error"], "invalid_grant");
    assert!(works(text(&renewed, "access_token")).await);

    // Later, an old one means that somebody copied it.
    sqlx::query("UPDATE app_tokens SET used_at = now() - interval '3 minutes' WHERE used_at IS NOT NULL AND key_id IN (SELECT id FROM customer_api_keys WHERE customer_id = $1)").bind(id).execute(&state.db).await.unwrap();
    assert_eq!(renew(&app, &mcp, &first).await.1["error"], "invalid_grant");
    assert!(!works(text(&renewed, "access_token")).await);
    assert_eq!(renew(&app, &mcp, &text(&renewed, "refresh_token")).await.1["error"], "invalid_grant");
    assert!(recorded(&state, id, "app_blocked").await);

    // An access token is over after its hour, and the whole access on the day the customer chose.
    let (_, tokens) = sign_in().await;
    let of_customer = "key_id IN (SELECT id FROM customer_api_keys WHERE customer_id = $1)";
    sqlx::query(&format!("UPDATE app_tokens SET expires_at = now() WHERE kind = 'access' AND {of_customer}")).bind(id).execute(&state.db).await.unwrap();
    assert!(!works(text(&tokens, "access_token")).await);
    let (_, renewed) = renew(&app, &mcp, &text(&tokens, "refresh_token")).await;
    assert!(works(text(&renewed, "access_token")).await);
    let longest: chrono::DateTime<Utc> = sqlx::query_scalar(&format!("SELECT max(expires_at) FROM app_tokens WHERE {of_customer}")).bind(id).fetch_one(&state.db).await.unwrap();
    assert!(longest < Utc::now() + Duration::days(31));

    // A suspended customer's apps are shut out, too.
    sqlx::query("UPDATE customers SET status = 'suspended' WHERE id = $1").bind(id).execute(&state.db).await.unwrap();
    assert!(!works(text(&renewed, "access_token")).await);
    assert_eq!(renew(&app, &mcp, &text(&renewed, "refresh_token")).await.1["error"], "invalid_grant");
}
