//! Changing the password or two-factor sign-in signs every other device out, and only those.
mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;

const PROFILE: &str = "/api/storefront/profile";

/// A request of a browser that is signed in with `session`: the answer, and the session it goes on with.
async fn browser(app: &Router, session: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value, Option<String>) {
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let csrf_cookie = resp.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
    let csrf: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, format!("{csrf_cookie}; vs_session={session}"))
        .header("x-csrf-token", csrf["token"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/json")
        .body(if method == "GET" { Body::empty() } else { Body::from(body.to_string()) })
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let next = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .find_map(|c| Some(c.to_str().ok()?.strip_prefix("vs_session=")?.split(';').next()?.to_string()));
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), next)
}

async fn customer(state: &AppState, username: &str) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let email = format!("{username}@vs.test");
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version, password_hash)
         VALUES ($1, $2, $3, 'Session Test', $4, 'active', true, 1, $5)",
    )
    .bind(id)
    .bind(id.to_string())
    .bind(username)
    .bind(&email)
    .bind(bcrypt::hash("the old one", 4).unwrap())
    .execute(&state.db)
    .await
    .unwrap();
    let claims = Claims {
        sub: id,
        email,
        role: "customer".into(),
        audience: Audience::Storefront,
        iat: Utc::now().timestamp(),
        exp: (Utc::now() + Duration::hours(1)).timestamp(),
        auth_version: Some(1),
        jti: None,
    };
    (id, jwt::sign(&claims, &state.config.jwt_secret).unwrap())
}

#[tokio::test]
async fn whoever_changes_the_password_stays_signed_in() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let tail = Uuid::new_v4().simple().to_string();
    let (id, first) = customer(&state, &format!("session_{tail}")).await;
    let change = |from: &str, to: &str| json!({ "current_password": from, "new_password": to });

    let (status, _, next) = browser(&app, &first, "POST", &format!("{PROFILE}/password"), change("wrong", "the new one")).await;
    assert_eq!((status, next), (StatusCode::BAD_REQUEST, None));
    let (status, _, next) = browser(&app, &first, "POST", &format!("{PROFILE}/password"), change("the old one", "the new one")).await;
    assert_eq!(status, StatusCode::OK);
    let second = next.expect("a new session");
    // Another device that was signed in with the old session is out, this one is not.
    assert_eq!(browser(&app, &first, "GET", PROFILE, Value::Null).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(browser(&app, &second, "GET", PROFILE, Value::Null).await.0, StatusCode::OK);
    let old = jwt::verify(&first, &state.config.jwt_secret, Audience::Storefront).unwrap();
    let new = jwt::verify(&second, &state.config.jwt_secret, Audience::Storefront).unwrap();
    assert_eq!((new.sub, new.exp), (id, old.exp), "the session doesn't last longer than before");

    // The same for two-factor sign-in: whoever turns it on can still read their recovery codes.
    let (status, setup, _) = browser(&app, &second, "POST", &format!("{PROFILE}/mfa/setup"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let secret = totp_rs::Secret::Encoded(setup["secret"].as_str().unwrap().into()).to_bytes().unwrap();
    let code = totp_rs::TOTP::new(totp_rs::Algorithm::SHA1, 6, 1, 30, secret, None, "x".into()).unwrap().generate_current().unwrap();
    let (status, on, next) = browser(&app, &second, "POST", &format!("{PROFILE}/mfa/enable"), json!({ "code": code })).await;
    assert_eq!((status, on["recovery_codes"].as_array().map(Vec::len)), (StatusCode::OK, Some(8)), "{on}");
    let third = next.expect("a new session");
    assert_eq!(browser(&app, &second, "GET", PROFILE, Value::Null).await.0, StatusCode::UNAUTHORIZED);
    let profile = browser(&app, &third, "GET", PROFILE, Value::Null).await.1;
    assert_eq!((profile["two_factor_enabled"].as_bool(), profile["recovery_codes_left"].as_i64()), (Some(true), Some(8)));

    let off = json!({ "code": on["recovery_codes"][0], "password": "the new one" });
    let (status, _, next) = browser(&app, &third, "POST", &format!("{PROFILE}/mfa/disable"), off).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(browser(&app, &next.unwrap(), "GET", PROFILE, Value::Null).await.1["two_factor_enabled"], false);
}

#[tokio::test]
async fn a_token_is_not_renewed_and_a_taken_username_says_so() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let tail = Uuid::new_v4().simple().to_string();
    let (_, mine) = customer(&state, &format!("one_{tail}")).await;
    let taken = format!("two_{tail}");
    customer(&state, &taken).await;

    let (status, body, _) = browser(&app, &mine, "PUT", PROFILE, json!({ "username": taken.to_uppercase() })).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("This username is already taken.")));
    assert_eq!(browser(&app, &mine, "PUT", PROFILE, json!({ "username": format!("three_{tail}") })).await.0, StatusCode::OK);

    let req = Request::builder()
        .method("POST")
        .uri(format!("{PROFILE}/password"))
        .header(header::AUTHORIZATION, format!("Bearer {mine}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "current_password": "the old one", "new_password": "the new one" }).to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!resp.headers().get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap().contains("vs_session")));
}

#[tokio::test]
async fn codes_and_passwords_can_not_be_guessed() {
    let state = common::test_app_state().await;
    // A router of its own for every request counts like another address for each.
    let app = || vaultscope_api::routes::build_router(state.clone());
    let tail = Uuid::now_v7().simple().to_string()[18..].to_string();
    let (id, session) = customer(&state, &format!("guess_{tail}")).await;
    sqlx::query("UPDATE customers SET two_factor_enabled = true, totp_secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP' WHERE id = $1").bind(id).execute(&state.db).await.unwrap();
    let disable = format!("{PROFILE}/mfa/disable");
    let attempt = |password: &'static str, code: &'static str| {
        let (app, session, disable) = (app(), session.clone(), disable.clone());
        async move { browser(&app, &session, "POST", &disable, json!({ "password": password, "code": code })).await.1.to_string() }
    };

    // Two wrong passwords between right ones don't add up.
    for _ in 0..6 {
        assert!(attempt("a wrong one", "000000").await.contains("Invalid"));
        assert!(!attempt("the old one", "").await.contains("Too many"));
    }
    for n in 0..10 {
        let said = attempt("the old one", "wrong-code").await;
        assert!(said.contains("Invalid"), "{n}: {said}");
    }
    assert!(attempt("the old one", "wrong-code").await.contains("Too many wrong attempts"));
    // Neither does signing in give another ten.
    let (_, said, _) = browser(&app(), &session, "POST", "/api/auth/login", json!({ "email": format!("guess_{tail}@vs.test"), "password": "the old one", "audience": "storefront", "totp_code": "000000" })).await;
    assert!(said.to_string().contains("Too many wrong attempts"), "{said}");

    for _ in 0..10 {
        assert!(attempt("a wrong one", "000000").await.contains("Invalid"));
    }
    assert!(attempt("the old one", "000000").await.contains("Too many wrong attempts"));
}
