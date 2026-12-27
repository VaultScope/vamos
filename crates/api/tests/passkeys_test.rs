//! Passkeys end to end with a software authenticator (P-256, "none" attestation), so the real
//! WebAuthn checks in webauthn-rs run: origin, challenge, signature, user verification, counter.
mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

const ORIGIN: &str = "http://localhost:5173";
const RP_ID: &str = "localhost";

// --- minimal CBOR (only what attestation objects and COSE keys need) ---
fn cbor_head(major: u8, len: usize, out: &mut Vec<u8>) {
    let m = major << 5;
    match len {
        0..=23 => out.push(m | len as u8),
        24..=255 => out.extend([m | 24, len as u8]),
        _ => {
            out.push(m | 25);
            out.extend((len as u16).to_be_bytes());
        }
    }
}
fn cbor_int(v: i64, out: &mut Vec<u8>) {
    if v >= 0 {
        cbor_head(0, v as usize, out)
    } else {
        cbor_head(1, (-1 - v) as usize, out)
    }
}
fn cbor_bytes(b: &[u8], out: &mut Vec<u8>) {
    cbor_head(2, b.len(), out);
    out.extend(b);
}
fn cbor_text(s: &str, out: &mut Vec<u8>) {
    cbor_head(3, s.len(), out);
    out.extend(s.as_bytes());
}

struct Authenticator {
    key: SigningKey,
    cred_id: Vec<u8>,
    counter: u32,
}

impl Authenticator {
    fn new() -> Self {
        Self { key: SigningKey::random(&mut rand::rngs::OsRng), cred_id: Uuid::now_v7().as_bytes().to_vec(), counter: 0 }
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false }).to_string().into_bytes()
    }

    fn create(&self, options: &Value, origin: &str) -> Value {
        let challenge = options["challenge"].as_str().unwrap();
        let point = self.key.verifying_key().to_encoded_point(false);
        let mut cose = Vec::new();
        cbor_head(5, 5, &mut cose);
        cbor_int(1, &mut cose);
        cbor_int(2, &mut cose); // kty EC2
        cbor_int(3, &mut cose);
        cbor_int(-7, &mut cose); // ES256
        cbor_int(-1, &mut cose);
        cbor_int(1, &mut cose); // P-256
        cbor_int(-2, &mut cose);
        cbor_bytes(point.x().unwrap(), &mut cose);
        cbor_int(-3, &mut cose);
        cbor_bytes(point.y().unwrap(), &mut cose);

        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(0x45); // user present + verified + attested credential data
        auth_data.extend(self.counter.to_be_bytes());
        auth_data.extend([0u8; 16]); // AAGUID
        auth_data.extend((self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend(&self.cred_id);
        auth_data.extend(cose);

        let mut att = Vec::new();
        cbor_head(5, 3, &mut att);
        cbor_text("fmt", &mut att);
        cbor_text("none", &mut att);
        cbor_text("attStmt", &mut att);
        cbor_head(5, 0, &mut att);
        cbor_text("authData", &mut att);
        cbor_bytes(&auth_data, &mut att);

        json!({
            "id": B64.encode(&self.cred_id),
            "rawId": B64.encode(&self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(Self::client_data("webauthn.create", challenge, origin)),
                "attestationObject": B64.encode(att),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
    }

    fn get(&mut self, options: &Value, user: Uuid, origin: &str, verified: bool) -> Value {
        self.counter += 1;
        let challenge = options["challenge"].as_str().unwrap();
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(if verified { 0x05 } else { 0x01 });
        auth_data.extend(self.counter.to_be_bytes());
        let cd = Self::client_data("webauthn.get", challenge, origin);
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(&cd));
        let sig: Signature = self.key.sign(&signed);
        json!({
            "id": B64.encode(&self.cred_id),
            "rawId": B64.encode(&self.cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(cd),
                "authenticatorData": B64.encode(auth_data),
                "signature": B64.encode(sig.to_der().as_bytes()),
                "userHandle": B64.encode(user.as_bytes()),
            },
            "clientExtensionResults": {},
        })
    }
}

struct Csrf {
    cookie: String,
    token: String,
}

async fn csrf(app: &Router) -> Csrf {
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let v: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    Csrf { cookie, token: v["token"].as_str().unwrap().to_string() }
}

async fn call(app: &Router, method: &str, uri: &str, bearer: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    } else if method != "GET" {
        let c = csrf(app).await;
        req = req.header(header::COOKIE, c.cookie).header("x-csrf-token", c.token);
    }
    let req = match body {
        Some(b) => req.header(header::CONTENT_TYPE, "application/json").body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let v = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap_or(Value::Null);
    (status, v)
}

#[tokio::test]
async fn add_passkey_sign_in_and_remove() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());

    let cust = Uuid::now_v7();
    let short = cust.simple().to_string();
    let email = format!("pk-{}@test.local", &short[20..]);
    let hash = bcrypt::hash("Correct-Horse-1", 4).unwrap();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, password_hash, status, email_verified, auth_version, two_factor_enabled)
         VALUES ($1, $2, $3, 'Passkey Test', $4, $5, 'active', true, 1, true)",
    )
    .bind(cust)
    .bind(format!("cust_pk_{short}"))
    .bind(format!("u_pk_{}", &short[18..]))
    .bind(&email)
    .bind(&hash)
    .execute(&pool)
    .await
    .unwrap();
    let token = jwt::sign(
        &Claims {
            sub: cust,
            email: email.clone(),
            role: "customer".into(),
            audience: Audience::Storefront,
            iat: chrono::Utc::now().timestamp(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap();
    let base = "/api/storefront/profile/passkeys";

    // Adding needs the current password.
    let (s, _) = call(&app, "POST", &format!("{base}/register/start"), Some(&token), Some(json!({ "current_password": "wrong" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, start) = call(&app, "POST", &format!("{base}/register/start"), Some(&token), Some(json!({ "current_password": "Correct-Horse-1" }))).await;
    assert_eq!(s, StatusCode::OK, "{start}");
    assert_eq!(start["options"]["authenticatorSelection"]["residentKey"], json!("required"));
    assert_eq!(start["options"]["rp"]["id"], json!(RP_ID));

    let mut device = Authenticator::new();
    // A response made for another site is rejected.
    let (s, _) = call(&app, "POST", &format!("{base}/register/finish"), Some(&token),
        Some(json!({ "challenge_id": start["challenge_id"], "credential": device.create(&start["options"], "https://evil.example") }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // That used up the challenge, so start again.
    let (_, start) = call(&app, "POST", &format!("{base}/register/start"), Some(&token), Some(json!({ "current_password": "Correct-Horse-1" }))).await;
    let (s, added) = call(&app, "POST", &format!("{base}/register/finish"), Some(&token),
        Some(json!({ "challenge_id": start["challenge_id"], "name": "  Laptop\u{7}  ", "credential": device.create(&start["options"], ORIGIN) }))).await;
    assert_eq!(s, StatusCode::OK, "{added}");
    assert_eq!(added["name"], json!("Laptop"));
    let (_, list) = call(&app, "GET", base, Some(&token), None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Sign in with it: no email, no password, no 2FA code.
    let (s, ls) = call(&app, "POST", "/api/auth/passkey/login/start", None, None).await;
    assert_eq!(s, StatusCode::OK, "{ls}");
    let (s, signed_in) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": device.get(&ls["options"], cust, ORIGIN, true) }))).await;
    assert_eq!(s, StatusCode::OK, "{signed_in}");
    assert_eq!(signed_in["claims"]["sub"], json!(cust));
    assert!(signed_in["token"].as_str().unwrap().len() > 20);

    // The same challenge cannot be used twice.
    let (s, _) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": device.get(&ls["options"], cust, ORIGIN, true) }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Without user verification (PIN / fingerprint) it is refused.
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": device.get(&ls["options"], cust, ORIGIN, false) }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A different key with the same credential id (forged signature) is refused.
    let mut forged = Authenticator::new();
    forged.cred_id = device.cred_id.clone();
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": forged.get(&ls["options"], cust, ORIGIN, true) }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Claiming another account with this passkey does not work.
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": device.get(&ls["options"], Uuid::now_v7(), ORIGIN, true) }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // A suspended account cannot sign in with its passkey.
    sqlx::query("UPDATE customers SET status = 'suspended' WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": device.get(&ls["options"], cust, ORIGIN, true) }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    sqlx::query("UPDATE customers SET status = 'active' WHERE id = $1").bind(cust).execute(&pool).await.unwrap();

    // CAMOS: only for accounts that belong to staff, and only with a challenge given out for CAMOS.
    let camos = "http://localhost:5183";
    // A router of its own: the limit for sign-ins is used up above.
    let app = vaultscope_api::routes::build_router(state.clone());
    let staff_in = |device: &mut Authenticator, start: &Value| json!({ "challenge_id": start["challenge_id"], "credential": device.get(&start["options"], cust, camos, true) });
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/staff/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/staff/login/finish", None, Some(staff_in(&mut device, &ls))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let staff = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO staff (id, external_id, username, first_name, last_name, email, email_verified, role_id, mfa_enabled)
         VALUES ($1, 'customer_' || $2::text, $3, 'Passkey', 'Staff', $4, true, (SELECT id FROM roles LIMIT 1), true)",
    )
    .bind(staff)
    .bind(cust)
    .bind(format!("stf_pk_{}", &short[18..]))
    .bind(&email)
    .execute(&pool)
    .await
    .unwrap();
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/staff/login/start", None, None).await;
    let (s, signed_in) = call(&app, "POST", "/api/auth/passkey/staff/login/finish", None, Some(staff_in(&mut device, &ls))).await;
    assert_eq!(s, StatusCode::OK, "{signed_in}");
    assert_eq!((&signed_in["claims"]["sub"], &signed_in["claims"]["audience"]), (&json!(staff), &json!("admin")));
    assert!(signed_in["claims"]["permissions"].is_array());
    let (s, _) = call(&app, "GET", "/api/admin/staff/me", signed_in["token"].as_str(), None).await;
    assert_eq!(s, StatusCode::OK);
    // A challenge from the website doesn't open CAMOS, nor the other way round.
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/staff/login/finish", None, Some(staff_in(&mut device, &ls))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/staff/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": device.get(&ls["options"], cust, ORIGIN, true) }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Whoever needs a code on CAMOS but not on the website doesn't get around it.
    sqlx::query("UPDATE customers SET two_factor_enabled = false WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/staff/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/staff/login/finish", None, Some(staff_in(&mut device, &ls))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    sqlx::query("DELETE FROM staff WHERE id = $1").bind(staff).execute(&pool).await.unwrap();

    // Remove it; then it no longer signs in.
    let id = list[0]["id"].as_str().unwrap().to_string();
    let (s, _) = call(&app, "DELETE", &format!("{base}/{id}"), Some(&token), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, ls) = call(&app, "POST", "/api/auth/passkey/login/start", None, None).await;
    let (s, _) = call(&app, "POST", "/api/auth/passkey/login/finish", None,
        Some(json!({ "challenge_id": ls["challenge_id"], "credential": device.get(&ls["options"], cust, ORIGIN, true) }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    sqlx::query("DELETE FROM customers WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
}
