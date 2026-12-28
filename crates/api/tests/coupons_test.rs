mod common;

use std::str::FromStr;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use rust_decimal::Decimal;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::coupons::{self, OrderTarget};

fn d(s: &str) -> Decimal {
    Decimal::from_str(s).unwrap()
}

fn token(state: &vaultscope_api::state::AppState, sub: Uuid, email: &str, admin: bool) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: email.to_string(),
            role: if admin { "admin".into() } else { "customer".into() },
            audience: if admin { Audience::Admin } else { Audience::Storefront },
            iat: chrono::Utc::now().timestamp(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

async fn csrf(app: &Router) -> (String, String) {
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
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    (cookie, body["token"].as_str().unwrap().to_string())
}

async fn send(app: &Router, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let (cookie, csrf) = csrf(app).await;
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn customer(pool: &sqlx::PgPool, tag: &str) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    let email = format!("cpn-{tag}-{}@test.local", &short[20..]);
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Coupon Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_cpn_{short}"))
    .bind(format!("u_cpn_{}", &short[18..]))
    .bind(&email)
    .execute(pool)
    .await
    .unwrap();
    (id, email)
}

async fn product(pool: &sqlx::PgPool, category: &str, price: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, $3, 'hetzner_cloud', 'cx22', '{}'::jsonb, 1.00, $4, 0, -1, 0, 'monthly', false)",
    )
    .bind(id)
    .bind(format!("Coupon Test {category} {}", &id.simple().to_string()[24..]))
    .bind(category)
    .bind(d(price))
    .execute(pool)
    .await
    .unwrap();
    id
}

fn code(tag: &str) -> String {
    format!("T{}{}", tag, &Uuid::now_v7().simple().to_string()[20..]).to_uppercase()
}

#[allow(clippy::too_many_arguments)]
async fn insert_coupon(
    pool: &sqlx::PgPool,
    code: &str,
    kind: &str,
    value: &str,
    usage_limit: Option<i32>,
    per_customer: Option<i32>,
    duration: &str,
    cycles: Option<i32>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO coupons (code, discount_type, discount_value, usage_limit, per_customer_limit, duration, duration_cycles)
         VALUES ($1, $2::coupon_discount_type, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(code)
    .bind(kind)
    .bind(d(value))
    .bind(usage_limit)
    .bind(per_customer)
    .bind(duration)
    .bind(cycles)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn staff_token(state: &vaultscope_api::state::AppState) -> (Uuid, String) {
    let pool = &state.db;
    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE 'coupons.manage' = ANY(permissions) OR '*' = ANY(permissions) ORDER BY name LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .expect("a role with coupons.manage");
    let staff_id = Uuid::now_v7();
    let tail = staff_id.simple().to_string()[20..].to_string();
    let email = format!("cpnstaff_{tail}@vs.test");
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(staff_id)
        .bind(format!("ext_cpn_{tail}"))
        .bind(format!("cpn_{tail}"))
        .bind(&email)
        .bind(role_id)
        .execute(pool)
        .await
        .unwrap();
    (staff_id, token(state, staff_id, &email, true))
}

#[tokio::test]
async fn camos_validates_coupons_and_keeps_used_ones() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (staff_id, tok) = staff_token(&state).await;
    let prod = product(&state.db, "vps", "10.00").await;
    let c = code("ADM");

    let base = |extra: Value| {
        let mut v = json!({ "code": c, "discount_type": "percentage", "discount_value": 20, "duration": "once" });
        for (k, val) in extra.as_object().unwrap() {
            v[k] = val.clone();
        }
        v
    };
    for (bad, why) in [
        (json!({ "code": "bad code!" }), "code"),
        (json!({ "discount_value": 120 }), "percentage over 100"),
        (json!({ "discount_value": 0 }), "zero"),
        (json!({ "duration": "repeating" }), "repeating without cycles"),
        (json!({ "duration": "repeating", "duration_cycles": 1 }), "one cycle"),
        (json!({ "categories": ["minecraft"] }), "unknown category"),
        (json!({ "product_ids": [Uuid::now_v7()] }), "unknown product"),
        (json!({ "usage_limit": 0 }), "zero limit"),
        (json!({ "starts_at": "2030-01-02T00:00:00Z", "expires_at": "2030-01-01T00:00:00Z" }), "end before start"),
    ] {
        let (status, body) = send(&app, &tok, "POST", "/api/admin/coupons", Some(base(bad))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}: {body}");
    }

    let (status, body) = send(
        &app,
        &tok,
        "POST",
        "/api/admin/coupons",
        Some(base(json!({ "code": c.to_lowercase(), "product_ids": [prod], "categories": ["VPS"],
                          "duration": "repeating", "duration_cycles": 3, "usage_limit": 5, "per_customer_limit": 1 }))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["code"], c, "codes are stored upper-case");
    assert_eq!(body["categories"], json!(["vps"]));
    let id = body["id"].as_str().unwrap().to_string();

    // Same code in another case is a duplicate.
    let (status, _) = send(&app, &tok, "POST", "/api/admin/coupons", Some(base(json!({ "code": c.to_lowercase() })))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Disable, then list shows the status.
    let (status, body) = send(
        &app,
        &tok,
        "PUT",
        &format!("/api/admin/coupons/{id}"),
        Some(base(json!({ "status": "disabled", "usage_limit": 5 }))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "disabled");

    // A used coupon can not be deleted.
    let (cust, _) = customer(&state.db, "adm").await;
    sqlx::query(
        "INSERT INTO coupon_redemptions (coupon_id, customer_id, code, kind, status, discount_net, applied_at)
         VALUES ($1::uuid, $2, $3, 'order', 'applied', 2, now())",
    )
    .bind(&id)
    .bind(cust)
    .bind(&c)
    .execute(&state.db)
    .await
    .unwrap();
    let (status, body) = send(&app, &tok, "DELETE", &format!("/api/admin/coupons/{id}"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = send(&app, &tok, "GET", &format!("/api/admin/coupons/{id}/redemptions"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 1);

    // Customers can not use the CAMOS coupon API.
    let ctok = token(&state, cust, "x@test.local", false);
    let (status, _) = send(&app, &ctok, "GET", "/api/admin/coupons", None).await;
    assert!(status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN, "{status}");

    sqlx::query("DELETE FROM coupon_redemptions WHERE customer_id = $1").bind(cust).execute(&state.db).await.unwrap();
    let (status, _) = send(&app, &tok, "DELETE", &format!("/api/admin/coupons/{id}"), None).await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query("DELETE FROM customers WHERE id = $1").bind(cust).execute(&state.db).await.unwrap();
    sqlx::query("DELETE FROM staff WHERE id = $1").bind(staff_id).execute(&state.db).await.unwrap();
}

#[tokio::test]
async fn preview_enforces_locks_dates_and_limits() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());
    let (cust, email) = customer(&pool, "prev").await;
    let tok = token(&state, cust, &email, false);
    let vps = product(&pool, "vps", "12.99").await;
    let game = product(&pool, "gameserver", "8.00").await;

    let preview = |c: &str, p: Uuid| json!({ "product_id": p, "promo_code": c });

    // 10% off 12.99 = 1.30.
    let pct = code("PCT");
    insert_coupon(&pool, &pct, "percentage", "10", None, None, "forever", None).await;
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&pct.to_lowercase(), vps))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["discount_net"], json!("1.30"));
    assert_eq!(body["total_net"], json!("11.69"));
    assert_eq!(body["duration"], "forever");

    // Unknown code.
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview("NOPE-NOT-REAL", vps))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("not valid"), "{body}");

    // Category lock.
    let cat = code("CAT");
    let cat_id = insert_coupon(&pool, &cat, "fixed", "5", None, None, "once", None).await;
    sqlx::query("UPDATE coupons SET categories = ARRAY['gameserver'] WHERE id = $1").bind(cat_id).execute(&pool).await.unwrap();
    let (status, _) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&cat, vps))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&cat, game))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["discount_net"], json!("5.00"));

    // Product lock.
    let prd = code("PRD");
    let prd_id = insert_coupon(&pool, &prd, "fixed", "50", None, None, "once", None).await;
    sqlx::query("UPDATE coupons SET product_ids = ARRAY[$2]::uuid[] WHERE id = $1").bind(prd_id).bind(game).execute(&pool).await.unwrap();
    let (status, _) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&prd, vps))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&prd, game))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["discount_net"], json!("8.00"), "fixed discount is capped at the price");

    // Expired, not started, disabled, minimum order.
    let exp = code("EXP");
    let exp_id = insert_coupon(&pool, &exp, "fixed", "1", None, None, "once", None).await;
    for update in [
        "UPDATE coupons SET expires_at = now() - interval '1 minute' WHERE id = $1",
        "UPDATE coupons SET expires_at = NULL, starts_at = now() + interval '1 day' WHERE id = $1",
        "UPDATE coupons SET starts_at = NULL, status = 'disabled' WHERE id = $1",
        "UPDATE coupons SET status = 'active', min_order_net = 50 WHERE id = $1",
    ] {
        sqlx::query(update).bind(exp_id).execute(&pool).await.unwrap();
        let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&exp, vps))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{update}: {body}");
    }

    // First order only: refused once the customer has a service.
    let first = code("FST");
    let first_id = insert_coupon(&pool, &first, "fixed", "1", None, None, "once", None).await;
    sqlx::query("UPDATE coupons SET first_order_only = true WHERE id = $1").bind(first_id).execute(&pool).await.unwrap();
    let (status, _) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&first, vps))).await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, price) VALUES ($1, $2, $3, 'old', 'terminated', 1)")
        .bind(Uuid::now_v7())
        .bind(cust)
        .bind(vps)
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(preview(&first, vps))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.to_string().contains("first order"), "{body}");

    for id in [cat_id, prd_id, exp_id, first_id] {
        sqlx::query("DELETE FROM coupons WHERE id = $1").bind(id).execute(&pool).await.unwrap();
    }
    sqlx::query("DELETE FROM coupons WHERE code = $1").bind(&pct).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM services WHERE customer_id = $1").bind(cust).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM customers WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn free_order_with_coupon_is_recorded_once_and_limits_hold_under_concurrency() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());
    let prod = product(&pool, "vps", "10.00").await;

    // 100% for 3 billing periods, one use in total.
    let c = code("FREE");
    let coupon_id = insert_coupon(&pool, &c, "percentage", "100", Some(1), None, "repeating", Some(3)).await;

    let mut tokens = Vec::new();
    let mut customers = Vec::new();
    for i in 0..4 {
        let (cust, email) = customer(&pool, &format!("free{i}")).await;
        tokens.push(token(&state, cust, &email, false));
        customers.push(cust);
    }

    // Four customers order at the same time; exactly one gets the single use.
    let mut handles = Vec::new();
    for tok in tokens.clone() {
        let app = app.clone();
        let c = c.clone();
        handles.push(tokio::spawn(async move {
            send(&app, &tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": prod, "promo_code": c, "hostname": "cpn-test" }))).await
        }));
    }
    let mut ok = 0;
    for h in handles {
        let (status, body) = h.await.unwrap();
        if status == StatusCode::OK {
            ok += 1;
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    }
    assert_eq!(ok, 1, "exactly one order may use the single-use coupon");

    let (usage, status): (i32, String) = sqlx::query_as("SELECT usage_count, status::text FROM coupons WHERE id = $1")
        .bind(coupon_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(usage, 1);
    assert_eq!(status, "exhausted");
    let applied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM coupon_redemptions WHERE coupon_id = $1 AND status = 'applied'")
        .bind(coupon_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(applied, 1);

    // The service keeps the discount for the two remaining periods.
    let (cid, cycles, value): (Option<Uuid>, Option<i32>, Option<Decimal>) = sqlx::query_as(
        "SELECT coupon_id, coupon_cycles_remaining, coupon_discount_value FROM services WHERE customer_id = ANY($1) AND product_id = $2",
    )
    .bind(&customers)
    .bind(prod)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cid, Some(coupon_id));
    assert_eq!(cycles, Some(2));
    assert_eq!(value, Some(d("100")));

    sqlx::query("DELETE FROM coupon_redemptions WHERE coupon_id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM jobs WHERE customer_id = ANY($1)").bind(&customers).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM services WHERE customer_id = ANY($1)").bind(&customers).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM coupons WHERE id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM customers WHERE id = ANY($1)").bind(&customers).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn unpaid_reservation_can_not_make_a_cheaper_order_free() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());
    let prod = product(&pool, "vps", "4.00").await;
    let (cust, email) = customer(&pool, "unpaid").await;
    let tok = token(&state, cust, &email, false);
    let c = code("UNPAID");
    let coupon_id = insert_coupon(&pool, &c, "fixed", "5", None, None, "once", None).await;

    // A payment was started with the code for a more expensive configuration (EUR 5 off)
    // and never paid.
    let pi = format!("pi_test{}", Uuid::now_v7().simple());
    sqlx::query(
        "INSERT INTO coupon_redemptions (coupon_id, customer_id, product_id, payment_intent_id, code, kind, status, discount_net, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'order', 'reserved', 5, now() + interval '30 minutes')",
    )
    .bind(coupon_id)
    .bind(cust)
    .bind(prod)
    .bind(&pi)
    .bind(&c)
    .execute(&pool)
    .await
    .unwrap();

    // Ordering the EUR 4 configuration with that payment must not turn into a free order,
    // and must not be repeatable.
    for _ in 0..2 {
        let (status, body) = send(
            &app,
            &tok,
            "POST",
            "/api/storefront/orders",
            Some(json!({ "product_id": prod, "payment_intent_id": pi, "hostname": "cpn-test" })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let services: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM services WHERE customer_id = $1")
        .bind(cust)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(services, 0, "no service may be created from an unpaid reservation");

    sqlx::query("DELETE FROM coupon_redemptions WHERE coupon_id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM coupons WHERE id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM customers WHERE id = $1").bind(cust).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM products WHERE id = $1").bind(prod).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn reservations_count_against_limits_and_turn_into_uses() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let prod = product(&pool, "odp", "20.00").await;
    let (a, _) = customer(&pool, "resa").await;
    let (b, _) = customer(&pool, "resb").await;
    let c = code("RES");
    let coupon_id = insert_coupon(&pool, &c, "fixed", "5", Some(1), Some(1), "once", None).await;
    let target = OrderTarget { product_id: prod, category: "odp", subtotal_net: d("20") };

    // A reserves the only use while paying.
    let mut tx = pool.begin().await.unwrap();
    let ev = coupons::evaluate(&mut tx, &c, a, &target, true).await.unwrap();
    assert_eq!(ev.discount_net, d("5"));
    let pi_a = format!("pi_test{}", Uuid::now_v7().simple());
    coupons::reserve(&mut tx, &ev, a, prod, &pi_a).await.unwrap();
    tx.commit().await.unwrap();

    // B can not take it while the reservation holds.
    let mut conn = pool.acquire().await.unwrap();
    assert!(coupons::evaluate(&mut conn, &c, b, &target, false).await.is_err());

    // The reservation belongs to A and this product only.
    assert!(coupons::find_reservation(&mut conn, &pi_a, b, prod, false).await.is_err());
    assert!(coupons::find_reservation(&mut conn, &pi_a, a, Uuid::now_v7(), false).await.is_err());

    // An expired reservation MUST still block B (and A) until Stripe confirms cancellation
    // and marks it `released`, preventing post-expiry PaymentIntent limit bypasses.
    sqlx::query("UPDATE coupon_redemptions SET expires_at = now() - interval '1 minute' WHERE payment_intent_id = $1")
        .bind(&pi_a)
        .execute(&pool)
        .await
        .unwrap();
    assert!(coupons::evaluate(&mut conn, &c, b, &target, false).await.is_err());
    assert!(coupons::evaluate(&mut conn, &c, a, &target, false).await.is_err());

    // Once Stripe cancellation confirms and the row is marked `released`, B can use the code
    // and `find_reservation` refuses the released intent.
    let pi_released = format!("pi_rel{}", Uuid::now_v7().simple());
    sqlx::query(
        "INSERT INTO coupon_redemptions (coupon_id, customer_id, product_id, payment_intent_id, code, kind, status, discount_net, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'order', 'released', 5, now() - interval '1 minute')",
    )
    .bind(coupon_id)
    .bind(b)
    .bind(prod)
    .bind(&pi_released)
    .bind(&c)
    .execute(&pool)
    .await
    .unwrap();
    assert!(coupons::find_reservation(&mut conn, &pi_released, b, prod, false).await.is_err());

    // A paid anyway (so Stripe could not cancel pi_a): the reservation is honoured and becomes the use.
    let mut tx = pool.begin().await.unwrap();
    let res = coupons::find_reservation(&mut tx, &pi_a, a, prod, true).await.unwrap().expect("reservation");
    let svc = Uuid::now_v7();
    sqlx::query("INSERT INTO services (id, customer_id, product_id, name, status, price) VALUES ($1, $2, $3, 'r', 'pending', 20)")
        .bind(svc)
        .bind(a)
        .bind(prod)
        .execute(&mut *tx)
        .await
        .unwrap();
    coupons::mark_applied(&mut tx, &res, svc, None, d("5")).await.unwrap();
    tx.commit().await.unwrap();

    // Used up now; a second use of the same payment is refused.
    assert!(coupons::evaluate(&mut conn, &c, b, &target, false).await.is_err());
    assert!(coupons::find_reservation(&mut conn, &pi_a, a, prod, false).await.is_err());
    let status: String = sqlx::query_scalar("SELECT status::text FROM coupons WHERE id = $1").bind(coupon_id).fetch_one(&pool).await.unwrap();
    assert_eq!(status, "exhausted");

    // Per-customer limit: a second reservation by A is refused even with room in the total.
    sqlx::query("UPDATE coupons SET usage_limit = 10, status = 'active' WHERE id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    assert!(coupons::evaluate(&mut conn, &c, a, &target, false).await.is_err());
    assert!(coupons::evaluate(&mut conn, &c, b, &target, false).await.is_ok());

    // First-order codes: one payment in progress already counts as the first order.
    let fo = code("FO");
    let fo_id = insert_coupon(&pool, &fo, "fixed", "2", None, None, "once", None).await;
    sqlx::query("UPDATE coupons SET first_order_only = true WHERE id = $1").bind(fo_id).execute(&pool).await.unwrap();
    let ev = coupons::evaluate(&mut conn, &fo, b, &target, false).await.unwrap();
    let pi_b = format!("pi_test{}", Uuid::now_v7().simple());
    coupons::reserve(&mut conn, &ev, b, prod, &pi_b).await.unwrap();
    let again = coupons::evaluate(&mut conn, &fo, b, &target, false).await;
    assert!(again.is_err(), "a second first-order payment must be refused");
    drop(conn);
    sqlx::query("DELETE FROM coupon_redemptions WHERE coupon_id = $1").bind(fo_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM coupons WHERE id = $1").bind(fo_id).execute(&pool).await.unwrap();

    sqlx::query("DELETE FROM coupon_redemptions WHERE coupon_id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM services WHERE id = $1").bind(svc).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM coupons WHERE id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM customers WHERE id = ANY($1)").bind(vec![a, b]).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn renewals_keep_the_discount_for_the_promised_periods() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let prod = product(&pool, "vps", "10.00").await;
    let (cust, _) = customer(&pool, "renew").await;
    let c = code("REN");
    let coupon_id = insert_coupon(&pool, &c, "percentage", "25", None, None, "repeating", Some(2)).await;
    let svc = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, provider_resource_id, price, next_due,
                               coupon_id, coupon_code, coupon_discount_type, coupon_discount_value, coupon_cycles_remaining)
         VALUES ($1, $2, $3, 'Renew Test', 'running', '', 10.00, now() - interval '1 hour', $4, $5, 'percentage', 25, 1)",
    )
    .bind(svc)
    .bind(cust)
    .bind(prod)
    .bind(coupon_id)
    .bind(&c)
    .execute(&pool)
    .await
    .unwrap();

    let runner = vaultscope_jobs::billing::BillingRunner::new(pool.clone(), Duration::from_secs(3600));
    runner.process_renewals().await.unwrap();

    let (subtotal,): (Decimal,) = sqlx::query_as(
        "SELECT i.subtotal FROM invoices i JOIN invoice_line_items l ON l.invoice_id = i.id WHERE l.service_id = $1 LIMIT 1",
    )
    .bind(svc)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(subtotal, d("7.50"));
    let lines: Vec<(String, Decimal)> = sqlx::query_as(
        "SELECT description, total FROM invoice_line_items WHERE service_id = $1 ORDER BY sort_order",
    )
    .bind(svc)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].1, d("10.00"));
    assert_eq!(lines[1].1, d("-2.50"));
    assert!(lines[1].0.contains(&c));

    let (cycles, price): (Option<i32>, Decimal) =
        sqlx::query_as("SELECT coupon_cycles_remaining, price FROM services WHERE id = $1").bind(svc).fetch_one(&pool).await.unwrap();
    assert_eq!(cycles, Some(0));
    assert_eq!(price, d("10.00"), "the service keeps its regular price");
    let logged: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM coupon_redemptions WHERE service_id = $1 AND kind = 'renewal'")
        .bind(svc)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(logged, 1);
    let usage: i32 = sqlx::query_scalar("SELECT usage_count FROM coupons WHERE id = $1").bind(coupon_id).fetch_one(&pool).await.unwrap();
    assert_eq!(usage, 0, "renewals do not count as new uses");

    // Next renewal: no periods left, full price.
    sqlx::query("UPDATE services SET next_due = now() - interval '1 hour' WHERE id = $1").bind(svc).execute(&pool).await.unwrap();
    runner.process_renewals().await.unwrap();
    let totals: Vec<Decimal> = sqlx::query_scalar(
        "SELECT DISTINCT i.subtotal FROM invoices i JOIN invoice_line_items l ON l.invoice_id = i.id WHERE l.service_id = $1",
    )
    .bind(svc)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(totals.contains(&d("10.00")), "{totals:?}");

    // Invoices are retained by law (the database refuses to delete them), so the test service,
    // customer and invoices stay; stop the service so later runs do not renew it again.
    sqlx::query("UPDATE services SET status = 'terminated' WHERE id = $1").bind(svc).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM coupon_redemptions WHERE coupon_id = $1").bind(coupon_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM coupons WHERE id = $1").bind(coupon_id).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn a_payment_for_a_large_order_does_not_bring_its_code_to_a_small_one() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let app = vaultscope_api::routes::build_router(state.clone());
    let prod = product(&pool, "vps", "4.00").await;
    let (cust, email) = customer(&pool, "minimum").await;
    let c = code("MIN");
    let coupon_id = insert_coupon(&pool, &c, "percentage", "10", None, None, "forever", None).await;
    let pi = format!("pi_test{}", Uuid::now_v7().simple());
    sqlx::query(
        "INSERT INTO coupon_redemptions (coupon_id, customer_id, product_id, payment_intent_id, code, kind, status, discount_net, expires_at)
         VALUES ($1, $2, $3, $4, $5, 'order', 'reserved', 1, now() + interval '30 minutes')",
    )
    .bind(coupon_id)
    .bind(cust)
    .bind(prod)
    .bind(&pi)
    .bind(&c)
    .execute(&pool)
    .await
    .unwrap();
    let tok = token(&state, cust, &email, false);
    for (min, refused) in [("4", false), ("50", true)] {
        sqlx::query("UPDATE coupons SET min_order_net = $2 WHERE id = $1").bind(coupon_id).bind(d(min)).execute(&pool).await.unwrap();
        let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": prod, "payment_intent_id": pi, "hostname": "cpn-test" }))).await;
        assert!(!status.is_success(), "Stripe isn't asked in a test: {body}");
        assert_eq!(body.to_string().contains("different order"), refused, "{body}");
    }
}

#[tokio::test]
async fn two_codes_for_the_first_order_are_one_order() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let prod = product(&pool, "odp", "20.00").await;
    let (cust, _) = customer(&pool, "two").await;
    let (one, two) = (code("ONE"), code("TWO"));
    for c in [&one, &two] {
        let id = insert_coupon(&pool, c, "fixed", "5", None, None, "once", None).await;
        sqlx::query("UPDATE coupons SET first_order_only = true WHERE id = $1").bind(id).execute(&pool).await.unwrap();
    }
    let hold = |c: String| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            let target = OrderTarget { product_id: prod, category: "odp", subtotal_net: d("20") };
            let Ok(ev) = coupons::evaluate(&mut tx, &c, cust, &target, true).await else { return false };
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            coupons::reserve(&mut tx, &ev, cust, prod, &format!("pi_test{}", Uuid::now_v7().simple())).await.unwrap();
            tx.commit().await.unwrap();
            true
        }
    };
    let (a, b) = tokio::join!(hold(one), hold(two));
    assert!(a != b, "{a} {b}");
}
