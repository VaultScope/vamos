//! Order forms: prices, questions before and after the payment, and the options of providers.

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
    let email = format!("frm-{tag}-{}@test.local", &short[20..]);
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Form Test', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_frm_{short}"))
    .bind(format!("u_frm_{}", &short[18..]))
    .bind(&email)
    .execute(pool)
    .await
    .unwrap();
    (id, email)
}

/// A code that makes an order free, so that no payment is needed.
async fn free_code(pool: &sqlx::PgPool) -> String {
    let id = Uuid::now_v7();
    let code = format!("FRM{}", &id.simple().to_string()[20..]).to_uppercase();
    sqlx::query("INSERT INTO coupons (id, code, discount_type, discount_value, duration) VALUES ($1, $2, 'percentage', 100, 'once')")
        .bind(id)
        .bind(&code)
        .execute(pool)
        .await
        .unwrap();
    code
}

async fn staff(state: &vaultscope_api::state::AppState) -> String {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string()[20..].to_string();
    let email = format!("frmstaff_{tail}@vs.test");
    sqlx::query(
        "INSERT INTO staff (id, external_id, username, email, role_id, auth_version)
         SELECT $1, $2, $3, $4, id, 1 FROM roles WHERE '*' = ANY(permissions) ORDER BY name LIMIT 1",
    )
    .bind(id)
    .bind(format!("ext_frm_{tail}"))
    .bind(format!("frm_{tail}"))
    .bind(&email)
    .execute(&state.db)
    .await
    .unwrap();
    token(state, id, &email, true)
}

/// A VPS for 10.00 a month with this form. Its server type can be had in Falkenstein and Helsinki.
async fn vps(pool: &sqlx::PgPool, fields: Value) -> Uuid {
    let (id, form) = (Uuid::now_v7(), Uuid::now_v7());
    let kind = format!("cx-{}", &id.simple().to_string()[20..]);
    sqlx::query("INSERT INTO service_forms (id, name, fields) VALUES ($1, $2, $3)")
        .bind(form)
        .bind(format!("Form {kind}"))
        .bind(fields)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO provider_catalog (provider, kind, offer_id, name, locations) VALUES ('hetzner_cloud', 'cloud', $1, $1, ARRAY['fsn1','hel1'])",
    )
    .bind(&kind)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, service_form_id)
         VALUES ($1, $2, 'vps', 'hetzner_cloud', $3, $4, 1, 10, 0, -1, 0, 'monthly', false, $5)",
    )
    .bind(id)
    .bind(format!("Form Test {kind}"))
    .bind(&kind)
    .bind(json!({ "server_type": kind, "location": "fsn1" }))
    .bind(form)
    .execute(pool)
    .await
    .unwrap();
    id
}

fn uplink() -> Value {
    json!({
        "id": "1", "label": "Uplink", "label_de": "Anbindung", "variable": "uplink", "type": "select", "required": true, "default": "1g",
        "choices": [
            { "id": "1g", "label": "1 Gbit/s" },
            { "id": "10g", "label": "10 Gbit/s", "markup": "50", "cost_monthly": "4.00", "cost_once": "2.00" },
            { "id": "40g", "label": "40 Gbit/s", "monthly": "99", "hidden": true }
        ]
    })
}

fn addresses() -> Value {
    json!({ "id": "2", "label": "More IPv4", "variable": "ips", "type": "number", "min": 0, "max": 8, "default": "0", "price": { "monthly": "1.50" } })
}

fn location() -> Value {
    json!({
        "id": "3", "label": "Location", "type": "select", "required": true, "source": { "provider": "hetzner_cloud", "what": "location" },
        "choices": [{ "id": "fsn1", "label": "Falkenstein" }, { "id": "hel1", "label": "Helsinki" }, { "id": "sin", "label": "Singapore" }]
    })
}

fn panel() -> Value {
    json!({
        "id": "4", "label": "Control panel", "variable": "panel", "type": "select", "required": true, "when": "after",
        "choices": [{ "id": "none", "label": "None" }, { "id": "plesk", "label": "Plesk", "monthly": "12.00", "once": "3.00" }]
    })
}

#[derive(sqlx::FromRow)]
struct Order {
    id: Uuid,
    price: Decimal,
    order_state: Option<String>,
    order_state_note: Option<String>,
    config: Value,
    payload: Value,
    due: bool,
}

async fn order_of(pool: &sqlx::PgPool, customer: Uuid) -> Order {
    sqlx::query_as(
        "SELECT s.id, s.price, s.order_state::text AS order_state, s.order_state_note, s.config, j.request_payload AS payload, j.scheduled_at <= now() AS due
         FROM services s JOIN jobs j ON j.service_id = s.id AND j.task = 'provision' WHERE s.customer_id = $1 ORDER BY s.created_at DESC LIMIT 1",
    )
    .bind(customer)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Takes the job out of the queue, so that no other test runs it.
async fn drop_jobs(pool: &sqlx::PgPool, customer: Uuid) {
    sqlx::query("UPDATE jobs SET status = 'cancelled' WHERE customer_id = $1 AND status = 'queued'").bind(customer).execute(pool).await.unwrap();
}

#[tokio::test]
async fn answers_before_the_payment_set_the_price_and_reach_the_setup() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let pool = state.db.clone();
    let product = vps(&pool, json!([uplink(), addresses(), location()])).await;
    let (cust, email) = customer(&pool, "before").await;
    let tok = token(&state, cust, &email, false);

    let (status, form) = send(&app, &tok, "GET", &format!("/api/storefront/orders/form/{product}"), None).await;
    assert_eq!(status, StatusCode::OK, "{form}");
    let text = form.to_string();
    assert!(!text.contains("cost") && !text.contains("markup") && !text.contains("40g"), "nothing for staff only: {text}");
    let ids = |i: usize| form["fields"][i]["choices"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(ids(0), ["1g", "10g"]);
    assert_eq!((&form["fields"][0]["choices"][1]["recurring"], &form["fields"][0]["choices"][1]["once"]), (&json!("6.00"), &json!("3.00")));
    assert_eq!(ids(2), ["fsn1", "hel1"], "this server type isn't sold in Singapore");

    // The old list of forms doesn't show the new fields, and no purchase prices.
    let (status, options) = send(&app, &tok, "GET", "/api/storefront/options", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!options.to_string().contains("cost_monthly"));

    let code = free_code(&pool).await;
    let order = |config: Value| json!({ "product_id": product, "config": config, "promo_code": code });
    let good = json!({ "uplink": "10g", "ips": "2", "location": "hel1", "order_form": { "recurring": "-5" } });

    // 10 + 6 + 2 × 1.50 a month, and 3 once.
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders/coupon-preview", Some(order(good.clone()))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["discount_net"], json!("22.00"));

    for bad in [
        json!({ "uplink": "40g", "location": "hel1" }),
        json!({ "uplink": "free", "location": "hel1" }),
        json!({ "ips": "-3", "location": "hel1" }),
        json!({ "ips": "9", "location": "hel1" }),
        json!({ "ips": "0.5", "location": "hel1" }),
        json!({ "location": "sin" }),
        json!({}),
    ] {
        for path in ["/api/storefront/orders", "/api/storefront/orders/create-payment-intent", "/api/storefront/orders/coupon-preview"] {
            let (status, body) = send(&app, &tok, "POST", path, Some(order(bad.clone()))).await;
            // A preview may come before everything is chosen.
            if bad == json!({}) && path.ends_with("coupon-preview") {
                assert_eq!((status, &body["discount_net"]), (StatusCode::OK, &json!("10.00")), "{body}");
                continue;
            }
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {bad}: {body}");
        }
    }

    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders", Some(order(good))).await;
    assert!(status.is_success(), "{status} {body}");
    let o = order_of(&pool, cust).await;
    drop_jobs(&pool, cust).await;
    assert_eq!(o.price, d("19.00"));
    assert!(o.due, "nothing is left to ask");
    assert_eq!(o.payload["location"], "hel1");
    assert_eq!(o.config["order_form"]["recurring"], json!("9.00"));
    assert_eq!(o.config["order_form"]["answers"][0]["shown"], "10 Gbit/s");
    assert!(!o.config.to_string().contains("cost"));
}

#[tokio::test]
async fn setup_waits_for_answers_after_the_payment_and_for_their_invoice() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let pool = state.db.clone();
    let product = vps(&pool, json!([uplink(), panel()])).await;
    let (cust, email) = customer(&pool, "after").await;
    let tok = token(&state, cust, &email, false);
    let code = free_code(&pool).await;
    let (status, body) =
        send(&app, &tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": product, "config": { "panel": "plesk" }, "promo_code": code }))).await;
    assert!(status.is_success(), "{status} {body}");

    let o = order_of(&pool, cust).await;
    assert!(!o.due, "the setup waits");
    assert_eq!(o.order_state.as_deref(), Some("action_required"));
    assert!(o.order_state_note.unwrap().contains("Control panel"));
    assert_eq!(o.price, d("10.00"), "the later answer isn't paid yet");
    assert_eq!(o.config["order_form"]["open"][0]["key"], "panel");
    sqlx::query("UPDATE services SET created_at = now() - interval '4 days' WHERE id = $1").bind(o.id).execute(&pool).await.unwrap();
    let due_before: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT next_due FROM services WHERE id = $1").bind(o.id).fetch_one(&pool).await.unwrap();

    let path = format!("/api/storefront/services/{}/details", o.id);
    let answer = |v: &str| Some(json!({ "answers": { "panel": v } }));
    // Someone else, a wrong answer, none.
    let (other, other_email) = customer(&pool, "other").await;
    let (status, _) = send(&app, &token(&state, other, &other_email, false), "POST", &path, answer("none")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for bad in [answer("cpanel"), Some(json!({ "answers": {} }))] {
        let (status, body) = send(&app, &tok, "POST", &path, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // A later change of the form changes nothing for this order.
    sqlx::query("UPDATE service_forms SET fields = '[]' WHERE id = (SELECT service_form_id FROM products WHERE id = $1)").bind(product).execute(&pool).await.unwrap();
    let (status, body) = send(&app, &tok, "POST", &path, answer("plesk")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["next"], "invoice");
    let invoice = Uuid::parse_str(body["invoice_id"].as_str().unwrap()).unwrap();
    let net: Decimal = sqlx::query_scalar("SELECT subtotal FROM invoices WHERE id = $1 AND customer_id = $2").bind(invoice).bind(cust).fetch_one(&pool).await.unwrap();
    assert_eq!(net, d("15.00"));
    assert!(!order_of(&pool, cust).await.due, "not before it is paid");
    let (status, _) = send(&app, &tok, "POST", &path, answer("none")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no way around the invoice");

    // Not paid: nothing happens. Paid: the setup starts, once.
    let paid = |pool: sqlx::PgPool| async move {
        let mut tx = pool.begin().await.unwrap();
        vaultscope_api::order_forms::after_invoice_paid(&mut tx, invoice).await;
        tx.commit().await.unwrap();
    };
    paid(pool.clone()).await;
    assert!(!order_of(&pool, cust).await.due);
    sqlx::query("UPDATE invoices SET status = 'paid', paid_at = now() WHERE id = $1").bind(invoice).execute(&pool).await.unwrap();
    paid(pool.clone()).await;
    paid(pool.clone()).await;
    let o = order_of(&pool, cust).await;
    drop_jobs(&pool, cust).await;
    assert!(o.due);
    assert_eq!(o.order_state.as_deref(), Some("provisioning"));
    assert_eq!(o.price, d("22.00"), "10 and 12 a month, added once");
    assert_eq!(o.payload["extra"]["config"]["panel"], "plesk");
    assert_eq!(o.config["panel"], "plesk");
    assert_eq!(o.config["order_form"]["open"], json!([]));
    let due_after: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT next_due FROM services WHERE id = $1").bind(o.id).fetch_one(&pool).await.unwrap();
    assert_eq!((due_after - due_before).num_days(), 4, "the days of waiting are given back");
    let (status, _) = send(&app, &tok, "POST", &path, answer("none")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "everything is answered");
}

#[tokio::test]
async fn free_answers_start_the_setup_and_a_cancelled_order_owes_nothing() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let pool = state.db.clone();
    let product = vps(&pool, json!([panel()])).await;
    let (cust, email) = customer(&pool, "free").await;
    let tok = token(&state, cust, &email, false);
    for (choice, next) in [("none", "setup"), ("plesk", "invoice")] {
        let code = free_code(&pool).await;
        let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": product, "config": {}, "promo_code": code }))).await;
        assert!(status.is_success(), "{status} {body}");
        let o = order_of(&pool, cust).await;
        let (status, body) = send(&app, &tok, "POST", &format!("/api/storefront/services/{}/details", o.id), Some(json!({ "answers": { "panel": choice } }))).await;
        assert_eq!((status, &body["next"]), (StatusCode::OK, &json!(next)), "{body}");
        assert_eq!(order_of(&pool, cust).await.due, next == "setup");
        drop_jobs(&pool, cust).await;
        if next == "invoice" {
            let (status, reply) = send(&app, &tok, "POST", &format!("/api/storefront/services/{}/cancel", o.id), Some(json!({ "mode": "immediate" }))).await;
            assert!(status.is_success(), "{reply}");
            let left: String = sqlx::query_scalar("SELECT status::text FROM invoices WHERE id = $1::uuid").bind(body["invoice_id"].as_str()).fetch_one(&pool).await.unwrap();
            assert_eq!(left, "void");
        }
    }
}

#[tokio::test]
async fn a_trial_is_free_and_later_costs_what_was_chosen() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let pool = state.db.clone();
    let product = vps(&pool, json!([addresses(), uplink()])).await;
    sqlx::query("UPDATE products SET trial_days = 7 WHERE id = $1").bind(product).execute(&pool).await.unwrap();
    let (cust, email) = customer(&pool, "trial").await;
    let tok = token(&state, cust, &email, false);
    let (_, form) = send(&app, &tok, "GET", &format!("/api/storefront/orders/form/{product}"), None).await;
    assert_eq!(form["fields"][1]["choices"].as_array().unwrap().len(), 1, "nothing with a one-time price: {form}");
    assert_eq!(form["trial_days"], 7);
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": product, "config": { "ips": "2" } }))).await;
    assert!(status.is_success(), "{status} {body}");
    let o = order_of(&pool, cust).await;
    drop_jobs(&pool, cust).await;

    sqlx::query("UPDATE services SET status = 'running', trial_ends_at = now() - interval '1 hour', next_due = now() - interval '1 hour' WHERE id = $1")
        .bind(o.id)
        .execute(&pool)
        .await
        .unwrap();
    vaultscope_jobs::billing::BillingRunner::new(pool.clone(), Duration::from_secs(3600)).process_renewals().await.unwrap();
    let price: Decimal = sqlx::query_scalar("SELECT price FROM services WHERE id = $1").bind(o.id).fetch_one(&pool).await.unwrap();
    assert_eq!(price, d("13.00"));

    // Neither ending it nor handing it on gives them another one. The product can still be bought.
    for change in ["UPDATE services SET status = 'terminated' WHERE id = $1", "DELETE FROM services WHERE id = $1"] {
        if change.starts_with("DELETE") {
            sqlx::query("UPDATE invoice_line_items SET service_id = NULL WHERE service_id = $1").bind(o.id).execute(&pool).await.unwrap();
            drop_jobs(&pool, cust).await;
        }
        sqlx::query(change).bind(o.id).execute(&pool).await.unwrap();
        let (_, form) = send(&app, &tok, "GET", &format!("/api/storefront/orders/form/{product}"), None).await;
        assert_eq!(form["trial_days"], 0, "{form}");
        let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": product, "config": { "ips": "2" } }))).await;
        assert!(!status.is_success() && body.to_string().to_lowercase().contains("payment"), "it costs something now: {status} {body}");
    }
}

#[tokio::test]
async fn a_form_names_hides_and_prices_the_options_of_a_dedicated_server() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let pool = state.db.clone();
    let staff = staff(&state).await;
    // Numbers of their own, so that the catalogue of the other tests stays as it is.
    let n = 1_500_000_000 + (Uuid::now_v7().as_u128() % 100_000_000) as i32;
    let product = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden)
         VALUES ($1, $2, 'dedicated', 'reliablesite', $3, '{}', 1, 100, 0, -1, 0, 'monthly', false)",
    )
    .bind(product)
    .bind(format!("Form Test DS {n}"))
    .bind(n.to_string())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO reliablesite_servers (product_id, description, data_center, stock, recurring_1_month, recurring_12_month, vaultscope_product_id) VALUES ($1, 'Test', 'TEST', 5, 100, 1000, $2)")
        .bind(n).bind(product).execute(&pool).await.unwrap();
    for (g, name) in [(n, "Port Speed"), (n + 1, "Remote Hands")] {
        sqlx::query("INSERT INTO reliablesite_addon_groups (group_id, description, required) VALUES ($1, $2, true)").bind(g).bind(name).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO reliablesite_product_addon_groups (product_id, group_id) VALUES ($1, $2)").bind(n).bind(g).execute(&pool).await.unwrap();
    }
    for (a, g, name, month) in [(n, n, "1G", 0), (n + 1, n, "10G", 50), (n + 2, n, "20G", 80), (n + 3, n + 1, "Basic", 0), (n + 4, n + 1, "Premium", 20)] {
        sqlx::query("INSERT INTO reliablesite_addons (addon_id, group_id, addon_description, recurring_1_month, recurring_12_month) VALUES ($1, $2, $3, $4, $4 * 10)")
            .bind(a).bind(g).bind(name).bind(Decimal::from(month)).execute(&pool).await.unwrap();
    }

    // What the editor can take over: both groups, with purchase prices.
    let (status, offered) = send(&app, &staff, "GET", &format!("/api/admin/service-forms/options?products={product}"), None).await;
    assert_eq!(status, StatusCode::OK, "{offered}");
    assert_eq!(offered.as_array().unwrap().len(), 2);
    let port = offered.as_array().unwrap().iter().find(|o| o["source"]["group"] == json!(n)).unwrap();
    assert_eq!(port["choices"].as_array().unwrap().len(), 3);
    let price = |c: &Value, k: &str| d(c[k].as_str().unwrap());
    assert!(price(&port["choices"][1], "cost_monthly") > Decimal::ZERO && price(&port["choices"][1], "cost_monthly") <= price(&port["choices"][1], "monthly"));

    let fields = json!([
        { "id": "a", "label": "Uplink", "label_de": "Anbindung", "type": "select", "required": true, "default": n.to_string(), "source": port["source"],
          "choices": [{ "id": (n + 1).to_string(), "label": "10 Gbit/s", "monthly": "33.00", "once": "7.00" }, { "id": n.to_string(), "label": "1 Gbit/s" }] },
        { "id": "b", "label": "Support", "type": "select", "required": true, "when": "after", "source": { "provider": "reliablesite", "group": n + 1 },
          "choices": [{ "id": (n + 3).to_string(), "label": "Basic" }, { "id": (n + 4).to_string(), "label": "Premium", "monthly": "25" }] }
    ]);
    let (status, form) = send(&app, &staff, "POST", "/api/admin/service-forms", Some(json!({ "name": format!("DS {n}"), "description": "", "fields": fields, "products": [product] }))).await;
    assert!(status.is_success(), "{status} {form}");

    let (cust, email) = customer(&pool, "ds").await;
    let tok = token(&state, cust, &email, false);
    let (status, options) = send(&app, &tok, "GET", &format!("/api/storefront/dedicated/products/{product}/options"), None).await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let text = options.to_string();
    assert!(text.contains("Anbindung") && text.contains("10 Gbit/s") && !text.contains("20G") && !text.contains("Premium"), "{text}");

    let quote = |cycle: &str, port: i32| json!({ "billing_cycle": cycle, "config_options": { n.to_string(): port } });
    let path = format!("/api/storefront/dedicated/products/{product}/quote");
    let (status, small) = send(&app, &tok, "POST", &path, Some(quote("monthly", n))).await;
    assert_eq!(status, StatusCode::OK, "{small}");
    for (cycle, more) in [("monthly", "33.00"), ("annually", "396.00")] {
        let (_, small) = send(&app, &tok, "POST", &path, Some(quote(cycle, n))).await;
        let (status, big) = send(&app, &tok, "POST", &path, Some(quote(cycle, n + 1))).await;
        assert_eq!(status, StatusCode::OK, "{big}");
        assert_eq!(price(&big, "recurring_net") - price(&small, "recurring_net"), d(more), "{cycle}");
        assert_eq!(price(&big, "setup_fee_net") - price(&small, "setup_fee_net"), d("7.00"));
    }
    let (status, _) = send(&app, &tok, "POST", &path, Some(quote("monthly", n + 2))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an option that isn't offered");

    // ReliableSite leaves 0 where an option has no price for a longer period. That must not make it free.
    sqlx::query("UPDATE reliablesite_servers SET recurring_3_month = 270 WHERE product_id = $1").bind(n).execute(&pool).await.unwrap();
    sqlx::query("UPDATE reliablesite_addons SET recurring_3_month = 0 WHERE group_id = $1").bind(n).execute(&pool).await.unwrap();
    let (status, body) = send(&app, &tok, "POST", &path, Some(quote("quarterly", n))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = send(&app, &tok, "POST", &path, Some(quote("quarterly", n + 1))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Ordered: the second group is asked afterwards and then goes to ReliableSite with the first.
    let code = free_code(&pool).await;
    let order = json!({ "product_id": product, "billing_cycle": "monthly", "promo_code": code, "config": { "billing_cycle": "monthly", "config_options": { n.to_string(): n + 1 } } });
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders", Some(order)).await;
    assert!(status.is_success(), "{status} {body}");
    let o = order_of(&pool, cust).await;
    assert!(!o.due);
    let key = o.config["order_form"]["open"][0]["key"].as_str().unwrap().to_string();
    let (status, body) = send(&app, &tok, "POST", &format!("/api/storefront/services/{}/details", o.id), Some(json!({ "answers": { key: (n + 3).to_string() } }))).await;
    assert_eq!((status, &body["next"]), (StatusCode::OK, &json!("setup")), "{body}");
    let o = order_of(&pool, cust).await;
    drop_jobs(&pool, cust).await;
    assert_eq!(o.payload["extra"]["config_options"], json!({ n.to_string(): n + 1, (n + 1).to_string(): n + 3 }), "{}", o.payload);

    // One form, and no product any more.
    let (status, body) = send(&app, &staff, "PUT", &format!("/api/admin/service-forms/{}", form["id"].as_str().unwrap()), Some(json!({ "products": [] }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let left: Option<Uuid> = sqlx::query_scalar("SELECT service_form_id FROM products WHERE id = $1").bind(product).fetch_one(&pool).await.unwrap();
    assert_eq!(left, None);
    let (status, _) = send(&app, &staff, "POST", "/api/admin/service-forms", Some(json!({ "name": "x", "description": "", "fields": [{ "label": "A", "variable": "a", "type": "select", "choices": [] }] }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    sqlx::query("DELETE FROM reliablesite_servers WHERE product_id = $1").bind(n).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM reliablesite_addon_groups WHERE group_id = ANY($1)").bind(vec![n, n + 1]).execute(&pool).await.unwrap();
    sqlx::query("UPDATE products SET hidden = true WHERE id = $1").bind(product).execute(&pool).await.unwrap();
}

#[tokio::test]
async fn a_new_vps_gets_the_start_script_that_was_chosen() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let pool = state.db.clone();
    let product = vps(&pool, json!([])).await;
    let (cust, email) = customer(&pool, "script").await;
    let (other, their_email) = customer(&pool, "script2").await;
    let (tok, theirs) = (token(&state, cust, &email, false), token(&state, other, &their_email, false));
    let (_, saved) = send(&app, &tok, "POST", "/api/storefront/scripts", Some(json!({ "name": "Docker", "content": "#!/bin/bash\necho hunter2" }))).await;

    let code = free_code(&pool).await;
    let order = |script: &Value| Some(json!({ "product_id": product, "config": { "location": "hel1" }, "promo_code": code, "script_id": script }));
    let (status, no) = send(&app, &theirs, "POST", "/api/storefront/orders", order(&saved["id"])).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{no}");
    let (status, body) = send(&app, &tok, "POST", "/api/storefront/orders", order(&saved["id"])).await;
    assert!(status.is_success(), "{status} {body}");
    let o = order_of(&pool, cust).await;
    drop_jobs(&pool, cust).await;
    // It may hold passwords: only encrypted, and not among the settings of the service.
    let kept = o.payload["extra"]["user_data"].as_str().unwrap();
    let key = state.config.encryption_key_bytes();
    assert_eq!(vaultscope_common::crypto::decrypt_secret_string(&key, kept).unwrap(), "#!/bin/bash\necho hunter2\n");
    assert!(!format!("{}{}", o.payload, o.config).contains("hunter2"));
}
