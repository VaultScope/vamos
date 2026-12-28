use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::State;
use axum::Json;
use rust_decimal::prelude::ToPrimitive;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::permissions::may_order_category;
use crate::auth::{AuthCustomer, AuthenticatedApiKey};
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::reliablesite_catalog;
use crate::state::AppState;

/// Card payments need at least €0.50; a code may make an order free, but not cost less than that.
const SUB_MINIMUM_MSG: &str =
    "With this code the total would be under €0.50, which can't be paid by card. Please use another code.";

/// Nodvard Deck may run once per customer (usage agreement with Nodvard, §2(2)).
pub(crate) const NODVARD_DECK_SLUG: &str = "nodvard-deck";

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(place_order))
        .routes(routes!(create_payment_intent))
        .routes(routes!(get_checkout))
        .routes(routes!(preview_coupon))
        .routes(routes!(order_form))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub(crate) struct OrderFormQuery {
    /// For dedicated servers: the billing cycle that the prices are for. Monthly if left out.
    billing_cycle: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct OrderFormResponse {
    /// Empty if the product asks for nothing. An answer goes into the order's `config` under its `key`.
    /// Fields with `after` are asked once the order is paid, on `POST /services/{id}/details`.
    fields: Vec<crate::order_forms::Asked>,
    /// Days that this account can try the product for free. 0 without a trial, and after the first one.
    trial_days: i32,
}

/// Every account gets one trial, whatever became of it.
async fn had_trial(db: impl sqlx::PgExecutor<'_>, customer: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT had_trial OR EXISTS (SELECT 1 FROM services WHERE customer_id = $1 AND is_trial) FROM customers WHERE id = $1")
        .bind(customer)
        .fetch_one(db)
        .await
}

/// Who had a trial pays for the next one from the start.
async fn trial_days(db: &sqlx::PgPool, customer: Uuid, product: &vaultscope_db::models::Product) -> Result<i32, sqlx::Error> {
    let days = product.trial_days.unwrap_or(0).max(0);
    Ok(if days == 0 || product.provider == "reliablesite" || had_trial(db, customer).await? { 0 } else { days })
}

/// What a product asks for besides its plan, with the price of every choice (net).
#[utoipa::path(
    get,
    path = "/form/{product_id}",
    tag = "Storefront Orders",
    security(("bearer_auth" = [])),
    params(("product_id" = Uuid, Path, description = "Product ID"), OrderFormQuery),
    responses(
        (status = 200, description = "Fields to fill in when ordering this product", body = OrderFormResponse),
        (status = 404, description = "Product not found", body = ErrorResponse)
    )
)]
pub(crate) async fn order_form(
    auth: AuthCustomer,
    State(state): State<AppState>,
    axum::extract::Path(product_id): axum::extract::Path<Uuid>,
    axum::extract::Query(query): axum::extract::Query<OrderFormQuery>,
) -> Result<Json<OrderFormResponse>, ApiError> {
    let product = sqlx::query_as::<_, vaultscope_db::models::Product>("SELECT * FROM products WHERE id = $1 AND hidden = false")
        .bind(product_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("product not found".into()))?;
    let trial_days = trial_days(&state.db, auth.0.sub, &product).await?;
    let form = crate::order_forms::load(&state, &product, query.billing_cycle.as_deref(), trial_days > 0).await?;
    // The options of a dedicated server that are asked now come with the server itself.
    let fields = form.map(|f| f.fields.into_iter().filter(|f| f.after || f.group.is_none()).collect()).unwrap_or_default();
    Ok(Json(OrderFormResponse { fields, trial_days }))
}

/// Validates a Stripe PaymentIntent ID strictly against `^pi_[A-Za-z0-9]+$`.
/// Rejects path traversal (`/`), query/fragment delimiters (`?`, `#`), whitespace,
/// underscores, and empty values before issuing any Stripe API request.
/// Pending checkout links one account may hold at a time.
const MAX_OPEN_CHECKOUTS: i64 = 20;

pub fn validate_stripe_payment_intent_id(raw: &str) -> Result<&str, ApiError> {
    let Some(suffix) = raw.strip_prefix("pi_") else {
        return Err(ApiError::BadRequest(
            "Invalid payment_intent_id format".into(),
        ));
    };
    if suffix.is_empty()
        || suffix.len() > 255
        || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(ApiError::BadRequest(
            "Invalid payment_intent_id format".into(),
        ));
    }
    Ok(raw)
}

/// Computes net subtotal, tax for an explicit percentage rate (rounded to 2 decimal places via `rust_decimal`),
/// gross total, and gross total in integer euro cents consistently across
/// Stripe PaymentIntent creation and order/invoice verification.
pub fn compute_order_totals_with_rate(
    subtotal_net: Decimal,
    tax_rate_percent: Decimal,
) -> (Decimal, Decimal, Decimal, i64) {
    let subtotal = subtotal_net.max(Decimal::ZERO).round_dp(2);
    let clamped_rate = tax_rate_percent.max(Decimal::ZERO).min(Decimal::from(100));
    let tax_amount = (subtotal * (clamped_rate / Decimal::from(100))).round_dp(2);
    let total = (subtotal + tax_amount).round_dp(2);
    let total_cents = (total * Decimal::from(100))
        .round()
        .to_i64()
        .unwrap_or(0);
    (subtotal, tax_amount, total, total_cents)
}

/// Computes net subtotal, 19% VAT (rounded to 2 decimal places via `rust_decimal`),
/// gross total, and gross total in integer euro cents consistently for both
/// Stripe PaymentIntent creation and order/invoice verification.
#[allow(dead_code)]
pub fn compute_order_totals(subtotal_net: Decimal) -> (Decimal, Decimal, Decimal, i64) {
    compute_order_totals_with_rate(subtotal_net, Decimal::new(19, 0))
}

/// Verifies a Stripe PaymentIntent JSON object for a storefront service order.
pub fn verify_order_stripe_pi_response(
    pi_data: &Value,
    expected_customer_id: Uuid,
    expected_product_id: Uuid,
    expected_min_cents: i64,
) -> Result<(), ApiError> {
    let status = pi_data["status"].as_str().unwrap_or("");
    if status != "succeeded" {
        return Err(ApiError::BadRequest(format!(
            "Payment has not succeeded yet (status: {status})"
        )));
    }

    let currency_ok = pi_data["currency"]
        .as_str()
        .is_some_and(|c| c.eq_ignore_ascii_case("eur"));
    if !currency_ok {
        return Err(ApiError::BadRequest(
            "Payment currency must be EUR".into(),
        ));
    }

    let purpose = pi_data["metadata"]["purpose"].as_str().unwrap_or("");
    if purpose != "order" {
        return Err(ApiError::BadRequest(
            "Payment intent is not valid for service orders".into(),
        ));
    }

    let expected_customer = expected_customer_id.to_string();
    if pi_data["metadata"]["customer_id"].as_str() != Some(expected_customer.as_str()) {
        return Err(ApiError::BadRequest(
            "Payment intent does not belong to this customer".into(),
        ));
    }

    if let Some(meta_product_id) = pi_data["metadata"]["product_id"].as_str() {
        if meta_product_id != expected_product_id.to_string() {
            return Err(ApiError::BadRequest(
                "Payment intent does not match selected product".into(),
            ));
        }
    }

    let amount_received = pi_data["amount_received"].as_i64().unwrap_or(0);
    if amount_received < expected_min_cents {
        return Err(ApiError::BadRequest(format!(
            "Payment amount insufficient (received {amount_received}, expected at least {expected_min_cents})"
        )));
    }

    Ok(())
}

pub(crate) fn stripe_http_client() -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| {
            tracing::error!("Failed to initialize Stripe HTTP client: {e}");
            ApiError::Internal("Payment provider unavailable".into())
        })
}

pub(crate) fn is_unique_violation(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505")
    )
}

/// Removes any customer-supplied promo keys from a dedicated server config JSON object.
pub fn sanitize_reliablesite_config(config: Option<&Value>) -> Option<Value> {
    config.cloned().map(|mut v| {
        if let Some(obj) = v.as_object_mut() {
            obj.remove("promo_code");
            obj.remove("promoCode");
        }
        v
    })
}

async fn resolve_reliablesite_stock(
    state: &AppState,
    q: &reliablesite_catalog::ReliableSiteQuote,
) -> Result<i32, ApiError> {
    let rs_conn = state.config.reliablesite_connector();
    if !rs_conn.is_mock() {
        match rs_conn
            .order_api()
            .get_product_stock(q.reliablesite_product_id)
            .await
        {
            Ok(s) if s.stock_controlled => Ok(s.stock),
            Ok(_) => Ok(1),
            Err(e) => {
                tracing::error!(
                    reliablesite_product_id = q.reliablesite_product_id,
                    "Upstream dedicated stock check failed: {e}"
                );
                Err(ApiError::Internal(
                    "Unable to verify server availability. Please try again shortly.".into(),
                ))
            }
        }
    } else if state.config.dev_mode {
        Ok(q.stock)
    } else {
        tracing::error!(
            reliablesite_product_id = q.reliablesite_product_id,
            "Dedicated server connector is unconfigured in non-dev mode"
        );
        Err(ApiError::Internal(
            "Dedicated server provisioning is temporarily unavailable.".into(),
        ))
    }
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreatePaymentIntentPayload {
    product_id: Uuid,
    #[serde(default)]
    billing_cycle: Option<String>,
    #[serde(default)]
    config_options: Option<BTreeMap<String, u32>>,
    #[serde(default)]
    config: Option<Value>,
    /// Coupon code. The discount is reserved for this payment and applied when the order is placed.
    #[serde(default)]
    promo_code: Option<String>,
}

fn extract_config_options(
    explicit: Option<&BTreeMap<String, u32>>,
    config_json: Option<&Value>,
) -> Option<BTreeMap<String, u32>> {
    if let Some(m) = explicit {
        if !m.is_empty() {
            return Some(m.clone());
        }
    }
    let obj = config_json
        .and_then(|c| c.get("config_options").or_else(|| c.get("configOptions")))
        .and_then(|v| v.as_object())?;

    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if let Some(val) = v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u32>().ok()))
        {
            out.insert(k.trim().to_string(), val);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn extract_optional_string(
    explicit: Option<&str>,
    config_json: Option<&Value>,
    keys: &[&str],
) -> Option<String> {
    if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(s.to_string());
    }
    let cfg = config_json?;
    for key in keys {
        if let Some(s) = cfg.get(*key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
    }
    None
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
pub struct OrderPaymentIntentResponse {
    pub client_secret: String,
    pub payment_intent_id: String,
}

/// What an order for an app or a game is refused for. Asked before the payment, so nobody pays
/// for something that can't be set up, and again when the order is placed.
async fn check_app_order(
    state: &AppState,
    customer: Uuid,
    product: &vaultscope_db::models::Product,
    t: &vaultscope_db::models::OcdAppTemplate,
    config: Option<&Value>,
    is_managed_cloud: bool,
) -> Result<(), ApiError> {
    use crate::routes::storefront::ocd;
    // Nodvard usage agreement §2(2): one Nodvard Deck instance per customer.
    if t.slug == NODVARD_DECK_SLUG {
        let existing: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM services WHERE customer_id = $1 AND ocd_template_slug = $2 AND status != 'terminated'",
        )
        .bind(customer)
        .bind(NODVARD_DECK_SLUG)
        .fetch_one(&state.db)
        .await?;
        if existing > 0 {
            return Err(ApiError::BadRequest(
                "Nodvard Deck is limited to one instance per customer, and you already have one.".into(),
            ));
        }
    }
    if is_managed_cloud {
        if !t.allow_managed_commercial {
            return Err(ApiError::BadRequest(format!(
                "Application '{}' uses license '{}' ({}) which restricts commercial managed hosting. Please select one of your own BYO VPS targets or export the portable Docker Compose bundle.",
                t.name, t.spdx_license, t.license_tier
            )));
        }
        if let Some(reason) = ocd::managed_unavailable_reason(t) {
            return Err(ApiError::BadRequest(format!(
                "{} isn't available on managed hosting right now: {}",
                t.name, reason
            )));
        }
        // Without its own egg the app would land on a generic placeholder container.
        if !ocd::is_managed_deployable(t) {
            return Err(ApiError::BadRequest(format!(
                "{} can't be deployed on managed hosting yet.",
                t.name
            )));
        }
    }
    ocd::check_product_specs_meet_ocd_template(product, t)?;
    // Game templates run on the game tiers only, and apps never on a game tier.
    let game_tpl = ocd::is_game_template(t);
    if game_tpl != ocd::is_game_product(product) {
        return Err(ApiError::BadRequest(if game_tpl {
            format!("{} needs a Game Server plan.", t.name)
        } else {
            format!("Game Server plans run games only; choose an OCD plan for {}.", t.name)
        }));
    }
    if game_tpl {
        let eula = t.compose_template.pointer("/game/eula").and_then(|v| v.as_str());
        let accepted = config
            .and_then(|c| c.get("accept_minecraft_eula"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if eula == Some("minecraft") && !accepted {
            return Err(ApiError::BadRequest(
                "Please accept the Minecraft EULA (https://aka.ms/MinecraftEULA) to order a Minecraft server.".into(),
            ));
        }
        ocd::check_required_game_env(t, config.and_then(|c| c.get("env")))?;
    }
    Ok(())
}

/// Refuses what the order would refuse, before any money moves: a purchase limit, an app the plan
/// can't run, settings the app doesn't take. A client that sends no `config` with the payment
/// still gets these answers from the order.
async fn check_before_payment(
    state: &AppState,
    customer: Uuid,
    product: &vaultscope_db::models::Product,
    config: Option<&Value>,
) -> Result<(), ApiError> {
    use crate::routes::storefront::ocd;
    if product.user_limit > 0 {
        let active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM services WHERE customer_id = $1 AND product_id = $2 AND status != 'terminated'",
        )
        .bind(customer)
        .bind(product.id)
        .fetch_one(&state.db)
        .await?;
        if active >= product.user_limit as i64 {
            return Err(ApiError::BadRequest(
                "Product purchase limit reached for this account".into(),
            ));
        }
    }
    let text = |keys: [&str; 2]| {
        let config = config?;
        let value = config.get(keys[0]).or_else(|| config.get(keys[1]))?.as_str()?.trim();
        (!value.is_empty()).then(|| value.to_lowercase())
    };
    let Some(slug) = text(["app_slug", "ocd_template_slug"]) else {
        return Ok(());
    };
    if product.provider != "ocd_engine" && text(["ocd_target_node_id", "target_node_id"]).is_some() {
        return Ok(());
    }
    let t: vaultscope_db::models::OcdAppTemplate =
        sqlx::query_as("SELECT * FROM ocd_app_templates WHERE slug = $1")
            .bind(&slug)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(|| ApiError::BadRequest("Selected OCD application template was not found.".into()))?;
    check_app_order(state, customer, product, &t, config, true).await?;
    let env = ocd::sanitize_ocd_order_env(config.and_then(|c| c.get("env")), Some(&t), false)?;
    let eggs = ocd::prefetch_eggs_for_order(state).await;
    let image = t
        .compose_template
        .pointer("/game/docker_image")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| crate::ocd_versions::newest_image_for_template(&t, eggs.as_deref().unwrap_or(&[])))
        .unwrap_or_else(|| format!("{}:{}", t.image_repo, t.default_tag));
    ocd::check_order_env_against_eggs(
        eggs.as_deref(),
        t.compose_template.get("pelican_egg_uuid").and_then(|v| v.as_str()),
        t.compose_template.get("pelican_egg_id").and_then(|v| v.as_i64()),
        &slug,
        &env,
        Some(&image),
    )
}

#[utoipa::path(
    post,
    path = "/create-payment-intent",
    tag = "Storefront Orders",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreatePaymentIntentPayload,
    responses(
        (status = 200, description = "Stripe PaymentIntent client secret for checkout", body = OrderPaymentIntentResponse),
        (status = 400, description = "Out of stock or invalid configuration", body = ErrorResponse),
        (status = 404, description = "Product not found", body = ErrorResponse)
    )
)]
pub(crate) async fn create_payment_intent(
    auth: AuthCustomer,
    State(state): State<AppState>,
    api_key: Option<axum::Extension<AuthenticatedApiKey>>,
    Json(payload): Json<CreatePaymentIntentPayload>,
) -> Result<Json<Value>, ApiError> {
    let product = sqlx::query_as::<_, vaultscope_db::models::Product>(
        "SELECT * FROM products WHERE id = $1 AND hidden = false",
    )
    .bind(payload.product_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("product not found".into()))?;

    if let Some(axum::Extension(ref key)) = api_key {
        if !may_order_category(&key.scopes, &product.category, &product.provider) {
            return Err(ApiError::ForbiddenMsg(
                "This API key may only order OCD products.".into(),
            ));
        }
    }

    if product.stock == 0 {
        return Err(ApiError::BadRequest(
            "Selected product is currently out of stock".into(),
        ));
    }

    let trial = trial_days(&state.db, auth.0.sub, &product).await? > 0;
    let cycle = extract_optional_string(
        payload.billing_cycle.as_deref(),
        payload.config.as_ref(),
        &["billing_cycle", "billingCycle"],
    );
    let form = crate::order_forms::load(&state, &product, cycle.as_deref(), trial).await?;
    let extras = crate::order_forms::Priced::of(form, payload.config.as_ref())?;
    if trial {
        return Ok(Json(json!({ "client_secret": null, "payment_intent_id": null, "free": true })));
    }

    check_before_payment(&state, auth.0.sub, &product, payload.config.as_ref()).await?;

    let pricing_policy = reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await;
    let tax_policy = reliablesite_catalog::load_tax_policy(&state.db, &state.config).await;

    let subtotal_net = if product.provider == "reliablesite" {
        let opts = extract_config_options(payload.config_options.as_ref(), payload.config.as_ref());
        let quote = reliablesite_catalog::compute_quote_with_policy(
            &state.db,
            &product,
            cycle.as_deref(),
            opts.as_ref(),
            pricing_policy,
            &tax_policy,
        )
        .await?;

        let current_stock = resolve_reliablesite_stock(&state, &quote).await?;
        if current_stock < 1 {
            return Err(ApiError::BadRequest(
                "Selected dedicated server is currently out of stock".into(),
            ));
        }

        quote.subtotal_net
    } else {
        product.price + product.setup_fee
    } + extras.recurring + extras.once;

    let stripe_secret = state.config.stripe_secret_key.as_deref();

    // Coupon: checked now to price the payment, then reserved (locked) once the payment exists.
    let promo = payload
        .promo_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::coupons::normalize_code)
        .transpose()?;
    let coupon_target = crate::coupons::OrderTarget {
        product_id: product.id,
        category: &product.category,
        subtotal_net,
    };
    let coupon_ev = if let Some(ref code) = promo {
        crate::coupons::check_rate(auth.0.sub)?;
        if let Some(secret) = stripe_secret {
            release_open_reservations(&state, secret, auth.0.sub, code).await;
        }
        let mut conn = state.db.acquire().await?;
        Some(crate::coupons::evaluate(&mut conn, code, auth.0.sub, &coupon_target, false).await?)
    } else {
        None
    };
    let discount = coupon_ev.as_ref().map(|e| e.discount_net).unwrap_or(Decimal::ZERO);
    let charged_net = (subtotal_net - discount).max(Decimal::ZERO);
    if coupon_ev.is_some() && charged_net <= Decimal::ZERO {
        // Nothing to pay: the order is placed directly with the code.
        return Ok(Json(json!({ "client_secret": null, "payment_intent_id": null, "free": true })));
    }
    let stripe_secret = stripe_secret.ok_or(ApiError::Internal("Stripe not configured".into()))?;

    let (_, _, _, total_cents) =
        compute_order_totals_with_rate(charged_net, tax_policy.rate_percent);
    if coupon_ev.is_some() && total_cents < 50 {
        return Err(ApiError::BadRequest(SUB_MINIMUM_MSG.into()));
    }
    let amount = total_cents.max(50);

    let customer_id_str = auth.0.sub.to_string();
    let product_id_str = product.id.to_string();

    let mut form = vec![
        ("amount", amount.to_string()),
        ("currency", "eur".to_string()),
        ("automatic_payment_methods[enabled]", "true".to_string()),
        ("metadata[purpose]", "order".to_string()),
        ("metadata[customer_id]", customer_id_str),
        ("metadata[product_id]", product_id_str),
    ];
    if let Some(ref ev) = coupon_ev {
        form.push(("metadata[coupon]", ev.coupon.code.clone()));
    }

    let client = stripe_http_client()?;
    let resp = client
        .post("https://api.stripe.com/v1/payment_intents")
        .basic_auth(stripe_secret, Option::<&str>::None)
        .form(&form)
        .send()
        .await
        .map_err(|e| {
            tracing::error!("Stripe create payment intent request failed: {e}");
            ApiError::Internal("Payment provider unavailable".into())
        })?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        tracing::error!(%status, stripe_body = %body, "Stripe create payment intent error");
        return Err(ApiError::Internal("Failed to initialize payment".into()));
    }

    let body: Value = resp.json().await.map_err(|e| {
        tracing::error!("Failed to parse Stripe create payment intent response: {e}");
        ApiError::Internal("Invalid response from payment provider".into())
    })?;

    let client_secret = body["client_secret"].as_str().ok_or_else(|| {
        tracing::error!("Missing client_secret in Stripe create payment intent response");
        ApiError::Internal("Invalid response from payment provider".into())
    })?;
    let payment_intent_id = body["id"].as_str().ok_or_else(|| {
        tracing::error!("Missing id in Stripe create payment intent response");
        ApiError::Internal("Invalid response from payment provider".into())
    })?;

    if let (Some(code), Some(ev)) = (promo.as_deref(), coupon_ev.as_ref()) {
        // Re-check with the coupon locked and hold one use for this payment. If the last use
        // went in the meantime (or the coupon changed), the payment is cancelled again.
        let reserved: Result<(), ApiError> = async {
            let mut tx = state.db.begin().await?;
            let locked = crate::coupons::evaluate(&mut tx, code, auth.0.sub, &coupon_target, true).await?;
            if locked.discount_net != ev.discount_net {
                return Err(ApiError::BadRequest("This code just changed. Please try again.".into()));
            }
            crate::coupons::reserve(&mut tx, &locked, auth.0.sub, product.id, payment_intent_id).await?;
            tx.commit().await?;
            Ok(())
        }
        .await;
        if let Err(e) = reserved {
            cancel_payment_intent(stripe_secret, payment_intent_id).await;
            return Err(e);
        }
    }

    Ok(Json(json!({
        "client_secret": client_secret,
        "payment_intent_id": payment_intent_id,
        "discount_net": discount,
        "amount_cents": amount,
    })))
}

/// Cancels a payment intent; true when it is cancelled afterwards.
async fn cancel_payment_intent(stripe_secret: &str, pi_id: &str) -> bool {
    let Ok(pi_id) = validate_stripe_payment_intent_id(pi_id) else {
        return false;
    };
    let Ok(client) = stripe_http_client() else {
        return false;
    };
    match client
        .post(format!("https://api.stripe.com/v1/payment_intents/{pi_id}/cancel"))
        .basic_auth(stripe_secret, Option::<&str>::None)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => true,
        Ok(_) => {
            // Already cancelled counts as cancelled; anything else (paid, processing) does not.
            match client
                .get(format!("https://api.stripe.com/v1/payment_intents/{pi_id}"))
                .basic_auth(stripe_secret, Option::<&str>::None)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r
                    .json::<Value>()
                    .await
                    .ok()
                    .is_some_and(|v| v["status"].as_str() == Some("canceled")),
                _ => false,
            }
        }
        Err(e) => {
            tracing::warn!(pi_id = %pi_id, "cancel payment intent failed: {e}");
            false
        }
    }
}

/// Gives back uses held for payments that were not finished — both this customer's own open
/// holds and any expired holds for the same code — so abandoned checkouts do not lock a code
/// forever. A held use is ONLY marked `released` once Stripe confirms the PaymentIntent is
/// cancelled and can no longer be paid.
async fn release_open_reservations(state: &AppState, stripe_secret: &str, customer_id: Uuid, code: &str) {
    let rows: Vec<(Uuid, Option<String>)> = match sqlx::query_as(
        r#"SELECT r.id, r.payment_intent_id FROM coupon_redemptions r
             JOIN coupons c ON c.id = r.coupon_id
            WHERE upper(c.code) = $2
              AND r.status = 'reserved'
              AND (r.customer_id = $1 OR r.expires_at <= now())
            ORDER BY r.expires_at ASC
            LIMIT 25"#,
    )
    .bind(customer_id)
    .bind(code)
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("loading coupon reservations failed: {e}");
            return;
        }
    };
    for (id, pi) in rows {
        let cancelled = match pi.as_deref() {
            Some(pi) => cancel_payment_intent(stripe_secret, pi).await,
            None => true,
        };
        if cancelled {
            let _ = sqlx::query("UPDATE coupon_redemptions SET status = 'released' WHERE id = $1 AND status = 'reserved'")
                .bind(id)
                .execute(&state.db)
                .await;
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct PreviewCouponPayload {
    product_id: Uuid,
    promo_code: String,
    #[serde(default)]
    billing_cycle: Option<String>,
    #[serde(default)]
    config_options: Option<BTreeMap<String, u32>>,
    #[serde(default)]
    config: Option<Value>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CouponPreviewResponse {
    code: String,
    description: Option<String>,
    discount_type: vaultscope_db::models::CouponDiscountType,
    discount_value: Decimal,
    /// Net amount of the first invoice before the discount.
    subtotal_net: Decimal,
    discount_net: Decimal,
    total_net: Decimal,
    tax_amount: Decimal,
    total_gross: Decimal,
    /// `once`, `repeating` or `forever`.
    duration: String,
    /// For `repeating`: how many billing periods get the discount, including the first.
    duration_cycles: Option<i32>,
}

/// Checks a coupon code for an order and shows the price with the discount. Nothing is
/// reserved; the code is applied when the payment is started.
#[utoipa::path(
    post,
    path = "/coupon-preview",
    tag = "Storefront Orders",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = PreviewCouponPayload,
    responses(
        (status = 200, description = "Code is valid for this order", body = CouponPreviewResponse),
        (status = 400, description = "Code is not valid for this order", body = ErrorResponse),
        (status = 404, description = "Product not found", body = ErrorResponse)
    )
)]
pub(crate) async fn preview_coupon(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Json(payload): Json<PreviewCouponPayload>,
) -> Result<Json<CouponPreviewResponse>, ApiError> {
    crate::coupons::check_rate(auth.0.sub)?;
    let code = crate::coupons::normalize_code(&payload.promo_code)?;
    let product = sqlx::query_as::<_, vaultscope_db::models::Product>(
        "SELECT * FROM products WHERE id = $1 AND hidden = false",
    )
    .bind(payload.product_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("product not found".into()))?;
    let tax_policy = reliablesite_catalog::load_tax_policy(&state.db, &state.config).await;
    let cycle = extract_optional_string(
        payload.billing_cycle.as_deref(),
        payload.config.as_ref(),
        &["billing_cycle", "billingCycle"],
    );
    let form = crate::order_forms::load(&state, &product, cycle.as_deref(), false).await?;
    let extras = crate::order_forms::Priced::so_far(form, payload.config.as_ref())?;
    let subtotal_net = if product.provider == "reliablesite" {
        let pricing_policy = reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await;
        let opts = extract_config_options(payload.config_options.as_ref(), payload.config.as_ref());
        reliablesite_catalog::compute_quote_with_policy(
            &state.db,
            &product,
            cycle.as_deref(),
            opts.as_ref(),
            pricing_policy,
            &tax_policy,
        )
        .await?
        .subtotal_net
    } else {
        if trial_days(&state.db, auth.0.sub, &product).await? > 0 {
            return Err(ApiError::BadRequest("Codes can't be used on free trials.".into()));
        }
        product.price + product.setup_fee
    } + extras.recurring + extras.once;
    let target = crate::coupons::OrderTarget { product_id: product.id, category: &product.category, subtotal_net };
    let mut conn = state.db.acquire().await?;
    let ev = crate::coupons::evaluate(&mut conn, &code, auth.0.sub, &target, false).await?;
    let total_net_before_tax = (subtotal_net - ev.discount_net).max(Decimal::ZERO);
    let (total_net, tax_amount, total_gross, total_cents) =
        compute_order_totals_with_rate(total_net_before_tax, tax_policy.rate_percent);
    if total_cents > 0 && total_cents < 50 {
        return Err(ApiError::BadRequest(SUB_MINIMUM_MSG.into()));
    }
    Ok(Json(CouponPreviewResponse {
        code: ev.coupon.code.clone(),
        description: ev.coupon.description.clone(),
        discount_type: ev.coupon.discount_type.clone(),
        discount_value: ev.coupon.discount_value,
        subtotal_net: subtotal_net.round_dp(2),
        discount_net: ev.discount_net,
        total_net,
        tax_amount,
        total_gross,
        duration: ev.coupon.duration.clone(),
        duration_cycles: ev.coupon.duration_cycles,
    }))
}

#[derive(Deserialize, Serialize, ToSchema)]
#[schema(as = StorefrontPlaceOrder)]
pub(crate) struct PlaceOrder {
    product_id: Uuid,
    hostname: Option<String>,
    #[serde(skip_serializing)]
    payment_intent_id: Option<String>,
    /// Completes a checkout link created when an API key placed a paid order.
    #[serde(default, skip_serializing)]
    checkout_id: Option<Uuid>,
    partner_slug: Option<String>,
    config: Option<Value>,
    #[serde(default)]
    billing_cycle: Option<String>,
    #[serde(default)]
    config_options: Option<BTreeMap<String, u32>>,
    #[serde(default)]
    promo_code: Option<String>,
    #[serde(default)]
    order_notes: Option<String>,
    /// A saved start script (`GET /scripts`). A new VPS runs it when it starts for the first time.
    #[serde(default)]
    script_id: Option<Uuid>,
    /// Campaign that brought the customer (sent only with analytics consent).
    #[serde(default)]
    attribution: Option<crate::analytics::Attribution>,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
pub struct PlaceOrderResponse {
    pub service_id: Uuid,
    pub job_id: Uuid,
    pub status: String,
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Storefront Orders",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = PlaceOrder,
    responses(
        (status = 200, description = "Service order created and provisioning job queued", body = PlaceOrderResponse),
        (status = 400, description = "Invalid order, partner limit, or payment verification failed", body = ErrorResponse),
        (status = 404, description = "Product not found", body = ErrorResponse)
    )
)]
#[allow(clippy::type_complexity)]
pub(crate) async fn place_order(
    auth: AuthCustomer,
    State(state): State<AppState>,
    api_key: Option<axum::Extension<AuthenticatedApiKey>>,
    Json(payload): Json<PlaceOrder>,
) -> Result<Json<Value>, ApiError> {
    let product = sqlx::query_as::<_, vaultscope_db::models::Product>(
        "SELECT * FROM products WHERE id = $1 AND hidden = false",
    )
    .bind(payload.product_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("product not found".into()))?;

    if let Some(axum::Extension(ref key)) = api_key {
        if !may_order_category(&key.scopes, &product.category, &product.provider) {
            return Err(ApiError::ForbiddenMsg(
                "This API key may only order OCD products. Grant `orders:create` to order other products.".into(),
            ));
        }
        if payload.checkout_id.is_some() {
            return Err(ApiError::ForbiddenMsg(
                "Checkout links are completed in the browser, not with an API key.".into(),
            ));
        }
        // Keys never pay: a paid order always becomes a checkout link a person reviews.
        if payload.payment_intent_id.is_some() {
            return Err(ApiError::ForbiddenMsg(
                "API keys cannot attach payments. Omit payment_intent_id; paid orders return a checkout link.".into(),
            ));
        }
    }

    // A checkout link (created for an API-key order) must belong to this customer,
    // be pending and unexpired, and refer to the same product.
    if let Some(checkout_id) = payload.checkout_id {
        let row: Option<(Uuid, String, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT product_id, status, expires_at FROM order_checkouts WHERE id = $1 AND customer_id = $2",
        )
        .bind(checkout_id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?;
        match row {
            None => return Err(ApiError::NotFound("checkout not found".into())),
            Some((pid, status, expires_at)) => {
                if pid != product.id {
                    return Err(ApiError::BadRequest("Checkout does not match this product".into()));
                }
                if status != "pending" || expires_at <= chrono::Utc::now() {
                    return Err(ApiError::BadRequest(
                        "This checkout link has already been used or has expired".into(),
                    ));
                }
            }
        }
    }

    if product.stock == 0 {
        return Err(ApiError::BadRequest(
            "Selected product is currently out of stock".into(),
        ));
    }

    // Bind partner_slug strictly to payload.product_id AND active = true;
    // never increment conversions before full validation & final transaction commit.
    let (
        partner_id,
        partner_trial_override,
        partner_trial_quota_override,
        partner_quota_override,
        partner_limit_one_per_user,
        partner_ocd_egg_uuid,
        partner_ocd_template_slug,
        partner_addon_grant,
    ): (
        Option<Uuid>,
        Option<i32>,
        Option<i32>,
        Option<i32>,
        Option<bool>,
        Option<String>,
        Option<String>,
        Option<(String, i32)>,
    ) = if let Some(slug) = payload
        .partner_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let row: Option<(
            Uuid,
            Option<i32>,
            Option<i32>,
            Option<i32>,
            bool,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<i32>,
        )> = sqlx::query_as(
            "SELECT id, trial_days_override, trial_quota_gb_override, quota_gb_override, limit_one_per_user, ocd_egg_uuid, ocd_template_slug, addon_grant_type, addon_grant_months FROM partners WHERE LOWER(slug) = LOWER($1) AND product_id = $2 AND active = true",
        )
        .bind(slug)
        .bind(product.id)
        .fetch_optional(&state.db)
        .await?;

        match row {
            Some((pid, trial, t_quota, quota, limit, egg_uuid, tpl_slug, grant_type, grant_months)) => (
                Some(pid),
                trial,
                t_quota,
                quota,
                Some(limit),
                egg_uuid.filter(|s| !s.trim().is_empty()),
                tpl_slug.filter(|s| !s.trim().is_empty()),
                match (grant_type, grant_months) {
                    (Some(t), Some(m)) if t == "ocd_domain" && (1..=12).contains(&m) => Some((t, m)),
                    _ => None,
                },
            ),
            None => (None, None, None, None, None, None, None, None),
        }
    } else {
        (None, None, None, None, None, None, None, None)
    };

    // A partner's offer is refused below if it is not the first one. The shop's own product costs its price then.
    let effective_trial_days = match partner_id {
        Some(_) => partner_trial_override.or(product.trial_days),
        None => Some(trial_days(&state.db, auth.0.sub, &product).await?),
    };

    let promo_code = extract_optional_string(
        payload.promo_code.as_deref(),
        payload.config.as_ref(),
        &["promo_code", "promoCode"],
    );
    if let Some(ref pc) = promo_code {
        if pc.len() > 64 {
            return Err(ApiError::BadRequest(
                "promo_code must be at most 64 characters".into(),
            ));
        }
    }
    let order_notes = extract_optional_string(
        payload.order_notes.as_deref(),
        payload.config.as_ref(),
        &["order_notes", "orderNotes"],
    );
    if let Some(ref notes) = order_notes {
        if notes.len() > 2000 {
            return Err(ApiError::BadRequest(
                "order_notes must be at most 2,000 characters".into(),
            ));
        }
    }

    let script = match payload.script_id {
        Some(_) if product.provider != "hetzner_cloud" => return Err(ApiError::BadRequest("Only a VPS can run a start script.".into())),
        Some(id) => match super::ssh_keys::chosen_script(&state, auth.0.sub, id).await {
            Ok(script) => Some(script),
            // It was deleted while the customer paid. The server is theirs all the same.
            Err(ApiError::NotFound(_)) if payload.payment_intent_id.is_some() => {
                tracing::warn!("a paid order goes on without its start script {id}, which is gone");
                None
            }
            Err(e) => return Err(e),
        },
        None => None,
    };

    let pricing_policy = reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await;
    let tax_policy = reliablesite_catalog::load_tax_policy(&state.db, &state.config).await;

    let is_reliablesite = product.provider == "reliablesite";
    let has_trial = !is_reliablesite && effective_trial_days.unwrap_or(0) > 0;
    let cycle = extract_optional_string(
        payload.billing_cycle.as_deref(),
        payload.config.as_ref(),
        &["billing_cycle", "billingCycle"],
    );
    let form = crate::order_forms::load(&state, &product, cycle.as_deref(), has_trial).await?;
    let extras = crate::order_forms::Priced::of(form, payload.config.as_ref())?;
    let rs_quote = if is_reliablesite {
        let opts = extract_config_options(payload.config_options.as_ref(), payload.config.as_ref());
        let q = reliablesite_catalog::compute_quote_with_policy(
            &state.db,
            &product,
            cycle.as_deref(),
            opts.as_ref(),
            pricing_policy,
            &tax_policy,
        )
        .await?;

        let current_stock = resolve_reliablesite_stock(&state, &q).await?;
        if current_stock < 1 {
            return Err(ApiError::BadRequest(
                "Selected dedicated server is currently out of stock".into(),
            ));
        }
        Some(q)
    } else {
        None
    };

    let (plan_recurring, plan_setup, period_days) = if let Some(ref q) = rs_quote {
        (q.recurring_net, q.setup_fee_net, q.period_days)
    } else {
        (product.price, product.setup_fee, crate::order_forms::period_days(&product))
    };
    let (recurring_net, setup_fee_net) = (plan_recurring + extras.recurring, plan_setup + extras.once);
    let subtotal_net = recurring_net + setup_fee_net;

    // Coupon. A payment started with a code carries a reservation (its discount is what the
    // customer paid). Without a payment the code is checked now, and again with the coupon
    // locked inside the order transaction.
    let order_pi = payload
        .payment_intent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_stripe_payment_intent_id)
        .transpose()?
        .map(str::to_string);
    let coupon_target = crate::coupons::OrderTarget {
        product_id: product.id,
        category: &product.category,
        subtotal_net,
    };
    let coupon_reservation = match order_pi.as_deref() {
        Some(pi) => {
            let mut conn = state.db.acquire().await?;
            crate::coupons::find_reservation(&mut conn, pi, auth.0.sub, product.id, false).await?
        }
        None => None,
    };
    // A code sent with a payment that was started without it is ignored: the full price was paid.
    let coupon_eval = match (&promo_code, order_pi.is_some()) {
        (Some(code), false) => {
            if has_trial {
                return Err(ApiError::BadRequest("Codes can't be used on free trials.".into()));
            }
            crate::coupons::check_rate(auth.0.sub)?;
            let mut conn = state.db.acquire().await?;
            Some(crate::coupons::evaluate(&mut conn, code, auth.0.sub, &coupon_target, false).await?)
        }
        _ => None,
    };
    let coupon_discount = coupon_reservation
        .as_ref()
        .map(|r| r.discount_net.min(subtotal_net.round_dp(2)))
        .or_else(|| coupon_eval.as_ref().map(|e| e.discount_net))
        .unwrap_or(Decimal::ZERO);
    let charged_net = (subtotal_net - coupon_discount).max(Decimal::ZERO);
    // A coupon reservation belongs to a paid PaymentIntent; never let it make a
    // cheaper or trial order free and skip Stripe verification and mark_applied. Nor may a payment
    // for a large order bring the code to one that is too small for it.
    let too_small = |c: &vaultscope_db::models::Coupon| c.min_order_net.is_some_and(|min| subtotal_net < min);
    if coupon_reservation.as_ref().is_some_and(|r| has_trial || charged_net <= Decimal::ZERO || too_small(&r.coupon)) {
        return Err(ApiError::BadRequest(
            "This payment was started for a different order. Please start checkout again.".into(),
        ));
    }

    let (invoice_subtotal, invoice_tax_amount, invoice_total, total_cents) =
        compute_order_totals_with_rate(charged_net, tax_policy.rate_percent);
    if coupon_discount > Decimal::ZERO && total_cents > 0 && total_cents < 50 {
        return Err(ApiError::BadRequest(SUB_MINIMUM_MSG.into()));
    }

    let is_storage = product.category.to_lowercase().contains("sftp")
        || product.category.to_lowercase().contains("storage")
        || product.name.to_lowercase().contains("sftp")
        || product.provider == "sftpgo";

    let is_free = has_trial || charged_net <= Decimal::ZERO;
    let is_trial = has_trial || (is_storage && subtotal_net <= Decimal::ZERO);

    // Fast-fail limit check before calling Stripe (re-verified atomically inside transaction below)
    let is_single_claim_limited = partner_limit_one_per_user.unwrap_or(true);
    if is_trial && is_single_claim_limited {
        if had_trial(&state.db, auth.0.sub).await? {
            return Err(ApiError::BadRequest(
                "This partner campaign can only be claimed once per user. You have already claimed a promotional trial.".into(),
            ));
        }
    }

    // API keys cannot confirm a card payment. For paid orders they get a checkout
    // link the customer opens in the browser; provisioning starts after payment.
    if !is_free && payload.payment_intent_id.is_none() {
        if let Some(axum::Extension(ref key)) = api_key {
            // Housekeeping and abuse limit: drop stale checkouts, cap open ones per account.
            sqlx::query(
                r#"DELETE FROM order_checkouts
                   WHERE customer_id = $1
                     AND status <> 'completed'
                     AND expires_at < now() - interval '7 days'"#,
            )
            .bind(auth.0.sub)
            .execute(&state.db)
            .await?;
            let open: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM order_checkouts WHERE customer_id = $1 AND status = 'pending' AND expires_at > now()",
            )
            .bind(auth.0.sub)
            .fetch_one(&state.db)
            .await?;
            if open >= MAX_OPEN_CHECKOUTS {
                return Err(ApiError::BadRequest(format!(
                    "Too many open checkout links ({MAX_OPEN_CHECKOUTS}). Pay or let some expire before ordering again."
                )));
            }
            let checkout_id = Uuid::now_v7();
            let expires_at = chrono::Utc::now() + chrono::Duration::hours(24);
            let stored = serde_json::to_value(&payload)
                .map_err(|e| ApiError::Internal(format!("serialize checkout payload: {e}")))?;
            sqlx::query(
                r#"INSERT INTO order_checkouts
                     (id, customer_id, api_key_id, product_id, payload, total_net, total_gross, expires_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
            )
            .bind(checkout_id)
            .bind(auth.0.sub)
            .bind(key.key_id)
            .bind(product.id)
            .bind(&stored)
            .bind(invoice_subtotal)
            .bind(invoice_total)
            .bind(expires_at)
            .execute(&state.db)
            .await?;
            let base = state.config.storefront_url.trim_end_matches('/');
            return Err(ApiError::PaymentRequired(json!({
                "status": "payment_required",
                "error": "Payment required. Open checkout_url in a browser to pay; provisioning starts after payment.",
                "checkout_id": checkout_id,
                "checkout_url": format!("{base}/dashboard/checkout/{checkout_id}"),
                "product": { "id": product.id, "name": product.name },
                "amount_net": invoice_subtotal,
                "amount_gross": invoice_total,
                "currency": "EUR",
                "expires_at": expires_at,
            })));
        }
    }

    let verified_payment_intent_id: Option<String> = if is_free {
        None
    } else {
        let raw_pi = payload.payment_intent_id.as_deref().ok_or_else(|| {
            ApiError::BadRequest("payment_intent_id required for paid services".into())
        })?;
        let pi_id = validate_stripe_payment_intent_id(raw_pi)?.to_string();

        // 1. Fast-fail check that the payment intent has not been redeemed in services or invoices
        let existing_service: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM services WHERE stripe_payment_intent_id = $1")
                .bind(&pi_id)
                .fetch_optional(&state.db)
                .await?;

        if existing_service.is_some() {
            return Err(ApiError::BadRequest(
                "This payment intent has already been used".into(),
            ));
        }

        let existing_invoice: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM invoices WHERE stripe_payment_intent_id = $1")
                .bind(&pi_id)
                .fetch_optional(&state.db)
                .await?;

        if existing_invoice.is_some() {
            return Err(ApiError::BadRequest(
                "This payment intent has already been used".into(),
            ));
        }

        // 2. Verify with Stripe API (fail-closed for paid services)
        let stripe_secret = state.config.stripe_secret_key.as_deref().ok_or_else(|| {
            ApiError::Internal("Payment processing is not configured for paid services.".into())
        })?;

        let client = stripe_http_client()?;
        let resp = client
            .get(format!("https://api.stripe.com/v1/payment_intents/{}", pi_id))
            .basic_auth(stripe_secret, Option::<&str>::None)
            .send()
            .await
            .map_err(|e| {
                tracing::error!(pi_id = %pi_id, "Stripe verification request failed: {e}");
                ApiError::Internal("Payment verification failed".into())
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            tracing::error!(pi_id = %pi_id, %status, stripe_body = %err_text, "Stripe verification error");
            return Err(ApiError::BadRequest(
                "Invalid or unverified payment intent".into(),
            ));
        }

        let pi_data: Value = resp.json().await.map_err(|e| {
            tracing::error!(pi_id = %pi_id, "Failed to parse Stripe verification response: {e}");
            ApiError::Internal("Invalid response from payment provider".into())
        })?;

        verify_order_stripe_pi_response(&pi_data, auth.0.sub, product.id, total_cents.max(50))?;

        Some(pi_id)
    };

    // Never accept customer-supplied promo_code for ReliableSite reseller orders;
    // always resolve reseller_promo_code server-side from reliablesite_servers.
    let reseller_promo: Option<String> = if let Some(ref q) = rs_quote {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT reseller_promo_code FROM reliablesite_servers WHERE product_id = $1",
        )
        .bind(q.reliablesite_product_id)
        .fetch_optional(&state.db)
        .await?
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    } else {
        None
    };

    let service_id = Uuid::now_v7();
    let hostname = match payload.hostname.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        Some(raw_host) => {
            if raw_host.len() > 253
                || !raw_host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                || raw_host.starts_with('-')
                || raw_host.ends_with('-')
                || raw_host.starts_with('.')
                || raw_host.ends_with('.')
                || raw_host.contains("..")
            {
                return Err(ApiError::BadRequest(
                    "Invalid hostname format (must be a valid RFC 1123 hostname up to 253 characters)".into(),
                ));
            }
            raw_host.to_string()
        }
        None => {
            if is_storage {
                "sftp.vaultscope.de".to_string()
            } else {
                // The id is a UUIDv7: its first characters are a timestamp shared by every
                // order in the same minute, so use its random tail to keep hostnames unique.
                format!("srv-{}", &service_id.simple().to_string()[20..])
            }
        }
    };

    let trial_days_count = if has_trial {
        effective_trial_days.unwrap() as i64
    } else {
        30
    };

    let (initial_price, next_due, trial_ends_at) = if is_trial {
        let expiry = chrono::Utc::now() + chrono::Duration::days(trial_days_count);
        (Decimal::ZERO, Some(expiry), Some(expiry))
    } else {
        (
            recurring_net,
            Some(chrono::Utc::now() + chrono::Duration::days(period_days)),
            None,
        )
    };

    let effective_trial_quota_gb = partner_trial_quota_override
        .or(product.trial_quota_gb)
        .unwrap_or(25);

    let effective_post_trial_quota_gb = partner_quota_override
        .or(product.quota_gb)
        .or_else(|| {
            product
                .specs
                .get("storage_gb")
                .and_then(|v| v.as_i64())
                .map(|v| v as i32)
        })
        .unwrap_or(150);

    let current_quota_gb = if is_trial {
        effective_trial_quota_gb
    } else {
        effective_post_trial_quota_gb
    };

    let quota_size: u64 = if is_storage {
        (current_quota_gb as u64) * 1024 * 1024 * 1024
    } else {
        0_u64
    };

    let mut sanitized_rs_config = sanitize_reliablesite_config(payload.config.as_ref());
    if let Some(obj) = sanitized_rs_config.as_mut().and_then(|v| v.as_object_mut()) {
        obj.remove("order_form");
        extras.write_to(obj);
    }

    let mut sanitized_config_value = payload.config.clone().unwrap_or_else(|| json!({}));
    if let Some(obj) = sanitized_config_value.as_object_mut() {
        obj.remove("provider");
        obj.remove("raw_response");
        // Only the server says what was asked and what it costs.
        obj.remove("order_form");
        extras.write_to(obj);
    }

    let mut initial_service_config = if let Some(ref q) = rs_quote {
        json!({
            "billing_cycle": q.billing_cycle,
            "config_options": q.validated_config_options,
            "setup_fee": setup_fee_net,
            "quote_line_items": q.line_items,
            "promo_code": reseller_promo,
            "order_notes": order_notes,
        })
    } else {
        sanitized_config_value.clone()
    };

    let job_id = Uuid::now_v7();
    let custom_image = Some(&sanitized_config_value)
        .and_then(|c| c.get("image").or_else(|| c.get("os_image")))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        // Names from before are still understood: `almalinux-9` is `alma-9` now.
        .map(vaultscope_connectors::hetzner_cloud::image_name);
    if let Some(img) = &custom_image {
        let server_type = product.specs.get("server_type").and_then(|v| v.as_str()).unwrap_or("");
        let architecture = crate::servers::architecture_of(server_type);
        if !crate::servers::order_systems(&state, architecture).await.iter().any(|s| s.id == *img) {
            return Err(ApiError::BadRequest(format!(
                "Unsupported OS image '{}'",
                img
            )));
        }
    }
    let custom_image = custom_image
        .as_deref()
        .or_else(|| product.specs.get("image").and_then(|v| v.as_str()))
        .unwrap_or("ubuntu-24.04");

    // The place is up to the customer only if the form of the product asks for it.
    let chosen_location = extras.answers.iter().find(|a| a.key == "location").map(|a| a.value.as_str());

    let mut provision_payload = if is_storage {
        serde_json::json!({
            "name": hostname,
            "quota_size": quota_size,
            "extra": {
                "customer_id": auth.0.sub.to_string(),
                "is_trial": is_trial,
                "quota_size": quota_size,
                "specs": product.specs,
                "config": sanitized_config_value
            }
        })
    } else if let Some(ref q) = rs_quote {
        serde_json::json!({
            "server_type": q.reliablesite_product_id.to_string(),
            "location": product.specs.get("location").and_then(|v| v.as_str()).unwrap_or("NL"),
            "image": custom_image,
            "ssh_keys": [],
            "name": hostname,
            "extra": {
                "customer_id": auth.0.sub.to_string(),
                "reliablesite_product_id": q.reliablesite_product_id,
                "billing_cycle": q.billing_cycle,
                "config_options": q.validated_config_options,
                "promo_code": reseller_promo,
                "order_notes": order_notes,
                "idempotency_key": service_id.to_string(),
                "cpu": product.specs.get("cpu"),
                "ram": product.specs.get("ram"),
                "disk": product.specs.get("disk"),
                "specs": product.specs,
                "config": sanitized_rs_config
            }
        })
    } else {
        serde_json::json!({
            "server_type": product.specs.get("server_type").and_then(|v| v.as_str()).unwrap_or("cx22"),
            "location": chosen_location.or_else(|| product.specs.get("location").and_then(|v| v.as_str())).unwrap_or("fsn1"),
            "image": custom_image,
            "ssh_keys": [],
            "name": hostname,
            "extra": {
                "customer_id": auth.0.sub.to_string(),
                "specs": product.specs,
                "config": sanitized_config_value
            }
        })
    };

    if let Some(script) = script {
        let sealed = vaultscope_common::crypto::encrypt_secret_string(&state.config.encryption_key_bytes(), &script).map_err(|e| ApiError::Internal(format!("start script: {e}")))?;
        provision_payload["extra"]["user_data"] = sealed.into();
    }

    // Eggs for the order-time settings check, fetched before the transaction so no network
    // call happens while the product row is locked.
    let prefetched_eggs = if matches!(product.category.to_lowercase().as_str(), "odp" | "ocd")
        || product.provider == "ocd_engine"
    {
        crate::routes::storefront::ocd::prefetch_eggs_for_order(&state).await
    } else {
        None
    };

    // Execute all order state mutations in one atomic SQL transaction
    let mut tx = state.db.begin().await?;

    // Lock customer row to serialize concurrent trial/order claims by this customer
    let customer_exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM customers WHERE id = $1 FOR UPDATE")
            .bind(auth.0.sub)
            .fetch_optional(&mut *tx)
            .await?;
    if customer_exists.is_none() {
        return Err(ApiError::Unauthorized);
    }

    // Lock product row and decrement stock atomically for limited-stock products
    let locked_stock: i32 = sqlx::query_scalar(
        "SELECT stock FROM products WHERE id = $1 AND hidden = false FOR UPDATE",
    )
    .bind(product.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound("product not found".into()))?;

    if locked_stock == 0 {
        return Err(ApiError::BadRequest(
            "Selected product is currently out of stock".into(),
        ));
    }
    if locked_stock > 0 {
        let updated_stock: Option<i32> = sqlx::query_scalar(
            "UPDATE products SET stock = stock - 1, updated_at = now() WHERE id = $1 AND stock >= 1 RETURNING stock",
        )
        .bind(product.id)
        .fetch_optional(&mut *tx)
        .await?;

        if updated_stock.is_none() {
            return Err(ApiError::BadRequest(
                "Selected product is currently out of stock".into(),
            ));
        }
    }

    // Re-check single-trial limit atomically inside transaction
    if is_trial && is_single_claim_limited {
        if had_trial(&mut *tx, auth.0.sub).await? {
            return Err(ApiError::BadRequest(
                "This partner campaign can only be claimed once per user. You have already claimed a promotional trial.".into(),
            ));
        }
    }

    if let Some(pid) = partner_id {
        if is_single_claim_limited {
            let partner_claims: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM services WHERE customer_id = $1 AND partner_id = $2",
            )
            .bind(auth.0.sub)
            .bind(pid)
            .fetch_one(&mut *tx)
            .await?;

            if partner_claims >= 1 {
                return Err(ApiError::BadRequest(
                    "This partner campaign can only be claimed once per user.".into(),
                ));
            }
        }
    }

    if product.user_limit > 0 {
        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM services WHERE customer_id = $1 AND product_id = $2 AND status != 'terminated'",
        )
        .bind(auth.0.sub)
        .bind(product.id)
        .fetch_one(&mut *tx)
        .await?;

        if active_count >= product.user_limit as i64 {
            return Err(ApiError::BadRequest(
                "Product purchase limit reached for this account".into(),
            ));
        }
    }

    if let Some(ref pi_id) = verified_payment_intent_id {
        let used_in_services: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM services WHERE stripe_payment_intent_id = $1")
                .bind(pi_id)
                .fetch_optional(&mut *tx)
                .await?;
        if used_in_services.is_some() {
            return Err(ApiError::BadRequest(
                "This payment intent has already been used".into(),
            ));
        }

        let used_in_invoices: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM invoices WHERE stripe_payment_intent_id = $1")
                .bind(pi_id)
                .fetch_optional(&mut *tx)
                .await?;
        if used_in_invoices.is_some() {
            return Err(ApiError::BadRequest(
                "This payment intent has already been used".into(),
            ));
        }
    }

    let waiting_note = extras.waits().then(|| format!("We still need a few details from you: {}.", crate::order_forms::names(&extras.open)));
    let initial_order_state = if waiting_note.is_some() {
        "action_required"
    } else if verified_payment_intent_id.is_some() {
        "payment_received"
    } else {
        "provisioning"
    };
    let initial_order_state_note: Option<&str> = if waiting_note.is_some() {
        waiting_note.as_deref()
    } else if product.provider == "reliablesite" {
        Some("Queued for dedicated hardware provisioning (regularly up to 7 business days after payment).")
    } else {
        None
    };

    let mut ocd_template_slug: Option<String> = payload
        .config
        .as_ref()
        .and_then(|c| c.get("app_slug").or_else(|| c.get("ocd_template_slug")))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);

    if let Some(ref locked_tpl) = partner_ocd_template_slug {
        let locked_lower = locked_tpl.trim().to_lowercase();
        if let Some(ref requested) = ocd_template_slug {
            if requested != &locked_lower {
                return Err(ApiError::BadRequest(
                    "This partner campaign is restricted to a specific OCD application/egg.".into(),
                ));
            }
        }
        ocd_template_slug = Some(locked_lower);
    }

    let ocd_group_id: Option<Uuid> = payload
        .config
        .as_ref()
        .and_then(|c| c.get("ocd_group_id").or_else(|| c.get("group_id")))
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s.trim()).ok());

    let mut ocd_target_node_id: Option<Uuid> = payload
        .config
        .as_ref()
        .and_then(|c| c.get("ocd_target_node_id").or_else(|| c.get("target_node_id")))
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s.trim()).ok());

    if let Some(gid) = ocd_group_id {
        let owns_group: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM ocd_groups WHERE id = $1 AND customer_id = $2)",
        )
        .bind(gid)
        .bind(auth.0.sub)
        .fetch_one(&mut *tx)
        .await?;
        if !owns_group {
            return Err(ApiError::BadRequest("Invalid OCD application group".into()));
        }
    }

    if let Some(nid) = ocd_target_node_id {
        let owns_node: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM ocd_target_nodes WHERE id = $1 AND customer_id = $2)",
        )
        .bind(nid)
        .bind(auth.0.sub)
        .fetch_one(&mut *tx)
        .await?;
        if !owns_node {
            return Err(ApiError::BadRequest("Invalid target VPS node".into()));
        }
    }

    let is_ocd = matches!(product.category.to_lowercase().as_str(), "odp" | "ocd")
        || product.provider == "ocd_engine"
        || ocd_template_slug.is_some();

    // Enforce License Compliance Guard on Managed OCD Cloud orders & resolve Docker image + category for Pelican
    let mut resolved_ocd_docker_image: Option<String> = None;
    let mut resolved_ocd_app_category: Option<String> = None;
    let mut resolved_ocd_pelican_egg_uuid: Option<String> = None;
    let mut resolved_ocd_pelican_egg_id: Option<i64> = None;
    let mut resolved_ocd_app_version: Option<String> = None;
    // Game servers: the template's port plan and rules (compose_template.game).
    let mut resolved_game_meta: Option<Value> = None;
    if is_ocd {
        if product.provider == "ocd_engine" {
            // Managed Pelican Cloud containers always run on VaultScope's managed cluster
            ocd_target_node_id = None;
        }
        let is_managed_cloud = ocd_target_node_id.is_none() || product.provider == "ocd_engine";
        let has_non_null_compose = payload
            .config
            .as_ref()
            .and_then(|c| c.get("custom_compose_yaml"))
            .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()));
        let has_custom_compose =
            ocd_template_slug.as_deref() == Some("custom-compose") || has_non_null_compose;
        if has_custom_compose && is_managed_cloud {
            return Err(ApiError::BadRequest(
                "Custom multi-container docker-compose.yml requires your own BYO VPS execution target. Managed VaultScope OCD Cloud supports single-container Pelican Eggs only."
                    .into(),
            ));
        }

        let mut active_template: Option<vaultscope_db::models::OcdAppTemplate> = None;
        let fetched_template: Option<vaultscope_db::models::OcdAppTemplate> =
            match ocd_template_slug.as_deref() {
                None => {
                    if let Some(ref egg_uuid) = partner_ocd_egg_uuid {
                        let tpl: Option<vaultscope_db::models::OcdAppTemplate> = sqlx::query_as(
                            "SELECT * FROM ocd_app_templates
                             WHERE LOWER(COALESCE(compose_template->>'pelican_egg_uuid', '')) = LOWER($1)
                             ORDER BY created_at ASC
                             LIMIT 1",
                        )
                        .bind(egg_uuid)
                        .fetch_optional(&state.db)
                        .await?;
                        if tpl.is_none() && is_managed_cloud {
                            return Err(ApiError::BadRequest(
                                "This partner campaign's OCD egg has no compliant catalog template for Managed OCD Cloud.".into(),
                            ));
                        }
                        if let Some(ref t) = tpl {
                            ocd_template_slug = Some(t.slug.clone());
                        }
                        tpl
                    } else {
                        if is_managed_cloud {
                            return Err(ApiError::BadRequest(
                                "Managed OCD Cloud orders require a valid ocd_template_slug."
                                    .into(),
                            ));
                        }
                        None
                    }
                }
                Some("custom-compose") => {
                    // Already validated above for BYO VPS nodes
                    None
                }
                Some(slug) => {
                    let tpl: Option<vaultscope_db::models::OcdAppTemplate> =
                        sqlx::query_as("SELECT * FROM ocd_app_templates WHERE slug = $1")
                            .bind(slug)
                            .fetch_optional(&state.db)
                            .await?;
                    let Some(t) = tpl else {
                        return Err(ApiError::BadRequest(
                            "Selected OCD application template was not found.".into(),
                        ));
                    };
                    if let Some(ref partner_egg) = partner_ocd_egg_uuid {
                        let tpl_egg = t
                            .compose_template
                            .get("pelican_egg_uuid")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .unwrap_or("");
                        if !tpl_egg.eq_ignore_ascii_case(partner_egg.trim()) {
                            return Err(ApiError::BadRequest(
                                "Selected OCD template does not match the partner campaign egg."
                                    .into(),
                            ));
                        }
                    }
                    Some(t)
                }
            };

        if let Some(t) = fetched_template {
            check_app_order(&state, auth.0.sub, &product, &t, payload.config.as_ref(), is_managed_cloud).await?;
            if crate::routes::storefront::ocd::is_game_template(&t) {
                resolved_game_meta = Some(t.compose_template.get("game").cloned().unwrap_or_else(|| json!({})));
            }
            // New servers get the latest version: the newest runtime image, or the latest release
            // for apps on the VaultScope Apps egg.
            // Game types can pin a runtime (modpacks built for 1.21 need Java 21, not the newest).
            let pinned_game_image = t
                .compose_template
                .pointer("/game/docker_image")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            resolved_ocd_docker_image = Some(pinned_game_image.unwrap_or_else(|| {
                crate::ocd_versions::newest_image_for_template(&t, prefetched_eggs.as_deref().unwrap_or(&[]))
                    .unwrap_or_else(|| format!("{}:{}", t.image_repo, t.default_tag))
            }));
            if matches!(crate::ocd_versions::source_of(&t), crate::ocd_versions::VersionSource::Release { .. }) {
                resolved_ocd_app_version = crate::ocd_versions::latest_releases(&state.db).await.remove(&t.slug);
            }
            resolved_ocd_app_category = Some(t.category.clone());
            resolved_ocd_pelican_egg_uuid = t
                .compose_template
                .get("pelican_egg_uuid")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            resolved_ocd_pelican_egg_id = t
                .compose_template
                .get("pelican_egg_id")
                .and_then(|v| v.as_i64());
            active_template = Some(t);
        }

        let sanitized_env = crate::routes::storefront::ocd::sanitize_ocd_order_env(
            payload.config.as_ref().and_then(|c| c.get("env")),
            active_template.as_ref(),
            ocd_template_slug.as_deref() == Some("custom-compose"),
        )?;

        // Check the values against the egg's own rules now, before payment, using the eggs
        // fetched before the transaction opened (no network I/O while rows are locked).
        if is_managed_cloud {
            crate::routes::storefront::ocd::check_order_env_against_eggs(
                prefetched_eggs.as_deref(),
                partner_ocd_egg_uuid.as_deref().or(resolved_ocd_pelican_egg_uuid.as_deref()),
                resolved_ocd_pelican_egg_id,
                ocd_template_slug.as_deref().unwrap_or(""),
                &sanitized_env,
                resolved_ocd_docker_image.as_deref(),
            )?;
        }
        if let Some(obj) = sanitized_config_value.as_object_mut() {
            obj.insert("env".to_string(), Value::Object(sanitized_env));
            if let Some(ref slug) = ocd_template_slug {
                obj.insert("app_slug".to_string(), Value::String(slug.clone()));
            }
            obj.remove("category");
        }
        if let Some(extra_obj) = provision_payload
            .get_mut("extra")
            .and_then(|v| v.as_object_mut())
        {
            extra_obj.insert("config".to_string(), sanitized_config_value.clone());
        }
        if rs_quote.is_none() {
            initial_service_config = sanitized_config_value.clone();
        }
    }

    let customer_username: Option<String> =
        sqlx::query_scalar("SELECT username FROM customers WHERE id = $1")
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .flatten();

    if is_ocd {
        if let Some(extra_obj) = provision_payload
            .get_mut("extra")
            .and_then(|v| v.as_object_mut())
        {
            extra_obj.insert(
                "customer_email".to_string(),
                Value::String(auth.0.email.clone()),
            );
            extra_obj.insert(
                "customer_username".to_string(),
                Value::String(
                    customer_username
                        .unwrap_or_else(|| auth.0.email.split('@').next().unwrap_or("vsuser").to_string()),
                ),
            );
            if let Some(img) = resolved_ocd_docker_image {
                extra_obj.insert("docker_image".to_string(), Value::String(img));
            }
            if let Some(v) = resolved_ocd_app_version {
                extra_obj.insert("app_version".to_string(), Value::String(v));
            }
            if let Some(cat) = resolved_ocd_app_category {
                extra_obj.insert("app_category".to_string(), Value::String(cat));
            }
            if let Some(egg_uuid) = partner_ocd_egg_uuid.or(resolved_ocd_pelican_egg_uuid) {
                extra_obj.insert("pelican_egg_uuid".to_string(), Value::String(egg_uuid));
            }
            if let Some(egg_id) = resolved_ocd_pelican_egg_id {
                extra_obj.insert("pelican_egg_id".to_string(), Value::Number(egg_id.into()));
            }
            // Ports come from the pool for this kind of service (managed in CAMOS).
            let purpose = if resolved_game_meta.is_some() { "games" } else { "apps" };
            let pools = crate::routes::admin::ports::pools_for_purpose(&state.db, purpose).await?;
            extra_obj.insert("port_pools".to_string(), json!(pools));
            if let Some(meta) = resolved_game_meta.take() {
                extra_obj.insert("game".to_string(), meta);
            }
        }
    }

    if let Some(record) = extras.record() {
        if let Some(obj) = initial_service_config.as_object_mut() {
            if rs_quote.is_some() {
                extras.write_to(obj);
            }
            obj.insert("order_form".to_string(), record);
        }
    }
    if extras.waits() {
        crate::order_forms::hold(&mut provision_payload);
    }

    let service_display_name = if let Some(ref slug) = ocd_template_slug {
        format!("{} ({})", product.name, slug)
    } else {
        product.name.clone()
    };

    sqlx::query(
        r#"INSERT INTO services (
               id, customer_id, product_id, name, hostname, price, status, next_due,
               stripe_payment_intent_id, is_trial, trial_ends_at, partner_id, quota_gb,
               config, order_state, order_state_note, order_state_updated_at,
               ocd_group_id, ocd_template_slug, ocd_target_node_id
           )
           VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9, $10, $11, $12, $13, $14, $15, now(), $16, $17, $18)"#,
    )
    .bind(service_id)
    .bind(auth.0.sub)
    .bind(product.id)
    .bind(&service_display_name)
    .bind(&hostname)
    .bind(initial_price)
    .bind(next_due)
    .bind(&verified_payment_intent_id)
    .bind(is_trial)
    .bind(trial_ends_at)
    .bind(partner_id)
    .bind(current_quota_gb)
    .bind(&initial_service_config)
    .bind(initial_order_state)
    .bind(initial_order_state_note)
    .bind(ocd_group_id)
    .bind(ocd_template_slug)
    .bind(ocd_target_node_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            ApiError::BadRequest("This payment intent has already been used".into())
        } else {
            ApiError::from(e)
        }
    })?;

    // Create paid invoice and line items atomically if payment occurred
    let mut order_invoice_id: Option<Uuid> = None;
    if let Some(ref pi_id) = verified_payment_intent_id {
        let invoice_id = Uuid::now_v7();
        order_invoice_id = Some(invoice_id);
        let seq_num: i64 = sqlx::query_scalar("SELECT nextval('invoice_number_seq')")
            .fetch_one(&mut *tx)
            .await?;
        let inv_num = format!(
            "INV-{}-{:06}",
            chrono::Utc::now().format("%Y%m"),
            seq_num
        );
        let today = chrono::Utc::now().date_naive();

        sqlx::query(
            r#"INSERT INTO invoices (id, invoice_number, customer_id, status, subtotal, tax_rate, tax_amount, total, issue_date, due_date, paid_at, stripe_payment_intent_id, notes)
            VALUES ($1, $2, $3, 'paid', $4, $5, $6, $7, $8, $8, now(), $9, $10)"#,
        )
        .bind(invoice_id)
        .bind(&inv_num)
        .bind(auth.0.sub)
        .bind(invoice_subtotal)
        .bind(tax_policy.rate_percent)
        .bind(invoice_tax_amount)
        .bind(invoice_total)
        .bind(today)
        .bind(pi_id)
        .bind(format!("Order for {}", product.name))
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                ApiError::BadRequest("This payment intent has already been used".into())
            } else {
                ApiError::from(e)
            }
        })?;

        vaultscope_db::billing::keep_address(&mut *tx, invoice_id).await?;

        let lines = crate::order_forms::invoice_lines(&product.name, plan_recurring, plan_setup, rs_quote.as_ref(), &extras);
        for (i, (description, total)) in lines.into_iter().enumerate() {
            sqlx::query(
                r#"INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order)
                VALUES ($1, $2, $3, 1, $4, $4, $5, $6)"#,
            )
            .bind(Uuid::now_v7())
            .bind(invoice_id)
            .bind(description)
            .bind(total)
            .bind(service_id)
            .bind(i as i32)
            .execute(&mut *tx)
            .await?;
        }

        if let Some(ref res) = coupon_reservation {
            if coupon_discount > Decimal::ZERO {
                let neg = -coupon_discount;
                sqlx::query(
                    r#"INSERT INTO invoice_line_items (id, invoice_id, description, quantity, unit_price, total, service_id, sort_order)
                    VALUES ($1, $2, $3, 1, $4, $5, $6, 900)"#,
                )
                .bind(Uuid::now_v7())
                .bind(invoice_id)
                .bind(crate::coupons::invoice_line(&res.coupon.code, &res.coupon.discount_type, res.coupon.discount_value))
                .bind(neg)
                .bind(neg)
                .bind(service_id)
                .execute(&mut *tx)
                .await?;
            }
        }
    }

    sqlx::query(
        r#"INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
        VALUES ($1, 'provision', $2, $3, $4, $5, CASE WHEN $6 THEN now() + interval '100 years' ELSE now() END)"#,
    )
    .bind(job_id)
    .bind(&product.provider)
    .bind(auth.0.sub)
    .bind(service_id)
    .bind(&provision_payload)
    // Until its details are there, the setup of an order never comes due.
    .bind(extras.waits())
    .execute(&mut *tx)
    .await?;

    // Bundled partner add-on: bound to this service, ends at the earlier of the
    // grant window or the service being terminated / deleted (see ocd.rs).
    if let (Some(pid), Some((grant_type, grant_months))) = (partner_id, partner_addon_grant.as_ref()) {
        if grant_type == "ocd_domain" {
            sqlx::query(
                r#"INSERT INTO partner_addon_grants (customer_id, service_id, partner_id, addon_type, expires_at)
                   VALUES ($1, $2, $3, $4, now() + make_interval(months => $5))
                   ON CONFLICT (service_id) DO NOTHING"#,
            )
            .bind(auth.0.sub)
            .bind(service_id)
            .bind(pid)
            .bind(grant_type)
            .bind(*grant_months)
            .execute(&mut *tx)
            .await?;
        }
    }

    // Record the coupon use inside the order transaction.
    if coupon_reservation.is_some() {
        if let Some(pi) = verified_payment_intent_id.as_deref() {
            let locked = crate::coupons::find_reservation(&mut tx, pi, auth.0.sub, product.id, true)
                .await?
                .ok_or_else(|| ApiError::BadRequest("This payment intent has already been used".into()))?;
            crate::coupons::mark_applied(&mut tx, &locked, service_id, order_invoice_id, coupon_discount).await?;
            crate::coupons::attach_to_service(&mut tx, &locked.coupon, service_id).await?;
        }
    } else if let (Some(code), Some(_)) = (promo_code.as_deref(), coupon_eval.as_ref()) {
        // Free after the discount: re-check with the coupon locked so limits hold.
        let locked = crate::coupons::evaluate(&mut tx, code, auth.0.sub, &coupon_target, true).await?;
        if (subtotal_net - locked.discount_net).max(Decimal::ZERO) > Decimal::ZERO {
            return Err(ApiError::BadRequest("This code just changed. Please try again.".into()));
        }
        crate::coupons::insert_applied(&mut tx, &locked, auth.0.sub, product.id, service_id).await?;
        crate::coupons::attach_to_service(&mut tx, &locked.coupon, service_id).await?;
    }

    if let Some(pid) = partner_id {
        sqlx::query(
            "UPDATE partners SET conversions = conversions + 1, updated_at = now() WHERE id = $1 AND product_id = $2 AND active = true",
        )
        .bind(pid)
        .bind(product.id)
        .execute(&mut *tx)
        .await?;
    }

    if let Some(checkout_id) = payload.checkout_id {
        let done = sqlx::query(
            r#"UPDATE order_checkouts
               SET status = 'completed', completed_at = now(), service_id = $1
               WHERE id = $2 AND customer_id = $3 AND status = 'pending' AND expires_at > now()"#,
        )
        .bind(service_id)
        .bind(checkout_id)
        .bind(auth.0.sub)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Err(ApiError::BadRequest(
                "This checkout link has already been used".into(),
            ));
        }
    }

    tx.commit().await?;

    if let Some(src) = payload.attribution.as_ref().and_then(|a| a.cleaned()) {
        crate::analytics::record_conversion(
            &state.db,
            "order",
            auth.0.sub,
            Some(service_id),
            Some(product.id),
            &src,
            if is_free { Decimal::ZERO } else { invoice_subtotal },
        )
        .await;
    }

    crate::mailer::spawn_order_confirmation_notification(
        state.clone(),
        auth.0.sub,
        product.name.clone(),
        product.provider.clone(),
        product.category.clone(),
        service_id,
        verified_payment_intent_id
            .is_some()
            .then_some(invoice_total),
    );
    if waiting_note.is_some() {
        crate::mailer::spawn_order_state_updated_notification(state.clone(), service_id, "action_required".into(), waiting_note.clone());
    }

    crate::activity::by_customer(&state, &auth.0, "services", "order_placed", service_id, format!("Ordered {}", product.name));

    crate::outbound_webhooks::emit(
        &state,
        "order.created",
        vaultscope_db::webhooks::WebhookMessage::new(
            format!("New order: {}", product.name),
            format!("{} placed an order.", auth.0.email),
        )
        .field(
            "Total",
            if is_free { "Free / trial".to_string() } else { format!("€{} incl. tax", invoice_total.round_dp(2)) },
        )
        .field("Category", &product.category)
        .link(format!("/services/{service_id}"))
        .severity(vaultscope_db::webhooks::Severity::Success),
    );

    Ok(Json(
        json!({ "service_id": service_id, "job_id": job_id, "status": "pending" }),
    ))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CheckoutResponse {
    id: Uuid,
    status: String,
    product_id: Uuid,
    product_name: String,
    product_category: String,
    /// The stored order request; send it back to `POST /orders` with
    /// `payment_intent_id` and `checkout_id` after paying.
    #[schema(value_type = Object)]
    payload: Value,
    #[schema(value_type = String)]
    amount_net: Decimal,
    #[schema(value_type = String)]
    amount_gross: Decimal,
    currency: String,
    service_id: Option<Uuid>,
    created_via_api_key: Option<String>,
    expires_at: chrono::DateTime<chrono::Utc>,
    created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(sqlx::FromRow)]
struct CheckoutRow {
    id: Uuid,
    status: String,
    product_id: Uuid,
    product_name: String,
    product_category: String,
    payload: Value,
    total_net: Decimal,
    total_gross: Decimal,
    service_id: Option<Uuid>,
    key_name: Option<String>,
    expires_at: chrono::DateTime<chrono::Utc>,
    created_at: chrono::DateTime<chrono::Utc>,
}

#[utoipa::path(
    get,
    path = "/checkouts/{id}",
    tag = "Storefront Orders",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Checkout ID from an API-key order")),
    responses(
        (status = 200, description = "Pending, completed or expired checkout", body = CheckoutResponse),
        (status = 404, description = "Checkout not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_checkout(
    auth: AuthCustomer,
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<CheckoutResponse>, ApiError> {
    let row = sqlx::query_as::<_, CheckoutRow>(
        r#"SELECT oc.id, oc.status, oc.product_id, p.name AS product_name,
                  p.category AS product_category, oc.payload,
                  oc.total_net, oc.total_gross, oc.service_id, k.name AS key_name,
                  oc.expires_at, oc.created_at
           FROM order_checkouts oc
           JOIN products p ON p.id = oc.product_id
           LEFT JOIN customer_api_keys k ON k.id = oc.api_key_id
           WHERE oc.id = $1 AND oc.customer_id = $2"#,
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("checkout not found".into()))?;

    let status = if row.status == "pending" && row.expires_at <= chrono::Utc::now() {
        "expired".to_string()
    } else {
        row.status
    };
    Ok(Json(CheckoutResponse {
        id: row.id,
        status,
        product_id: row.product_id,
        product_name: row.product_name,
        product_category: row.product_category,
        payload: row.payload,
        amount_net: row.total_net,
        amount_gross: row.total_gross,
        currency: "EUR".into(),
        service_id: row.service_id,
        created_via_api_key: row.key_name,
        expires_at: row.expires_at,
        created_at: row.created_at,
    }))
}
