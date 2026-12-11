//! CAMOS coupon management. Discounts are computed by the API at checkout (see
//! `crate::coupons`), so nothing is mirrored to Stripe.

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;
use vaultscope_db::models::{Coupon, CouponDiscountType, CouponStatus};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(get_one, update, delete))
        .routes(routes!(list_redemptions))
}

/// Upper-cases and checks a coupon code (letters, digits, `_` and `-`, at most 64 characters).
pub fn validate_coupon_code(raw: &str) -> Result<String, ApiError> {
    crate::coupons::normalize_code(raw).map_err(|_| {
        ApiError::BadRequest(
            "Coupon code is required and may only contain letters, digits, underscores and hyphens (at most 64 characters)".into(),
        )
    })
}

#[derive(Serialize, ToSchema)]
pub(crate) struct CouponView {
    #[serde(flatten)]
    coupon: Coupon,
    /// Uses held right now by customers who are paying.
    reserved_count: i64,
    /// Net discount given on first orders so far.
    discount_given_net: Decimal,
}

async fn with_stats(state: &AppState, coupons: Vec<Coupon>) -> Result<Vec<CouponView>, ApiError> {
    let ids: Vec<Uuid> = coupons.iter().map(|c| c.id).collect();
    let stats: Vec<(Uuid, i64, Decimal)> = sqlx::query_as(
        r#"SELECT coupon_id,
                  COUNT(*) FILTER (WHERE status = 'reserved' AND expires_at > now()),
                  COALESCE(SUM(discount_net) FILTER (WHERE status = 'applied'), 0)
             FROM coupon_redemptions WHERE coupon_id = ANY($1) GROUP BY coupon_id"#,
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    Ok(coupons
        .into_iter()
        .map(|c| {
            let (reserved, given) = stats
                .iter()
                .find(|(id, _, _)| *id == c.id)
                .map(|(_, r, g)| (*r, *g))
                .unwrap_or((0, Decimal::ZERO));
            CouponView { coupon: c, reserved_count: reserved, discount_given_net: given }
        })
        .collect())
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Coupons",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "List coupons", body = Vec<CouponView>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<Vec<CouponView>>, ApiError> {
    crate::require_permission!(auth, state, "coupons.manage");
    let coupons: Vec<Coupon> = sqlx::query_as("SELECT * FROM coupons ORDER BY created_at DESC")
        .fetch_all(&state.db)
        .await?;
    Ok(Json(with_stats(&state, coupons).await?))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Admin Coupons",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Coupon ID")),
    responses(
        (status = 200, description = "Coupon details", body = CouponView),
        (status = 404, description = "Coupon not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<CouponView>, ApiError> {
    crate::require_permission!(auth, state, "coupons.manage");
    let coupon: Coupon = sqlx::query_as("SELECT * FROM coupons WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("coupon not found".into()))?;
    let mut v = with_stats(&state, vec![coupon]).await?;
    Ok(Json(v.remove(0)))
}

/// All coupon settings, as CAMOS sends them on create and on update.
#[derive(Deserialize, ToSchema)]
pub(crate) struct CouponInput {
    /// Only on create; codes can not be renamed.
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    description: Option<String>,
    discount_type: CouponDiscountType,
    discount_value: Decimal,
    #[serde(default)]
    usage_limit: Option<i32>,
    #[serde(default)]
    per_customer_limit: Option<i32>,
    #[serde(default)]
    first_order_only: bool,
    #[serde(default)]
    min_order_net: Option<Decimal>,
    #[serde(default)]
    starts_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    /// Empty = all products.
    #[serde(default)]
    product_ids: Vec<Uuid>,
    /// Empty = all categories. Allowed: odp, gameserver, dedicated, vps, storage.
    #[serde(default)]
    categories: Vec<String>,
    /// `once`, `repeating` or `forever`.
    duration: String,
    /// For `repeating`: billing periods with the discount, including the first (2 to 120).
    #[serde(default)]
    duration_cycles: Option<i32>,
    /// Only on update: `active` or `disabled`.
    #[serde(default)]
    status: Option<CouponStatus>,
}

struct Clean {
    description: Option<String>,
    discount_value: Decimal,
    product_ids: Vec<Uuid>,
    categories: Vec<String>,
    duration_cycles: Option<i32>,
    min_order_net: Option<Decimal>,
}

async fn validate_input(state: &AppState, p: &CouponInput) -> Result<Clean, ApiError> {
    let value = p.discount_value.round_dp(2);
    if value <= Decimal::ZERO {
        return Err(ApiError::BadRequest("Discount must be greater than zero".into()));
    }
    match p.discount_type {
        CouponDiscountType::Percentage if value > Decimal::from(100) => {
            return Err(ApiError::BadRequest("A percentage discount can be at most 100".into()));
        }
        CouponDiscountType::Fixed if value > Decimal::from(100_000) => {
            return Err(ApiError::BadRequest("Fixed discount is too large".into()));
        }
        _ => {}
    }
    if p.usage_limit.is_some_and(|l| l <= 0) || p.per_customer_limit.is_some_and(|l| l <= 0) {
        return Err(ApiError::BadRequest("Limits must be greater than zero".into()));
    }
    let min_order_net = p.min_order_net.map(|m| m.round_dp(2));
    if min_order_net.is_some_and(|m| m < Decimal::ZERO) {
        return Err(ApiError::BadRequest("Minimum order can not be negative".into()));
    }
    if let (Some(s), Some(e)) = (p.starts_at, p.expires_at) {
        if s >= e {
            return Err(ApiError::BadRequest("The end must be after the start".into()));
        }
    }
    let duration_cycles = match p.duration.as_str() {
        "once" | "forever" => None,
        "repeating" => match p.duration_cycles {
            Some(n) if (2..=120).contains(&n) => Some(n),
            _ => {
                return Err(ApiError::BadRequest(
                    "For a discount over several billing periods, choose 2 to 120 periods".into(),
                ))
            }
        },
        _ => return Err(ApiError::BadRequest("Duration must be once, repeating or forever".into())),
    };
    let description = p
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if description.as_ref().is_some_and(|d| d.chars().count() > 200) {
        return Err(ApiError::BadRequest("Description can be at most 200 characters".into()));
    }
    let mut categories: Vec<String> = Vec::new();
    for c in &p.categories {
        let c = c.trim().to_ascii_lowercase();
        if !crate::coupons::CATEGORIES.contains(&c.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "Unknown category '{c}'. Allowed: {}",
                crate::coupons::CATEGORIES.join(", ")
            )));
        }
        if !categories.contains(&c) {
            categories.push(c);
        }
    }
    let mut product_ids = p.product_ids.clone();
    product_ids.sort();
    product_ids.dedup();
    if product_ids.len() > 200 {
        return Err(ApiError::BadRequest("Too many products".into()));
    }
    if !product_ids.is_empty() {
        let found: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM products WHERE id = ANY($1)")
            .bind(&product_ids)
            .fetch_one(&state.db)
            .await?;
        if found != product_ids.len() as i64 {
            return Err(ApiError::BadRequest("One of the selected products does not exist".into()));
        }
    }
    Ok(Clean { description, discount_value: value, product_ids, categories, duration_cycles, min_order_net })
}

fn log(state: &AppState, auth: &AuthAdmin, action: &str, code: &str, text: String) {
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "coupons".to_string(),
        action.to_string(),
        code.to_string(),
        text,
    );
}

fn describe(t: &CouponDiscountType, v: Decimal) -> String {
    match t {
        CouponDiscountType::Percentage => format!("{}%", v.normalize()),
        CouponDiscountType::Fixed => format!("€{}", v.round_dp(2)),
    }
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Admin Coupons",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CouponInput,
    responses(
        (status = 200, description = "Coupon created", body = Coupon),
        (status = 400, description = "Invalid input or code already exists", body = ErrorResponse)
    )
)]
pub(crate) async fn create(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<CouponInput>,
) -> Result<Json<Coupon>, ApiError> {
    crate::require_permission!(auth, state, "coupons.manage");
    let code = validate_coupon_code(payload.code.as_deref().unwrap_or(""))?;
    let c = validate_input(&state, &payload).await?;
    let coupon: Coupon = sqlx::query_as(
        r#"INSERT INTO coupons (code, description, discount_type, discount_value, usage_limit, per_customer_limit,
                                first_order_only, min_order_net, starts_at, expires_at, product_ids, categories,
                                duration, duration_cycles)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
           RETURNING *"#,
    )
    .bind(&code)
    .bind(&c.description)
    .bind(&payload.discount_type)
    .bind(c.discount_value)
    .bind(payload.usage_limit)
    .bind(payload.per_customer_limit)
    .bind(payload.first_order_only)
    .bind(c.min_order_net)
    .bind(payload.starts_at)
    .bind(payload.expires_at)
    .bind(&c.product_ids)
    .bind(&c.categories)
    .bind(&payload.duration)
    .bind(c.duration_cycles)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if crate::routes::storefront::orders::is_unique_violation(&e) {
            ApiError::BadRequest("A coupon with this code already exists".into())
        } else {
            ApiError::from(e)
        }
    })?;
    log(&state, &auth, "coupon.created", &code, format!(
        "Created coupon {code}: {} off, {}",
        describe(&coupon.discount_type, coupon.discount_value),
        coupon.duration
    ));
    Ok(Json(coupon))
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Admin Coupons",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Coupon ID")),
    request_body = CouponInput,
    responses(
        (status = 200, description = "Coupon updated. Services that already use it keep the discount they ordered with.", body = Coupon),
        (status = 404, description = "Coupon not found", body = ErrorResponse)
    )
)]
pub(crate) async fn update(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<CouponInput>,
) -> Result<Json<Coupon>, ApiError> {
    crate::require_permission!(auth, state, "coupons.manage");
    let c = validate_input(&state, &payload).await?;
    let status = match payload.status {
        None => None,
        Some(CouponStatus::Active) => Some(CouponStatus::Active),
        Some(CouponStatus::Disabled) => Some(CouponStatus::Disabled),
        Some(_) => return Err(ApiError::BadRequest("Status can be set to active or disabled".into())),
    };
    // Re-activating keeps a coupon exhausted while its limit is reached.
    let coupon: Coupon = sqlx::query_as(
        r#"UPDATE coupons
              SET description = $2, discount_type = $3, discount_value = $4, usage_limit = $5,
                  per_customer_limit = $6, first_order_only = $7, min_order_net = $8, starts_at = $9,
                  expires_at = $10, product_ids = $11, categories = $12, duration = $13, duration_cycles = $14,
                  status = CASE
                      WHEN $15::coupon_status IS NULL THEN
                          CASE WHEN status = 'exhausted' AND ($5::int IS NULL OR usage_count < $5) THEN 'active'::coupon_status
                               WHEN status = 'active' AND $5::int IS NOT NULL AND usage_count >= $5 THEN 'exhausted'::coupon_status
                               ELSE status END
                      WHEN $15 = 'active' AND $5::int IS NOT NULL AND usage_count >= $5 THEN 'exhausted'::coupon_status
                      ELSE $15 END,
                  updated_at = now()
            WHERE id = $1
            RETURNING *"#,
    )
    .bind(id)
    .bind(&c.description)
    .bind(&payload.discount_type)
    .bind(c.discount_value)
    .bind(payload.usage_limit)
    .bind(payload.per_customer_limit)
    .bind(payload.first_order_only)
    .bind(c.min_order_net)
    .bind(payload.starts_at)
    .bind(payload.expires_at)
    .bind(&c.product_ids)
    .bind(&c.categories)
    .bind(&payload.duration)
    .bind(c.duration_cycles)
    .bind(status)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("coupon not found".into()))?;
    log(&state, &auth, "coupon.updated", &coupon.code, format!(
        "Updated coupon {}: {} off, {}, status {:?}",
        coupon.code,
        describe(&coupon.discount_type, coupon.discount_value),
        coupon.duration,
        coupon.status
    ));
    Ok(Json(coupon))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Admin Coupons",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Coupon ID")),
    responses(
        (status = 200, description = "Coupon deleted"),
        (status = 400, description = "Coupon has been used; disable it instead", body = ErrorResponse),
        (status = 404, description = "Coupon not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<()>, ApiError> {
    crate::require_permission!(auth, state, "coupons.manage");
    let used: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM coupon_redemptions WHERE coupon_id = $1)")
        .bind(id)
        .fetch_one(&state.db)
        .await?;
    if used {
        return Err(ApiError::BadRequest(
            "This coupon has been used, so it stays in the records. Disable it instead.".into(),
        ));
    }
    let code: Option<String> = sqlx::query_scalar("DELETE FROM coupons WHERE id = $1 RETURNING code")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    let code = code.ok_or(ApiError::NotFound("coupon not found".into()))?;
    log(&state, &auth, "coupon.deleted", &code, format!("Deleted coupon {code}"));
    Ok(Json(()))
}

#[derive(Deserialize, utoipa::IntoParams)]
pub(crate) struct RedemptionQuery {
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub(crate) struct RedemptionView {
    id: Uuid,
    customer_id: Uuid,
    customer_email: Option<String>,
    product_name: Option<String>,
    service_id: Option<Uuid>,
    invoice_id: Option<Uuid>,
    /// `order` (first invoice) or `renewal`.
    kind: String,
    /// `reserved` (customer is paying), `applied` or `released`.
    status: String,
    discount_net: Decimal,
    created_at: DateTime<Utc>,
    applied_at: Option<DateTime<Utc>>,
}

#[utoipa::path(
    get,
    path = "/{id}/redemptions",
    tag = "Admin Coupons",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Coupon ID"), RedemptionQuery),
    responses((status = 200, description = "Uses of the coupon, newest first", body = Vec<RedemptionView>))
)]
pub(crate) async fn list_redemptions(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(q): Query<RedemptionQuery>,
) -> Result<Json<Vec<RedemptionView>>, ApiError> {
    crate::require_permission!(auth, state, "coupons.manage");
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let rows: Vec<RedemptionView> = sqlx::query_as(
        r#"SELECT r.id, r.customer_id, c.email AS customer_email, p.name AS product_name, r.service_id,
                  r.invoice_id, r.kind, r.status, r.discount_net, r.created_at, r.applied_at
             FROM coupon_redemptions r
             LEFT JOIN customers c ON c.id = r.customer_id
             LEFT JOIN products p ON p.id = r.product_id
            WHERE r.coupon_id = $1
            ORDER BY r.created_at DESC
            LIMIT $2"#,
    )
    .bind(id)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}
