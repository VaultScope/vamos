use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::{DeletedResponse, ErrorResponse};
use crate::state::AppState;
use vaultscope_db::models::Partner;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(get_one, update, delete))
}

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct PartnerWithProduct {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub headline: Option<String>,
    pub description: Option<String>,
    pub badge_text: Option<String>,
    pub product_id: Uuid,
    pub product_name: String,
    pub product_price: rust_decimal::Decimal,
    pub product_trial_days: Option<i32>,
    pub trial_days_override: Option<i32>,
    pub trial_quota_gb_override: Option<i32>,
    pub quota_gb_override: Option<i32>,
    pub product_trial_quota_gb: Option<i32>,
    pub product_quota_gb: Option<i32>,
    pub limit_one_per_user: bool,
    pub active: bool,
    pub clicks: i32,
    pub conversions: i32,
    pub commission_type: Option<String>,
    pub commission_rate: Option<rust_decimal::Decimal>,
    pub commission_fixed_eur: Option<rust_decimal::Decimal>,
    pub ocd_egg_uuid: Option<String>,
    pub ocd_template_slug: Option<String>,
    pub addon_grant_type: Option<String>,
    pub addon_grant_months: Option<i32>,
    pub per_sale_commission_eur: rust_decimal::Decimal,
    pub earned_commission_eur: rust_decimal::Decimal,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Partners",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "List affiliate partners", body = Vec<PartnerWithProduct>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<Vec<PartnerWithProduct>>, ApiError> {
    crate::require_permission!(auth, state, "products.view");

    let partners = sqlx::query_as::<_, PartnerWithProduct>(
        r#"
        SELECT 
            p.id, p.slug, p.name, p.headline, p.description, p.badge_text,
            p.product_id, prod.name as product_name, prod.price as product_price,
            prod.trial_days as product_trial_days, p.trial_days_override,
            p.trial_quota_gb_override, p.quota_gb_override,
            prod.trial_quota_gb as product_trial_quota_gb, prod.quota_gb as product_quota_gb,
            p.limit_one_per_user, p.active, p.clicks, p.conversions,
            p.commission_type, p.commission_rate, p.commission_fixed_eur,
            p.ocd_egg_uuid, p.ocd_template_slug,
            p.addon_grant_type, p.addon_grant_months,
            CASE 
                WHEN p.commission_type = 'percent' AND p.commission_rate IS NOT NULL THEN
                    ROUND(prod.price * (p.commission_rate / 100.0), 2)
                WHEN p.commission_type = 'fixed' AND p.commission_fixed_eur IS NOT NULL THEN
                    p.commission_fixed_eur
                ELSE 0.00
            END AS per_sale_commission_eur,
            CASE 
                WHEN p.commission_type = 'percent' AND p.commission_rate IS NOT NULL THEN
                    ROUND(prod.price * (p.commission_rate / 100.0) * p.conversions, 2)
                WHEN p.commission_type = 'fixed' AND p.commission_fixed_eur IS NOT NULL THEN
                    ROUND(p.commission_fixed_eur * p.conversions, 2)
                ELSE 0.00
            END AS earned_commission_eur,
            p.created_at, p.updated_at
        FROM partners p
        JOIN products prod ON p.product_id = prod.id
        ORDER BY p.created_at DESC
        "#,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(partners))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Admin Partners",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Partner ID")),
    responses(
        (status = 200, description = "Partner details", body = Partner),
        (status = 404, description = "Partner not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Partner>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let partner: Partner = sqlx::query_as("SELECT * FROM partners WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("partner not found".into()))?;
    Ok(Json(partner))
}

#[derive(Deserialize, ToSchema)]
pub struct CreatePartner {
    pub slug: String,
    pub name: String,
    pub headline: Option<String>,
    pub description: Option<String>,
    pub badge_text: Option<String>,
    pub product_id: Uuid,
    pub trial_days_override: Option<i32>,
    pub trial_quota_gb_override: Option<i32>,
    pub quota_gb_override: Option<i32>,
    pub limit_one_per_user: Option<bool>,
    pub active: Option<bool>,
    pub commission_type: Option<String>,
    pub commission_rate: Option<rust_decimal::Decimal>,
    pub commission_fixed_eur: Option<rust_decimal::Decimal>,
    pub ocd_egg_uuid: Option<String>,
    pub ocd_template_slug: Option<String>,
    /// Bundled add-on granted with the claimed service (currently only `ocd_domain`).
    pub addon_grant_type: Option<String>,
    /// Grant duration in months (1..=12); capped by the lifetime of the claimed service.
    pub addon_grant_months: Option<i32>,
}

fn normalize_addon_grant(payload: &CreatePartner) -> Result<(Option<String>, Option<i32>), ApiError> {
    let kind = payload
        .addon_grant_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (kind, payload.addon_grant_months) {
        (None, None) => Ok((None, None)),
        (Some("ocd_domain"), Some(m)) if (1..=12).contains(&m) => {
            Ok((Some("ocd_domain".to_string()), Some(m)))
        }
        (Some("ocd_domain"), Some(_)) => Err(ApiError::BadRequest(
            "addon_grant_months must be between 1 and 12".into(),
        )),
        (Some("ocd_domain"), None) | (None, Some(_)) => Err(ApiError::BadRequest(
            "addon_grant_type and addon_grant_months must be provided together".into(),
        )),
        (Some(_), _) => Err(ApiError::BadRequest("Unsupported addon_grant_type".into())),
    }
}

fn validate_partner_payload(payload: &CreatePartner) -> Result<String, ApiError> {
    let slug = payload.slug.trim().to_lowercase().replace(' ', "-");
    if slug.is_empty()
        || slug.len() > 100
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ApiError::BadRequest(
            "Invalid partner slug (use lowercase alphanumeric characters and hyphens)".into(),
        ));
    }
    if payload.name.trim().is_empty() || payload.name.len() > 255 {
        return Err(ApiError::BadRequest("Partner name must be 1..255 characters".into()));
    }
    if let Some(days) = payload.trial_days_override {
        if !(0..=365).contains(&days) {
            return Err(ApiError::BadRequest("trial_days_override must be 0..365".into()));
        }
    }
    if let Some(tq) = payload.trial_quota_gb_override {
        if !(1..=100_000).contains(&tq) {
            return Err(ApiError::BadRequest("trial_quota_gb_override out of range".into()));
        }
    }
    if let Some(q) = payload.quota_gb_override {
        if !(1..=100_000).contains(&q) {
            return Err(ApiError::BadRequest("quota_gb_override out of range".into()));
        }
    }
    if let Some(rate) = payload.commission_rate {
        if rate < rust_decimal::Decimal::ZERO || rate > rust_decimal::Decimal::from(100) {
            return Err(ApiError::BadRequest("commission_rate must be between 0 and 100".into()));
        }
    }
    if let Some(fixed) = payload.commission_fixed_eur {
        if fixed < rust_decimal::Decimal::ZERO {
            return Err(ApiError::BadRequest("commission_fixed_eur cannot be negative".into()));
        }
    }
    if let Some(ref egg_uuid) = payload.ocd_egg_uuid {
        let u = egg_uuid.trim();
        if !u.is_empty() && (u.len() > 64 || !u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
            return Err(ApiError::BadRequest("Invalid ocd_egg_uuid format".into()));
        }
    }
    if let Some(ref tpl_slug) = payload.ocd_template_slug {
        let t = tpl_slug.trim();
        if !t.is_empty() && (t.len() > 100 || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')) {
            return Err(ApiError::BadRequest("Invalid ocd_template_slug format".into()));
        }
    }
    Ok(slug)
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Admin Partners",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreatePartner,
    responses((status = 200, description = "Partner created", body = Partner))
)]
pub(crate) async fn create(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<CreatePartner>,
) -> Result<Json<Partner>, ApiError> {
    crate::require_permission!(auth, state, "products.create");

    let slug = validate_partner_payload(&payload)?;
    let (addon_grant_type, addon_grant_months) = normalize_addon_grant(&payload)?;
    let id = Uuid::now_v7();

    let ocd_egg_uuid = payload
        .ocd_egg_uuid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let ocd_template_slug = payload
        .ocd_template_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let partner: Partner = sqlx::query_as(
        r#"
        INSERT INTO partners (
            id, slug, name, headline, description, badge_text, product_id,
            trial_days_override, trial_quota_gb_override, quota_gb_override,
            limit_one_per_user, active,
            commission_type, commission_rate, commission_fixed_eur,
            ocd_egg_uuid, ocd_template_slug, addon_grant_type, addon_grant_months
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
        RETURNING *
        "#
    )
    .bind(id)
    .bind(slug)
    .bind(&payload.name)
    .bind(payload.headline)
    .bind(payload.description)
    .bind(payload.badge_text)
    .bind(payload.product_id)
    .bind(payload.trial_days_override)
    .bind(payload.trial_quota_gb_override)
    .bind(payload.quota_gb_override)
    .bind(payload.limit_one_per_user.unwrap_or(true))
    .bind(payload.active.unwrap_or(true))
    .bind(payload.commission_type.as_deref().unwrap_or("none"))
    .bind(payload.commission_rate)
    .bind(payload.commission_fixed_eur)
    .bind(ocd_egg_uuid)
    .bind(ocd_template_slug)
    .bind(addon_grant_type)
    .bind(addon_grant_months)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(partner))
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Admin Partners",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Partner ID")),
    request_body = CreatePartner,
    responses(
        (status = 200, description = "Partner updated", body = Partner),
        (status = 404, description = "Partner not found", body = ErrorResponse)
    )
)]
pub(crate) async fn update(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<CreatePartner>,
) -> Result<Json<Partner>, ApiError> {
    crate::require_permission!(auth, state, "products.edit");

    let slug = validate_partner_payload(&payload)?;
    let (addon_grant_type, addon_grant_months) = normalize_addon_grant(&payload)?;

    let ocd_egg_uuid = payload
        .ocd_egg_uuid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let ocd_template_slug = payload
        .ocd_template_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let partner: Partner = sqlx::query_as(
        r#"
        UPDATE partners
        SET slug = $1, name = $2, headline = $3, description = $4, badge_text = $5,
            product_id = $6, trial_days_override = $7, trial_quota_gb_override = $8,
            quota_gb_override = $9, limit_one_per_user = $10, active = $11,
            commission_type = $12, commission_rate = $13, commission_fixed_eur = $14,
            ocd_egg_uuid = $15, ocd_template_slug = $16,
            addon_grant_type = $17, addon_grant_months = $18,
            updated_at = now()
        WHERE id = $19
        RETURNING *
        "#
    )
    .bind(slug)
    .bind(&payload.name)
    .bind(payload.headline)
    .bind(payload.description)
    .bind(payload.badge_text)
    .bind(payload.product_id)
    .bind(payload.trial_days_override)
    .bind(payload.trial_quota_gb_override)
    .bind(payload.quota_gb_override)
    .bind(payload.limit_one_per_user.unwrap_or(true))
    .bind(payload.active.unwrap_or(true))
    .bind(payload.commission_type.as_deref().unwrap_or("none"))
    .bind(payload.commission_rate)
    .bind(payload.commission_fixed_eur)
    .bind(ocd_egg_uuid)
    .bind(ocd_template_slug)
    .bind(addon_grant_type)
    .bind(addon_grant_months)
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("partner not found".into()))?;

    Ok(Json(partner))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Admin Partners",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Partner ID")),
    responses(
        (status = 200, description = "Partner deleted", body = DeletedResponse),
        (status = 404, description = "Partner not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "products.delete");

    let rows = sqlx::query("DELETE FROM partners WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?
        .rows_affected();

    if rows == 0 {
        return Err(ApiError::NotFound("partner not found".into()));
    }

    Ok(Json(serde_json::json!({ "deleted": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(kind: Option<&str>, months: Option<i32>) -> CreatePartner {
        CreatePartner {
            slug: "nodvard".into(),
            name: "Nodvard".into(),
            headline: None,
            description: None,
            badge_text: None,
            product_id: Uuid::nil(),
            trial_days_override: None,
            trial_quota_gb_override: None,
            quota_gb_override: None,
            limit_one_per_user: None,
            active: None,
            commission_type: None,
            commission_rate: None,
            commission_fixed_eur: None,
            ocd_egg_uuid: None,
            ocd_template_slug: None,
            addon_grant_type: kind.map(str::to_string),
            addon_grant_months: months,
        }
    }

    #[test]
    fn addon_grant_validation() {
        assert_eq!(normalize_addon_grant(&payload(None, None)).unwrap(), (None, None));
        assert_eq!(
            normalize_addon_grant(&payload(Some("ocd_domain"), Some(12))).unwrap(),
            (Some("ocd_domain".to_string()), Some(12))
        );
        assert!(normalize_addon_grant(&payload(Some("ocd_domain"), Some(0))).is_err());
        assert!(normalize_addon_grant(&payload(Some("ocd_domain"), Some(13))).is_err());
        assert!(normalize_addon_grant(&payload(Some("ocd_domain"), None)).is_err());
        assert!(normalize_addon_grant(&payload(None, Some(3))).is_err());
        assert!(normalize_addon_grant(&payload(Some("bogus"), Some(3))).is_err());
    }
}
