use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;
use vaultscope_db::models::{Partner, Product};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_by_slug))
}

#[derive(Serialize, ToSchema)]
pub struct PartnerResponse {
    pub partner: PartnerInfo,
    pub product: Product,
}

#[derive(Serialize, ToSchema)]
pub struct PartnerInfo {
    pub id: uuid::Uuid,
    pub slug: String,
    pub name: String,
    pub headline: Option<String>,
    pub description: Option<String>,
    pub badge_text: Option<String>,
    pub trial_days: Option<i32>,
    pub trial_quota_gb: Option<i32>,
    pub quota_gb: Option<i32>,
    pub limit_one_per_user: bool,
    pub ocd_egg_uuid: Option<String>,
    pub ocd_template_slug: Option<String>,
    pub addon_grant_type: Option<String>,
    pub addon_grant_months: Option<i32>,
}

#[utoipa::path(
    get,
    path = "/{slug}",
    tag = "Storefront Partners",
    params(
        ("slug" = String, Path, description = "Partner campaign slug")
    ),
    responses(
        (status = 200, description = "Partner campaign metadata and discounted/trial product", body = PartnerResponse),
        (status = 404, description = "Partner campaign not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_by_slug(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> Result<Json<PartnerResponse>, ApiError> {
    let clean_slug = slug.trim().to_lowercase();
    let is_meta_probe = headers
        .get("x-vaultscope-meta")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1");

    // 1. Fetch partner
    let partner: Option<Partner> = sqlx::query_as(
        "SELECT * FROM partners WHERE LOWER(slug) = LOWER($1) AND active = true"
    )
    .bind(&clean_slug)
    .fetch_optional(&state.db)
    .await?;

    let partner = partner.ok_or_else(|| ApiError::NotFound("partner campaign not found".into()))?;

    // 2. Fetch linked visible product before counting click
    let mut product: Product = sqlx::query_as(
        "SELECT * FROM products WHERE id = $1 AND hidden = false"
    )
    .bind(partner.product_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("campaign product not available".into()))?;

    // 3. Increment clicks for real storefront visits only (skip internal SEO metadata probes)
    if !is_meta_probe {
        let _ = sqlx::query("UPDATE partners SET clicks = clicks + 1 WHERE id = $1")
            .bind(partner.id)
            .execute(&state.db)
            .await;
    }

    // 4. If partner has custom trial overrides, apply them
    let effective_trial_days = partner.trial_days_override.or(product.trial_days);
    let effective_trial_quota = partner.trial_quota_gb_override.or(product.trial_quota_gb);
    let effective_quota = partner.quota_gb_override.or(product.quota_gb);

    product.trial_days = effective_trial_days;
    product.trial_quota_gb = effective_trial_quota;
    product.quota_gb = effective_quota;

    let policy = crate::reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await;
    let product =
        crate::reliablesite_catalog::sanitize_product_for_storefront_with_policy(product, policy);

    Ok(Json(PartnerResponse {
        partner: PartnerInfo {
            id: partner.id,
            slug: partner.slug,
            name: partner.name,
            headline: partner.headline,
            description: partner.description,
            badge_text: partner.badge_text,
            trial_days: effective_trial_days,
            trial_quota_gb: effective_trial_quota,
            quota_gb: effective_quota,
            limit_one_per_user: partner.limit_one_per_user,
            ocd_egg_uuid: partner.ocd_egg_uuid,
            ocd_template_slug: partner.ocd_template_slug,
            addon_grant_type: partner.addon_grant_type,
            addon_grant_months: partner.addon_grant_months,
        },
        product,
    }))
}
