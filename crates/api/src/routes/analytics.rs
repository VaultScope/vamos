//! Public visit counter for marketing analytics. See `crate::analytics`.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(record_visit))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct VisitPayload {
    #[serde(default)]
    utm_source: Option<String>,
    #[serde(default)]
    utm_medium: Option<String>,
    #[serde(default)]
    utm_campaign: Option<String>,
    /// Host of the page that linked here, without path.
    #[serde(default)]
    referrer_host: Option<String>,
    /// Path of the landing page.
    #[serde(default)]
    landing: Option<String>,
}

/// Counts one visit. Stores only daily totals per source, medium, campaign and landing
/// page; no IP address, user agent or identifier. Always answers 204.
#[utoipa::path(
    post,
    path = "/visit",
    tag = "Analytics",
    request_body = VisitPayload,
    responses((status = 204, description = "Counted (or ignored)"))
)]
pub(crate) async fn record_visit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(p): Json<VisitPayload>,
) -> StatusCode {
    let ua = headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    // Respect "do not track" signals and skip crawlers.
    let dnt = headers.get("dnt").and_then(|v| v.to_str().ok()) == Some("1")
        || headers.get("sec-gpc").and_then(|v| v.to_str().ok()) == Some("1");
    if crate::analytics::is_bot(ua) || dnt {
        return StatusCode::NO_CONTENT;
    }
    let src = crate::analytics::classify(
        p.utm_source.as_deref(),
        p.utm_medium.as_deref(),
        p.utm_campaign.as_deref(),
        p.referrer_host.as_deref(),
    );
    let landing = crate::analytics::clean_path(p.landing.as_deref().unwrap_or("/"));
    if let Err(e) = crate::analytics::record_visit(&state.db, &src, &landing).await {
        tracing::warn!("recording visit failed: {e}");
    }
    StatusCode::NO_CONTENT
}
