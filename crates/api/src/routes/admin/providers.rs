//! Admin "Providers": what our upstream providers sell, and how our products compare.
//!
//! Hetzner Cloud and Hetzner Robot offers are synced into `provider_catalog` (manually
//! or on a schedule). ReliableSite keeps its own Inventory tables and sync, exposed here
//! through the same views. Syncing never changes products: staff apply new costs or
//! create products from offers explicitly.

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{FromRow, PgPool};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::catalog::{self, ProviderOffer};
use vaultscope_connectors::ConnectorError;
use vaultscope_db::models::ReliableSiteServer;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::maybe::Maybe;
use crate::openapi::ErrorResponse;
use crate::reliablesite_catalog;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_providers))
        .routes(routes!(list_presets))
        .routes(routes!(list_offers))
        .routes(routes!(sync_provider))
        .routes(routes!(list_runs))
        .routes(routes!(apply_costs))
}

pub const HETZNER_CLOUD: &str = "hetzner_cloud";
pub const HETZNER_ROBOT: &str = "hetzner_robot";
pub const RELIABLESITE: &str = "reliablesite";
const ALL_PROVIDERS: [&str; 3] = [HETZNER_CLOUD, HETZNER_ROBOT, RELIABLESITE];

/// Minimum gap between two syncs of one provider (Robot throttles its order endpoints).
const SYNC_COOLDOWN_SECS: i64 = 60;
/// A run unfinished for this long is treated as crashed.
const STALE_RUN_MINUTES: i64 = 10;
const MAX_OFFERS_RETURNED: i64 = 2000;

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn cloud_token(state: &AppState) -> Option<String> {
    state
        .config
        .hetzner_api_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

pub(crate) fn robot_credentials() -> Option<(String, String)> {
    Some((env_nonempty("HETZNER_ROBOT_USER")?, std::env::var("HETZNER_ROBOT_PASSWORD").ok().filter(|p| !p.is_empty())?))
}

fn robot_include_market() -> bool {
    !matches!(
        env_nonempty("HETZNER_ROBOT_INCLUDE_MARKET").as_deref().map(str::to_ascii_lowercase).as_deref(),
        Some("false" | "0" | "no")
    )
}

/// Hours between scheduled catalog syncs; 0 turns the schedule off.
fn auto_sync_hours() -> u64 {
    env_nonempty("PROVIDER_CATALOG_SYNC_HOURS")
        .and_then(|v| v.parse().ok())
        .unwrap_or(6)
}

fn is_configured(state: &AppState, provider: &str) -> bool {
    match provider {
        HETZNER_CLOUD => cloud_token(state).is_some(),
        HETZNER_ROBOT => robot_credentials().is_some(),
        RELIABLESITE => !state.config.reliablesite_connector().is_mock(),
        _ => false,
    }
}

fn known_provider(provider: &str) -> Result<&'static str, ApiError> {
    ALL_PROVIDERS
        .iter()
        .copied()
        .find(|p| *p == provider)
        .ok_or_else(|| ApiError::NotFound(format!("Unknown provider '{provider}'")))
}

/// Markup for suggested retail prices: `provider_markup_percent`, else the ReliableSite markup.
async fn markup_percent(state: &AppState) -> Decimal {
    let explicit: Option<Value> = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'provider_markup_percent'")
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let parsed = explicit.and_then(|v| match v {
        Value::Number(n) => n.to_string().parse::<Decimal>().ok(),
        Value::String(s) => s.trim().parse::<Decimal>().ok(),
        _ => None,
    });
    match parsed.filter(|d| *d >= Decimal::ZERO && *d <= Decimal::from(1000)) {
        Some(d) => d,
        None => reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await.markup_percent,
    }
}

fn suggested_price(cost: Option<Decimal>, markup: Decimal) -> Option<Decimal> {
    cost.filter(|c| *c > Decimal::ZERO)
        .map(|c| (c * (Decimal::ONE + markup / Decimal::from(100))).round_dp(2))
}

// ── Views ────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, FromRow, ToSchema)]
pub struct SyncRun {
    pub id: Uuid,
    pub provider: String,
    pub trigger: String,
    pub staff_id: Option<Uuid>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub ok: bool,
    pub offers_seen: i32,
    pub offers_added: i32,
    pub offers_removed: i32,
    pub price_changes: i32,
    pub error: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ProviderStatus {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub configured: bool,
    /// Environment variables that hold this provider's credentials (never their values).
    pub credentials: Vec<&'static str>,
    pub offers_total: i64,
    pub offers_available: i64,
    pub linked_products: i64,
    /// Linked products whose cost no longer matches the provider's price. `None` where not tracked.
    pub cost_drift_products: Option<i64>,
    pub last_run: Option<SyncRun>,
    /// Hours between automatic syncs; `None` when this provider is synced manually only.
    pub auto_sync_hours: Option<u64>,
}

#[derive(Serialize, ToSchema, Clone)]
pub struct LinkedProduct {
    pub id: Uuid,
    pub name: String,
    pub cost: Decimal,
    pub price: Decimal,
    pub hidden: bool,
    /// The product's cost differs from the provider's current monthly price.
    pub cost_drift: bool,
}

#[derive(Serialize, ToSchema)]
pub struct OfferView {
    pub provider: String,
    pub offer_id: String,
    pub kind: String,
    pub name: String,
    pub specs: Value,
    pub locations: Vec<String>,
    pub monthly_net: Option<Decimal>,
    pub setup_net: Option<Decimal>,
    pub hourly_net: Option<Decimal>,
    pub previous_monthly_net: Option<Decimal>,
    pub price_changed_at: Option<DateTime<Utc>>,
    pub currency: String,
    pub prices: Value,
    pub available: bool,
    pub deprecated: bool,
    pub synced_at: Option<DateTime<Utc>>,
    pub suggested_price: Option<Decimal>,
    pub linked_products: Vec<LinkedProduct>,
}

#[derive(FromRow)]
struct CatalogRow {
    provider: String,
    offer_id: String,
    kind: String,
    name: String,
    specs: Value,
    locations: Vec<String>,
    monthly_net: Option<Decimal>,
    setup_net: Option<Decimal>,
    hourly_net: Option<Decimal>,
    previous_monthly_net: Option<Decimal>,
    price_changed_at: Option<DateTime<Utc>>,
    currency: String,
    prices: Value,
    available: bool,
    deprecated: bool,
    synced_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ProductRow {
    id: Uuid,
    name: String,
    target: String,
    cost: Decimal,
    price: Decimal,
    hidden: bool,
}

fn cost_drift(product_cost: Decimal, offer_cost: Option<Decimal>) -> bool {
    offer_cost.is_some_and(|c| product_cost != c.round_dp(2))
}

async fn products_for(db: &PgPool, provider: &str) -> Result<Vec<ProductRow>, ApiError> {
    Ok(sqlx::query_as("SELECT id, name, target, cost, price, hidden FROM products WHERE provider = $1")
        .bind(provider)
        .fetch_all(db)
        .await?)
}

fn link(products: &[ProductRow], offer_id: &str, offer_cost: Option<Decimal>) -> Vec<LinkedProduct> {
    products
        .iter()
        .filter(|p| p.target.trim().eq_ignore_ascii_case(offer_id))
        .map(|p| LinkedProduct {
            id: p.id,
            name: p.name.clone(),
            cost: p.cost,
            price: p.price,
            hidden: p.hidden,
            cost_drift: cost_drift(p.cost, offer_cost),
        })
        .collect()
}

/// ReliableSite rows, converted to EUR net cost (no markup) with the live pricing policy.
async fn reliablesite_offers(state: &AppState) -> Result<(Vec<OfferView>, Decimal), ApiError> {
    let policy = reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await;
    let rows: Vec<ReliableSiteServer> =
        sqlx::query_as("SELECT * FROM reliablesite_servers ORDER BY data_center, product_id")
            .fetch_all(&state.db)
            .await?;
    let to_eur = |usd: Decimal| (usd >= Decimal::ZERO).then(|| (usd * policy.usd_to_eur_rate).round_dp(2));
    let offers = rows
        .into_iter()
        .map(|r| {
            let monthly = to_eur(r.recurring_1_month);
            OfferView {
                provider: RELIABLESITE.into(),
                offer_id: r.product_id.to_string(),
                kind: "dedicated".into(),
                name: r.description.clone(),
                specs: json!({ "cpu": r.description, "description": r.detail, "stock": r.stock, "preorder": r.is_preorder }),
                locations: vec![r.data_center.clone()],
                monthly_net: monthly,
                setup_net: to_eur(r.setup_1_month),
                hourly_net: to_eur(r.recurring_1_hour),
                previous_monthly_net: None,
                price_changed_at: None,
                currency: "EUR".into(),
                prices: json!([{ "location": r.data_center, "monthly_net": monthly, "monthly_usd": r.recurring_1_month, "available": r.stock > 0 || r.is_preorder }]),
                available: monthly.is_some() && (r.stock > 0 || r.is_preorder),
                deprecated: false,
                synced_at: Some(r.synced_at),
                suggested_price: (r.recurring_1_month > Decimal::ZERO)
                    .then(|| reliablesite_catalog::convert_usd_to_retail_eur(r.recurring_1_month, policy)),
                linked_products: Vec::new(),
            }
        })
        .collect();
    Ok((offers, policy.markup_percent))
}

async fn catalog_offers(state: &AppState, provider: &str) -> Result<Vec<OfferView>, ApiError> {
    let markup = markup_percent(state).await;
    let rows: Vec<CatalogRow> = sqlx::query_as(
        r#"SELECT provider, offer_id, kind, name, specs, locations, monthly_net, setup_net, hourly_net,
                  previous_monthly_net, price_changed_at, currency, prices, available, deprecated, synced_at
           FROM provider_catalog WHERE provider = $1
           ORDER BY available DESC, monthly_net ASC NULLS LAST, offer_id
           LIMIT $2"#,
    )
    .bind(provider)
    .bind(MAX_OFFERS_RETURNED)
    .fetch_all(&state.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| OfferView {
            suggested_price: suggested_price(r.monthly_net, markup),
            provider: r.provider,
            offer_id: r.offer_id,
            kind: r.kind,
            name: r.name,
            specs: r.specs,
            locations: r.locations,
            monthly_net: r.monthly_net,
            setup_net: r.setup_net,
            hourly_net: r.hourly_net,
            previous_monthly_net: r.previous_monthly_net,
            price_changed_at: r.price_changed_at,
            currency: r.currency,
            prices: r.prices,
            available: r.available,
            deprecated: r.deprecated,
            synced_at: Some(r.synced_at),
            linked_products: Vec::new(),
        })
        .collect())
}

async fn offers_with_links(state: &AppState, provider: &str) -> Result<Vec<OfferView>, ApiError> {
    let mut offers = if provider == RELIABLESITE {
        reliablesite_offers(state).await?.0
    } else {
        catalog_offers(state, provider).await?
    };
    let products = products_for(&state.db, provider).await?;
    for o in &mut offers {
        o.linked_products = link(&products, &o.offer_id, o.monthly_net);
        if provider == RELIABLESITE {
            // ReliableSite sync rewrites linked products itself; drift is not tracked here.
            o.linked_products.iter_mut().for_each(|p| p.cost_drift = false);
        }
    }
    Ok(offers)
}

async fn last_run(db: &PgPool, provider: &str) -> Result<Option<SyncRun>, ApiError> {
    Ok(sqlx::query_as("SELECT * FROM provider_sync_runs WHERE provider = $1 ORDER BY started_at DESC LIMIT 1")
        .bind(provider)
        .fetch_optional(db)
        .await?)
}

// ── Handlers ─────────────────────────────────────────────────────────────────

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Providers",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Upstream providers, their credentials status and catalog summary", body = Vec<ProviderStatus>))
)]
pub(crate) async fn list_providers(auth: AuthAdmin, State(state): State<AppState>) -> Result<Json<Vec<ProviderStatus>>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let hours = auto_sync_hours();
    let mut out = Vec::new();
    for provider in ALL_PROVIDERS {
        let offers = offers_with_links(&state, provider).await?;
        let linked: i64 = offers.iter().map(|o| o.linked_products.len() as i64).sum();
        let drift: i64 = offers
            .iter()
            .flat_map(|o| o.linked_products.iter())
            .filter(|p| p.cost_drift)
            .count() as i64;
        let (name, description, credentials, auto): (_, _, Vec<&'static str>, _) = match provider {
            HETZNER_CLOUD => (
                "Hetzner Cloud",
                "Cloud server types (VPS) with per-location prices and stock.",
                vec!["HETZNER_API_TOKEN"],
                (hours > 0).then_some(hours),
            ),
            HETZNER_ROBOT => (
                "Hetzner Robot",
                "Dedicated root servers and, optionally, the Server Auction.",
                vec!["HETZNER_ROBOT_USER", "HETZNER_ROBOT_PASSWORD"],
                (hours > 0).then_some(hours),
            ),
            _ => (
                "ReliableSite",
                "Dedicated servers from the Inventory API. Syncing also updates linked products.",
                vec!["RELIABLESITE_API_KEY"],
                None,
            ),
        };
        out.push(ProviderStatus {
            id: provider,
            name,
            description,
            configured: is_configured(&state, provider),
            credentials,
            offers_total: offers.len() as i64,
            offers_available: offers.iter().filter(|o| o.available).count() as i64,
            linked_products: linked,
            cost_drift_products: (provider != RELIABLESITE).then_some(drift),
            last_run: last_run(&state.db, provider).await?,
            auto_sync_hours: auto,
        });
    }
    Ok(Json(out))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct OffersQuery {
    /// `cloud`, `dedicated` or `auction`.
    kind: Option<String>,
    /// Only offers that can be ordered now.
    available_only: Option<bool>,
    /// Search in id, name and specs.
    q: Option<String>,
}

#[utoipa::path(
    get,
    path = "/{provider}/offers",
    tag = "Admin Providers",
    security(("bearer_auth" = [])),
    params(("provider" = String, Path, description = "hetzner_cloud, hetzner_robot or reliablesite"), OffersQuery),
    responses(
        (status = 200, description = "Offers in the provider catalog, with linked products", body = Vec<OfferView>),
        (status = 404, description = "Unknown provider", body = ErrorResponse)
    )
)]
pub(crate) async fn list_offers(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(provider): Path<String>,
    Query(query): Query<OffersQuery>,
) -> Result<Json<Vec<OfferView>>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let provider = known_provider(&provider)?;
    let needle = query.q.as_deref().map(|q| q.trim().to_lowercase()).filter(|q| !q.is_empty());
    let offers = offers_with_links(&state, provider)
        .await?
        .into_iter()
        .filter(|o| query.kind.as_deref().is_none_or(|k| o.kind == k))
        .filter(|o| !query.available_only.unwrap_or(false) || o.available)
        .filter(|o| {
            needle.as_deref().is_none_or(|n| {
                o.offer_id.to_lowercase().contains(n)
                    || o.name.to_lowercase().contains(n)
                    || o.specs.to_string().to_lowercase().contains(n)
            })
        })
        .collect();
    Ok(Json(offers))
}

#[derive(Serialize, ToSchema)]
pub struct PresetView {
    pub id: String,
    pub name: String,
    pub target: String,
    pub category: String,
    pub cost: Decimal,
    pub price: Decimal,
    pub specs: std::collections::BTreeMap<String, String>,
    pub locations: Vec<String>,
    pub synced_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct PresetsQuery {
    provider: String,
}

fn preset_specs(o: &OfferView) -> std::collections::BTreeMap<String, String> {
    let mut specs = std::collections::BTreeMap::new();
    for key in ["cpu", "ram", "disk", "traffic", "uplink"] {
        if let Some(v) = o.specs.get(key).and_then(Value::as_str).filter(|v| !v.is_empty()) {
            specs.insert(key.to_string(), v.to_string());
        }
    }
    if let Some(cpu) = specs.get("cpu").cloned() {
        specs.insert("server_type".into(), cpu);
    }
    if !o.locations.is_empty() {
        specs.insert("location".into(), o.locations.join(", "));
    }
    specs
}

#[utoipa::path(
    get,
    path = "/presets",
    tag = "Admin Providers",
    security(("bearer_auth" = [])),
    params(PresetsQuery),
    responses((status = 200, description = "Product editor presets built from the live provider catalog", body = Vec<PresetView>))
)]
pub(crate) async fn list_presets(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(query): Query<PresetsQuery>,
) -> Result<Json<Vec<PresetView>>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let provider = known_provider(query.provider.trim())?;
    let offers = offers_with_links(&state, provider).await?;
    let presets = offers
        .iter()
        // Auction servers are one-off machines, not something to build a product line on.
        .filter(|o| o.available && !o.deprecated && o.kind != "auction")
        .filter_map(|o| {
            let cost = o.monthly_net?.round_dp(2);
            Some(PresetView {
                id: format!("live:{provider}:{}", o.offer_id),
                name: o.name.clone(),
                target: o.offer_id.clone(),
                category: if o.kind == "cloud" { "VPS".into() } else { "Dedicated Servers".into() },
                cost,
                price: o.suggested_price.unwrap_or(cost),
                specs: preset_specs(o),
                locations: o.locations.clone(),
                synced_at: o.synced_at,
            })
        })
        .collect();
    Ok(Json(presets))
}

#[derive(Deserialize, Default, ToSchema)]
pub(crate) struct SyncPayload {
    /// ReliableSite only: data center to sync (default `NL`).
    data_center: Option<String>,
}

#[utoipa::path(
    post,
    path = "/{provider}/sync",
    tag = "Admin Providers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("provider" = String, Path, description = "hetzner_cloud, hetzner_robot or reliablesite")),
    request_body = Option<SyncPayload>,
    responses(
        (status = 200, description = "Sync finished (check `ok` and `error`)", body = SyncRun),
        (status = 400, description = "Not configured, already running or synced too recently", body = ErrorResponse)
    )
)]
pub(crate) async fn sync_provider(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(provider): Path<String>,
    Maybe(payload): Maybe<SyncPayload>,
) -> Result<Json<SyncRun>, ApiError> {
    crate::require_permission!(auth, state, "products.manage");
    let provider = known_provider(&provider)?;
    if !is_configured(&state, provider) {
        return Err(ApiError::BadRequest(format!(
            "{provider} is not configured on the API server. Set its credentials in the environment and restart."
        )));
    }
    let data_center = payload.and_then(|p| p.data_center);
    let run = run_sync(&state, provider, "manual", Some(auth.0.sub), data_center).await?;
    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "provider".to_string(),
        "catalog_synced".to_string(),
        provider.to_string(),
        match &run.error {
            None => format!(
                "Synced {provider}: {} offers, {} new, {} gone, {} price changes",
                run.offers_seen, run.offers_added, run.offers_removed, run.price_changes
            ),
            Some(e) => format!("Sync of {provider} failed: {e}"),
        },
    );
    Ok(Json(run))
}

#[utoipa::path(
    get,
    path = "/{provider}/runs",
    tag = "Admin Providers",
    security(("bearer_auth" = [])),
    params(("provider" = String, Path, description = "hetzner_cloud, hetzner_robot or reliablesite")),
    responses((status = 200, description = "Recent catalog syncs, newest first", body = Vec<SyncRun>))
)]
pub(crate) async fn list_runs(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(provider): Path<String>,
) -> Result<Json<Vec<SyncRun>>, ApiError> {
    crate::require_permission!(auth, state, "products.view");
    let provider = known_provider(&provider)?;
    let runs = sqlx::query_as("SELECT * FROM provider_sync_runs WHERE provider = $1 ORDER BY started_at DESC LIMIT 20")
        .bind(provider)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(runs))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct ApplyCostsPayload {
    product_ids: Vec<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct AppliedCost {
    pub id: Uuid,
    pub name: String,
    pub old_cost: Decimal,
    pub new_cost: Decimal,
    pub price: Decimal,
    /// The product now sells at or below its cost.
    pub at_or_below_cost: bool,
}

#[utoipa::path(
    post,
    path = "/{provider}/apply-costs",
    tag = "Admin Providers",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("provider" = String, Path, description = "hetzner_cloud or hetzner_robot")),
    request_body = ApplyCostsPayload,
    responses(
        (status = 200, description = "Products whose cost was set to the provider's current monthly price. Retail prices are unchanged.", body = Vec<AppliedCost>),
        (status = 400, description = "Invalid request", body = ErrorResponse)
    )
)]
pub(crate) async fn apply_costs(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(provider): Path<String>,
    Json(payload): Json<ApplyCostsPayload>,
) -> Result<Json<Vec<AppliedCost>>, ApiError> {
    crate::require_permission!(auth, state, "products.manage");
    let provider = known_provider(&provider)?;
    if provider == RELIABLESITE {
        return Err(ApiError::BadRequest(
            "ReliableSite products are updated by its sync. Use Sync instead.".into(),
        ));
    }
    if payload.product_ids.is_empty() || payload.product_ids.len() > 200 {
        return Err(ApiError::BadRequest("Send between 1 and 200 product ids.".into()));
    }
    let before = crate::pricing_changes::snapshot(&state.db, crate::pricing_changes::Scope::Ids(&payload.product_ids)).await;
    let mut tx = state.db.begin().await?;
    let rows: Vec<(Uuid, String, Decimal, Decimal, Decimal)> = sqlx::query_as(
        r#"WITH matched AS (
               SELECT p.id, p.cost AS old_cost, ROUND(c.monthly_net, 2) AS new_cost
               FROM products p
               JOIN provider_catalog c ON c.provider = p.provider AND LOWER(c.offer_id) = LOWER(TRIM(p.target))
               WHERE p.id = ANY($1) AND p.provider = $2 AND c.monthly_net IS NOT NULL AND c.monthly_net > 0
               FOR UPDATE OF p
           )
           UPDATE products p SET cost = m.new_cost, updated_at = now()
           FROM matched m WHERE p.id = m.id
           RETURNING p.id, p.name, m.old_cost, p.cost, p.price"#,
    )
    .bind(&payload.product_ids)
    .bind(provider)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let after = crate::pricing_changes::snapshot(&state.db, crate::pricing_changes::Scope::Ids(&payload.product_ids)).await;
    let changes = crate::pricing_changes::diff_products(&before, &after);
    let affected = crate::pricing_changes::affected_from_snapshot(&changes, &after);
    crate::pricing_changes::spawn_record(
        state.db.clone(),
        "product.price_changed",
        "apply_costs",
        Some(auth.0.email.clone()),
        changes,
        affected,
    );

    let applied: Vec<AppliedCost> = rows
        .into_iter()
        .map(|(id, name, old_cost, new_cost, price)| AppliedCost {
            at_or_below_cost: price <= new_cost,
            id,
            name,
            old_cost,
            new_cost,
            price,
        })
        .collect();
    for a in applied.iter().filter(|a| a.old_cost != a.new_cost) {
        crate::activity::spawn_record(
            state.db.clone(),
            Some(auth.0.sub),
            vaultscope_db::models::ActorType::Staff,
            auth.0.email.clone(),
            "product".to_string(),
            "cost_updated".to_string(),
            a.name.clone(),
            format!("Cost {} -> {} EUR from {provider} catalog", a.old_cost, a.new_cost),
        );
    }
    Ok(Json(applied))
}

// ── Sync ─────────────────────────────────────────────────────────────────────

fn describe_connector_error(provider: &str, e: ConnectorError) -> String {
    tracing::warn!(provider, error = %e, "upstream provider connector error");
    let msg = match e {
        ConnectorError::AuthFailed => "the provider rejected the credentials",
        ConnectorError::RateLimited => "the provider is rate limiting us; try again in a few minutes",
        ConnectorError::BadConfig => "credentials are not configured",
        ConnectorError::Request(err) if err.is_timeout() => "the provider did not answer in time",
        ConnectorError::Request(_) => "could not reach the provider",
        _ => "upstream provider returned an error",
    };
    format!("{provider}: {msg}")
}

/// Runs one sync and records it in `provider_sync_runs`. Upstream failures are returned
/// as a finished run with `ok = false`; only local problems are `Err`.
pub async fn run_sync(
    state: &AppState,
    provider: &'static str,
    trigger: &str,
    staff_id: Option<Uuid>,
    data_center: Option<String>,
) -> Result<SyncRun, ApiError> {
    // Cooldown and single-flight per provider.
    let recent: Option<(DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT started_at, finished_at FROM provider_sync_runs WHERE provider = $1 ORDER BY started_at DESC LIMIT 1",
    )
    .bind(provider)
    .fetch_optional(&state.db)
    .await?;
    if let Some((started, finished)) = recent {
        let age = Utc::now() - started;
        if finished.is_none() && age < chrono::Duration::minutes(STALE_RUN_MINUTES) {
            return Err(ApiError::BadRequest("A sync of this provider is already running.".into()));
        }
        if age < chrono::Duration::seconds(SYNC_COOLDOWN_SECS) {
            return Err(ApiError::BadRequest(format!(
                "This provider was synced less than {SYNC_COOLDOWN_SECS} seconds ago. Wait a moment."
            )));
        }
    }

    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO provider_sync_runs (provider, trigger, staff_id) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(provider)
    .bind(trigger)
    .bind(staff_id)
    .fetch_one(&state.db)
    .await?;

    let outcome = sync_inner(state, provider, data_center).await;
    let (ok, mut counts, error) = match outcome {
        Ok(c) => (true, c, None),
        Err(e) => {
            tracing::warn!(provider, error = %e, "provider catalog sync failed");
            (false, SyncCounts::default(), Some(e))
        }
    };
    let run: SyncRun = sqlx::query_as(
        r#"UPDATE provider_sync_runs
           SET finished_at = now(), ok = $2, offers_seen = $3, offers_added = $4,
               offers_removed = $5, price_changes = $6, error = $7
           WHERE id = $1 RETURNING *"#,
    )
    .bind(run_id)
    .bind(ok)
    .bind(counts.seen)
    .bind(counts.added)
    .bind(counts.removed)
    .bind(counts.price_changes)
    .bind(error)
    .fetch_one(&state.db)
    .await?;

    use vaultscope_db::webhooks::{Severity, WebhookMessage};
    if !run.ok {
        crate::outbound_webhooks::emit(
            state,
            "provider.sync_failed",
            WebhookMessage::new(
                format!("Provider sync failed: {provider}"),
                run.error.clone().unwrap_or_default(),
            )
            .field("Trigger", trigger)
            .link("/providers")
            .severity(Severity::Critical),
        );
    } else if !counts.offer_changes.is_empty() {
        let changes = std::mem::take(&mut counts.offer_changes);
        let affected = crate::pricing_changes::affected_by_offers(&state.db, provider, &changes).await;
        let source = if provider == HETZNER_CLOUD { "hetzner_cloud_sync" } else { "hetzner_robot_sync" };
        let actor: Option<String> = match staff_id {
            Some(sid) => sqlx::query_scalar("SELECT email FROM staff WHERE id = $1").bind(sid).fetch_optional(&state.db).await.ok().flatten(),
            None => None,
        };
        crate::pricing_changes::spawn_record(state.db.clone(), "provider.price_changed", source, actor, changes, affected);
    } else if run.price_changes > 0 {
        crate::outbound_webhooks::emit(
            state,
            "provider.price_changed",
            WebhookMessage::new(
                format!("Provider prices changed: {provider}"),
                format!("{} offer prices changed. Check products linked to these offers.", run.price_changes),
            )
            .field("Offers seen", run.offers_seen)
            .link("/providers")
            .severity(Severity::Warning),
        );
    }
    Ok(run)
}

#[derive(Default)]
struct SyncCounts {
    seen: i32,
    added: i32,
    removed: i32,
    price_changes: i32,
    /// Offers whose monthly price changed, old and new (auctions excluded).
    offer_changes: Vec<crate::pricing_changes::Change>,
}

async fn sync_inner(state: &AppState, provider: &str, data_center: Option<String>) -> Result<SyncCounts, String> {
    let offers: Vec<ProviderOffer> = match provider {
        HETZNER_CLOUD => {
            let token = cloud_token(state).ok_or("HETZNER_API_TOKEN is not set")?;
            catalog::fetch_hetzner_cloud(&token)
                .await
                .map_err(|e| describe_connector_error(provider, e))?
        }
        HETZNER_ROBOT => {
            let (user, pass) = robot_credentials().ok_or("HETZNER_ROBOT_USER / HETZNER_ROBOT_PASSWORD are not set")?;
            catalog::fetch_hetzner_robot(&user, &pass, robot_include_market())
                .await
                .map_err(|e| describe_connector_error(provider, e))?
        }
        RELIABLESITE => {
            let dc = data_center
                .map(|s| s.trim().to_uppercase())
                .filter(|s| !s.is_empty() && s.len() <= 8 && s.chars().all(|c| c.is_ascii_alphanumeric()))
                .unwrap_or_else(|| "NL".to_string());
            let rs = state.config.reliablesite_connector();
            let policy = reliablesite_catalog::load_pricing_policy(&state.db, &state.config).await;
            let summary = reliablesite_catalog::sync_datacenter_to_db_with_policy(&state.db, &rs, &dc, policy)
                .await
                .map_err(|e| {
                    tracing::warn!(provider = "reliablesite", dc = %dc, error = ?e, "ReliableSite catalog sync failed");
                    "reliablesite: upstream catalog sync failed".to_string()
                })?;
            return Ok(SyncCounts {
                seen: summary.servers_synced as i32,
                ..Default::default()
            });
        }
        _ => return Err("unknown provider".into()),
    };
    if offers.is_empty() {
        // A sudden empty answer is far more likely an API change than an empty catalog.
        return Err(format!("{provider}: the provider returned no offers; the catalog was left unchanged"));
    }
    store_offers(&state.db, provider, &offers).await.map_err(|e| {
        tracing::error!(provider, error = %e, "storing provider catalog failed");
        "saving the catalog failed".to_string()
    })
}

async fn store_offers(db: &PgPool, provider: &str, offers: &[ProviderOffer]) -> Result<SyncCounts, sqlx::Error> {
    let mut tx = db.begin().await?;
    let mut counts = SyncCounts { seen: offers.len() as i32, ..Default::default() };
    for o in offers {
        let (inserted, changed, old_monthly): (bool, bool, Option<Decimal>) = sqlx::query_as(
            r#"INSERT INTO provider_catalog
                   (provider, offer_id, kind, name, specs, locations, monthly_net, setup_net, hourly_net,
                    currency, prices, available, deprecated, synced_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now())
               ON CONFLICT (provider, offer_id) DO UPDATE SET
                   kind = EXCLUDED.kind,
                   name = EXCLUDED.name,
                   specs = EXCLUDED.specs,
                   locations = EXCLUDED.locations,
                   previous_monthly_net = CASE WHEN provider_catalog.monthly_net IS DISTINCT FROM EXCLUDED.monthly_net
                       THEN provider_catalog.monthly_net ELSE provider_catalog.previous_monthly_net END,
                   price_changed_at = CASE WHEN provider_catalog.monthly_net IS DISTINCT FROM EXCLUDED.monthly_net
                       THEN now() ELSE provider_catalog.price_changed_at END,
                   monthly_net = EXCLUDED.monthly_net,
                   setup_net = EXCLUDED.setup_net,
                   hourly_net = EXCLUDED.hourly_net,
                   currency = EXCLUDED.currency,
                   prices = EXCLUDED.prices,
                   available = EXCLUDED.available,
                   deprecated = EXCLUDED.deprecated,
                   synced_at = now()
               RETURNING (xmax = 0) AS inserted, COALESCE(price_changed_at = now(), false) AS changed, previous_monthly_net"#,
        )
        .bind(provider)
        .bind(&o.offer_id)
        .bind(&o.kind)
        .bind(&o.name)
        .bind(&o.specs)
        .bind(&o.locations)
        .bind(o.monthly_net)
        .bind(o.setup_net)
        .bind(o.hourly_net)
        .bind(&o.currency)
        .bind(&o.prices)
        .bind(o.available)
        .bind(o.deprecated)
        .fetch_one(&mut *tx)
        .await?;
        if inserted {
            counts.added += 1;
        } else if changed && o.kind != "auction" {
            // Auction prices drop on a timer; counting them would drown real changes.
            counts.price_changes += 1;
            // A price that appears or disappears is a change too (shown as "n/a" in the diff);
            // skipping it sent a webhook without the diff block.
            counts.offer_changes.push(crate::pricing_changes::Change {
                kind: "offer",
                id: o.offer_id.clone(),
                name: if o.name.trim().is_empty() { o.offer_id.clone() } else { format!("{} ({})", o.name, o.offer_id) },
                field: "provider_cost",
                old: old_monthly.unwrap_or(Decimal::ZERO).round_dp(2),
                new: o.monthly_net.unwrap_or(Decimal::ZERO).round_dp(2),
            });
        }
    }
    let seen: Vec<String> = offers.iter().map(|o| o.offer_id.clone()).collect();
    // Regular offers that disappeared stay listed as unavailable, so linked products stay visible.
    let gone = sqlx::query(
        "UPDATE provider_catalog SET available = false, synced_at = now()
         WHERE provider = $1 AND kind <> 'auction' AND available AND NOT (offer_id = ANY($2))",
    )
    .bind(provider)
    .bind(&seen)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Sold auction servers never come back.
    let sold = sqlx::query("DELETE FROM provider_catalog WHERE provider = $1 AND kind = 'auction' AND NOT (offer_id = ANY($2))")
        .bind(provider)
        .bind(&seen)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    counts.removed = (gone + sold) as i32;
    tx.commit().await?;
    Ok(counts)
}

/// Background schedule: syncs configured Hetzner catalogs every `PROVIDER_CATALOG_SYNC_HOURS`
/// (default 6, 0 = off). ReliableSite is left manual because its sync rewrites product prices.
pub async fn run_scheduled_sync(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let hours = auto_sync_hours();
    if hours == 0 {
        tracing::info!("provider catalog schedule disabled (PROVIDER_CATALOG_SYNC_HOURS=0)");
        return;
    }
    let every = Duration::from_secs(hours * 3600);
    let mut wait = Duration::from_secs(120);
    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => return,
        }
        wait = every;
        for provider in [HETZNER_CLOUD, HETZNER_ROBOT] {
            if !is_configured(&state, provider) {
                continue;
            }
            // Several API instances may run this loop; skip if anyone synced successfully within
            // half a period. Failed runs do not count, so a fixed problem is retried next tick.
            let fresh: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM provider_sync_runs WHERE provider = $1 AND ok AND started_at > now() - make_interval(secs => $2))",
            )
            .bind(provider)
            .bind((every.as_secs() / 2) as f64)
            .fetch_one(&state.db)
            .await
            .unwrap_or(true);
            if fresh {
                continue;
            }
            match run_sync(&state, provider, "schedule", None, None).await {
                Ok(run) if run.ok => tracing::info!(provider, offers = run.offers_seen, "provider catalog synced"),
                Ok(run) => tracing::warn!(provider, error = ?run.error, "scheduled provider sync failed"),
                Err(e) => tracing::warn!(provider, error = ?e, "scheduled provider sync skipped"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn suggested_price_applies_markup_and_skips_free() {
        let m = Decimal::from(25);
        assert_eq!(suggested_price(Some(Decimal::from_str("3.79").unwrap()), m), Some(Decimal::from_str("4.74").unwrap()));
        assert_eq!(suggested_price(Some(Decimal::ZERO), m), None);
        assert_eq!(suggested_price(None, m), None);
    }

    #[test]
    fn drift_compares_rounded_cost() {
        let cost = Decimal::from_str("3.79").unwrap();
        assert!(!cost_drift(cost, Some(Decimal::from_str("3.7900").unwrap())));
        assert!(cost_drift(cost, Some(Decimal::from_str("4.19").unwrap())));
        assert!(!cost_drift(cost, None));
    }

    #[test]
    fn products_link_case_insensitively() {
        let products = vec![ProductRow {
            id: Uuid::nil(),
            name: "EX44".into(),
            target: " ex44 ".into(),
            cost: Decimal::from(40),
            price: Decimal::from(60),
            hidden: false,
        }];
        let linked = link(&products, "EX44", Some(Decimal::from(39)));
        assert_eq!(linked.len(), 1);
        assert!(linked[0].cost_drift);
        assert!(link(&products, "EX101", None).is_empty());
    }

    #[test]
    fn unknown_providers_are_rejected() {
        assert!(known_provider("hetzner_cloud").is_ok());
        assert!(known_provider("../settings").is_err());
    }
}
