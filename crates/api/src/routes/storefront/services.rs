use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkMessageResponse, OkResponse};
use crate::state::AppState;
use vaultscope_common::types::PowerAction;
use vaultscope_connectors::ProvisioningProvider;
use vaultscope_db::models::Service;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_mine))
        .routes(routes!(service_events))
        .routes(routes!(get_one, delete_service, rename_service))
        .routes(routes!(get_credentials, forget_credentials))
        .routes(routes!(list_ports))
        .routes(routes!(power_start))
        .routes(routes!(power_stop))
        .routes(routes!(power_restart))
        .routes(routes!(power_kill))
        .routes(routes!(reinstall))
        .routes(routes!(vnc_console))
        .routes(routes!(ipmi_access))
        .routes(routes!(cancel_service))
        .routes(routes!(uncancel_service))
        .routes(routes!(submit_details))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct OrderDetails {
    /// The answers by the `key` of their field.
    #[schema(value_type = Object)]
    answers: serde_json::Map<String, Value>,
}

/// Answers what an order still asks for after its payment (`config.order_form.open`). If the
/// answers cost something, an invoice is made, and the setup starts once it is paid.
#[utoipa::path(
    post,
    path = "/{id}/details",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = OrderDetails,
    responses(
        (status = 200, description = "Setup started, or an invoice to pay first", body = crate::order_forms::Submitted),
        (status = 400, description = "An answer is missing or wrong, or nothing is asked any more", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn submit_details(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<OrderDetails>,
) -> Result<Json<crate::order_forms::Submitted>, ApiError> {
    let done = crate::order_forms::submit(&state, auth.0.sub, id, &Value::Object(payload.answers)).await?;
    crate::activity::by_customer(&state, &auth.0, "services", "details_added", id, "Added the missing details of an order".to_string());
    Ok(Json(done))
}

#[derive(Serialize, ToSchema)]
pub struct ServiceCredentialsResponse {
    pub username: String,
    pub password: Option<String>,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
pub struct JobQueuedResponse {
    pub job_id: Uuid,
    pub status: String,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Services",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Customer services", body = Vec<StorefrontService>),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
)]
pub(crate) async fn list_mine(
    auth: AuthCustomer,
    State(state): State<AppState>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
) -> Result<Json<Vec<StorefrontService>>, ApiError> {
    let mut services: Vec<Service> =
        sqlx::query_as("SELECT * FROM services WHERE customer_id = $1 ORDER BY created_at DESC")
            .bind(auth.0.sub)
            .fetch_all(&state.db)
            .await?;
    services.retain(|s| api_key.as_deref().is_none_or(|key| key.sees(s.id)));
    // Category/provider of each service's product, including hidden or retired products that
    // the public catalog no longer lists, so clients can tell VPS, dedicated, OCD and storage apart.
    let product_ids: Vec<Uuid> = services.iter().map(|s| s.product_id).collect();
    let products: std::collections::HashMap<Uuid, (String, String, String)> =
        sqlx::query_as::<_, (Uuid, String, String, String)>(
            "SELECT id, name, category, provider FROM products WHERE id = ANY($1)",
        )
        .bind(&product_ids)
        .fetch_all(&state.db)
        .await?
        .into_iter()
        .map(|(id, n, c, p)| (id, (n, c, p)))
        .collect();
    let unpaid: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM services
         WHERE customer_id = $1 AND status = 'suspended'::service_status AND suspended_for_nonpayment",
    )
    .bind(auth.0.sub)
    .fetch_all(&state.db)
    .await?;
    let slugs: Vec<String> = services.iter().filter_map(|s| s.ocd_template_slug.clone()).collect();
    let apps: std::collections::HashMap<String, String> =
        sqlx::query_as::<_, (String, String)>("SELECT slug, name FROM ocd_app_templates WHERE slug = ANY($1)")
            .bind(&slugs)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();
    Ok(Json(
        services
            .into_iter()
            .map(|s| {
                let product = products.get(&s.product_id).cloned();
                let app_name = s.ocd_template_slug.as_ref().and_then(|slug| apps.get(slug).cloned());
                let service = redact_for_session(
                    crate::reliablesite_catalog::sanitize_service_for_storefront(s),
                    &auth.0,
                    api_key.as_deref(),
                );
                let waits_for_payment = unpaid.contains(&service.id);
                StorefrontService { waits_for_payment, ..StorefrontService::new(service, product, app_name) }
            })
            .collect(),
    ))
}

/// A service as listed to its owner: the service plus its product's name, category and provider.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct StorefrontService {
    #[serde(flatten)]
    service: Service,
    /// e.g. `vps`, `dedicated`, `odp`, `sftp`.
    product_category: Option<String>,
    /// e.g. `hetzner_cloud`, `reliablesite`, `pelican`, `sftpgo`.
    product_provider: Option<String>,
    /// The plan, e.g. `Game Server 6 GB`.
    product_name: Option<String>,
    /// The app or game type that runs on it, e.g. `Uptime Kuma`. Only for apps and game servers.
    app_name: Option<String>,
    /// Suspended because an invoice is overdue: it starts again once that is paid.
    waits_for_payment: bool,
    /// What the plan offers, as the catalogue states it: processor, memory, drives and so on. Only
    /// with a single service. Products that were sold once and are hidden now have it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    product_specs: Option<Value>,
}

/// What describes a product. A hidden one may hold more in its specs, which is for staff.
const PUBLIC_SPECS: [&str; 24] = [
    "bandwidth", "cores", "cpu", "cpu_cores", "datacenter", "disk", "disk_gb", "gpu", "ipmi", "location", "memory",
    "network", "nvme", "port", "protocols", "ram", "ram_mb", "region", "storage", "storage_gb", "threads", "traffic",
    "uplink", "vcpu",
];

fn public_specs(specs: Value) -> Option<Value> {
    let Value::Object(mut specs) = specs else { return None };
    specs.retain(|key, value| PUBLIC_SPECS.contains(&key.as_str()) && !value.is_null());
    (!specs.is_empty()).then_some(Value::Object(specs))
}

impl StorefrontService {
    /// `product` is its name, category and provider.
    fn new(service: Service, product: Option<(String, String, String)>, app_name: Option<String>) -> Self {
        let (product_name, product_category, product_provider) = match product {
            Some((name, category, provider)) => (Some(name), Some(category), Some(provider)),
            None => (None, None, None),
        };
        Self {
            service,
            product_category,
            product_provider,
            product_name,
            app_name,
            waits_for_payment: false,
            product_specs: None,
        }
    }

    /// One service as its owner sees it: sanitized, with its product's name, category, provider and specs,
    /// and with OCD settings left out for API keys without `ocd:manage` or impersonating staff.
    /// Every endpoint that returns a single customer service should build it here.
    pub(crate) async fn for_owner(
        db: &sqlx::PgPool,
        service: Service,
        claims: &crate::auth::Claims,
        api_key: Option<&crate::auth::AuthenticatedApiKey>,
    ) -> Result<Self, ApiError> {
        let (product, specs) =
            sqlx::query_as::<_, (String, String, String, Value)>("SELECT name, category, provider, specs FROM products WHERE id = $1")
                .bind(service.product_id)
                .fetch_optional(db)
                .await?
                .map(|(name, category, provider, specs)| ((name, category, provider), specs))
                .unzip();
        let app_name: Option<String> = match &service.ocd_template_slug {
            Some(slug) => {
                sqlx::query_scalar("SELECT name FROM ocd_app_templates WHERE slug = $1")
                    .bind(slug)
                    .fetch_optional(db)
                    .await?
            }
            None => None,
        };
        let service = redact_for_session(
            crate::reliablesite_catalog::sanitize_service_for_storefront(service),
            claims,
            api_key,
        );
        let waits_for_payment = service.status == vaultscope_db::models::ServiceStatus::Suspended
            && sqlx::query_scalar("SELECT suspended_for_nonpayment FROM services WHERE id = $1")
                .bind(service.id)
                .fetch_one(db)
                .await?;
        let product_specs = specs.and_then(public_specs);
        Ok(Self { waits_for_payment, product_specs, ..Self::new(service, product, app_name) })
    }
}

/// API keys without `ocd:manage` and impersonating staff sessions never receive OCD
/// environment values or inline Compose files.
fn redact_for_session(
    mut service: Service,
    claims: &crate::auth::Claims,
    api_key: Option<&crate::auth::AuthenticatedApiKey>,
) -> Service {
    if crate::auth::is_impersonated_session(claims) {
        crate::auth::permissions::redact_service_config_for_key(&mut service.config, &[]);
    } else if let Some(key) = api_key {
        crate::auth::permissions::redact_service_config_for_key(&mut service.config, &key.scopes);
    }
    service
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Storefront Services",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Customer service details", body = StorefrontService),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    api_key: Option<axum::Extension<crate::auth::AuthenticatedApiKey>>,
) -> Result<Json<StorefrontService>, ApiError> {
    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;
    Ok(Json(StorefrontService::for_owner(&state.db, service, &auth.0, api_key.as_deref()).await?))
}

#[derive(Debug, Serialize, sqlx::FromRow, ToSchema)]
pub struct ServicePortView {
    pub ip: String,
    pub port: i32,
    /// `game`, `query`, `rcon`, `tv`, `web`, `extra`, ...
    pub role: String,
    pub is_primary: bool,
}

/// The ports a game server or OCD app holds (assigned by VaultScope; ask support for more).
#[utoipa::path(
    get,
    path = "/{id}/ports",
    tag = "Storefront Services",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The service's ports", body = [ServicePortView]),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn list_ports(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<ServicePortView>>, ApiError> {
    let owned: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM services WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?;
    owned.ok_or(ApiError::NotFound("service not found".into()))?;
    let rows = sqlx::query_as(
        "SELECT ip, port, role, is_primary FROM service_ports WHERE service_id = $1 ORDER BY is_primary DESC, port",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows))
}

#[utoipa::path(
    get,
    path = "/{id}/credentials",
    tag = "Storefront Services",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Decrypted service credentials", body = ServiceCredentialsResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_credentials(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let (provider_resource_id, config, encrypted_password): (
        String,
        Value,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT provider_resource_id, config, encrypted_password FROM services WHERE id = $1 AND customer_id = $2",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("service not found".into()))?;

    let password = match encrypted_password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(enc) => {
            let key = state.config.encryption_key_bytes();
            let decrypted = vaultscope_common::crypto::decrypt_secret_string(&key, enc).map_err(|e| {
                tracing::error!(service_id = %id, "Failed to decrypt service credentials: {}", e);
                ApiError::Internal("Failed to decrypt service credentials".into())
            })?;
            Some(decrypted)
        }
        None => config
            .get("raw_response")
            .and_then(|r| r.get("password"))
            .and_then(|v| v.as_str())
            .or_else(|| {
                config
                    .get("raw_response")
                    .and_then(|r| r.get("root_password"))
                    .and_then(|v| v.as_str())
            })
            .or_else(|| config.get("password").and_then(|v| v.as_str()))
            .or_else(|| config.get("root_password").and_then(|v| v.as_str()))
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    };
    by_customer(&state, &auth.0, "security", "credentials_viewed", id, "Viewed the sign-in details of a service");

    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(ServiceCredentialsResponse {
            username: provider_resource_id,
            password,
        }),
    ))
}

/// Deletes the stored root password of a server. The server keeps the password; only our copy is gone.
#[utoipa::path(
    delete,
    path = "/{id}/credentials",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "The stored password is deleted", body = OkResponse),
        (status = 400, description = "Not a server", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn forget_credentials(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<Value>, ApiError> {
    let provider: Option<String> = sqlx::query_scalar(
        "SELECT p.provider FROM services s JOIN products p ON p.id = s.product_id WHERE s.id = $1 AND s.customer_id = $2",
    )
    .bind(id)
    .bind(auth.0.sub)
    .fetch_optional(&state.db)
    .await?;
    // Storage and apps need their password to work; a server doesn't.
    match provider.as_deref() {
        None => return Err(ApiError::NotFound("service not found".into())),
        Some("hetzner_cloud" | "hetzner_robot" | "reliablesite" | "manual") => {}
        Some(_) => return Err(ApiError::BadRequest("Only the stored password of a server can be deleted.".into())),
    }
    sqlx::query(
        "UPDATE services SET encrypted_password = NULL, updated_at = now(),
             config = (COALESCE(config, '{}'::jsonb) - 'password' - 'root_password') #- '{raw_response,password}' #- '{raw_response,root_password}'
         WHERE id = $1",
    )
    .bind(id)
    .execute(&state.db)
    .await?;
    by_customer(&state, &auth.0, "security", "credentials_deleted", id, "Deleted the stored password of a server");
    Ok(Json(json!({ "ok": true })))
}

#[utoipa::path(
    post,
    path = "/{id}/start",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Power-on job queued", body = JobQueuedResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn power_start(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    power_action_helper(auth, state, id, PowerAction::Start).await
}

#[utoipa::path(
    post,
    path = "/{id}/stop",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Power-off job queued", body = JobQueuedResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn power_stop(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    power_action_helper(auth, state, id, PowerAction::Stop).await
}

#[utoipa::path(
    post,
    path = "/{id}/restart",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Reboot job queued", body = JobQueuedResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn power_restart(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    power_action_helper(auth, state, id, PowerAction::Restart).await
}

#[utoipa::path(
    post,
    path = "/{id}/kill",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Force-kill signal sent", body = OkResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn power_kill(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    power_action_helper(auth, state, id, PowerAction::Reset).await
}

fn is_ocd_provider(provider: &str) -> bool {
    matches!(provider, "ocd_engine" | "odp" | "ocd" | "pelican")
}

pub(crate) async fn get_service_provider(db: &sqlx::PgPool, service: &Service) -> String {
    let prod_provider: Option<(String,)> =
        sqlx::query_as("SELECT provider FROM products WHERE id = $1")
            .bind(service.product_id)
            .fetch_optional(db)
            .await
            .unwrap_or(None);

    if let Some((p,)) = prod_provider {
        if !p.trim().is_empty() {
            return p;
        }
    }
    if service.name.to_lowercase().contains("dedicated") {
        "reliablesite".to_string()
    } else {
        "hetzner_cloud".to_string()
    }
}

#[utoipa::path(
    get,
    path = "/events",
    tag = "Storefront Services",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "Server-Sent Events stream of changes to your services", content_type = "text/event-stream", body = crate::service_stream::ServiceEvent))
)]
pub(crate) async fn service_events(auth: AuthCustomer, State(state): State<AppState>) -> impl axum::response::IntoResponse {
    crate::service_stream::listen(state, auth.0)
}

async fn power_action_helper(
    auth: AuthCustomer,
    state: AppState,
    service_id: Uuid,
    action: PowerAction,
) -> Result<Json<Value>, ApiError> {
    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(service_id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;

    if service.provider_resource_id.is_empty() {
        return Err(ApiError::BadRequest("service not yet provisioned".into()));
    }

    let signal = match action {
        PowerAction::Start => "start",
        PowerAction::Stop => "stop",
        PowerAction::Restart => "restart",
        PowerAction::Reset => "kill",
    };
    let provider = get_service_provider(&state.db, &service).await;
    if is_ocd_provider(&provider) {
        if matches!(
            service.status,
            vaultscope_db::models::ServiceStatus::Suspended
                | vaultscope_db::models::ServiceStatus::Terminated
        ) {
            return Err(ApiError::BadRequest(
                "Power actions are not available on suspended or terminated services".into(),
            ));
        }

        let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
        let mut wings_state: Option<String> = None;

        if engine.is_live_pelican() {
            if let Some(pid) = engine.parse_pelican_server_id(&service.provider_resource_id) {
                engine.wings_power_action(pid, signal).await?;
                crate::service_stream::follow(state.db.clone(), engine.clone(), pid, service.id, signal);
                wings_state = engine.get_wings_server_state(pid).await.ok();
            } else {
                engine
                    .power_action(&service.provider_resource_id, action)
                    .await?;
            }
        } else {
            engine
                .power_action(&service.provider_resource_id, action)
                .await?;
        }
        log_power(&state, &auth, &service, signal);

        return Ok(Json(json!({
            "ok": true,
            "status": "executed",
            "action": signal,
            "wings_state": wings_state,
        })));
    }

    if service.status != vaultscope_db::models::ServiceStatus::Running {
        return Err(ApiError::BadRequest(
            "Power actions are only available on active running services".into(),
        ));
    }
    // ReliableSite documents no way to restart a server that is already delivered.
    if provider == "reliablesite" {
        return Err(ApiError::BadRequest(
            "This can't be done from here for this server. Write to support and we'll do it for you.".into(),
        ));
    }
    if let Some(waiting) = waiting_job(&state.db, service_id).await? {
        return Err(ApiError::BadRequest(waiting.into()));
    }

    let job_id = Uuid::now_v7();
    let payload = json!({
        "resource_id": service.provider_resource_id,
        "action": action
    });

    sqlx::query(
        "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload) VALUES ($1, 'power_action', $2, $3, $4, $5)"
    )
    .bind(job_id)
    .bind(provider)
    .bind(auth.0.sub)
    .bind(service_id)
    .bind(&payload)
    .execute(&state.db)
    .await?;
    log_power(&state, &auth, &service, signal);
    crate::servers::touched(&service);
    super::servers::rescue_is_over(service_id);

    Ok(Json(json!({ "job_id": job_id, "status": "queued" })))
}

/// Why nothing new can be asked of a server right now: an installation can't be interrupted, and
/// two restarts one after the other help nobody.
async fn waiting_job(db: &sqlx::PgPool, service: Uuid) -> Result<Option<&'static str>, ApiError> {
    let task: Option<String> = sqlx::query_scalar(
        "SELECT task FROM jobs
         WHERE service_id = $1 AND task IN ('power_action', 'reinstall') AND status IN ('queued', 'in_progress')
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(service)
    .fetch_optional(db)
    .await?;
    Ok(task.map(|task| match task.as_str() {
        "reinstall" => "The operating system is being installed. Wait until that is done.",
        _ => "Something is still being done to this server. Try again in a minute.",
    }))
}

fn log_power(state: &AppState, auth: &AuthCustomer, service: &Service, signal: &str) {
    let detail = format!("Sent \"{signal}\" to \"{}\"", service.name);
    by_customer(state, &auth.0, "services", &format!("power_{signal}"), service.id, detail);
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct ReinstallPayload {
    os: String,
}

#[utoipa::path(
    post,
    path = "/{id}/reinstall",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = ReinstallPayload,
    responses(
        (status = 200, description = "OS reinstall job queued", body = JobQueuedResponse),
        (status = 400, description = "Service not yet provisioned", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn reinstall(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<ReinstallPayload>,
) -> Result<Json<Value>, ApiError> {
    let os = payload.os.trim();
    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;

    if service.status != vaultscope_db::models::ServiceStatus::Running {
        return Err(ApiError::BadRequest(
            "Service must be running to reinstall the operating system".into(),
        ));
    }
    if service.provider_resource_id.is_empty() {
        return Err(ApiError::BadRequest("service not yet provisioned".into()));
    }

    let provider = get_service_provider(&state.db, &service).await;
    let machine = crate::servers::machine(&state, &provider, &service);
    // Names from before are still understood: `almalinux-9` is `alma-9` now.
    let os = vaultscope_connectors::hetzner_cloud::image_name(os);
    let systems = super::servers::installable(&machine, &service).await?;
    let system = systems
        .iter()
        .find(|s| s.id == os)
        .ok_or_else(|| ApiError::BadRequest("This operating system isn't available for this server.".into()))?;
    if let Some(waiting) = waiting_job(&state.db, id).await? {
        return Err(ApiError::BadRequest(waiting.into()));
    }

    let job_id = Uuid::now_v7();
    let reinstall_payload = json!({
        "resource_id": service.provider_resource_id,
        "params": {
            "image": system.id
        }
    });

    sqlx::query(
        "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload) VALUES ($1, 'reinstall', $2, $3, $4, $5)"
    )
    .bind(job_id)
    .bind(provider)
    .bind(auth.0.sub)
    .bind(id)
    .bind(&reinstall_payload)
    .execute(&state.db)
    .await?;
    crate::servers::touched(&service);
    super::servers::rescue_is_over(id);
    by_customer(&state, &auth.0, "services", "service_reinstalled", id, format!("Reinstalled \"{}\" with {}", service.name, system.name));

    Ok(Json(json!({ "job_id": job_id, "status": "queued" })))
}

/// Longest service name a customer may set.
pub(crate) const SERVICE_NAME_MAX_CHARS: usize = 64;

#[derive(Deserialize, ToSchema)]
pub(crate) struct RenameServicePayload {
    /// New display name, 1 to 64 characters.
    name: String,
}

/// Trims a customer-chosen service name and rejects empty, over-long or control-character names.
pub(crate) fn validate_service_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("Name cannot be empty.".into()));
    }
    if name.chars().count() > SERVICE_NAME_MAX_CHARS {
        return Err(ApiError::BadRequest(format!(
            "Name can be at most {SERVICE_NAME_MAX_CHARS} characters."
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("Name cannot contain control characters.".into()));
    }
    Ok(name.to_string())
}

#[utoipa::path(
    patch,
    path = "/{id}",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = RenameServicePayload,
    responses(
        (status = 200, description = "Service renamed; returns the updated service", body = Value),
        (status = 400, description = "Invalid name, or the service is terminated", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn rename_service(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<RenameServicePayload>,
) -> Result<Json<Value>, ApiError> {
    let name = validate_service_name(&payload.name)?;

    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;
    if service.status == vaultscope_db::models::ServiceStatus::Terminated {
        return Err(ApiError::BadRequest("A terminated service cannot be renamed.".into()));
    }

    sqlx::query("UPDATE services SET name = $1, updated_at = now() WHERE id = $2 AND customer_id = $3")
        .bind(&name)
        .bind(id)
        .bind(auth.0.sub)
        .execute(&state.db)
        .await?;

    by_customer(&state, &auth.0, "services", "service_renamed", id, format!("Renamed \"{}\" to \"{}\"", service.name, name));

    Ok(Json(json!({ "id": id, "name": name })))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Service deleted/terminated", body = OkResponse),
        (status = 400, description = "Cannot delete a running service", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete_service(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;

    let provider = get_service_provider(&state.db, &service).await;
    let is_ocd = is_ocd_provider(&provider);

    if is_ocd {
        if matches!(
            service.status,
            vaultscope_db::models::ServiceStatus::Suspended
                | vaultscope_db::models::ServiceStatus::Terminated
        ) {
            return Err(ApiError::BadRequest(
                "Suspended or already terminated services cannot be self-deleted. Please contact support.".into(),
            ));
        }
    } else if matches!(
        service.status,
        vaultscope_db::models::ServiceStatus::Running
            | vaultscope_db::models::ServiceStatus::Suspended
            | vaultscope_db::models::ServiceStatus::Terminated
    ) {
        return Err(ApiError::BadRequest(
            "Cannot delete a running, suspended, or already terminated service.".into(),
        ));
    }

    let has_in_progress_job: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE service_id = $1 AND status = 'in_progress'::job_status)",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await?;
    if has_in_progress_job {
        return Err(ApiError::BadRequest(
            "This service has a provisioning or lifecycle job currently in progress. Please wait for it to finish and try again.".into(),
        ));
    }

    sqlx::query(
        "UPDATE jobs SET status = 'cancelled'::job_status, completed_at = now() WHERE service_id = $1 AND status = 'queued'::job_status",
    )
    .bind(id)
    .execute(&state.db)
    .await?;

    if !service.provider_resource_id.is_empty() {
        if is_ocd {
            let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
            engine.delete(&service.provider_resource_id).await?;
        } else {
            let job_id = Uuid::now_v7();
            let delete_payload = json!({
                "resource_id": service.provider_resource_id
            });

            sqlx::query(
                "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload) VALUES ($1, 'delete', $2, $3, $4, $5)"
            )
            .bind(job_id)
            .bind(&provider)
            .bind(auth.0.sub)
            .bind(id)
            .bind(&delete_payload)
            .execute(&state.db)
            .await?;
        }
    }

    crate::order_forms::void_open_invoice(&state.db, id).await?;
    sqlx::query("UPDATE services SET status = 'terminated' WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;

    // Clean up any OCD domains and Cloudflare DNS subdomain records attached to this service
    let deleted_domains: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "DELETE FROM ocd_domains WHERE service_id = $1 RETURNING domain, domain_type, cloudflare_record_id",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    if !deleted_domains.is_empty() {
        let state_bg = state.clone();
        tokio::spawn(async move {
            let engine = state_bg.config.ocd_engine_connector(Some(&state_bg.db)).await;
            for (fqdn, dtype, rec_id) in deleted_domains {
                if dtype == "vaultscope_subdomain" {
                    let _ = engine
                        .delete_cloudflare_subdomain_record(&fqdn, rec_id.as_deref())
                        .await;
                }
            }
        });
    }

    by_customer(&state, &auth.0, "services", "service_cancelled", id, format!("Cancelled \"{}\" at once", service.name));

    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CancelServicePayload {
    /// `immediate` deletes it at once. Everything else, and nothing, ends it with the paid period.
    #[serde(default)]
    mode: String,
    reason: Option<String>,
    feedback: Option<String>,
}

#[utoipa::path(
    post,
    path = "/{id}/cancel",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = CancelServicePayload,
    responses(
        (status = 200, description = "Cancellation processed or scheduled", body = OkMessageResponse),
        (status = 400, description = "Service already terminated", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn cancel_service(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<CancelServicePayload>,
) -> Result<Json<Value>, ApiError> {
    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;

    if service.status == vaultscope_db::models::ServiceStatus::Terminated {
        return Err(ApiError::BadRequest("Service is already terminated".into()));
    }
    if service.status == vaultscope_db::models::ServiceStatus::Suspended {
        return Err(ApiError::BadRequest(
            "Suspended services cannot be self-cancelled. Please contact support.".into(),
        ));
    }

    let is_immediate = payload.mode.eq_ignore_ascii_case("immediate");

    if is_immediate {
        sqlx::query(
            "UPDATE jobs SET status = 'cancelled'::job_status, completed_at = now() WHERE service_id = $1 AND status = 'queued'::job_status",
        )
        .bind(id)
        .execute(&state.db)
        .await?;

        if !service.provider_resource_id.is_empty() {
            let job_id = Uuid::now_v7();
            let delete_payload = json!({
                "resource_id": service.provider_resource_id
            });

            let target_api = get_service_provider(&state.db, &service).await;

            sqlx::query(
                "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload) VALUES ($1, 'delete', $2, $3, $4, $5)"
            )
            .bind(job_id)
            .bind(target_api)
            .bind(auth.0.sub)
            .bind(id)
            .bind(&delete_payload)
            .execute(&state.db)
            .await?;
        }

        crate::order_forms::void_open_invoice(&state.db, id).await?;
        sqlx::query("UPDATE services SET status = 'terminated', cancellation_reason = $1, cancellation_feedback = $2, cancel_at_period_end = false WHERE id = $3")
            .bind(payload.reason.as_deref())
            .bind(payload.feedback.as_deref())
            .bind(id)
            .execute(&state.db)
            .await?;

        let deleted_domains: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "DELETE FROM ocd_domains WHERE service_id = $1 RETURNING domain, domain_type, cloudflare_record_id",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        if !deleted_domains.is_empty() {
            let state_bg = state.clone();
            tokio::spawn(async move {
                let engine = state_bg.config.ocd_engine_connector(Some(&state_bg.db)).await;
                for (fqdn, dtype, rec_id) in deleted_domains {
                    if dtype == "vaultscope_subdomain" {
                        let _ = engine
                            .delete_cloudflare_subdomain_record(&fqdn, rec_id.as_deref())
                            .await;
                    }
                }
            });
        }

        let state_bg = state.clone();
        let email_to = auth.0.email.clone();
        let svc_name = service.name.clone();
        tokio::spawn(async move {
            send_cancellation_email(&state_bg, &email_to, &svc_name, "immediately").await;
        });

        crate::outbound_webhooks::emit(
            &state,
            "service.cancelled",
            vaultscope_db::webhooks::WebhookMessage::new(
                format!("Service cancelled: {}", service.name),
                format!("{} cancelled it immediately.", auth.0.email),
            )
            .field("Reason", payload.reason.as_deref().unwrap_or("").replace('_', " "))
            .link(format!("/services/{id}"))
            .severity(vaultscope_db::webhooks::Severity::Warning),
        );
        by_customer(&state, &auth.0, "services", "service_cancelled", id, format!("Cancelled \"{}\" at once", service.name));

        Ok(Json(json!({ "ok": true, "message": "Service cancelled and terminated immediately" })))
    } else {
        sqlx::query("UPDATE services SET cancel_at_period_end = true, cancellation_reason = $1, cancellation_feedback = $2 WHERE id = $3")
            .bind(payload.reason.as_deref())
            .bind(payload.feedback.as_deref())
            .bind(id)
            .execute(&state.db)
            .await?;

        let end_date = service.next_due
            .map(|d| d.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "the end of the current billing cycle".to_string());

        let state_bg = state.clone();
        let email_to = auth.0.email.clone();
        let svc_name = service.name.clone();
        tokio::spawn(async move {
            send_cancellation_email(
                &state_bg,
                &email_to,
                &svc_name,
                &format!("at the end of your billing cycle ({})", end_date),
            )
            .await;
        });

        crate::outbound_webhooks::emit(
            &state,
            "service.cancelled",
            vaultscope_db::webhooks::WebhookMessage::new(
                format!("Service cancelled: {}", service.name),
                format!("{} cancelled it at period end.", auth.0.email),
            )
            .field("Reason", payload.reason.as_deref().unwrap_or("").replace('_', " "))
            .link(format!("/services/{id}"))
            .severity(vaultscope_db::webhooks::Severity::Warning),
        );
        by_customer(&state, &auth.0, "services", "cancellation_scheduled", id, format!("Cancelled \"{}\" at period end", service.name));

        Ok(Json(json!({ "ok": true, "message": "Service scheduled for cancellation at end of billing cycle" })))
    }
}

#[utoipa::path(
    post,
    path = "/{id}/uncancel",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Pending cancellation revoked", body = OkMessageResponse),
        (status = 400, description = "Cannot restore a terminated service", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn uncancel_service(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;

    if service.status == vaultscope_db::models::ServiceStatus::Terminated {
        return Err(ApiError::BadRequest("Cannot restore a terminated service".into()));
    }

    sqlx::query("UPDATE services SET cancel_at_period_end = false, cancellation_reason = NULL, cancellation_feedback = NULL WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;

    by_customer(&state, &auth.0, "services", "cancellation_withdrawn", id, format!("Withdrew the cancellation of \"{}\"", service.name));

    Ok(Json(json!({ "ok": true, "message": "Cancellation has been revoked" })))
}

async fn send_cancellation_email(state: &AppState, email_to: &str, service_name: &str, effective_date: &str) {
    let subject = format!("Cancellation Confirmation: {service_name}");
    let body = format!(
        "Hello,\n\nWe have received your cancellation request for '{}'.\n\nEffective cancellation: {}\n\nIf this was done in error or you have any questions, you can undo this directly in your dashboard or contact our support team.\n\nBest regards,\nVaultScope Team",
        service_name, effective_date
    );
    crate::mailer::send_email(state, email_to, &subject, &body, None).await;
}

fn log_console(state: &AppState, auth: &AuthCustomer, service: &Service) {
    by_customer(state, &auth.0, "services", "console_opened", service.id, format!("Opened the console of \"{}\"", service.name));
}

#[derive(Deserialize, Default, ToSchema)]
pub(crate) struct IpmiPayload {
    client_ip: Option<String>,
}

#[utoipa::path(
    post,
    path = "/{id}/ipmi",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = Option<IpmiPayload>,
    responses(
        (status = 200, description = "IPMI / KVM session details", body = Value),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn ipmi_access(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    let payload: Option<IpmiPayload> = optional_json(&body)?;
    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;

    if service.status != vaultscope_db::models::ServiceStatus::Running {
        return Err(ApiError::BadRequest(
            "Service must be running to request IPMI access".into(),
        ));
    }

    crate::routes::admin::services::validate_optional_client_ip(
        payload.as_ref().and_then(|p| p.client_ip.as_deref()),
    )?;
    stored_access(&state, &auth, &service).await
}

/// A body that may be left out. Browsers say that they send JSON even when they send nothing.
pub(crate) fn optional_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<Option<T>, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(body).map(Some).map_err(|_| ApiError::BadRequest("The request isn't valid JSON.".into()))
}

/// The login of the remote console that staff has stored with the server.
async fn stored_access(state: &AppState, auth: &AuthCustomer, service: &Service) -> Result<Json<Value>, ApiError> {
    let access = crate::servers::remote_access(state, service.id)
        .await?
        .ok_or_else(|| ApiError::BadRequest(crate::servers::NO_REMOTE_ACCESS.into()))?;
    log_console(state, auth, service);
    Ok(Json(crate::servers::ipmi_answer(service, access)))
}

#[utoipa::path(
    post,
    path = "/{id}/console",
    tag = "Storefront Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "VNC or IPMI console session payload", body = Value),
        (status = 400, description = "Service is not running or not provisioned", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn vnc_console(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    if crate::auth::is_api_key_session(&auth.0) || crate::auth::is_impersonated_session(&auth.0) {
        return Err(ApiError::Forbidden);
    }

    let service: Service =
        sqlx::query_as("SELECT * FROM services WHERE id = $1 AND customer_id = $2")
            .bind(id)
            .bind(auth.0.sub)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("service not found".into()))?;

    if service.status != vaultscope_db::models::ServiceStatus::Running {
        return Err(ApiError::BadRequest("Service must be running to access the console".into()));
    }

    let provider = get_service_provider(&state.db, &service).await;
    if matches!(provider.as_str(), "reliablesite" | "hetzner_robot") {
        return stored_access(&state, &auth, &service).await;
    }

    if matches!(provider.as_str(), "ocd_engine" | "odp" | "ocd" | "pelican") {
        let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
        use vaultscope_connectors::ProvisioningProvider;
        let info = engine
            .console(&service.provider_resource_id)
            .await
            .map_err(|e| {
                tracing::error!("Failed to resolve Pelican console URL for {}: {}", service.id, e);
                ApiError::Internal("Failed to resolve container console session".into())
            })?;
        log_console(&state, &auth, &service);
        return Ok(Json(info));
    }

    if service.provider_resource_id.is_empty() {
        return Err(ApiError::BadRequest("Service is not yet provisioned".into()));
    }

    let hetzner = crate::servers::hetzner_cloud(&state.config).ok_or_else(|| {
        ApiError::Internal("Hetzner provider not configured in system".into())
    })?;

    let res = hetzner.console(&service.provider_resource_id).await;
    match res {
        Ok(info) => {
            log_console(&state, &auth, &service);
            Ok(Json(info))
        }
        Err(e) => {
            if state.config.dev_mode && service.provider_resource_id.starts_with("srv-") {
                tracing::warn!("Hetzner console request failed for mock ID {}: {}. Returning simulated session.", service.provider_resource_id, e);
                Ok(Json(json!({
                    "wss_url": "wss://console.hetzner.cloud/?token=mock_session_token",
                    "password": "mock_password_dev_1234",
                    "is_simulated": true,
                    "server_name": service.name,
                })))
            } else {
                Err(ApiError::Internal(format!("Failed to request console from Hetzner: {e}")))
            }
        }
    }
}
