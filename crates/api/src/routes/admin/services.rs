use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;
use vaultscope_db::models::Service;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(get_one))
        .routes(routes!(update_order_state, update_order_state_post))
        .routes(routes!(suspend))
        .routes(routes!(reactivate))
        .routes(routes!(terminate))
        .routes(routes!(admin_ipmi))
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct ListParams {
    customer_id: Option<Uuid>,
    status: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Services",
    security(("bearer_auth" = [])),
    params(ListParams),
    responses((status = 200, description = "List customer services", body = Vec<Service>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(params): Query<ListParams>,
) -> Result<Json<Vec<Service>>, ApiError> {
    crate::require_permission!(auth, state, "services.view");
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let offset = params.offset.unwrap_or(0).max(0);

    let services: Vec<Service> = match (params.customer_id, &params.status) {
        (Some(cid), Some(status)) => sqlx::query_as(
            "SELECT * FROM services WHERE customer_id = $1 AND status = $2::service_status ORDER BY created_at DESC LIMIT $3 OFFSET $4"
        )
        .bind(cid)
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
        (Some(cid), None) => sqlx::query_as(
            "SELECT * FROM services WHERE customer_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3"
        )
        .bind(cid)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
        (None, Some(status)) => sqlx::query_as(
            "SELECT * FROM services WHERE status = $1::service_status ORDER BY created_at DESC LIMIT $2 OFFSET $3"
        )
        .bind(status)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
        (None, None) => sqlx::query_as(
            "SELECT * FROM services ORDER BY created_at DESC LIMIT $1 OFFSET $2"
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?,
    };

    Ok(Json(services))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Admin Services",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Service details", body = Service),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Service>, ApiError> {
    crate::require_permission!(auth, state, "services.view");
    let service: Service = sqlx::query_as("SELECT * FROM services WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("service not found".into()))?;
    Ok(Json(service))
}

#[derive(serde::Deserialize, ToSchema)]
pub struct CreateService {
    pub customer_id: uuid::Uuid,
    pub product_id: uuid::Uuid,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub price: rust_decimal::Decimal,
    pub trial_days: Option<i32>,
    pub is_trial: Option<bool>,
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateService,
    responses((status = 200, description = "Manual service created", body = Service))
)]
pub async fn create(
    auth: AuthAdmin,
    State(state): State<AppState>,
    axum::Json(payload): axum::Json<CreateService>,
) -> Result<axum::Json<Service>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");
    if payload.price < rust_decimal::Decimal::ZERO {
        return Err(ApiError::BadRequest("Service price cannot be negative".into()));
    }

    let product_trial_days: Option<i32> = sqlx::query_scalar("SELECT trial_days FROM products WHERE id = $1")
        .bind(payload.product_id)
        .fetch_optional(&state.db)
        .await?
        .flatten();

    let trial_days = payload.trial_days.or(product_trial_days);
    let is_trial = payload.is_trial.unwrap_or_else(|| trial_days.unwrap_or(0) > 0);

    let (next_due, trial_ends_at) = if is_trial {
        let days = trial_days.unwrap_or(14).clamp(1, 365) as i64;
        let expiry = chrono::Utc::now() + chrono::Duration::days(days);
        (Some(expiry), Some(expiry))
    } else {
        (Some(chrono::Utc::now() + chrono::Duration::days(30)), None)
    };

    // `services.hostname` is NOT NULL: without one from staff, name it like a checkout order does.
    let service_id = Uuid::now_v7();
    let hostname = payload
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("srv-{}", &service_id.simple().to_string()[20..]));

    let service: Service = sqlx::query_as(
        r#"INSERT INTO services (id, customer_id, product_id, name, hostname, price, status, next_due, is_trial, trial_ends_at)
           VALUES ($9, $1, $2, $3, $4, $5, 'running'::service_status, $6, $7, $8)
           RETURNING *"#,
    )
    .bind(payload.customer_id)
    .bind(payload.product_id)
    .bind(payload.name.unwrap_or_else(|| "Manual Service".to_string()))
    .bind(&hostname)
    .bind(payload.price)
    .bind(next_due)
    .bind(is_trial)
    .bind(trial_ends_at)
    .bind(service_id)
    .fetch_one(&state.db)
    .await?;

    Ok(axum::Json(service))
}

#[utoipa::path(
    post,
    path = "/{id}/suspend",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Service suspended", body = Service),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub async fn suspend(
    auth: AuthAdmin,
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
) -> Result<axum::Json<Service>, ApiError> {
    crate::require_permission!(auth, state, "services.suspend");
    let service: Service = sqlx::query_as(
        r#"UPDATE services
           SET status = 'suspended', suspended_for_nonpayment = false, updated_at = now()
           WHERE id = $1 AND status != 'terminated'::service_status
           RETURNING *"#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("Active service not found".into()))?;

    if !service.provider_resource_id.is_empty() {
        let provider: Option<String> =
            sqlx::query_scalar("SELECT provider FROM products WHERE id = $1")
                .bind(service.product_id)
                .fetch_optional(&state.db)
                .await?;
        let target_api = provider.unwrap_or_else(|| "sftpgo".to_string());
        if target_api != "manual" && target_api != "reliablesite" {
            let payload = serde_json::json!({
                "resource_id": service.provider_resource_id,
                "action": "stop",
                // Suspend at the provider so the customer cannot start the server directly.
                "suspend": true,
            });
            let _ = sqlx::query(
                "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload) VALUES ($1, 'power_action', $2, $3, $4, $5)",
            )
            .bind(Uuid::now_v7())
            .bind(target_api)
            .bind(service.customer_id)
            .bind(service.id)
            .bind(payload)
            .execute(&state.db)
            .await;
        }
    }

    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "service".to_string(),
        "suspended".to_string(),
        service.name.clone(),
        format!("Suspended service {} ({})", service.name, service.id),
    );

    Ok(axum::Json(service))
}

#[utoipa::path(
    post,
    path = "/{id}/reactivate",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Service reactivated", body = Service),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub async fn reactivate(
    auth: AuthAdmin,
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
) -> Result<axum::Json<Service>, ApiError> {
    crate::require_permission!(auth, state, "services.suspend");
    let service: Service = sqlx::query_as(
        r#"UPDATE services
           SET status = 'running', suspended_for_nonpayment = false, updated_at = now()
           WHERE id = $1 AND status != 'terminated'::service_status
           RETURNING *"#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("Suspended service not found".into()))?;

    if !service.provider_resource_id.is_empty() {
        let provider: Option<String> =
            sqlx::query_scalar("SELECT provider FROM products WHERE id = $1")
                .bind(service.product_id)
                .fetch_optional(&state.db)
                .await?;
        let target_api = provider.unwrap_or_else(|| "sftpgo".to_string());
        if target_api != "manual" && target_api != "reliablesite" {
            let payload = serde_json::json!({
                "resource_id": service.provider_resource_id,
                "action": "start",
                // Unsuspend at the provider before starting so suspended servers accept start.
                "unsuspend": true,
            });
            let _ = sqlx::query(
                "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload) VALUES ($1, 'power_action', $2, $3, $4, $5)",
            )
            .bind(Uuid::now_v7())
            .bind(target_api)
            .bind(service.customer_id)
            .bind(service.id)
            .bind(payload)
            .execute(&state.db)
            .await;
        }
    }

    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "service".to_string(),
        "reactivated".to_string(),
        service.name.clone(),
        format!("Reactivated service {} ({})", service.name, service.id),
    );

    Ok(axum::Json(service))
}

#[utoipa::path(
    post,
    path = "/{id}/terminate",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses(
        (status = 200, description = "Service terminated", body = Service),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub async fn terminate(
    auth: AuthAdmin,
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
) -> Result<axum::Json<Service>, ApiError> {
    // Permanent termination is destructive: require explicit `services.terminate` (or `*`), never `services.power`.
    crate::require_permission!(auth, state, "services.terminate");
    // Terminating an already terminated service again must not email the customer a second time.
    let was_terminated = sqlx::query_scalar::<_, vaultscope_db::models::ServiceStatus>(
        "SELECT status FROM services WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
        == Some(vaultscope_db::models::ServiceStatus::Terminated);
    let service: Service = sqlx::query_as(
        r#"UPDATE services
           SET status = 'terminated', cancel_at_period_end = false, updated_at = now()
           WHERE id = $1
           RETURNING *"#,
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("Service not found".into()))?;

    let _ = sqlx::query(
        "UPDATE jobs SET status = 'cancelled'::job_status, completed_at = now() WHERE service_id = $1 AND status = 'queued'::job_status",
    )
    .bind(id)
    .execute(&state.db)
    .await;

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

    if !service.provider_resource_id.is_empty() {
        let provider: Option<String> =
            sqlx::query_scalar("SELECT provider FROM products WHERE id = $1")
                .bind(service.product_id)
                .fetch_optional(&state.db)
                .await?;
        let target_api = provider.unwrap_or_else(|| "sftpgo".to_string());
        if target_api != "manual" {
            let payload = serde_json::json!({
                "resource_id": service.provider_resource_id,
            });
            let _ = sqlx::query(
                "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload) VALUES ($1, 'delete', $2, $3, $4, $5)",
            )
            .bind(Uuid::now_v7())
            .bind(target_api)
            .bind(service.customer_id)
            .bind(service.id)
            .bind(payload)
            .execute(&state.db)
            .await;
        }
    }

    crate::activity::spawn_record(
        state.db.clone(),
        Some(auth.0.sub),
        vaultscope_db::models::ActorType::Staff,
        auth.0.email.clone(),
        "service".to_string(),
        "terminated".to_string(),
        service.name.clone(),
        format!("Terminated service {} ({})", service.name, service.id),
    );

    if !was_terminated {
        crate::mailer::spawn_service_terminated_notification(state.clone(), service.id);
    }

    Ok(axum::Json(service))
}

#[derive(Deserialize, Default, ToSchema)]
pub struct AdminIpmiPayload {
    pub client_ip: Option<String>,
}

pub fn validate_optional_client_ip(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(ip_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed: std::net::IpAddr = ip_str
        .parse()
        .map_err(|_| ApiError::BadRequest("Invalid client_ip address".into()))?;
    Ok(Some(parsed.to_string()))
}

#[utoipa::path(
    post,
    path = "/{id}/ipmi",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = Option<AdminIpmiPayload>,
    responses(
        (status = 200, description = "IPMI KVM session details", body = serde_json::Value),
        (status = 400, description = "Invalid client_ip", body = ErrorResponse),
        (status = 403, description = "Insufficient permissions", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub async fn admin_ipmi(
    auth: AuthAdmin,
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
    payload: Option<Json<AdminIpmiPayload>>,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    crate::require_permission!(auth, state, "services.power");
    let validated_ip = validate_optional_client_ip(
        payload.as_ref().and_then(|p| p.0.client_ip.as_deref()),
    )?;

    let service: Service = sqlx::query_as(
        "SELECT * FROM services WHERE id = $1"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("Service not found".into()))?;

    let prod_provider: Option<String> =
        sqlx::query_scalar("SELECT provider FROM products WHERE id = $1")
            .bind(service.product_id)
            .fetch_optional(&state.db)
            .await?;
    let effective_provider = prod_provider
        .as_deref()
        .or_else(|| service.config.get("provider").and_then(|v| v.as_str()))
        .unwrap_or("");
    if effective_provider != "reliablesite" {
        return Err(ApiError::BadRequest(
            "IPMI access is only supported for dedicated bare-metal services".into(),
        ));
    }

    let resource_id = if service.provider_resource_id.is_empty() {
        format!("rs-ds-{}", &service.id.to_string()[..8])
    } else {
        service.provider_resource_id.clone()
    };

    let rs = state.config.reliablesite_connector();
    let effective_ip = validated_ip
        .as_deref()
        .unwrap_or("Admin Staff Session");

    let session = rs.request_ipmi_session(&resource_id, Some(effective_ip)).await
        .map_err(|e| ApiError::Internal(format!("Failed to generate IPMI session: {e}")))?;

    Ok(axum::Json(session))
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateOrderStatePayload {
    pub order_state: String,
    #[serde(default)]
    pub order_state_note: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub notify_customer: Option<bool>,
}

const VALID_ORDER_STATES: &[&str] = &[
    "payment_received",
    "provisioning",
    "hardware_setup",
    "active",
    "action_required",
    "cancelled",
];

#[utoipa::path(
    patch,
    path = "/{id}/order-state",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = UpdateOrderStatePayload,
    responses(
        (status = 200, description = "Order state updated", body = Service),
        (status = 400, description = "Invalid order state", body = ErrorResponse),
        (status = 403, description = "Requires services.manage permission", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub async fn update_order_state(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateOrderStatePayload>,
) -> Result<Json<Service>, ApiError> {
    crate::require_permission!(auth, state, "services.manage");

    let order_state = payload.order_state.trim().to_ascii_lowercase();
    if !VALID_ORDER_STATES.contains(&order_state.as_str()) {
        return Err(ApiError::BadRequest(format!(
            "Invalid order_state '{}'. Allowed: {}",
            payload.order_state,
            VALID_ORDER_STATES.join(", ")
        )));
    }
    if order_state == "cancelled" {
        crate::require_permission!(auth, state, "services.terminate");
    }

    let cleaned_note: Option<String> = payload
        .order_state_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(1000).collect());

    let mut tx = state.db.begin().await?;
    let current: Service = sqlx::query_as("SELECT * FROM services WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::NotFound("Service not found".into()))?;

    // CAMOS sends the IP field back as it was loaded. OCD and game services store `ip:port`, which
    // is not a bare IP: an unchanged value is not a new assignment, so it is left alone.
    let new_ip = payload
        .ip
        .as_deref()
        .map(str::trim)
        .filter(|ip| !ip.is_empty() && *ip != current.ip.trim());
    let validated_ip = validate_optional_client_ip(new_ip)?;

    if order_state == "cancelled" && !current.provider_resource_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "Provisioned services must be terminated via /terminate to release infrastructure and DNS resources.".into(),
        ));
    }

    let next_status = match order_state.as_str() {
        "cancelled" => "terminated",
        "active" if matches!(current.status, vaultscope_db::models::ServiceStatus::Pending) => {
            "running"
        }
        _ => match current.status {
            vaultscope_db::models::ServiceStatus::Running => "running",
            vaultscope_db::models::ServiceStatus::Suspended => "suspended",
            vaultscope_db::models::ServiceStatus::Pending => "pending",
            vaultscope_db::models::ServiceStatus::Terminated => "terminated",
        },
    };

    let updated: Service = sqlx::query_as(
        r#"UPDATE services
           SET order_state = $1,
               order_state_note = $2,
               order_state_updated_at = now(),
               ip = COALESCE($3, ip),
               status = $4::service_status,
               updated_at = now()
           WHERE id = $5
           RETURNING *"#,
    )
    .bind(&order_state)
    .bind(&cleaned_note)
    .bind(&validated_ip)
    .bind(next_status)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        r#"INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail, created_at)
           VALUES ($1, $2, 'staff'::actor_type, $3, 'service', 'service.order_state_updated', $4, $5, now())"#,
    )
    .bind(Uuid::now_v7())
    .bind(auth.0.sub)
    .bind(&auth.0.email)
    .bind(id.to_string())
    .bind(format!(
        "Changed order_state from '{}' to '{}'{}",
        current.order_state,
        order_state,
        cleaned_note
            .as_deref()
            .map(|n| format!(" ({})", n))
            .unwrap_or_default()
    ))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    if payload.notify_customer.unwrap_or(false) {
        crate::mailer::spawn_order_state_updated_notification(
            state.clone(),
            updated.id,
            updated.order_state.clone(),
            updated.order_state_note.clone(),
        );
    }

    Ok(Json(updated))
}

#[utoipa::path(
    post,
    path = "/{id}/order-state",
    tag = "Admin Services",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = UpdateOrderStatePayload,
    responses(
        (status = 200, description = "Order state updated", body = Service),
        (status = 400, description = "Invalid order state", body = ErrorResponse),
        (status = 403, description = "Requires services.manage permission", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse)
    )
)]
pub async fn update_order_state_post(
    auth: AuthAdmin,
    state: State<AppState>,
    path: Path<Uuid>,
    payload: Json<UpdateOrderStatePayload>,
) -> Result<Json<Service>, ApiError> {
    update_order_state(auth, state, path, payload).await
}

