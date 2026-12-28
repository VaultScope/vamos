use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;
use vaultscope_db::models::EmailTemplate;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(get_one, update))
        .routes(routes!(test_send))
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Email Templates",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "List email templates", body = Vec<EmailTemplate>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<Vec<EmailTemplate>>, ApiError> {
    crate::require_permission!(auth, state, "templates.manage");
    let templates: Vec<EmailTemplate> =
        sqlx::query_as("SELECT * FROM email_templates ORDER BY category, name")
            .fetch_all(&state.db)
            .await?;
    Ok(Json(templates))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Admin Email Templates",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Email template ID")),
    responses(
        (status = 200, description = "Email template details", body = EmailTemplate),
        (status = 404, description = "Template not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<EmailTemplate>, ApiError> {
    crate::require_permission!(auth, state, "templates.manage");
    let template: EmailTemplate = sqlx::query_as("SELECT * FROM email_templates WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("template not found".into()))?;
    Ok(Json(template))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpdateTemplate {
    subject: Option<String>,
    body: Option<String>,
    enabled: Option<bool>,
    mailbox_id: Option<Uuid>,
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Admin Email Templates",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Email template ID")),
    request_body = UpdateTemplate,
    responses((status = 200, description = "Template updated", body = OkResponse))
)]
pub(crate) async fn update(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateTemplate>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "templates.manage");
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM email_templates WHERE id = $1)").bind(id).fetch_one(&state.db).await?;
    if !known {
        return Err(ApiError::NotFound("Template not found".into()));
    }
    if let Some(subject) = &payload.subject {
        sqlx::query("UPDATE email_templates SET subject = $1, updated_at = now() WHERE id = $2")
            .bind(subject)
            .bind(id)
            .execute(&state.db)
            .await?;
    }
    if let Some(body) = &payload.body {
        sqlx::query("UPDATE email_templates SET body = $1, updated_at = now() WHERE id = $2")
            .bind(body)
            .bind(id)
            .execute(&state.db)
            .await?;
    }
    if let Some(enabled) = payload.enabled {
        sqlx::query("UPDATE email_templates SET enabled = $1, updated_at = now() WHERE id = $2")
            .bind(enabled)
            .bind(id)
            .execute(&state.db)
            .await?;
    }
    if let Some(mailbox_id) = payload.mailbox_id {
        sqlx::query("UPDATE email_templates SET mailbox_id = $1, updated_at = now() WHERE id = $2")
            .bind(mailbox_id)
            .bind(id)
            .execute(&state.db)
            .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct TestSendPayload {
    recipient: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct TestSendResponse {
    ok: bool,
    recipient: String,
    rendered_subject: String,
    rendered_body: String,
}

#[utoipa::path(
    post,
    path = "/{id}/test",
    tag = "Admin Email Templates",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Email template ID")),
    request_body = TestSendPayload,
    responses(
        (status = 200, description = "Test email sent; returns the rendered subject and body", body = TestSendResponse),
        (status = 404, description = "Template not found", body = ErrorResponse)
    )
)]
pub(crate) async fn test_send(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<TestSendPayload>,
) -> Result<Json<TestSendResponse>, ApiError> {
    crate::require_permission!(auth, state, "templates.manage");
    let recipient = payload.recipient.trim().to_string();
    crate::validation::validate_email(&recipient)?;

    let template: EmailTemplate = sqlx::query_as("SELECT * FROM email_templates WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("template not found".into()))?;

    // Same variables a real email gets, filled with sample values. The template is sent even
    // when it is switched off, so it can be checked before enabling it.
    let mut vars = crate::mailer::sample_vars(&state, &recipient).await;
    vars.extend(crate::mailer::global_vars(&state).await);
    let rendered_subject = format!(
        "[TEST] {}",
        crate::mailer::render_template(&template.subject, &vars, false)
    );
    let rendered_body = crate::mailer::render_template(&template.body, &vars, true);

    let delivered = crate::mailer::send_html_email(
        &state,
        &recipient,
        &rendered_subject,
        &rendered_body,
        Some(template.id),
    )
    .await;
    if !delivered {
        let reason: Option<String> = sqlx::query_scalar::<_, Option<String>>(
            "SELECT error FROM email_log WHERE recipient = $1 AND template_id = $2 ORDER BY sent_at DESC LIMIT 1",
        )
        .bind(&recipient)
        .bind(template.id)
        .fetch_optional(&state.db)
        .await?
        .flatten();
        return Err(ApiError::BadRequest(format!(
            "The test email could not be sent: {}",
            reason.unwrap_or_else(|| "see Email Logs".to_string())
        )));
    }

    Ok(Json(TestSendResponse {
        ok: true,
        recipient,
        rendered_subject,
        rendered_body,
    }))
}
