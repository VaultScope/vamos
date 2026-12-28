use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;
use crate::validation::validate_required_string;
use vaultscope_db::models::ServiceForm;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(offered))
        .routes(routes!(get_one, update, delete))
}

/// A product, app or game that asks its customers with a form.
#[derive(Debug, Clone, Serialize, FromRow, ToSchema)]
pub(crate) struct FormUse {
    #[serde(skip)]
    form_id: Uuid,
    /// `product`, `app` or `game`.
    kind: String,
    id: Uuid,
    name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ServiceFormInList {
    #[serde(flatten)]
    form: ServiceForm,
    used_by: Vec<FormUse>,
}

async fn uses_of(db: impl sqlx::PgExecutor<'_>, form: Option<Uuid>) -> Result<Vec<FormUse>, sqlx::Error> {
    sqlx::query_as(
        "SELECT service_form_id AS form_id, 'product' AS kind, id, name FROM products
         WHERE service_form_id IS NOT NULL AND ($1::uuid IS NULL OR service_form_id = $1)
         UNION ALL
         SELECT service_form_id, kind, id, name FROM ocd_app_templates
         WHERE service_form_id IS NOT NULL AND ($1::uuid IS NULL OR service_form_id = $1)
         ORDER BY name",
    )
    .bind(form)
    .fetch_all(db)
    .await
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Service Forms",
    security(("bearer_auth" = [])),
    responses((status = 200, description = "List service forms and what uses them", body = Vec<ServiceFormInList>))
)]
pub(crate) async fn list(
    auth: AuthAdmin,
    State(state): State<AppState>,
) -> Result<Json<Vec<ServiceFormInList>>, ApiError> {
    crate::require_permission!(auth, state, "forms.manage");
    let forms: Vec<ServiceForm> =
        sqlx::query_as("SELECT * FROM service_forms ORDER BY created_at DESC, name")
            .fetch_all(&state.db)
            .await?;
    let uses = uses_of(&state.db, None).await?;
    Ok(Json(
        forms
            .into_iter()
            .map(|form| {
                let used_by = uses.iter().filter(|u| u.form_id == form.id).cloned().collect();
                ServiceFormInList { form, used_by }
            })
            .collect(),
    ))
}

#[utoipa::path(
    get,
    path = "/{id}",
    tag = "Admin Service Forms",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service form ID")),
    responses(
        (status = 200, description = "Service form details", body = ServiceForm),
        (status = 404, description = "Service form not found", body = ErrorResponse)
    )
)]
pub(crate) async fn get_one(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ServiceForm>, ApiError> {
    crate::require_permission!(auth, state, "forms.manage");
    let form: ServiceForm = sqlx::query_as("SELECT * FROM service_forms WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("service form not found".into()))?;
    Ok(Json(form))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct CreateServiceForm {
    name: String,
    description: String,
    fields: serde_json::Value,
    /// The products that ask with this form.
    #[serde(default)]
    products: Option<Vec<Uuid>>,
}

/// Makes exactly these products ask with the form. One that had another form changes over.
async fn assign(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, form: Uuid, products: &[Uuid]) -> Result<(), ApiError> {
    let known: i64 = sqlx::query_scalar("SELECT count(*) FROM products WHERE id = ANY($1)").bind(products).fetch_one(&mut **tx).await?;
    if known != products.iter().collect::<std::collections::HashSet<_>>().len() as i64 {
        return Err(ApiError::BadRequest("One of the products does not exist any more.".into()));
    }
    sqlx::query(
        "UPDATE products SET service_form_id = CASE WHEN id = ANY($2) THEN $1 END, updated_at = now()
         WHERE (id = ANY($2) AND service_form_id IS DISTINCT FROM $1) OR (service_form_id = $1 AND NOT id = ANY($2))",
    )
    .bind(form)
    .bind(products)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Deserialize, utoipa::IntoParams)]
pub(crate) struct OfferedQuery {
    /// Every product of this provider.
    provider: Option<String>,
    /// These products, separated by commas.
    products: Option<String>,
}

/// What a provider lets customers choose for some products, ready to become fields of a form.
#[utoipa::path(
    get,
    path = "/options",
    tag = "Admin Service Forms",
    security(("bearer_auth" = [])),
    params(OfferedQuery),
    responses((status = 200, description = "Options with purchase and usual selling prices in EUR, net and per month", body = Vec<crate::order_forms::Offered>))
)]
pub(crate) async fn offered(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(q): Query<OfferedQuery>,
) -> Result<Json<Vec<crate::order_forms::Offered>>, ApiError> {
    crate::require_permission!(auth, state, "forms.manage");
    let ids: Vec<Uuid> = q.products.unwrap_or_default().split(',').filter_map(|id| Uuid::parse_str(id.trim()).ok()).collect();
    let products = sqlx::query_as("SELECT * FROM products WHERE provider = $1 OR id = ANY($2) ORDER BY name")
        .bind(q.provider)
        .bind(ids)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(crate::order_forms::offered(&state, &products).await?))
}

#[utoipa::path(
    post,
    path = "/",
    tag = "Admin Service Forms",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = CreateServiceForm,
    responses(
        (status = 200, description = "Service form created", body = ServiceForm),
        (status = 400, description = "Invalid input", body = ErrorResponse)
    )
)]
pub(crate) async fn create(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Json(payload): Json<CreateServiceForm>,
) -> Result<Json<ServiceForm>, ApiError> {
    crate::require_permission!(auth, state, "forms.manage");
    validate_required_string(&payload.name, "Name")?;
    crate::order_forms::check_fields(&payload.fields).map_err(ApiError::BadRequest)?;

    let mut tx = state.db.begin().await?;
    let form: ServiceForm = sqlx::query_as(
        r#"INSERT INTO service_forms (name, description, fields)
           VALUES ($1, $2, $3)
           RETURNING *"#,
    )
    .bind(payload.name)
    .bind(payload.description)
    .bind(payload.fields)
    .fetch_one(&mut *tx)
    .await?;
    if let Some(products) = payload.products {
        assign(&mut tx, form.id, &products).await?;
    }
    tx.commit().await?;

    Ok(Json(form))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct UpdateServiceForm {
    name: Option<String>,
    description: Option<String>,
    fields: Option<serde_json::Value>,
    /// The products that ask with this form. Left out, they stay as they are.
    #[serde(default)]
    products: Option<Vec<Uuid>>,
}

#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Admin Service Forms",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service form ID")),
    request_body = UpdateServiceForm,
    responses(
        (status = 200, description = "Service form updated, and the settings of every app and game that uses it", body = ServiceForm),
        (status = 400, description = "An app uses this form and one of its fields is wrong", body = ErrorResponse),
        (status = 404, description = "Service form not found", body = ErrorResponse)
    )
)]
pub(crate) async fn update(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<UpdateServiceForm>,
) -> Result<Json<ServiceForm>, ApiError> {
    crate::require_permission!(auth, state, "forms.manage");
    if let Some(name) = &payload.name {
        validate_required_string(name, "Name")?;
    }
    if let Some(fields) = &payload.fields {
        crate::order_forms::check_fields(fields).map_err(ApiError::BadRequest)?;
    }
    // The form and the apps that use it change together, or not at all.
    let mut tx = state.db.begin().await?;
    let form: ServiceForm = sqlx::query_as(
        r#"UPDATE service_forms
           SET name = COALESCE($1, name),
               description = COALESCE($2, description),
               fields = COALESCE($3, fields),
               updated_at = now()
           WHERE id = $4
           RETURNING *"#,
    )
    .bind(payload.name)
    .bind(payload.description)
    .bind(payload.fields)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound("service form not found".into()))?;
    crate::app_forms::apply_form(&mut tx, form.id, &form.fields).await?;
    if let Some(products) = payload.products {
        assign(&mut tx, form.id, &products).await?;
    }
    tx.commit().await?;

    Ok(Json(form))
}

#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Admin Service Forms",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service form ID")),
    responses(
        (status = 200, description = "Service form deleted"),
        (status = 400, description = "Something still uses this form", body = ErrorResponse),
        (status = 404, description = "Service form not found", body = ErrorResponse)
    )
)]
pub(crate) async fn delete(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<()>, ApiError> {
    crate::require_permission!(auth, state, "forms.manage");
    let uses = uses_of(&state.db, Some(id)).await?;
    if !uses.is_empty() {
        let names: Vec<&str> = uses.iter().take(5).map(|u| u.name.as_str()).collect();
        let more = if uses.len() > 5 { format!(" and {} more", uses.len() - 5) } else { String::new() };
        return Err(ApiError::BadRequest(format!(
            "This form is still used by {}{}. Choose another form there first.",
            names.join(", "),
            more
        )));
    }
    let result = sqlx::query("DELETE FROM service_forms WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("service form not found".into()));
    }

    Ok(Json(()))
}
