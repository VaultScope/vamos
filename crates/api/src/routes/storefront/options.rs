use axum::extract::State;
use axum::Json;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;
use vaultscope_db::models::ServiceForm;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StorefrontOptions {
    pub os_images: Vec<OsImage>,
    pub ssh_keys: Vec<SshKey>,
    pub service_forms: Vec<ServiceForm>,
}

#[derive(Serialize, ToSchema)]
pub struct OsImage {
    pub id: String,
    pub name: String,
}

#[derive(Serialize, ToSchema)]
#[schema(as = SshKeyOption)]
pub struct SshKey {
    pub id: String,
    pub name: String,
}

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_options))
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Options",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Available OS images, SSH keys, and custom order forms", body = StorefrontOptions),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
)]
pub(crate) async fn get_options(
    _auth: AuthCustomer,
    State(state): State<AppState>,
) -> Result<Json<StorefrontOptions>, ApiError> {
    let os_images = crate::servers::order_systems(&state, "x86")
        .await
        .into_iter()
        .map(|c| OsImage { id: c.id, name: c.name })
        .collect();

    // Forms that only hold the settings of an app or game arrive with the app (`env_schema`).
    let service_forms: Vec<ServiceForm> = sqlx::query_as(
        "SELECT f.* FROM service_forms f
         WHERE EXISTS (SELECT 1 FROM products p WHERE p.service_form_id = f.id)
            OR NOT EXISTS (SELECT 1 FROM ocd_app_templates t WHERE t.service_form_id = f.id)
         ORDER BY f.created_at DESC",
    )
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    // What costs something depends on the product: `/orders/form/{product}` has it.
    let service_forms = service_forms
        .into_iter()
        .map(|f| ServiceForm { fields: crate::order_forms::without_priced(&f.fields), ..f })
        .collect();

    Ok(Json(StorefrontOptions {
        os_images,
        ssh_keys: vec![],
        service_forms,
    }))
}
