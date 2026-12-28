use chrono::Utc;
use uuid::Uuid;
use vaultscope_db::models::ActorType;

use crate::auth::Claims;
use crate::state::AppState;

/// Something that was done in a customer's account. The entry remembers whether the customer did
/// it in person, with one of their API keys, or our support for them.
///
/// `target` is the id of the service if it is about one, so that the dashboard can name and link
/// it. The dashboard says what happened in its own words; `detail` is for CAMOS.
pub fn by_customer(state: &AppState, who: &Claims, category: &str, action: &str, target: impl ToString, detail: impl Into<String>) {
    let detail: String = detail.into();
    if crate::auth::is_impersonated_session(who) {
        crate::support::did(state, who, &detail);
    }
    let pool = state.db.clone();
    let (customer, email) = (who.sub, who.email.clone());
    let (api_key, support) = (crate::auth::api_key_id(who), crate::auth::is_impersonated_session(who));
    let (category, action, target, detail) = (category.to_string(), action.to_string(), target.to_string(), detail);
    tokio::spawn(async move {
        let stored = sqlx::query(
            "INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail, api_key_id, by_support)
             VALUES ($1, $2, 'customer'::actor_type, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(Uuid::now_v7())
        .bind(customer)
        .bind(email)
        .bind(category)
        .bind(action)
        .bind(target)
        .bind(detail)
        .bind(api_key)
        .bind(support)
        .execute(&pool)
        .await;
        if let Err(e) = stored {
            tracing::warn!("Failed to write activity_log: {}", e);
        }
    });
}

/// Asynchronously inserts an audit entry into `activity_log`.
#[allow(clippy::too_many_arguments)]
pub async fn record(
    pool: &sqlx::PgPool,
    actor_id: Option<Uuid>,
    actor_type: ActorType,
    actor_name: &str,
    category: &str,
    action: &str,
    target: &str,
    detail: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"INSERT INTO activity_log (id, actor_id, actor_type, actor_name, category, action, target, detail, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
    )
    .bind(Uuid::now_v7())
    .bind(actor_id)
    .bind(actor_type)
    .bind(actor_name)
    .bind(category)
    .bind(action)
    .bind(target)
    .bind(detail)
    .bind(Utc::now())
    .execute(pool)
    .await?;

    Ok(())
}

/// Spawns a background task to insert an audit entry into `activity_log` without blocking the request handler.
#[allow(clippy::too_many_arguments)]
pub fn spawn_record(
    pool: sqlx::PgPool,
    actor_id: Option<Uuid>,
    actor_type: ActorType,
    actor_name: String,
    category: String,
    action: String,
    target: String,
    detail: String,
) {
    tokio::spawn(async move {
        if let Err(e) = record(
            &pool,
            actor_id,
            actor_type,
            &actor_name,
            &category,
            &action,
            &target,
            &detail,
        )
        .await
        {
            tracing::warn!("Failed to write activity_log: {}", e);
        }
    });
}
