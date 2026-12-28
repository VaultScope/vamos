//! Keys that ask first. What can't be undone, or costs money, waits until the customer has said yes
//! in the dashboard. The program then sends the same request again, and it goes through once.

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::AuthenticatedApiKey;
use crate::error::ApiError;
use crate::state::AppState;

/// How long a question stands, and how long a yes counts after it.
const MINUTES: i32 = 15;
/// More than anyone can want to answer.
const MOST_WAITING: i64 = 20;
const MOST_BODY: usize = 2 * 1024 * 1024;

/// What has to be asked about, as the dashboard knows it, and the service it is about.
fn needs_yes(method: &Method, path: &str) -> Option<(&'static str, Option<Uuid>)> {
    if *method == Method::GET || *method == Method::HEAD {
        return None;
    }
    let sub = path.strip_prefix("/api/storefront").unwrap_or(path).trim_matches('/');
    let parts: Vec<&str> = sub.split('/').collect();
    let delete = *method == Method::DELETE;
    let of = |raw: &str| raw.parse().ok();
    Some(match parts.as_slice() {
        ["services", id] if delete => ("delete", of(id)),
        ["services", id, "cancel"] => ("cancel", of(id)),
        ["services", id, "reinstall"] | ["ocd", "instances", id, "reinstall"] => ("reinstall", of(id)),
        ["services", id, "server", "snapshots", _, "restore"] => ("restore_snapshot", of(id)),
        ["services", id, "server", "snapshots", _] if delete => ("delete_snapshot", of(id)),
        ["ocd", "instances", id, "backups", _, "restore"] => ("restore_backup", of(id)),
        ["ocd", "instances", id, "backups", _] if delete => ("delete_backup", of(id)),
        ["ocd", "instances", id, "databases", _] if delete => ("delete_database", of(id)),
        ["ocd", "instances", id, "files", "delete"] => ("delete_files", of(id)),
        ["ocd", "domains", "addon"] if !delete => ("order_domains", None),
        ["ocd", "domains", _] if delete => ("delete_domain", None),
        ["ocd", "groups", _] if delete => ("delete_group", None),
        ["ocd", "migrate"] => ("migrate", None),
        ["orders"] => ("order", None),
        ["invoices", _, "pay" | "create-payment-intent"] => ("pay", None),
        // Whatever else is deleted, and isn't known here yet.
        _ if delete => ("delete_other", None),
        _ => return None,
    })
}

/// The name of what it is about, for the question. Never more of the request than that.
async fn subject(state: &AppState, customer: Uuid, action: &str, service: Option<Uuid>, path: &str, sent: &Value) -> Result<String, ApiError> {
    let last: Option<Uuid> = path.trim_end_matches('/').rsplit('/').find_map(|part| part.parse().ok());
    let sql = match action {
        "delete_domain" => "SELECT domain FROM ocd_domains WHERE id = $1 AND customer_id = $2",
        "delete_group" => "SELECT name FROM ocd_groups WHERE id = $1 AND customer_id = $2",
        "pay" => "SELECT invoice_number FROM invoices WHERE id = $1 AND customer_id = $2",
        "order" => {
            let product: Option<Uuid> = sent["product_id"].as_str().and_then(|id| id.parse().ok());
            let app = sent["config"]["app_slug"].as_str().or(sent["config"]["ocd_template_slug"].as_str()).unwrap_or_default();
            return Ok(sqlx::query_scalar(
                "SELECT concat_ws(', ', (SELECT name FROM ocd_app_templates WHERE slug = $2), (SELECT name FROM products WHERE id = $1))",
            )
            .bind(product)
            .bind(app)
            .fetch_one(&state.db)
            .await?);
        }
        "delete_files" => {
            let names: Vec<&str> = sent["names"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            return Ok(names.join(", ").chars().take(200).collect());
        }
        _ => return Ok(String::new()),
    };
    let id = if service.is_some() { service } else { last };
    Ok(sqlx::query_scalar(sql).bind(id).bind(customer).fetch_optional(&state.db).await?.unwrap_or_default())
}

/// Lets the request through, with the yes it used, or answers with the question that now waits for
/// the customer.
pub async fn check(state: &AppState, key: &AuthenticatedApiKey, req: Request<Body>) -> Result<(Request<Body>, Option<Uuid>), ApiError> {
    let Some((action, service)) = needs_yes(req.method(), req.uri().path()).filter(|_| key.ask_first) else { return Ok((req, None)) };
    let (head, body) = req.into_parts();
    let body = to_bytes(body, MOST_BODY).await.map_err(|_| ApiError::BadRequest("This request is too large.".into()))?;
    let mut hash = Sha256::new();
    hash.update(format!("{} {}\n", head.method, head.uri.path_and_query().map_or("", |it| it.as_str())));
    hash.update(&body);
    let hash = hex::encode(hash.finalize());
    let customer = key.claims.sub;
    let sent: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let action = match action {
        "cancel" if sent["mode"].as_str().is_some_and(|mode| mode.eq_ignore_ascii_case("immediate")) => "cancel_now",
        other => other,
    };

    // Two at the same moment: only one of them finds the yes.
    let yes: Option<Uuid> = sqlx::query_scalar("UPDATE key_approvals SET state = 'used' WHERE key_id = $1 AND request_hash = $2 AND state = 'allowed' AND expires_at > now() RETURNING id")
        .bind(key.key_id)
        .bind(&hash)
        .fetch_optional(&state.db)
        .await?;
    if yes.is_some() {
        return Ok((Request::from_parts(head, Body::from(body)), yes));
    }
    let refused: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM key_approvals WHERE key_id = $1 AND request_hash = $2 AND state = 'refused' AND expires_at > now())")
        .bind(key.key_id)
        .bind(&hash)
        .fetch_one(&state.db)
        .await?;
    if refused {
        return Err(ApiError::ForbiddenMsg("The customer refused this request.".into()));
    }

    sqlx::query("DELETE FROM key_approvals WHERE customer_id = $1 AND expires_at < now() - CASE WHEN state IN ('waiting', 'allowed') THEN interval '0' ELSE interval '1 day' END")
        .bind(customer)
        .execute(&state.db)
        .await?;
    let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM key_approvals WHERE key_id = $1 AND state = 'waiting' AND request_hash <> $2").bind(key.key_id).bind(&hash).fetch_one(&state.db).await?;
    if waiting >= MOST_WAITING {
        return Err(ApiError::ForbiddenMsg("Too many requests of this key are waiting for the customer's answer.".into()));
    }
    // Somebody else's service gets the usual answer, not a question.
    if let Some(id) = service {
        let own: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM services WHERE id = $1 AND customer_id = $2)").bind(id).bind(customer).fetch_one(&state.db).await?;
        if !own {
            return Err(ApiError::NotFound("service not found".into()));
        }
    }
    let subject = subject(state, customer, action, service, head.uri.path(), &sent).await?;
    let (id, ends): (Uuid, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO key_approvals (id, customer_id, key_id, request_hash, action, service_id, subject, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(mins => $8))
         ON CONFLICT (key_id, request_hash) WHERE state IN ('waiting', 'allowed') DO UPDATE SET subject = excluded.subject
         RETURNING id, expires_at",
    )
    .bind(Uuid::now_v7())
    .bind(customer)
    .bind(key.key_id)
    .bind(&hash)
    .bind(action)
    .bind(service)
    .bind(subject)
    .bind(MINUTES)
    .fetch_one(&state.db)
    .await?;
    let site = state.config.storefront_url.trim().trim_end_matches('/');
    Err(ApiError::NeedsYes(json!({
        "error": "The customer has to allow this first. After that, send the same request again.",
        "code": "approval_required",
        "approval_id": id,
        "approval_url": format!("{site}/dashboard/api?approval={id}"),
        "expires_at": ends,
    })))
}

/// The request was turned down without doing anything, so the yes still stands.
pub async fn give_back(state: &AppState, id: Uuid) {
    // While the same request already waits again, that question stays.
    let done = sqlx::query("UPDATE key_approvals a SET state = 'allowed' WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM key_approvals b WHERE b.key_id = a.key_id AND b.request_hash = a.request_hash AND b.state IN ('waiting', 'allowed'))")
        .bind(id)
        .execute(&state.db)
        .await;
    if let Err(e) = done {
        tracing::warn!(error = %e, "Giving an approval back failed");
    }
}

/// The customer's answer.
pub async fn answer(state: &AppState, customer: Uuid, id: Uuid, yes: bool) -> Result<(String, String), ApiError> {
    sqlx::query_as(
        "UPDATE key_approvals a SET state = $3, expires_at = now() + make_interval(mins => $4) FROM customer_api_keys k
         WHERE a.id = $1 AND a.customer_id = $2 AND a.state = 'waiting' AND a.expires_at > now() AND k.id = a.key_id AND k.revoked_at IS NULL
         RETURNING k.name, a.action",
    )
    .bind(id)
    .bind(customer)
    .bind(if yes { "allowed" } else { "refused" })
    .bind(MINUTES)
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("This request is no longer waiting.".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_only_about_what_has_consequences() {
        let id = Uuid::now_v7();
        let about = |method: Method, path: String| needs_yes(&method, &format!("/api/storefront{path}")).map(|it| it.0);
        assert_eq!(about(Method::POST, format!("/services/{id}/cancel")), Some("cancel"));
        assert_eq!(about(Method::POST, "/orders/".into()), Some("order"));
        assert_eq!(about(Method::DELETE, format!("/ocd/instances/{id}/schedules/3")), Some("delete_other"));
        assert_eq!(about(Method::DELETE, format!("/ocd/domains/{id}")), Some("delete_domain"));
        for (method, path) in [
            (Method::GET, format!("/services/{id}")),
            (Method::POST, format!("/services/{id}/restart")),
            (Method::POST, format!("/services/{id}/uncancel")),
            (Method::POST, format!("/ocd/instances/{id}/backups")),
            (Method::POST, "/orders/coupon-preview".into()),
            (Method::POST, "/tickets".into()),
        ] {
            assert_eq!(about(method.clone(), path.clone()), None, "{method} {path}");
        }
    }
}
