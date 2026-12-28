//! API keys that are limited to single services or groups.
//!
//! Such a key may only call routes that name one of its services, and the lists it reads hold
//! nothing else. Every route that isn't known here is closed to it, so a new route can't open the
//! rest of the account by accident.

use axum::http::Method;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::permissions::expand_grants;
use crate::error::ApiError;
use crate::state::AppState;

/// Without services and groups, a key counts for the whole account.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct Reach {
    #[serde(default)]
    pub services: Vec<Uuid>,
    /// Groups of apps. Whatever is in the group when the key is used counts.
    #[serde(default)]
    pub groups: Vec<Uuid>,
}

/// The permissions that make sense for a part of the account.
const FITTING: [&str; 5] = ["services:read", "services:power", "services:manage", "ocd:read", "ocd:manage"];
const MOST: usize = 100;

#[derive(Debug, PartialEq, Eq)]
enum Place {
    /// Says nothing about the account.
    Anywhere,
    Service(Uuid),
    Domain(Uuid),
    Group(Uuid),
    /// The handler shows only what `AuthenticatedApiKey::sees` allows.
    List,
    Nowhere,
}

fn place(method: &Method, path: &str) -> Place {
    let sub = path.strip_prefix("/api/storefront").unwrap_or(path).trim_matches('/');
    let parts: Vec<&str> = sub.split('/').collect();
    let read = *method == Method::GET || *method == Method::HEAD;
    let id = |raw: &str, of: fn(Uuid) -> Place| raw.parse().map_or(Place::Nowhere, of);
    match parts.as_slice() {
        ["services"] | ["ocd", "glances" | "groups" | "domains"] if read => Place::List,
        // The body names the service, so the handler checks it.
        ["ocd", "domains"] if *method == Method::POST => Place::List,
        ["services", service, ..] => id(service, Place::Service),
        // The shared settings of another group would come along.
        ["ocd", "instances", _, "assign-group"] => Place::Nowhere,
        ["ocd", "instances", service, ..] => id(service, Place::Service),
        ["ocd", "domains", "addon" | "ingress-sync" | "tls-ask", ..] => Place::Nowhere,
        ["ocd", "domains", domain, ..] => id(domain, Place::Domain),
        ["ocd", "groups", group, "action"] => id(group, Place::Group),
        ["ocd", "apps" | "games", ..] | ["catalog" | "config" | "options" | "blog", ..] if read => Place::Anywhere,
        ["api-keys", "self"] if read => Place::Anywhere,
        ["ocd", "parse-compose"] => Place::Anywhere,
        _ => Place::Nowhere,
    }
}

/// The services a limited key reaches right now, or an error if this request goes beyond them.
pub async fn check(state: &AppState, customer: Uuid, reach: &Reach, method: &Method, path: &str) -> Result<Vec<Uuid>, ApiError> {
    let sees: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM services WHERE customer_id = $1 AND (id = ANY($2) OR ocd_group_id = ANY($3))")
        .bind(customer)
        .bind(&reach.services)
        .bind(&reach.groups)
        .fetch_all(&state.db)
        .await?;
    let open = match place(method, path) {
        Place::Anywhere | Place::List => true,
        Place::Nowhere => false,
        Place::Service(id) => sees.contains(&id),
        Place::Group(id) => reach.groups.contains(&id),
        Place::Domain(id) => {
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ocd_domains WHERE id = $1 AND customer_id = $2 AND service_id = ANY($3))")
                .bind(id)
                .bind(customer)
                .bind(&sees)
                .fetch_one(&state.db)
                .await?
        }
    };
    match open {
        true => Ok(sees),
        false => Err(ApiError::ForbiddenMsg("This API key only counts for some of your services, and this isn't one of them.".into())),
    }
}

/// Whether a new key may be limited like this. `None` counts for the whole account.
pub async fn accept(state: &AppState, customer: Uuid, asked: Option<Reach>, scopes: &[String]) -> Result<Option<Reach>, ApiError> {
    let Some(mut reach) = asked else { return Ok(None) };
    for list in [&mut reach.services, &mut reach.groups] {
        list.sort();
        list.dedup();
    }
    if reach.services.is_empty() && reach.groups.is_empty() {
        return Err(ApiError::BadRequest("Choose at least one service or group.".into()));
    }
    if reach.services.len() + reach.groups.len() > MOST {
        return Err(ApiError::BadRequest("Choose at most 100 services and groups.".into()));
    }
    if expand_grants(scopes).iter().any(|one| !FITTING.contains(one)) {
        return Err(ApiError::BadRequest("A key for single services can only get permissions for services and apps.".into()));
    }
    let known: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM services WHERE customer_id = $1 AND id = ANY($2)) + (SELECT count(*) FROM ocd_groups WHERE customer_id = $1 AND id = ANY($3))",
    )
    .bind(customer)
    .bind(&reach.services)
    .bind(&reach.groups)
    .fetch_one(&state.db)
    .await?;
    if known != (reach.services.len() + reach.groups.len()) as i64 {
        return Err(ApiError::BadRequest("One of these services or groups no longer exists.".into()));
    }
    Ok(Some(reach))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_routes_that_name_a_service_are_open() {
        let id = Uuid::now_v7();
        let at = |method: Method, path: String| place(&method, &path);
        assert_eq!(at(Method::GET, "/api/storefront/services/".into()), Place::List);
        assert_eq!(at(Method::POST, format!("/api/storefront/services/{id}/restart")), Place::Service(id));
        assert_eq!(at(Method::GET, format!("/api/storefront/ocd/instances/{id}/files/content")), Place::Service(id));
        assert_eq!(at(Method::DELETE, format!("/api/storefront/ocd/domains/{id}")), Place::Domain(id));
        assert_eq!(at(Method::POST, format!("/api/storefront/ocd/groups/{id}/action")), Place::Group(id));
        for (method, path) in [
            (Method::GET, "/invoices".to_string()),
            (Method::GET, "/profile".into()),
            (Method::GET, "/activity".into()),
            (Method::GET, "/tickets".into()),
            (Method::GET, "/api-keys".into()),
            (Method::GET, "/ocd/export".into()),
            (Method::GET, "/ocd/nodes".into()),
            (Method::POST, "/orders".into()),
            (Method::POST, "/ocd/groups".into()),
            (Method::PUT, format!("/ocd/groups/{id}")),
            (Method::POST, "/ocd/domains/addon".into()),
            (Method::POST, format!("/ocd/instances/{id}/assign-group")),
            (Method::GET, "/services/not-an-id".into()),
            (Method::GET, "/something/new".into()),
        ] {
            assert_eq!(at(method.clone(), format!("/api/storefront{path}")), Place::Nowhere, "{method} {path}");
        }
    }
}
