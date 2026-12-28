//! What our own staff do in a customer's dashboard. They open it from CAMOS, to look only or to act for the customer.
//!
//! CAMOS keeps who looked at what, and who did what. The customer sees that our support was there.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use axum::http::Method;
use uuid::Uuid;
use vaultscope_db::models::ActorType;

use crate::auth::Claims;
use crate::state::AppState;

const PREFIX: &str = "impersonate:";
const VIEW: &str = ":view";

/// The id of a new session of a member of staff.
pub fn session_id(staff: Uuid, act: bool) -> String {
    format!("{PREFIX}{staff}:{}{}", Uuid::now_v7(), if act { "" } else { VIEW })
}

fn jti(claims: &Claims) -> Option<&str> {
    claims.jti.as_deref()?.strip_prefix(PREFIX)
}

/// Whether nothing may be changed in this session.
pub fn only_looks(claims: &Claims) -> bool {
    jti(claims).is_some_and(|id| id.ends_with(VIEW))
}

fn staff_of(claims: &Claims) -> Option<Uuid> {
    jti(claims)?.split(':').next()?.parse().ok()
}

/// The part of the account an address belongs to, in words for CAMOS. `None` for what says nothing about the customer.
fn area(path: &str) -> Option<String> {
    let sub = path.strip_prefix("/api/storefront").unwrap_or(path).trim_matches('/');
    let mut parts = sub.split('/');
    let (first, second, third) = (parts.next()?, parts.next(), parts.next());
    let id = |raw: Option<&str>| raw.and_then(|r| r.parse::<Uuid>().ok());
    Some(match first {
        "services" => id(second).map_or("the list of services".into(), |s| format!("service {s}")),
        "ocd" => match (second, id(third)) {
            (Some("instances"), Some(s)) => format!("service {s}"),
            (Some("domains"), _) => "the domains".into(),
            (Some("groups"), _) => "the groups of apps".into(),
            _ => return None,
        },
        "invoices" => id(second).map_or("the list of invoices".into(), |i| format!("invoice {i}")),
        "tickets" => id(second).map_or("the list of tickets".into(), |x| format!("ticket {x}")),
        "billing" => "the billing details".into(),
        "profile" => "the profile".into(),
        "activity" => "the activity".into(),
        "api-keys" => "the API keys".into(),
        "discord" => "the Discord connection".into(),
        _ => return None,
    })
}

/// What was looked at in the running sessions, so that each thing is kept once per session. By session: when it ends, and what.
type Seen = HashMap<String, (i64, HashSet<String>)>;
static SEEN: LazyLock<Mutex<Seen>> = LazyLock::new(Mutex::default);

/// Keeps what a member of staff opens in a customer's account.
pub fn looked_at(state: &AppState, claims: &Claims, method: &Method, path: &str) {
    if *method != Method::GET {
        return;
    }
    let (Some(session), Some(area)) = (&claims.jti, area(path)) else { return };
    {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        let now = chrono::Utc::now().timestamp();
        seen.retain(|_, (ends, _)| *ends > now);
        if !seen.entry(session.clone()).or_insert_with(|| (claims.exp, HashSet::new())).1.insert(area.clone()) {
            return;
        }
    }
    keep(state, claims, "support_viewed", format!("Looked at {area} of {}", claims.email));
}

/// Keeps who it was that did something for the customer. The entry in the customer's own activity only names our support.
pub fn did(state: &AppState, claims: &Claims, what: &str) {
    keep(state, claims, "support_acted", format!("For {}: {what}", claims.email));
}

fn keep(state: &AppState, claims: &Claims, action: &'static str, detail: String) {
    let Some(staff) = staff_of(claims) else { return };
    let (db, customer) = (state.db.clone(), claims.email.clone());
    tokio::spawn(async move {
        let name: String = sqlx::query_scalar("SELECT email FROM staff WHERE id = $1").bind(staff).fetch_optional(&db).await.ok().flatten().unwrap_or_else(|| staff.to_string());
        // The target is the customer's address and not their id, by which they would find it in their own activity.
        if let Err(e) = crate::activity::record(&db, Some(staff), ActorType::Staff, &name, "security", action, &customer, &detail).await {
            tracing::error!("could not keep what support did in a customer's account: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(jti: &str) -> Claims {
        Claims { sub: Uuid::nil(), email: "a@b.de".into(), role: "customer".into(), audience: crate::auth::Audience::Storefront, iat: 0, exp: 0, auth_version: None, jti: Some(jti.into()) }
    }

    #[test]
    fn a_session_says_who_opened_it_and_what_for() {
        let staff = Uuid::now_v7();
        let (look, act) = (session(&session_id(staff, false)), session(&session_id(staff, true)));
        assert!(only_looks(&look) && !only_looks(&act) && !only_looks(&session("web:view")));
        assert_eq!((staff_of(&look), staff_of(&act), staff_of(&session("web:1"))), (Some(staff), Some(staff), None));
        assert!(crate::auth::is_impersonated_session(&look) && crate::auth::is_impersonated_session(&act));
    }

    #[test]
    fn names_what_was_opened() {
        let id = Uuid::nil();
        assert_eq!(area(&format!("/api/storefront/ocd/instances/{id}/stats")), Some(format!("service {id}")));
        assert_eq!(area("/api/storefront/invoices").as_deref(), Some("the list of invoices"));
        assert_eq!((area("/api/storefront/catalog"), area("/api/storefront/notices")), (None, None));
    }
}
