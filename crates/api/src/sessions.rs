//! Sessions of customers: where someone is signed in, and ending that.

use std::net::IpAddr;

use axum::http::{header::USER_AGENT, HeaderMap};
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::auth::{is_impersonated_session, Claims};
use crate::device;
use crate::error::ApiError;
use crate::middleware::rate_limit::{extract_trusted_client_ip, trusted_country};
use crate::state::AppState;

/// "Last used" is this exact, in minutes. More would be a write with every request.
const EXACT: i64 = 5;

/// What a request tells about where it comes from.
#[derive(Default)]
struct Seen {
    browser: Option<&'static str>,
    system: Option<&'static str>,
    ip: Option<String>,
    country: Option<String>,
}

impl Seen {
    fn of(headers: &HeaderMap, peer: Option<IpAddr>) -> Self {
        let agent = headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
        Self {
            browser: device::browser(agent),
            system: device::system(agent),
            ip: extract_trusted_client_ip(headers, peer),
            country: trusted_country(headers, peer),
        }
    }
}

type Row = (String, String, i64, Option<i64>, Option<DateTime<Utc>>, Option<DateTime<Utc>>, Option<DateTime<Utc>>, bool);

/// What is known of a session that counts.
struct Known {
    used_at: Option<DateTime<Utc>>,
    has_ip: bool,
}

/// Whether this token still counts, by the account and by its own session. `None` if it does, but
/// the session has no row yet.
async fn known(db: &PgPool, claims: &Claims) -> Result<Option<Known>, ApiError> {
    let claimed = claims.auth_version.ok_or(ApiError::Unauthorized)?;
    let row: Option<Row> = sqlx::query_as(
        "SELECT c.status::text, c.lifecycle_state, c.auth_version, s.auth_version, s.ended_at, s.expires_at, s.used_at, s.ip IS NOT NULL
         FROM customers c LEFT JOIN customer_sessions s ON s.jti = $2 AND s.customer_id = c.id
         WHERE c.id = $1",
    )
    .bind(claims.sub)
    .bind(&claims.jti)
    .fetch_optional(db)
    .await?;
    let Some((status, lifecycle, version, own, ended, expires, used_at, has_ip)) = row else {
        return Err(ApiError::Unauthorized);
    };
    if status != "active" || lifecycle != "active" || ended.is_some() || expires.is_some_and(|at| at < Utc::now()) || own.unwrap_or(claimed) != version {
        return Err(ApiError::Unauthorized);
    }
    Ok(own.map(|_| Known { used_at, has_ip }))
}

/// Whether someone who has been listening for a while is still signed in. Listening is no use of the
/// session, so nothing is written.
pub async fn still_on(db: &PgPool, claims: &Claims) -> bool {
    match known(db, claims).await {
        Ok(row) => row.is_some() || claims.jti.is_none(),
        Err(_) => false,
    }
}

/// Lets a request in if its token still counts, and remembers the use.
pub async fn check(state: &AppState, claims: &Claims, headers: &HeaderMap, peer: Option<IpAddr>) -> Result<(), ApiError> {
    let known = known(&state.db, claims).await?;
    let Some(jti) = &claims.jti else { return Ok(()) };
    let support = is_impersonated_session(claims);
    let recent = known.is_some_and(|k| k.used_at.is_some_and(|at| Utc::now() - at < chrono::Duration::minutes(EXACT)) && (k.has_ip || peer.is_none() || support));
    if recent {
        return Ok(());
    }
    // The customer sees that our team is in, but not from which computer.
    let seen = if support { Seen::default() } else { Seen::of(headers, peer) };
    // `ended_at` again: it may have ended since the question above.
    let kept = sqlx::query(
        "INSERT INTO customer_sessions (jti, customer_id, auth_version, method, browser, system, ip, country, created_at, used_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, to_timestamp($9), now(), to_timestamp($10))
         ON CONFLICT (jti) DO UPDATE SET
             browser = COALESCE(excluded.browser, customer_sessions.browser),
             system = COALESCE(excluded.system, customer_sessions.system),
             ip = COALESCE(excluded.ip, customer_sessions.ip),
             country = CASE WHEN excluded.ip IS NULL THEN customer_sessions.country ELSE excluded.country END,
             used_at = now()
         WHERE customer_sessions.ended_at IS NULL AND customer_sessions.customer_id = excluded.customer_id",
    )
    .bind(jti)
    .bind(claims.sub)
    .bind(claims.auth_version)
    .bind(support.then_some("support"))
    .bind(seen.browser)
    .bind(seen.system)
    .bind(seen.ip)
    .bind(seen.country)
    .bind(claims.iat as f64)
    .bind(claims.exp as f64)
    .execute(&state.db)
    .await;
    if let Err(e) = kept {
        // A row that is missing is a session that can't be ended, but no reason to lock anybody out.
        tracing::warn!(error = %e, "A session was not remembered");
    }
    Ok(())
}

/// A new sign-in. It counts as used only with its first request.
pub async fn begin(db: &PgPool, claims: &Claims, method: &str, headers: &HeaderMap, peer: Option<IpAddr>) -> Result<(), sqlx::Error> {
    let seen = Seen::of(headers, peer);
    sqlx::query(
        "INSERT INTO customer_sessions (jti, customer_id, auth_version, method, browser, system, ip, country, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, to_timestamp($9), to_timestamp($10))",
    )
    .bind(&claims.jti)
    .bind(claims.sub)
    .bind(claims.auth_version)
    .bind(method)
    .bind(seen.browser)
    .bind(seen.system)
    .bind(seen.ip)
    .bind(seen.country)
    .bind(claims.iat as f64)
    .bind(claims.exp as f64)
    .execute(db)
    .await?;
    Ok(())
}

const END: &str = "UPDATE customer_sessions SET ended_at = now(), browser = NULL, system = NULL, ip = NULL, country = NULL";

/// Ends the session of this token. Without an id of its own, only all together can end.
pub async fn sign_out(db: &PgPool, claims: &Claims) -> Result<(), sqlx::Error> {
    let own = sqlx::query(&format!("{END} WHERE jti = $1 AND customer_id = $2 AND ended_at IS NULL"))
        .bind(&claims.jti)
        .bind(claims.sub)
        .execute(db)
        .await?;
    if own.rows_affected() == 0 {
        sqlx::query("UPDATE customers SET auth_version = auth_version + 1, updated_at = now() WHERE id = $1").bind(claims.sub).execute(db).await?;
    }
    Ok(())
}

/// Moves a session to a new token, after a change that ends all others.
pub async fn renew(db: &PgPool, old: &Claims, new: &Claims) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE customer_sessions SET jti = $3, auth_version = $4 WHERE jti = $1 AND customer_id = $2 AND ended_at IS NULL")
        .bind(&old.jti)
        .bind(old.sub)
        .bind(&new.jti)
        .bind(new.auth_version)
        .execute(db)
        .await?;
    Ok(())
}

#[derive(Debug, FromRow)]
pub struct Session {
    pub id: Uuid,
    pub jti: String,
    pub method: Option<String>,
    pub browser: Option<String>,
    pub system: Option<String>,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub created_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

/// Those that count right now, the one used last first.
pub async fn active(db: &PgPool, customer: Uuid) -> Result<Vec<Session>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id, s.jti, s.method, s.browser, s.system, s.ip, s.country, s.created_at, s.used_at
         FROM customer_sessions s JOIN customers c ON c.id = s.customer_id
         WHERE s.customer_id = $1 AND s.ended_at IS NULL AND s.expires_at > now() AND s.auth_version = c.auth_version
         ORDER BY COALESCE(s.used_at, s.created_at) DESC",
    )
    .bind(customer)
    .fetch_all(db)
    .await
}

/// `false` if there is no such session, or it had ended already.
pub async fn end(db: &PgPool, customer: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(&format!("{END} WHERE id = $1 AND customer_id = $2 AND ended_at IS NULL")).bind(id).bind(customer).execute(db).await?;
    Ok(done.rows_affected() > 0)
}

/// Ends all but the one that asks, also those that never made it into the table.
pub async fn end_others(db: &PgPool, claims: &Claims) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    let version: i64 = sqlx::query_scalar("UPDATE customers SET auth_version = auth_version + 1, updated_at = now() WHERE id = $1 RETURNING auth_version")
        .bind(claims.sub)
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query("UPDATE customer_sessions SET auth_version = $3 WHERE customer_id = $1 AND jti = $2 AND ended_at IS NULL")
        .bind(claims.sub)
        .bind(&claims.jti)
        .bind(version)
        .execute(&mut *tx)
        .await?;
    sqlx::query(&format!("{END} WHERE customer_id = $1 AND jti IS DISTINCT FROM $2 AND ended_at IS NULL"))
        .bind(claims.sub)
        .bind(&claims.jti)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Deletes what no token belongs to any more: it expired, or the account's version has moved on.
pub async fn run_purge(db: PgPool, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        let done = sqlx::query(
            "DELETE FROM customer_sessions s USING customers c
             WHERE c.id = s.customer_id AND (s.expires_at < now() OR s.auth_version < c.auth_version)",
        )
        .execute(&db)
        .await;
        if let Err(e) = done {
            tracing::warn!("Old sessions were not deleted: {e}");
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(3600)) => {}
            _ = shutdown.changed() => return,
        }
    }
}
