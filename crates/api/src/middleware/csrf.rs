use axum::http::{Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum_csrf::CsrfToken;

use crate::auth::{is_customer_api_key, verify_customer_api_key_db};

/// Validates that a Bearer token is a non-empty three-segment JWT-like string.
pub fn is_jwt_like(token: &str) -> bool {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(header), Some(payload), Some(sig), None) => {
            !header.is_empty()
                && !payload.is_empty()
                && !sig.is_empty()
                && [header, payload, sig].iter().all(|seg| {
                    seg.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
                })
        }
        _ => false,
    }
}

/// JWT signing secret made available to `csrf_middleware` via an `Extension` layer so a
/// syntactically JWT-shaped `Authorization: Bearer a.b.c` header can no longer bypass CSRF
/// unless its signature is actually valid.
#[derive(Clone)]
pub struct CsrfJwtSecret(pub String);

/// Database pool made available to `csrf_middleware` via an `Extension` layer so
/// `Authorization: Bearer vs_live_...` customer API keys only bypass CSRF when active in DB.
#[derive(Clone)]
pub struct CsrfDbPool(pub sqlx::PgPool);

pub async fn csrf_middleware(
    csrf: CsrfToken,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let method = req.method().clone();

    if method == Method::POST
        || method == Method::PUT
        || method == Method::DELETE
        || method == Method::PATCH
    {
        let secret = req.extensions().get::<CsrfJwtSecret>().cloned();
        let db_pool = req.extensions().get::<CsrfDbPool>().cloned();
        let bearer_token = req
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .map(str::to_string);

        let has_bearer = match bearer_token {
            Some(ref t) if is_customer_api_key(t) => match db_pool {
                Some(ref pool) => match verify_customer_api_key_db(&pool.0, t).await {
                    Ok(verified) => {
                        req.extensions_mut().insert(verified);
                        true
                    }
                    Err(_) => false,
                },
                None => false,
            },
            Some(ref t) if is_jwt_like(t) => match secret {
                Some(ref s) => crate::auth::jwt::verify_any_audience(t, &s.0).is_ok(),
                None => true,
            },
            _ => false,
        };

        if !has_bearer {
            let token = req
                .headers()
                .get("x-csrf-token")
                .and_then(|h| h.to_str().ok())
                .map(str::trim)
                .unwrap_or_default();

            if token.is_empty() || csrf.verify(token).is_err() {
                return Err(StatusCode::FORBIDDEN);
            }
        }
    }

    Ok(next.run(req).await)
}
