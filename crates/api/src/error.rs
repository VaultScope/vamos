use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[derive(Debug)]
#[allow(dead_code)]
pub enum ApiError {
    NotFound(String),
    BadRequest(String),
    Unauthorized,
    Forbidden,
    /// 403 with a client-facing explanation (no secrets).
    ForbiddenMsg(String),
    /// 402: the request is valid but needs payment; body carries a checkout link.
    PaymentRequired(serde_json::Value),
    Internal(String),
    Database(sqlx::Error),
    Connector(vaultscope_connectors::ConnectorError),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::PaymentRequired(body) = self {
            return (StatusCode::PAYMENT_REQUIRED, Json(body)).into_response();
        }
        let (status, message) = match &self {
            ApiError::PaymentRequired(_) => unreachable!(),
            ApiError::ForbiddenMsg(msg) => (StatusCode::FORBIDDEN, msg.clone()),
            ApiError::NotFound(msg) => (StatusCode::NOT_FOUND, msg.clone()),
            ApiError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".to_string()),
            ApiError::Forbidden => (StatusCode::FORBIDDEN, "forbidden".to_string()),
            ApiError::Internal(msg) => {
                tracing::error!("internal error: {}", msg);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal server error".to_string(),
                )
            }
            ApiError::Database(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "database error".to_string(),
            ),
            ApiError::Connector(e) => match e {
                vaultscope_connectors::ConnectorError::Request(req_err) => {
                    tracing::error!("connector HTTP request error: {}", req_err);
                    (
                        StatusCode::BAD_GATEWAY,
                        "upstream provider communication error".to_string(),
                    )
                }
                other => {
                    tracing::error!("connector error: {}", other);
                    (
                        StatusCode::BAD_GATEWAY,
                        "upstream provider error".to_string(),
                    )
                }
            },
        };

        let body = json!({ "error": message });
        (status, Json(body)).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("database error: {}", e);
        ApiError::Database(e)
    }
}

impl From<vaultscope_connectors::ConnectorError> for ApiError {
    fn from(e: vaultscope_connectors::ConnectorError) -> Self {
        ApiError::Connector(e)
    }
}
