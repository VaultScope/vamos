use axum::http::StatusCode;
use axum::response::IntoResponse;
use vaultscope_api::error::ApiError;
use vaultscope_connectors::ConnectorError;

async fn body_string(err: ApiError) -> String {
    let response = err.into_response();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

#[test]
fn test_connector_error_converts_to_api_error() {
    let ce = ConnectorError::Api("test".to_string());
    let ae: ApiError = ce.into();
    let resp = ae.into_response();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}

#[test]
fn test_connector_auth_failed_converts() {
    let ae: ApiError = ConnectorError::AuthFailed.into();
    let resp = ae.into_response();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}

#[test]
fn test_connector_rate_limited_converts() {
    let ae: ApiError = ConnectorError::RateLimited.into();
    let resp = ae.into_response();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}

#[test]
fn test_connector_not_found_converts() {
    let ae: ApiError = ConnectorError::NotFound("srv-1".to_string()).into();
    let resp = ae.into_response();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}

#[test]
fn test_connector_bad_config_converts() {
    let ae: ApiError = ConnectorError::BadConfig.into();
    let resp = ae.into_response();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn test_connector_api_body_message() {
    let body = body_string(ApiError::Connector(ConnectorError::Api("provider timeout".into()))).await;
    // Provider details stay in the logs; clients get a generic message.
    assert!(body.contains("upstream provider error"), "body was: {}", body);
    assert!(!body.contains("provider timeout"), "leaked provider detail: {}", body);
}

#[tokio::test]
async fn test_connector_auth_failed_body_message() {
    let body = body_string(ApiError::Connector(ConnectorError::AuthFailed)).await;
    // Provider details stay in the logs; clients get a generic message.
    assert!(body.contains("upstream provider error"), "body was: {}", body);
    assert!(!body.contains("authentication failed"), "leaked provider detail: {}", body);
}

#[tokio::test]
async fn test_connector_rate_limited_body_message() {
    let body = body_string(ApiError::Connector(ConnectorError::RateLimited)).await;
    // Provider details stay in the logs; clients get a generic message.
    assert!(body.contains("upstream provider error"), "body was: {}", body);
    assert!(!body.contains("rate limited"), "leaked provider detail: {}", body);
}

#[tokio::test]
async fn test_connector_not_found_body_message() {
    let body = body_string(ApiError::Connector(ConnectorError::NotFound("x".into()))).await;
    // Provider details stay in the logs; clients get a generic message.
    assert!(body.contains("upstream provider error"), "body was: {}", body);
    assert!(!body.contains("resource not found"), "leaked provider detail: {}", body);
}

#[tokio::test]
async fn test_connector_bad_config_body_message() {
    let body = body_string(ApiError::Connector(ConnectorError::BadConfig)).await;
    // Provider details stay in the logs; clients get a generic message.
    assert!(body.contains("upstream provider error"), "body was: {}", body);
    assert!(!body.contains("configuration missing"), "leaked provider detail: {}", body);
}
