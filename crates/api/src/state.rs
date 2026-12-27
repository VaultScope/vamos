use std::collections::HashMap;
use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;
use vaultscope_db::models::TicketMessage;

use crate::auth::Audience;
use crate::config::Config;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TicketEvent {
    pub ticket_id: Uuid,
    pub message: TicketMessage,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SseTicketEntry {
    pub sub: Uuid,
    pub email: String,
    pub role: String,
    pub audience: Audience,
    pub auth_version: Option<i64>,
    /// The session that asked for it, so that the stream ends with it.
    #[serde(default)]
    pub jti: Option<String>,
    pub expires_at: i64,
}

pub type SseTicketStore = Arc<RwLock<HashMap<String, SseTicketEntry>>>;

pub fn new_sse_tickets() -> SseTicketStore {
    Arc::new(RwLock::new(HashMap::new()))
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ImpersonationCodeEntry {
    pub token: String,
    pub claims: crate::auth::Claims,
    pub username: String,
    pub name: String,
    pub expires_at: i64,
}

pub type ImpersonationCodeStore = Arc<RwLock<HashMap<String, ImpersonationCodeEntry>>>;

pub fn new_impersonation_codes() -> ImpersonationCodeStore {
    Arc::new(RwLock::new(HashMap::new()))
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<Config>,
    pub csrf_config: axum_csrf::CsrfConfig,
    pub redis: Option<redis::aio::ConnectionManager>,
    pub ticket_bus: broadcast::Sender<TicketEvent>,
    pub sse_tickets: SseTicketStore,
    pub impersonation_codes: ImpersonationCodeStore,
}

/// Builds a deterministic `CsrfConfig` derived from `JWT_SECRET` so CSRF cookies survive
/// process restarts and work consistently across multiple API replicas.
pub fn derive_csrf_config(config: &Config) -> axum_csrf::CsrfConfig {
    use sha2::{Digest, Sha256};

    let h1 = Sha256::digest(format!("vaultscope:csrf:v1:1:{}", config.jwt_secret).as_bytes());
    let h2 = Sha256::digest(format!("vaultscope:csrf:v1:2:{}", config.jwt_secret).as_bytes());
    let mut key_bytes = [0u8; 64];
    key_bytes[..32].copy_from_slice(&h1);
    key_bytes[32..].copy_from_slice(&h2);

    axum_csrf::CsrfConfig::default()
        .with_key(Some(axum_csrf::Key::from(&key_bytes)))
        .with_secure(!config.dev_mode)
}

impl axum::extract::FromRef<AppState> for axum_csrf::CsrfConfig {
    fn from_ref(state: &AppState) -> Self {
        state.csrf_config.clone()
    }
}
