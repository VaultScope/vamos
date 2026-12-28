pub mod catalog;
pub mod domain_check;
pub mod egg_env;
pub mod firewall;
pub mod hetzner_cloud;
pub mod hetzner_live;
pub mod hetzner_robot;
pub mod ocd_engine;
pub mod ocd_files;
pub mod ocd_live;
pub mod ocd_guests;
pub mod ocd_schedules;
pub mod reliablesite;
pub mod sftpgo;


use async_trait::async_trait;
use thiserror::Error;
use vaultscope_common::types::{
    PowerAction, ProvisionParams, ProvisionResult, ReinstallParams, ResourceStatus,
};

#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error("provider API error: {0}")]
    Api(String),
    #[error("authentication failed")]
    AuthFailed,
    #[error("resource not found: {0}")]
    NotFound(String),
    #[error("rate limited")]
    RateLimited,
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("configuration missing or invalid")]
    BadConfig,
}

pub type ConnectorResult<T> = Result<T, ConnectorError>;

#[async_trait]
pub trait ProvisioningProvider: Send + Sync {
    fn name(&self) -> &'static str;

    async fn test_connection(&self) -> ConnectorResult<()>;

    async fn provision(&self, params: &ProvisionParams) -> ConnectorResult<ProvisionResult>;

    async fn power_action(&self, resource_id: &str, action: PowerAction) -> ConnectorResult<()>;

    /// Marks a resource as suspended or unsuspended at the provider (e.g. Pelican) so customers
    /// cannot start suspended servers directly from the panel. Providers without a separate
    /// suspension state use this no-op default.
    async fn set_suspended(&self, resource_id: &str, suspended: bool) -> ConnectorResult<()> {
        let _ = (resource_id, suspended);
        Ok(())
    }

    async fn status(&self, resource_id: &str) -> ConnectorResult<ResourceStatus>;

    async fn delete(&self, resource_id: &str) -> ConnectorResult<()>;

    async fn reinstall(&self, resource_id: &str, params: &ReinstallParams) -> ConnectorResult<()>;

    /// Like [`reinstall`](Self::reinstall), but returns the new root password when the provider
    /// generates one (Hetzner does when no SSH key is set). Providers that keep or never return
    /// a password use this default.
    async fn reinstall_returning_password(
        &self,
        resource_id: &str,
        params: &ReinstallParams,
    ) -> ConnectorResult<Option<String>> {
        self.reinstall(resource_id, params).await.map(|_| None)
    }

    async fn modify(&self, resource_id: &str, params: &serde_json::Value) -> ConnectorResult<()>;

    /// Removes DNS records the provider created for a deleted resource (`(fqdn, record id)`).
    /// Providers that create no DNS records use this default.
    async fn release_dns_records(&self, _records: &[(String, Option<String>)]) -> ConnectorResult<()> {
        Ok(())
    }

    async fn console(&self, _resource_id: &str) -> ConnectorResult<serde_json::Value> {
        Err(ConnectorError::Api("Console not supported by this provider".into()))
    }
}
