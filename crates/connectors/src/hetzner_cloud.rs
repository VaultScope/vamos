use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use vaultscope_common::types::{
    PowerAction, ProvisionParams, ProvisionResult, ReinstallParams, ResourceStatus,
};

use crate::{ConnectorError, ConnectorResult, ProvisioningProvider};

const BASE_URL: &str = "https://api.hetzner.cloud/v1";

pub struct HetznerCloud {
    client: Client,
    token: String,
}

/// The new root password from a rebuild response, if Hetzner generated one.
fn rebuild_root_password(resp: &serde_json::Value) -> Option<String> {
    resp.get("root_password")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

impl HetznerCloud {
    pub fn new(token: String) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { client, token }
    }

    fn validate_server_id(resource_id: &str) -> ConnectorResult<&str> {
        let trimmed = resource_id.trim();
        if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConnectorError::Api("invalid Hetzner server resource_id".into()));
        }
        Ok(trimmed)
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token)
    }

    async fn request<T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> ConnectorResult<T> {
        let url = format!("{}{}", BASE_URL, path);
        let mut req = self
            .client
            .request(method, &url)
            .header("Authorization", self.auth_header());

        if let Some(b) = body {
            req = req.json(b);
        }

        let resp = req.send().await?;
        let status = resp.status();

        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::AuthFailed);
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(ConnectorError::RateLimited);
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ConnectorError::NotFound(path.to_string()));
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::Api(format!("{}: {}", status, text)));
        }

        resp.json()
            .await
            .map_err(|e| ConnectorError::Api(e.to_string()))
    }
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct ServersResponse {
    servers: Vec<ServerResponse>,
}

#[derive(Deserialize)]
struct CreateServerResponse {
    server: ServerResponse,
    root_password: Option<String>,
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct ServerResponse {
    id: u64,
    name: String,
    status: String,
    public_net: PublicNet,
}

#[derive(Deserialize)]
struct PublicNet {
    ipv4: IpAddress,
}

#[derive(Deserialize)]
struct IpAddress {
    ip: String,
}

#[derive(Serialize)]
struct CreateServerRequest {
    name: String,
    server_type: String,
    location: String,
    image: String,
    ssh_keys: Vec<String>,
}

#[derive(Serialize)]
struct RebuildRequest {
    image: String,
}

#[derive(Deserialize)]
struct RequestConsoleResponse {
    wss_url: String,
    password: String,
}

#[async_trait]
impl ProvisioningProvider for HetznerCloud {
    fn name(&self) -> &'static str {
        "hetzner_cloud"
    }

    async fn test_connection(&self) -> ConnectorResult<()> {
        let _: ServersResponse = self
            .request(reqwest::Method::GET, "/servers?per_page=1", None::<&()>)
            .await?;
        Ok(())
    }

    async fn provision(&self, params: &ProvisionParams) -> ConnectorResult<ProvisionResult> {
        let body = CreateServerRequest {
            name: params.name.clone(),
            server_type: params.server_type.clone(),
            location: params.location.clone(),
            image: params.image.clone(),
            ssh_keys: params.ssh_keys.clone(),
        };

        let resp: CreateServerResponse = self
            .request(reqwest::Method::POST, "/servers", Some(&body))
            .await?;

        Ok(ProvisionResult {
            resource_id: resp.server.id.to_string(),
            ip: resp.server.public_net.ipv4.ip,
            hostname: resp.server.name,
            raw_response: serde_json::json!({
                "server_id": resp.server.id,
                "root_password": resp.root_password,
            }),
        })
    }

    async fn power_action(&self, resource_id: &str, action: PowerAction) -> ConnectorResult<()> {
        let resource_id = Self::validate_server_id(resource_id)?;
        let action_name = match action {
            PowerAction::Start => "poweron",
            PowerAction::Stop => "shutdown",
            PowerAction::Restart => "reboot",
            PowerAction::Reset => "reset",
        };

        let _: serde_json::Value = self
            .request(
                reqwest::Method::POST,
                &format!("/servers/{}/actions/{}", resource_id, action_name),
                None::<&()>,
            )
            .await?;
        Ok(())
    }

    async fn status(&self, resource_id: &str) -> ConnectorResult<ResourceStatus> {
        let resource_id = Self::validate_server_id(resource_id)?;
        let resp: serde_json::Value = self
            .request(
                reqwest::Method::GET,
                &format!("/servers/{}", resource_id),
                None::<&()>,
            )
            .await?;

        let status_str = resp["server"]["status"].as_str().unwrap_or("unknown");
        Ok(match status_str {
            "running" => ResourceStatus::Running,
            "off" => ResourceStatus::Stopped,
            "starting" | "initializing" => ResourceStatus::Starting,
            "deleting" => ResourceStatus::Deleting,
            _ => ResourceStatus::Unknown,
        })
    }

    async fn delete(&self, resource_id: &str) -> ConnectorResult<()> {
        let resource_id = Self::validate_server_id(resource_id)?;
        let _: serde_json::Value = self
            .request(
                reqwest::Method::DELETE,
                &format!("/servers/{}", resource_id),
                None::<&()>,
            )
            .await?;
        Ok(())
    }

    async fn reinstall(&self, resource_id: &str, params: &ReinstallParams) -> ConnectorResult<()> {
        self.reinstall_returning_password(resource_id, params).await.map(|_| ())
    }

    /// Hetzner answers a rebuild with a fresh `root_password` (null when SSH keys are used).
    async fn reinstall_returning_password(
        &self,
        resource_id: &str,
        params: &ReinstallParams,
    ) -> ConnectorResult<Option<String>> {
        let resource_id = Self::validate_server_id(resource_id)?;
        let body = RebuildRequest {
            image: params.image.clone(),
        };

        let resp: serde_json::Value = self
            .request(
                reqwest::Method::POST,
                &format!("/servers/{}/actions/rebuild", resource_id),
                Some(&body),
            )
            .await?;
        Ok(rebuild_root_password(&resp))
    }

    async fn modify(&self, _resource_id: &str, _params: &serde_json::Value) -> ConnectorResult<()> {
        Ok(())
    }

    async fn console(&self, resource_id: &str) -> ConnectorResult<serde_json::Value> {
        let resource_id = Self::validate_server_id(resource_id)?;
        let resp: RequestConsoleResponse = self
            .request(
                reqwest::Method::POST,
                &format!("/servers/{}/actions/request_console", resource_id),
                None::<&()>,
            )
            .await?;

        Ok(serde_json::json!({
            "wss_url": resp.wss_url,
            "password": resp.password,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebuild_password_is_read_from_response() {
        let with = serde_json::json!({ "action": { "id": 1 }, "root_password": "N3wP4ss" });
        assert_eq!(rebuild_root_password(&with).as_deref(), Some("N3wP4ss"));
        let with_keys = serde_json::json!({ "action": { "id": 1 }, "root_password": null });
        assert!(rebuild_root_password(&with_keys).is_none());
        assert!(rebuild_root_password(&serde_json::json!({ "root_password": "" })).is_none());
    }
}
