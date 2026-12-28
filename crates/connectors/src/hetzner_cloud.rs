use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use vaultscope_common::types::{
    PowerAction, ProvisionParams, ProvisionResult, ReinstallParams, ResourceStatus,
};

use crate::{ConnectorError, ConnectorResult, ProvisioningProvider};

const BASE_URL: &str = "https://api.hetzner.cloud/v1";

#[derive(Clone)]
pub struct HetznerCloud {
    client: Client,
    token: String,
    base_url: String,
}

/// Hetzner calls AlmaLinux `alma-9` and Rocky Linux `rocky-9`. The order page has other names for them.
pub fn image_name(image: &str) -> String {
    let image = image.trim();
    for (ours, theirs) in [("almalinux-", "alma-"), ("rockylinux-", "rocky-")] {
        if let Some(version) = image.strip_prefix(ours) {
            return format!("{theirs}{version}");
        }
    }
    image.to_string()
}

/// The SSH keys a customer gave in the order form, whatever the fields are called.
fn public_keys(answers: &serde_json::Value) -> Vec<String> {
    const KINDS: [&str; 7] = [
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ];
    let mut keys: Vec<String> = Vec::new();
    for line in answers.as_object().into_iter().flat_map(|o| o.values()).filter_map(|v| v.as_str()).flat_map(str::lines) {
        let mut parts = line.split_whitespace();
        let (Some(kind), Some(body)) = (parts.next(), parts.next()) else { continue };
        let is_key = KINDS.contains(&kind)
            && body.len() >= 60
            && body.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
        // The comment after the key is left out: often it names a person and their computer.
        let key = format!("{kind} {body}");
        if is_key && !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys.truncate(5);
    keys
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
        // A stand-in for the real one, for trying things out without renting servers.
        let base_url = std::env::var("HETZNER_API_URL").ok().filter(|u| !u.trim().is_empty());
        Self::with_base(token, base_url.unwrap_or_else(|| BASE_URL.to_string()))
    }

    pub fn with_base(token: String, base_url: String) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { client, token, base_url: base_url.trim().trim_end_matches('/').to_string() }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Tells the projects apart. Every token belongs to one of them.
    pub fn project(&self) -> String {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut token = DefaultHasher::new();
        self.token.hash(&mut token);
        format!("{}|{:x}", self.base_url, token.finish())
    }

    pub fn validate_server_id(resource_id: &str) -> ConnectorResult<&str> {
        let trimmed = resource_id.trim();
        if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConnectorError::Api("invalid Hetzner server resource_id".into()));
        }
        Ok(trimmed)
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token)
    }

    pub(crate) async fn request<T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> ConnectorResult<T> {
        let url = format!("{}{}", self.base_url, path);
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

        // Deleting an image is answered with nothing at all.
        let body = resp.text().await?;
        serde_json::from_str(if body.trim().is_empty() { "null" } else { &body })
            .map_err(|e| ConnectorError::Api(e.to_string()))
    }

    /// What isn't there any more counts as removed.
    pub(crate) async fn remove(&self, path: &str) -> ConnectorResult<()> {
        match self.request::<serde_json::Value>(reqwest::Method::DELETE, path, None::<&()>).await {
            Ok(_) | Err(ConnectorError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// A key has to be stored in the project before it can go onto a server. Each is stored once.
    pub(crate) async fn store_key(&self, public_key: &str) -> ConnectorResult<String> {
        let body = serde_json::json!({
            "name": format!("vs-{}", uuid::Uuid::now_v7().simple()),
            "public_key": public_key,
            "labels": { "source": "vaultscope-order" },
        });
        let refused = match self.request::<serde_json::Value>(reqwest::Method::POST, "/ssh_keys", Some(&body)).await {
            Ok(answer) => match answer["ssh_key"]["id"].as_i64() {
                Some(id) => return Ok(id.to_string()),
                None => return Err(ConnectorError::Api("no id for the SSH key".into())),
            },
            Err(e) => e,
        };
        if crate::hetzner_live::error_code(&refused).as_deref() != Some("uniqueness_error") {
            return Err(refused);
        }
        let wanted = public_key.split_whitespace().nth(1);
        let mut page = Some(1);
        while let Some(number) = page.filter(|n| *n <= 100) {
            let answer: serde_json::Value = self
                .request(reqwest::Method::GET, &format!("/ssh_keys?per_page=50&page={number}"), None::<&()>)
                .await?;
            for key in answer["ssh_keys"].as_array().into_iter().flatten() {
                if key["public_key"].as_str().and_then(|k| k.split_whitespace().nth(1)) == wanted {
                    if let Some(id) = key["id"].as_i64() {
                        return Ok(id.to_string());
                    }
                }
            }
            page = answer["meta"]["pagination"]["next_page"].as_i64();
        }
        Err(refused)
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
    #[serde(skip_serializing_if = "Option::is_none")]
    user_data: Option<String>,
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
        let mut ssh_keys = params.ssh_keys.clone();
        for key in public_keys(&params.extra["config"]) {
            ssh_keys.push(self.store_key(&key).await?);
        }
        let body = CreateServerRequest {
            name: params.name.clone(),
            server_type: params.server_type.clone(),
            location: params.location.clone(),
            image: image_name(&params.image),
            ssh_keys,
            user_data: params.extra["user_data"].as_str().map(str::to_string),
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
        // Its snapshots stay behind otherwise, and Hetzner goes on charging for them.
        for snapshot in self.snapshots(resource_id).await? {
            self.remove(&format!("/images/{}", snapshot.id)).await?;
        }
        self.remove(&format!("/servers/{}", resource_id)).await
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
            image: image_name(&params.image),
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
    fn systems_have_the_names_hetzner_uses() {
        assert_eq!(image_name("almalinux-9"), "alma-9");
        assert_eq!(image_name("rockylinux-10"), "rocky-10");
        assert_eq!(image_name(" ubuntu-24.04 "), "ubuntu-24.04");
        assert_eq!(image_name("alma-9"), "alma-9");
    }

    #[test]
    fn ssh_keys_are_found_in_the_order_form() {
        let body = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let answers = serde_json::json!({
            "MY_KEY": format!("ssh-ed25519 {body} robin@laptop\nssh-ed25519 {body}"),
            "hostname": "web-prod",
            "note": "ssh-ed25519 is what I use",
            "ports": [22, 80],
        });
        assert_eq!(public_keys(&answers), [format!("ssh-ed25519 {body}")]);
        assert!(public_keys(&serde_json::json!({ "k": format!("ssh-ed25519 {body}$(reboot)") })).is_empty());
        assert!(public_keys(&serde_json::Value::Null).is_empty());
    }

    #[test]
    fn rebuild_password_is_read_from_response() {
        let with = serde_json::json!({ "action": { "id": 1 }, "root_password": "N3wP4ss" });
        assert_eq!(rebuild_root_password(&with).as_deref(), Some("N3wP4ss"));
        let with_keys = serde_json::json!({ "action": { "id": 1 }, "root_password": null });
        assert!(rebuild_root_password(&with_keys).is_none());
        assert!(rebuild_root_password(&serde_json::json!({ "root_password": "" })).is_none());
    }
}
