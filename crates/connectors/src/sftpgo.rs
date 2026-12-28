use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use vaultscope_common::types::{
    PowerAction, ProvisionParams, ProvisionResult, ReinstallParams, ResourceStatus,
};

use crate::{ConnectorError, ConnectorResult, ProvisioningProvider};

/// A storage as the file server counts it.
#[derive(Debug, Clone, PartialEq)]
pub struct StorageUse {
    pub used_bytes: i64,
    /// 0 = no limit.
    pub quota_bytes: i64,
    pub files: i64,
    pub last_login: Option<chrono::DateTime<chrono::Utc>>,
    /// The SSH keys that open it, in the OpenSSH format.
    pub keys: Vec<String>,
}

fn read_storage(user: &serde_json::Value) -> StorageUse {
    let number = |name: &str| user[name].as_i64().unwrap_or(0).max(0);
    StorageUse {
        used_bytes: number("used_quota_size"),
        quota_bytes: number("quota_size"),
        files: number("used_quota_files"),
        last_login: Some(number("last_login")).filter(|ms| *ms > 0).and_then(chrono::DateTime::from_timestamp_millis),
        keys: user["public_keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| k.as_str().map(str::to_string))
            .collect(),
    }
}

/// One file or folder in a storage.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub name: String,
    pub folder: bool,
    pub size: i64,
    pub modified: Option<chrono::DateTime<chrono::Utc>>,
}

fn read_entries(list: &serde_json::Value) -> Vec<Entry> {
    // Go's file mode: this bit is set for folders, and one of the others for everything that is no file.
    const FOLDER: i64 = 1 << 31;
    const NO_FILE: i64 = 2_401_763_328;
    let mut entries: Vec<Entry> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let mode = e["mode"].as_i64().unwrap_or(0);
            let folder = mode & FOLDER != 0;
            (folder || mode & NO_FILE == 0).then_some(())?;
            Some(Entry {
                name: e["name"].as_str()?.to_string(),
                folder,
                size: e["size"].as_i64().unwrap_or(0),
                modified: e["last_modified"].as_str().and_then(|t| t.parse().ok()),
            })
        })
        .collect();
    entries.sort_by_key(|e| (!e.folder, e.name.to_lowercase()));
    entries
}

/// An API key that acts as one user, for as long as one task takes.
struct Borrowed {
    id: String,
    key: String,
}

pub struct SftpGo {
    client: Client,
    /// Without a limit on how long a file may take.
    transfer: Client,
    /// For sending files: nothing is answered until all of it has arrived.
    send: Client,
    base_url: String,
    admin_user: String,
    admin_pass: String,
}

impl SftpGo {
    pub fn new(base_url: String, admin_user: String, admin_pass: String) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        let transfer = Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        let send = Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(6 * 3600))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            client,
            transfer,
            send,
            base_url,
            admin_user,
            admin_pass,
        }
    }

    async fn get_token(&self) -> ConnectorResult<String> {
        // Authenticate with SFTPGo to get a JWT token
        let url = format!("{}/api/v2/token", self.base_url.trim_end_matches('/'));
        let resp = self.client.get(&url).basic_auth(&self.admin_user, Some(&self.admin_pass)).send().await?;

        if !resp.status().is_success() {
            return Err(ConnectorError::AuthFailed);
        }

        #[derive(Deserialize)]
        struct TokenResp {
            access_token: String,
        }

        let token_resp: TokenResp = resp.json().await?;
        Ok(token_resp.access_token)
    }

    async fn request<T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> ConnectorResult<T> {
        let token = self.get_token().await?;
        let url = format!("{}{}", self.base_url.trim_end_matches('/'), path);
        let mut req = self
            .client
            .request(method, &url)
            .header("Authorization", format!("Bearer {}", token));

        if let Some(b) = body {
            req = req.json(b);
        }

        let resp = req.send().await?;
        let status = resp.status();

        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(ConnectorError::AuthFailed);
        }
        
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ConnectorError::NotFound(path.to_string()));
        }

        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(ConnectorError::Api(format!("Status {}: {}", status, err_text)));
        }

        let json = resp.json::<T>().await?;
        Ok(json)
    }

    async fn user(&self, resource_id: &str) -> ConnectorResult<serde_json::Value> {
        let resource_id = validate_resource_id(resource_id)?;
        self.request(reqwest::Method::GET, &format!("/api/v2/users/{resource_id}"), None::<&()>).await
    }

    pub async fn storage(&self, resource_id: &str) -> ConnectorResult<StorageUse> {
        Ok(read_storage(&self.user(resource_id).await?))
    }

    /// Whoever is connected with the old password is disconnected.
    pub async fn set_password(&self, resource_id: &str, password: &str) -> ConnectorResult<()> {
        let mut user = self.user(resource_id).await?;
        user["password"] = json!(password);
        let path = format!("/api/v2/users/{}?disconnect=1", validate_resource_id(resource_id)?);
        self.request::<serde_json::Value>(reqwest::Method::PUT, &path, Some(&user)).await.map(|_| ())
    }

    /// Replaces all SSH keys. The password stays as it is.
    pub async fn set_keys(&self, resource_id: &str, keys: &[String]) -> ConnectorResult<StorageUse> {
        let mut user = self.user(resource_id).await?;
        user["public_keys"] = json!(keys);
        let path = format!("/api/v2/users/{}", validate_resource_id(resource_id)?);
        self.request::<serde_json::Value>(reqwest::Method::PUT, &path, Some(&user)).await?;
        Ok(read_storage(&user))
    }

    /// Files belong to a user, so an administrator can't reach them without acting as that user.
    /// This needs no password, which the customer may have changed.
    async fn borrow(&self, resource_id: &str) -> ConnectorResult<Borrowed> {
        let resource_id = validate_resource_id(resource_id)?;
        let mut user = self.user(resource_id).await?;
        if user.pointer("/filters/allow_api_key_auth") != Some(&json!(true)) {
            if !user["filters"].is_object() {
                user["filters"] = json!({});
            }
            user["filters"]["allow_api_key_auth"] = json!(true);
            self.request::<serde_json::Value>(reqwest::Method::PUT, &format!("/api/v2/users/{resource_id}"), Some(&user)).await?;
        }
        let until = (chrono::Utc::now() + chrono::Duration::minutes(10)).timestamp_millis();
        let wanted = json!({ "name": "VaultScope", "scope": 2, "user": resource_id, "expires_at": until });
        let made: serde_json::Value = self.request(reqwest::Method::POST, "/api/v2/apikeys", Some(&wanted)).await?;
        let key = made["key"].as_str().unwrap_or_default().to_string();
        let id = key.split('.').next().unwrap_or_default().to_string();
        validate_resource_id(&id)?;
        Ok(Borrowed { id, key })
    }

    async fn give_back(&self, key: Borrowed) {
        let path = format!("/api/v2/apikeys/{}", key.id);
        if let Err(e) = self.request::<serde_json::Value>(reqwest::Method::DELETE, &path, None::<&()>).await {
            tracing::warn!("a borrowed key of the file server was not deleted, it expires in ten minutes: {e}");
        }
    }

    fn as_user(&self, key: &Borrowed, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client.request(method, format!("{}{}", self.base_url.trim_end_matches('/'), path)).header("X-SFTPGO-API-KEY", &key.key)
    }

    async fn entries(&self, key: &Borrowed, folder: &str) -> ConnectorResult<Vec<Entry>> {
        let resp = self.as_user(key, reqwest::Method::GET, "/api/v2/user/dirs").query(&[("path", folder)]).send().await?;
        Ok(read_entries(&accepted(resp, folder).await?.json().await?))
    }

    /// What is in a folder: folders first, by name.
    pub async fn list(&self, resource_id: &str, folder: &str) -> ConnectorResult<Vec<Entry>> {
        let key = self.borrow(resource_id).await?;
        let entries = self.entries(&key, folder).await;
        self.give_back(key).await;
        entries
    }

    /// Lets anybody who knows the returned number read a file or folder, for good if `until` is None.
    pub async fn share(&self, resource_id: &str, path: &str, until: Option<chrono::DateTime<chrono::Utc>>) -> ConnectorResult<(String, Entry)> {
        let key = self.borrow(resource_id).await?;
        let made = self.share_as(&key, path, until).await;
        self.give_back(key).await;
        made
    }

    async fn share_as(&self, key: &Borrowed, path: &str, until: Option<chrono::DateTime<chrono::Utc>>) -> ConnectorResult<(String, Entry)> {
        let missing = || ConnectorError::NotFound(path.to_string());
        // The file server also shares what doesn't exist.
        let (folder, name) = path.rsplit_once('/').ok_or_else(missing)?;
        let folder = if folder.is_empty() { "/" } else { folder };
        let entry = self.entries(key, folder).await?.into_iter().find(|e| e.name == name).ok_or_else(missing)?;
        let wanted = json!({ "name": name, "scope": 1, "paths": [path], "expires_at": until.map_or(0, |t| t.timestamp_millis()) });
        let resp = self.as_user(key, reqwest::Method::POST, "/api/v2/user/shares").json(&wanted).send().await?;
        let resp = accepted(resp, path).await?;
        let number = resp.headers().get("x-object-id").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
        validate_resource_id(&number)?;
        Ok((number, entry))
    }

    /// The link stops working. One that is gone already is fine.
    pub async fn unshare(&self, resource_id: &str, share: &str) -> ConnectorResult<()> {
        let share = validate_resource_id(share)?;
        let key = self.borrow(resource_id).await?;
        let gone = async {
            let resp = self.as_user(&key, reqwest::Method::DELETE, &format!("/api/v2/user/shares/{share}")).send().await?;
            accepted(resp, share).await.map(|_| ())
        }
        .await;
        self.give_back(key).await;
        match gone {
            Err(ConnectorError::NotFound(_)) => Ok(()),
            other => other,
        }
    }

    /// Fetches `url` right into a file of the storage, without keeping it here. The folders above it are made.
    pub async fn fetch_into(&self, resource_id: &str, path: &str, url: &str) -> ConnectorResult<()> {
        let source = accepted(self.transfer.get(url).send().await?, "the source").await?;
        let length = source.content_length();
        let key = self.borrow(resource_id).await?;
        let sent = async {
            let mut req = self
                .send
                .post(format!("{}/api/v2/user/files/upload", self.base_url.trim_end_matches('/')))
                .header("X-SFTPGO-API-KEY", &key.key)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .query(&[("path", path), ("mkdir_parents", "true")]);
            if let Some(length) = length {
                req = req.header(reqwest::header::CONTENT_LENGTH, length);
            }
            let resp = req.body(reqwest::Body::wrap_stream(source.bytes_stream())).send().await?;
            accepted(resp, path).await.map(|_| ())
        }
        .await;
        if sent.is_err() {
            // Half a file would look like a whole one.
            let _ = self.as_user(&key, reqwest::Method::DELETE, "/api/v2/user/files").query(&[("path", path)]).send().await;
        }
        self.give_back(key).await;
        sent
    }

    /// Deletes one file. One that is gone already is fine.
    pub async fn remove_file(&self, resource_id: &str, path: &str) -> ConnectorResult<()> {
        let key = self.borrow(resource_id).await?;
        let gone = async {
            let resp = self.as_user(&key, reqwest::Method::DELETE, "/api/v2/user/files").query(&[("path", path)]).send().await?;
            accepted(resp, path).await.map(|_| ())
        }
        .await;
        self.give_back(key).await;
        match gone {
            Err(ConnectorError::NotFound(_)) => Ok(()),
            other => other,
        }
    }

    /// The content of a share, a folder as a zip file. `range` is passed on, so that videos can be skipped through.
    pub async fn open_share(&self, share: &str, folder: bool, method: reqwest::Method, range: Option<&str>) -> ConnectorResult<reqwest::Response> {
        let url = format!("{}/api/v2/shares/{}?compress={folder}", self.base_url.trim_end_matches('/'), validate_resource_id(share)?);
        let mut req = self.transfer.request(method, url);
        if let Some(range) = range.filter(|_| !folder) {
            req = req.header(reqwest::header::RANGE, range);
        }
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            return Ok(resp);
        }
        accepted(resp, share).await
    }
}

async fn accepted(resp: reqwest::Response, what: &str) -> ConnectorResult<reqwest::Response> {
    match resp.status() {
        s if s.is_success() => Ok(resp),
        reqwest::StatusCode::NOT_FOUND => Err(ConnectorError::NotFound(what.to_string())),
        s => Err(ConnectorError::Api(format!("Status {s}: {}", resp.text().await.unwrap_or_default()))),
    }
}

/// Generates a collision-free SFTPGo username of the form `vs_<cust6>_<rand8>`
/// safely handling short, empty, `"unknown"`, or non-ASCII customer IDs.
pub fn generate_sftpgo_username(customer_id: Option<&str>) -> String {
    let clean: String = customer_id
        .unwrap_or("unknown")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let tail: String = if clean.is_empty() {
        "unknwn".to_string()
    } else {
        let skip = clean.len().saturating_sub(6);
        clean.chars().skip(skip).collect::<String>().to_ascii_lowercase()
    };
    let rand_suffix = vaultscope_common::crypto::generate_random_secret(8).to_ascii_lowercase();
    format!("vs_{}_{}", tail, rand_suffix)
}

/// Validates an SFTPGo resource identifier (username) before embedding into URL paths.
pub fn validate_resource_id(resource_id: &str) -> ConnectorResult<&str> {
    if resource_id.is_empty()
        || resource_id.len() > 128
        || resource_id == "."
        || resource_id == ".."
        || !resource_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ConnectorError::Api("invalid SFTPGo resource_id".into()));
    }
    Ok(resource_id)
}

#[async_trait]
impl ProvisioningProvider for SftpGo {
    fn name(&self) -> &'static str {
        "sftpgo"
    }

    async fn test_connection(&self) -> ConnectorResult<()> {
        let _ = self.get_token().await?;
        Ok(())
    }

    async fn provision(&self, params: &ProvisionParams) -> ConnectorResult<ProvisionResult> {
        let password = vaultscope_common::crypto::generate_random_secret(24);
        let customer_id = params.extra.get("customer_id").and_then(|v| v.as_str());
        let username = generate_sftpgo_username(customer_id);

        let is_trial = params.extra.get("is_trial").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut quota_bytes: i64 = if is_trial {
            5 * 1024 * 1024 * 1024 // 5 GB trial storage
        } else {
            150 * 1024 * 1024 * 1024 // 150 GB default
        };
        
        if let Some(explicit_quota) = params
            .extra
            .get("quota_size")
            .and_then(|v| v.as_i64().or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok())))
            .filter(|q| *q > 0)
        {
            quota_bytes = explicit_quota;
        } else if let Some(specs) = params.extra.get("specs") {
            if let Some(gb) = specs.get("storage_gb").and_then(|v| v.as_i64()).filter(|g| *g > 0) {
                if !is_trial {
                    quota_bytes = gb.saturating_mul(1024 * 1024 * 1024);
                }
            }
        }

        let payload = json!({
            "username": username,
            "password": password,
            "status": 1, // active
            "quota_size": quota_bytes,
            "permissions": {
                "/": ["*"]
            }
        });

        let resp: serde_json::Value = self
            .request(reqwest::Method::POST, "/api/v2/users", Some(&payload))
            .await?;

        let sftp_ip = std::env::var("SFTP_PUBLIC_IP").unwrap_or_else(|_| "176.9.0.171".to_string());
        let sftp_domain = std::env::var("SFTP_DOMAIN").unwrap_or_else(|_| "sftp.vaultscope.de".to_string());

        Ok(ProvisionResult {
            resource_id: username.clone(),
            ip: sftp_ip,
            hostname: sftp_domain,
            raw_response: json!({ "password": password, "sftpgo_user": resp }),
        })

    }

    async fn power_action(&self, resource_id: &str, action: PowerAction) -> ConnectorResult<()> {
        let resource_id = validate_resource_id(resource_id)?;
        let mut user: serde_json::Value = self
            .request(reqwest::Method::GET, &format!("/api/v2/users/{}", resource_id), None::<&()>)
            .await?;

        let status = match action {
            PowerAction::Start => 1,
            PowerAction::Stop => 0,
            PowerAction::Restart => return Ok(()),
            PowerAction::Reset => return Ok(()),
        };

        user["status"] = json!(status);

        let _: serde_json::Value = self
            .request(reqwest::Method::PUT, &format!("/api/v2/users/{}", resource_id), Some(&user))
            .await?;

        Ok(())
    }

    async fn status(&self, resource_id: &str) -> ConnectorResult<ResourceStatus> {
        let resource_id = validate_resource_id(resource_id)?;
        let user: serde_json::Value = self
            .request(reqwest::Method::GET, &format!("/api/v2/users/{}", resource_id), None::<&()>)
            .await?;
            
        let status = user["status"].as_i64().unwrap_or(0);
        if status == 1 {
            Ok(ResourceStatus::Running)
        } else {
            Ok(ResourceStatus::Stopped)
        }
    }

    async fn delete(&self, resource_id: &str) -> ConnectorResult<()> {
        let resource_id = validate_resource_id(resource_id)?;
        match self
            .request::<serde_json::Value>(
                reqwest::Method::DELETE,
                &format!("/api/v2/users/{}", resource_id),
                None::<&()>,
            )
            .await
        {
            Ok(_) | Err(ConnectorError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn reinstall(&self, _resource_id: &str, _params: &ReinstallParams) -> ConnectorResult<()> {
        Ok(())
    }

    async fn modify(&self, resource_id: &str, params: &serde_json::Value) -> ConnectorResult<()> {
        let resource_id = validate_resource_id(resource_id)?;
        let mut user: serde_json::Value = self
            .request(reqwest::Method::GET, &format!("/api/v2/users/{}", resource_id), None::<&()>)
            .await?;

        if let Some(quota) = params
            .get("quota_size")
            .and_then(|v| v.as_i64().or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok())))
            .filter(|q| *q > 0)
        {
            user["quota_size"] = json!(quota);
        }

        let _: serde_json::Value = self
            .request(reqwest::Method::PUT, &format!("/api/v2/users/{}", resource_id), Some(&user))
            .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_come_first_and_links_are_left_out() {
        let list = json!([
            { "name": "b.mp4", "mode": 438, "size": 7, "last_modified": "2026-12-28T05:33:31Z" },
            { "name": "a.txt", "mode": 420 },
            { "name": "Clips", "mode": 2_147_484_159_i64 },
            { "name": "link", "mode": 134_218_239 },
        ]);
        let names: Vec<_> = read_entries(&list).into_iter().map(|e| (e.name, e.folder, e.size)).collect();
        assert_eq!(names, [("Clips".into(), true, 0), ("a.txt".into(), false, 0), ("b.mp4".into(), false, 7)]);
    }

    #[test]
    fn test_sftpgo_username_generation_safe_and_unique() {
        let u_unknown = generate_sftpgo_username(Some("unknown"));
        assert!(u_unknown.starts_with("vs_nknown_"));
        assert!(validate_resource_id(&u_unknown).is_ok());

        let u_none = generate_sftpgo_username(None);
        assert!(u_none.starts_with("vs_nknown_"));

        let u_short = generate_sftpgo_username(Some("ab"));
        assert!(u_short.starts_with("vs_ab_"));

        let u_unicode = generate_sftpgo_username(Some("äöüß"));
        assert!(u_unicode.starts_with("vs_unknwn_"));

        let cust = "01948a2b-1234-7000-8000-abcdef123456";
        let u1 = generate_sftpgo_username(Some(cust));
        let u2 = generate_sftpgo_username(Some(cust));
        assert!(u1.starts_with("vs_123456_"));
        assert!(u2.starts_with("vs_123456_"));
        assert_ne!(u1, u2);
    }

    #[tokio::test]
    async fn usage_password_and_keys_go_through_the_user() {
        use axum::extract::{Request, State};
        use axum::response::IntoResponse;
        use std::sync::{Arc, Mutex};
        type Seen = Arc<Mutex<Vec<(String, serde_json::Value)>>>;
        async fn answer(State(seen): State<Seen>, req: Request) -> axum::response::Response {
            let line = format!("{} {}", req.method(), req.uri());
            let body = axum::body::to_bytes(req.into_body(), 65536).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            if line.ends_with("/token") {
                return axum::Json(json!({ "access_token": "t" })).into_response();
            }
            let put = line.starts_with("PUT");
            seen.lock().unwrap().push((line, body));
            if put {
                return axum::Json(json!({ "message": "User updated" })).into_response();
            }
            axum::Json(json!({
                "username": "vs_1_a", "status": 1, "quota_size": 1000, "used_quota_size": 250, "used_quota_files": 3,
                "last_login": 1766800000000i64, "public_keys": ["ssh-ed25519 AAAA one"], "permissions": { "/": ["*"] }
            }))
            .into_response()
        }
        let seen = Seen::default();
        let app = axum::Router::new().fallback(answer).with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let api = SftpGo::new(address, "admin".into(), "pass".into());

        let usage = api.storage("vs_1_a").await.unwrap();
        assert_eq!((usage.used_bytes, usage.quota_bytes, usage.files, usage.keys.len()), (250, 1000, 3, 1));
        assert_eq!(usage.last_login.unwrap().timestamp(), 1766800000);
        let usage = api.set_keys("vs_1_a", &["ssh-ed25519 BBBB two".into()]).await.unwrap();
        assert_eq!(usage.keys, ["ssh-ed25519 BBBB two"]);
        api.set_password("vs_1_a", "new-one").await.unwrap();
        let seen = seen.lock().unwrap();
        let (keys, password) = (&seen[2], &seen[4]);
        assert_eq!((keys.0.as_str(), keys.1["password"].is_null()), ("PUT /api/v2/users/vs_1_a", true));
        assert_eq!(password.0, "PUT /api/v2/users/vs_1_a?disconnect=1");
        assert_eq!((&password.1["password"], &password.1["quota_size"]), (&json!("new-one"), &json!(1000)));
    }

    #[test]
    fn test_sftpgo_validate_resource_id() {
        assert!(validate_resource_id("vs_123456_abcdefgh").is_ok());
        assert!(validate_resource_id("user.name-01").is_ok());

        for bad in ["", ".", "..", "../admin", "foo/bar", "foo?bar=1", "foo bar", "foo\nbar"] {
            assert!(
                validate_resource_id(bad).is_err(),
                "Expected validate_resource_id({bad:?}) to reject unsafe input"
            );
        }
    }
}
