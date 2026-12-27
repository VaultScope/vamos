//! The machines behind VPS and dedicated servers: how to reach them, how they are doing, and which
//! operating systems fit on them.
//!
//! Hetzner counts our requests for all customers together: 3600 an hour in the cloud, and in Robot
//! 200 an hour for some routes. So an answer is kept for a few seconds and shared by everyone who
//! is looking, and an older one is better than none while Hetzner doesn't answer.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use uuid::Uuid;
use vaultscope_connectors::hetzner_cloud::HetznerCloud;
use vaultscope_connectors::hetzner_live::{Choice, CloudServer};
use vaultscope_connectors::hetzner_robot::{HetznerRobot, RobotServer};
use vaultscope_connectors::sftpgo::SftpGo;
use vaultscope_connectors::{ConnectorError, ConnectorResult};
use vaultscope_db::models::Service;

use crate::config::Config;
use crate::error::ApiError;
use crate::state::AppState;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

/// Answers that are used again for a while.
pub(crate) struct Kept<T>(OnceLock<Mutex<HashMap<String, (Instant, T)>>>);

impl<T: Clone> Kept<T> {
    pub(crate) const fn new() -> Self {
        Self(OnceLock::new())
    }

    fn all(&self) -> MutexGuard<'_, HashMap<String, (Instant, T)>> {
        self.0.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn newer_than(&self, key: &str, age: Duration) -> Option<T> {
        self.all().get(key).filter(|(at, _)| at.elapsed() < age).map(|(_, v)| v.clone())
    }

    pub(crate) fn keep(&self, key: &str, value: T) {
        let mut all = self.all();
        if all.len() >= 2000 {
            all.retain(|_, (at, _)| at.elapsed() < HOUR);
        }
        all.insert(key.to_string(), (Instant::now(), value));
    }

    pub(crate) fn forget(&self, key: &str) {
        self.all().remove(key);
    }

    /// The kept answer while it is `fresh`, else a new one. If there is no new one, one that isn't
    /// `stale` yet will do.
    pub(crate) async fn or_ask<F>(&self, key: &str, fresh: Duration, stale: Duration, ask: F) -> ConnectorResult<T>
    where
        F: Future<Output = ConnectorResult<T>>,
    {
        if let Some(kept) = self.newer_than(key, fresh) {
            return Ok(kept);
        }
        match ask.await {
            Ok(new) => {
                self.keep(key, new.clone());
                Ok(new)
            }
            Err(e @ ConnectorError::NotFound(_)) => Err(e),
            Err(e) => self.newer_than(key, stale).ok_or(e),
        }
    }
}

/// Who a server is reached through.
pub(crate) enum Machine {
    Cloud(HetznerCloud),
    Robot(HetznerRobot),
    /// Rented where no program can look after it, or not set up yet.
    Elsewhere,
}

pub(crate) fn hetzner_cloud(config: &Config) -> Option<HetznerCloud> {
    let token = config.hetzner_api_token.as_deref().map(str::trim).filter(|t| !t.is_empty())?;
    // Setting up a client reads all root certificates each time.
    static CLIENTS: Kept<HetznerCloud> = Kept::new();
    Some(CLIENTS.newer_than(token, HOUR).unwrap_or_else(|| {
        let client = HetznerCloud::new(token.to_string());
        CLIENTS.keep(token, client.clone());
        client
    }))
}

/// Without a login it knows nobody, but orders still wait for staff the way they should.
pub(crate) fn hetzner_robot() -> HetznerRobot {
    let (user, password) = crate::routes::admin::providers::robot_credentials().unwrap_or_default();
    static CLIENTS: Kept<HetznerRobot> = Kept::new();
    let key = format!("{user}\n{password}");
    CLIENTS.newer_than(&key, HOUR).unwrap_or_else(|| {
        let client = HetznerRobot::new(user, password);
        CLIENTS.keep(&key, client.clone());
        client
    })
}

pub(crate) fn sftpgo(config: &Config) -> Option<SftpGo> {
    let set = |v: &Option<String>| v.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    Some(SftpGo::new(set(&config.sftpgo_url)?, set(&config.sftpgo_user)?, set(&config.sftpgo_pass)?))
}

pub(crate) fn machine(state: &AppState, provider: &str, service: &Service) -> Machine {
    let id = service.provider_resource_id.trim();
    match provider {
        "hetzner_cloud" if HetznerCloud::validate_server_id(id).is_ok() => {
            hetzner_cloud(&state.config).map_or(Machine::Elsewhere, Machine::Cloud)
        }
        "hetzner_robot" if HetznerRobot::number(id).is_ok() => {
            crate::routes::admin::providers::robot_credentials().map_or(Machine::Elsewhere, |_| Machine::Robot(hetzner_robot()))
        }
        _ => Machine::Elsewhere,
    }
}

static TOUCHED: Kept<()> = Kept::new();
static ONE: Kept<CloudServer> = Kept::new();
static ROBOT: Kept<RobotServer> = Kept::new();

/// Something was just done to this server: for the next two minutes it is looked at closely.
pub(crate) fn touched(service: &Service) {
    TOUCHED.keep(&service.id.to_string(), ());
    let id = service.provider_resource_id.trim();
    let suffix = format!("|{id}");
    ONE.all().retain(|key, _| !key.ends_with(&suffix));
    ROBOT.all().retain(|key, _| !key.ends_with(&suffix));
}

fn recently_touched(service: Uuid) -> bool {
    TOUCHED.newer_than(&service.to_string(), 2 * MINUTE).is_some()
}

type CloudServers = (Arc<HashMap<String, CloudServer>>, u32);

/// All servers of the project at once, which is one request for 50 of them however many people are
/// looking. The more requests it takes, the longer the answer is kept: never above 360 an hour.
pub(crate) async fn cloud_servers(api: &HetznerCloud) -> ConnectorResult<Arc<HashMap<String, CloudServer>>> {
    static ALL: Kept<CloudServers> = Kept::new();
    static ASKING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let key = &api.project();
    let fresh = |(_, requests): &CloudServers| Duration::from_secs(10) * (*requests).max(1);
    let kept = || ALL.newer_than(key, HOUR).and_then(|all| ALL.newer_than(key, fresh(&all)));
    if let Some((all, _)) = kept() {
        return Ok(all);
    }
    let _one_at_a_time = ASKING.lock().await;
    if let Some((all, _)) = kept() {
        return Ok(all);
    }
    let ask = async { api.servers().await.map(|(all, requests)| (Arc::new(all), requests)) };
    Ok(ALL.or_ask(key, Duration::ZERO, 2 * MINUTE, ask).await?.0)
}

pub(crate) async fn cloud_server(api: &HetznerCloud, service: &Service) -> ConnectorResult<CloudServer> {
    let id = service.provider_resource_id.trim();
    let key = format!("{}|{id}", api.base_url());
    if recently_touched(service.id) {
        return ONE.or_ask(&key, Duration::from_secs(3), MINUTE, api.server(id)).await;
    }
    match cloud_servers(api).await?.get(id) {
        Some(server) => Ok(server.clone()),
        // Made a moment ago, or gone.
        None => ONE.or_ask(&key, Duration::from_secs(10), MINUTE, api.server(id)).await,
    }
}

pub(crate) async fn robot_server(api: &HetznerRobot, service: &Service) -> ConnectorResult<RobotServer> {
    let id = service.provider_resource_id.trim();
    ROBOT.or_ask(&format!("{}|{id}", api.base_url()), 2 * MINUTE, HOUR, api.server(id)).await
}

/// The operating systems a cloud server can get.
pub(crate) async fn cloud_systems(api: &HetznerCloud, architecture: &str) -> ConnectorResult<Arc<Vec<Choice>>> {
    static SYSTEMS: Kept<Arc<Vec<Choice>>> = Kept::new();
    let key = format!("{}|{architecture}", api.base_url());
    SYSTEMS.or_ask(&key, HOUR, 7 * DAY, async { api.systems(architecture).await.map(Arc::new) }).await
}

pub(crate) async fn cloud_isos(api: &HetznerCloud, architecture: &str) -> ConnectorResult<Arc<Vec<Choice>>> {
    static ISOS: Kept<Arc<Vec<Choice>>> = Kept::new();
    let key = format!("{}|{architecture}", api.base_url());
    ISOS.or_ask(&key, HOUR, 7 * DAY, async { api.isos(architecture).await.map(Arc::new) }).await
}

pub(crate) async fn robot_systems(api: &HetznerRobot, id: &str) -> ConnectorResult<Arc<Vec<Choice>>> {
    static SYSTEMS: Kept<Arc<Vec<Choice>>> = Kept::new();
    let key = format!("{}|{id}", api.base_url());
    SYSTEMS.or_ask(&key, HOUR, 7 * DAY, async { api.systems(id).await.map(Arc::new) }).await
}

/// `cax11` and its siblings have ARM processors, everything else is x86.
pub(crate) fn architecture_of(server_type: &str) -> &'static str {
    if server_type.trim().to_ascii_lowercase().starts_with("cax") {
        "arm"
    } else {
        "x86"
    }
}

/// What a new VPS can start with. Hetzner drops old systems and adds new ones every few months, so
/// it is asked; the list here is for when it can't be.
pub(crate) async fn order_systems(state: &AppState, architecture: &str) -> Vec<Choice> {
    const WITHOUT_AN_ANSWER: [(&str, &str); 6] = [
        ("ubuntu-24.04", "Ubuntu 24.04"),
        ("ubuntu-26.04", "Ubuntu 26.04"),
        ("debian-12", "Debian 12"),
        ("alma-10", "AlmaLinux 10"),
        ("rocky-10", "Rocky Linux 10"),
        ("centos-stream-10", "CentOS Stream 10"),
    ];
    if let Some(api) = hetzner_cloud(&state.config) {
        match cloud_systems(&api, architecture).await {
            Ok(systems) if !systems.is_empty() => return systems.to_vec(),
            Ok(_) => tracing::warn!("Hetzner has no system images for {architecture}"),
            Err(e) => tracing::warn!("Hetzner's system images can't be read: {e}"),
        }
    }
    WITHOUT_AN_ANSWER.iter().map(|(id, name)| Choice { id: id.to_string(), name: name.to_string() }).collect()
}

/// The login of a server's remote console, as staff has entered it.
#[derive(Debug, Clone)]
pub(crate) struct RemoteAccess {
    pub address: String,
    pub username: String,
    pub password: Option<String>,
    pub note: Option<String>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

pub(crate) async fn remote_access(state: &AppState, service: Uuid) -> Result<Option<RemoteAccess>, ApiError> {
    type Row = (String, String, Option<String>, Option<String>, chrono::DateTime<chrono::Utc>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT address, username, encrypted_password, note, updated_at FROM service_remote_access WHERE service_id = $1",
    )
    .bind(service)
    .fetch_optional(&state.db)
    .await?;
    let Some((address, username, sealed, note, updated_at)) = row else { return Ok(None) };
    let password = sealed
        .filter(|s| !s.is_empty())
        .map(|s| vaultscope_common::crypto::decrypt_secret_string(&state.config.encryption_key_bytes(), &s))
        .transpose()
        .map_err(|e| ApiError::Internal(format!("the remote access login of {service} can't be read: {e}")))?;
    Ok(Some(RemoteAccess { address, username, password, note, updated_at }))
}

/// The same login in the shape that `/ipmi` always had.
pub(crate) fn ipmi_answer(service: &Service, access: RemoteAccess) -> serde_json::Value {
    let host = access.address.split("//").last().unwrap_or("").split('/').next().unwrap_or("").to_string();
    serde_json::json!({
        "type": "ipmi_kvm",
        "provider": "vaultscope_bmc",
        "resource_id": service.provider_resource_id,
        "web_url": access.address,
        "ipmi_host": host,
        "ipmi_username": access.username,
        "ipmi_password": access.password,
        "notes": access.note,
    })
}

pub(crate) const NO_REMOTE_ACCESS: &str =
    "Remote access isn't set up for this server yet. Write to support and we'll set it up.";

/// Stores a password that was just made, so that the dashboard can show it again.
pub(crate) async fn store_password(state: &AppState, service: Uuid, password: &str) -> Result<(), ApiError> {
    let sealed = vaultscope_common::crypto::encrypt_secret_string(&state.config.encryption_key_bytes(), password)
        .map_err(|e| ApiError::Internal(format!("the new password of {service} can't be sealed: {e}")))?;
    sqlx::query("UPDATE services SET encrypted_password = $1, updated_at = now() WHERE id = $2")
        .bind(sealed)
        .bind(service)
        .execute(&state.db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn answers_are_used_again_and_old_ones_fill_in() {
        let kept: Kept<u8> = Kept::new();
        let failing = || async { Err(ConnectorError::RateLimited) };
        assert!(kept.or_ask("a", MINUTE, MINUTE, failing()).await.is_err());
        assert_eq!(kept.or_ask("a", MINUTE, MINUTE, async { Ok(1) }).await.unwrap(), 1);
        assert_eq!(kept.or_ask("a", MINUTE, MINUTE, async { Ok(2) }).await.unwrap(), 1);
        assert_eq!(kept.or_ask("a", Duration::ZERO, MINUTE, failing()).await.unwrap(), 1);
        // What is gone is gone, whatever was known about it.
        let gone = async { Err(ConnectorError::NotFound("a".into())) };
        assert!(kept.or_ask("a", Duration::ZERO, MINUTE, gone).await.is_err());
        kept.forget("a");
        assert!(kept.newer_than("a", MINUTE).is_none());
    }

    #[test]
    fn arm_servers_are_told_by_their_type() {
        assert_eq!((architecture_of("CAX21"), architecture_of("cpx31"), architecture_of("")), ("arm", "x86", "x86"));
    }
}
