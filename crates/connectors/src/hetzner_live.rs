//! A customer's Hetzner Cloud server while it runs: how it is doing, and what can be done with it.
//! Ordering, restarting and deleting servers is in `hetzner_cloud.rs`.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use reqwest::Method;
use serde_json::{json, Value};

use crate::hetzner_cloud::HetznerCloud;
use crate::{ConnectorError, ConnectorResult};

/// On every snapshot stands which server it belongs to. A server is only ever offered its own.
const SNAPSHOT_OF: &str = "vaultscope_server";

/// A name in the DNS that an address leads back to.
#[derive(Debug, Clone, PartialEq)]
pub struct ReverseName {
    pub ip: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Address {
    /// `203.0.113.7`, or a whole network such as `2001:db8:12:34::/64`.
    pub ip: String,
    pub names: Vec<ReverseName>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CloudServer {
    /// `running`, `initializing`, `starting`, `stopping`, `off`, `deleting`, `migrating`, `rebuilding` or `unknown`.
    pub status: String,
    /// Something is being done to it, and it takes nothing else on until that is finished.
    pub locked: bool,
    /// The next start leads into the rescue system.
    pub rescue: bool,
    pub cores: f64,
    pub memory_gb: f64,
    pub disk_gb: f64,
    /// `x86` or `arm`.
    pub architecture: String,
    pub city: String,
    pub country: String,
    /// What is installed, such as `Ubuntu 24.04`.
    pub system: Option<String>,
    /// Name of the ISO image in its drive.
    pub iso: Option<String>,
    pub addresses: Vec<Address>,
    /// Bytes since the start of the billing month. Only what is sent counts against `traffic_included`.
    pub traffic_in: Option<i64>,
    pub traffic_out: Option<i64>,
    pub traffic_included: Option<i64>,
}

/// An average over the time up to the next point. Bytes are per second, 100 % is one full core.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CloudPoint {
    pub cpu_percent: Option<f64>,
    pub disk_read: Option<f64>,
    pub disk_write: Option<f64>,
    pub network_in: Option<f64>,
    pub network_out: Option<f64>,
}

/// An operating system or an ISO image.
#[derive(Debug, Clone, PartialEq)]
pub struct Choice {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub id: i64,
    pub name: String,
    /// `creating`, `available` or `unavailable`.
    pub status: String,
    /// What it takes up, which is what Hetzner charges for. Known once it is finished.
    pub size_gb: Option<f64>,
    pub created: Option<String>,
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

/// Numbers that may also arrive as text.
fn number(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())).filter(|n: &f64| n.is_finite())
}

pub(crate) fn read_server(server: &Value) -> CloudServer {
    let (net, kind, place) = (&server["public_net"], &server["server_type"], &server["location"]);
    let mut addresses = Vec::new();
    if let Some(ip) = text(&net["ipv4"]["ip"]) {
        let names = text(&net["ipv4"]["dns_ptr"]).map(|name| ReverseName { ip: ip.clone(), name });
        addresses.push(Address { names: names.into_iter().collect(), ip });
    }
    if let Some(ip) = text(&net["ipv6"]["ip"]) {
        let names = net["ipv6"]["dns_ptr"].as_array().map(Vec::as_slice).unwrap_or_default();
        let names = names
            .iter()
            .filter_map(|n| Some(ReverseName { ip: text(&n["ip"])?, name: text(&n["dns_ptr"])? }))
            .collect();
        addresses.push(Address { ip, names });
    }
    let image = &server["image"];
    let iso = &server["iso"];
    CloudServer {
        status: text(&server["status"]).unwrap_or_else(|| "unknown".into()),
        locked: server["locked"].as_bool().unwrap_or(false),
        rescue: server["rescue_enabled"].as_bool().unwrap_or(false),
        cores: number(&kind["cores"]).unwrap_or(0.0),
        memory_gb: number(&kind["memory"]).unwrap_or(0.0),
        disk_gb: number(&server["primary_disk_size"]).or_else(|| number(&kind["disk"])).unwrap_or(0.0),
        architecture: text(&kind["architecture"]).unwrap_or_else(|| "x86".into()),
        city: text(&place["city"]).unwrap_or_default(),
        country: text(&place["country"]).unwrap_or_default(),
        system: text(&image["description"]).or_else(|| text(&image["name"])),
        iso: text(&iso["description"]).or_else(|| text(&iso["name"])),
        addresses,
        traffic_in: server["ingoing_traffic"].as_i64(),
        traffic_out: server["outgoing_traffic"].as_i64(),
        traffic_included: server["included_traffic"].as_i64(),
    }
}

/// Every series comes on its own, as pairs of a time and a number written as text.
pub(crate) fn read_metrics(metrics: &Value) -> Vec<(DateTime<Utc>, CloudPoint)> {
    type Field = fn(&mut CloudPoint) -> &mut Option<f64>;
    const SERIES: [(&str, Field); 5] = [
        ("cpu", |p| &mut p.cpu_percent),
        ("disk.0.bandwidth.read", |p| &mut p.disk_read),
        ("disk.0.bandwidth.write", |p| &mut p.disk_write),
        ("network.0.bandwidth.in", |p| &mut p.network_in),
        ("network.0.bandwidth.out", |p| &mut p.network_out),
    ];
    let mut points: BTreeMap<i64, CloudPoint> = BTreeMap::new();
    for (name, field) in SERIES {
        let values = metrics["time_series"][name]["values"].as_array().map(Vec::as_slice).unwrap_or_default();
        for pair in values {
            if let (Some(at), Some(value)) = (number(&pair[0]), number(&pair[1])) {
                *field(points.entry(at.round() as i64).or_default()) = Some(value.max(0.0));
            }
        }
    }
    points.into_iter().filter_map(|(at, p)| Some((Utc.timestamp_opt(at, 0).single()?, p))).collect()
}

fn read_snapshot(image: &Value) -> Option<Snapshot> {
    Some(Snapshot {
        id: image["id"].as_i64()?,
        name: text(&image["description"]).unwrap_or_default(),
        status: text(&image["status"]).unwrap_or_else(|| "unavailable".into()),
        size_gb: number(&image["image_size"]),
        created: text(&image["created"]),
    })
}

/// Hetzner's own word for what went wrong, such as `locked` or `resource_limit_exceeded`.
pub fn error_code(e: &ConnectorError) -> Option<String> {
    let ConnectorError::Api(message) = e else { return None };
    let body: Value = serde_json::from_str(&message[message.find('{')?..]).ok()?;
    text(&body["error"]["code"])
}

impl HetznerCloud {
    async fn act(&self, resource_id: &str, action: &str, body: &Value) -> ConnectorResult<Value> {
        let id = Self::validate_server_id(resource_id)?;
        self.request(Method::POST, &format!("/servers/{id}/actions/{action}"), Some(body)).await
    }

    /// Waits until what was started with `act` is done. Most of it takes a second or two.
    pub(crate) async fn finished(&self, answer: &Value) -> ConnectorResult<()> {
        let mut action = answer["action"].clone();
        for _ in 0..20 {
            match action["status"].as_str() {
                Some("running") => {}
                Some("error") => return Err(ConnectorError::Api(json!({ "error": action["error"] }).to_string())),
                _ => return Ok(()),
            }
            let Some(id) = action["id"].as_i64() else { return Ok(()) };
            tokio::time::sleep(Duration::from_millis(700)).await;
            let answer: Value = self.request(Method::GET, &format!("/actions?id={id}"), None::<&()>).await?;
            action = answer["actions"][0].clone();
        }
        Err(ConnectorError::Api("the action takes longer than expected".into()))
    }

    pub async fn server(&self, resource_id: &str) -> ConnectorResult<CloudServer> {
        let id = Self::validate_server_id(resource_id)?;
        let answer: Value = self.request(Method::GET, &format!("/servers/{id}"), None::<&()>).await?;
        Ok(read_server(&answer["server"]))
    }

    /// Every server of the project by its id, and how many requests that took: one for 50 servers.
    pub async fn servers(&self) -> ConnectorResult<(HashMap<String, CloudServer>, u32)> {
        let mut all = HashMap::new();
        let mut requests = 0;
        let mut page = Some(1);
        while let Some(number) = page.filter(|_| requests < 100) {
            let path = format!("/servers?per_page=50&page={number}");
            let answer: Value = self.request(Method::GET, &path, None::<&()>).await?;
            requests += 1;
            for server in answer["servers"].as_array().into_iter().flatten() {
                if let Some(id) = server["id"].as_i64() {
                    all.insert(id.to_string(), read_server(server));
                }
            }
            page = answer["meta"]["pagination"]["next_page"].as_i64();
        }
        Ok((all, requests))
    }

    /// Hetzner keeps the last 30 days, and gives at most 500 points at once.
    pub async fn metrics(
        &self,
        resource_id: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        step_seconds: u32,
    ) -> ConnectorResult<Vec<(DateTime<Utc>, CloudPoint)>> {
        let id = Self::validate_server_id(resource_id)?;
        let time = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Secs, true);
        let path = format!(
            "/servers/{id}/metrics?type=cpu,disk,network&start={}&end={}&step={step_seconds}",
            time(from),
            time(to)
        );
        let answer: Value = self.request(Method::GET, &path, None::<&()>).await?;
        Ok(read_metrics(&answer["metrics"]))
    }

    /// The systems that can be installed. Hetzner drops old ones a while after they are out of support.
    pub async fn systems(&self, architecture: &str) -> ConnectorResult<Vec<Choice>> {
        let architecture = if architecture == "arm" { "arm" } else { "x86" };
        let path = format!("/images?type=system&status=available&architecture={architecture}&sort=name&per_page=50");
        let answer: Value = self.request(Method::GET, &path, None::<&()>).await?;
        let images = answer["images"].as_array().map(Vec::as_slice).unwrap_or_default();
        Ok(images
            .iter()
            .filter(|i| i["deprecation"].is_null() && i["deprecated"].is_null())
            .filter_map(|i| {
                let id = text(&i["name"])?;
                Some(Choice { name: text(&i["description"]).unwrap_or_else(|| id.clone()), id })
            })
            .collect())
    }

    /// ISO images that can be put into the drive.
    pub async fn isos(&self, architecture: &str) -> ConnectorResult<Vec<Choice>> {
        let architecture = if architecture == "arm" { "arm" } else { "x86" };
        let mut all = Vec::new();
        let mut page = Some(1);
        while let Some(number) = page.filter(|n| *n <= 10) {
            let path = format!(
                "/isos?architecture={architecture}&include_architecture_wildcard=true&sort=name&per_page=50&page={number}"
            );
            let answer: Value = self.request(Method::GET, &path, None::<&()>).await?;
            for iso in answer["isos"].as_array().map(Vec::as_slice).unwrap_or_default() {
                // Without a name it is a private one, made for a single customer of Hetzner.
                let Some(id) = text(&iso["name"]).filter(|_| iso["deprecation"].is_null()) else { continue };
                all.push(Choice { name: text(&iso["description"]).unwrap_or_else(|| id.clone()), id });
            }
            page = answer["meta"]["pagination"]["next_page"].as_i64();
        }
        Ok(all)
    }

    /// Puts an ISO image into the drive, or takes out the one that is in it.
    pub async fn set_iso(&self, resource_id: &str, iso: Option<&str>) -> ConnectorResult<()> {
        let answer = match iso {
            Some(iso) => self.act(resource_id, "attach_iso", &json!({ "iso": iso })).await?,
            None => self.act(resource_id, "detach_iso", &json!({})).await?,
        };
        self.finished(&answer).await
    }

    /// Restarts it into the rescue system, a small Linux that runs from memory, and returns the
    /// password for `root` there. The next restart after that starts the installed system again.
    /// The keys given open it as well.
    pub async fn start_rescue(&self, resource_id: &str, keys: &[String]) -> ConnectorResult<String> {
        let mut ids = Vec::new();
        for key in keys {
            ids.extend(self.store_key(&without_comment(key)).await?.parse::<i64>().ok());
        }
        let answer = self.act(resource_id, "enable_rescue", &json!({ "type": "linux64", "ssh_keys": ids })).await?;
        let password = text(&answer["root_password"])
            .ok_or_else(|| ConnectorError::Api("no password for the rescue system".into()))?;
        self.finished(&answer).await?;
        // A server that is off can't be reset.
        let off = self.server(resource_id).await?.status == "off";
        let answer = self.act(resource_id, if off { "poweron" } else { "reset" }, &json!({})).await?;
        self.finished(&answer).await?;
        Ok(password)
    }

    /// The next start leads into the installed system again.
    pub async fn stop_rescue(&self, resource_id: &str) -> ConnectorResult<()> {
        let answer = self.act(resource_id, "disable_rescue", &json!({})).await?;
        self.finished(&answer).await
    }

    /// Gives `root` a new password. The server has to run, with the guest agent of Hetzner's images.
    pub async fn new_root_password(&self, resource_id: &str) -> ConnectorResult<String> {
        let answer = self.act(resource_id, "reset_password", &json!({})).await?;
        let password =
            text(&answer["root_password"]).ok_or_else(|| ConnectorError::Api("no new root password".into()))?;
        self.finished(&answer).await?;
        Ok(password)
    }

    /// Without a name, Hetzner's own is used again.
    pub async fn set_reverse_name(&self, resource_id: &str, ip: &str, name: Option<&str>) -> ConnectorResult<()> {
        let answer = self.act(resource_id, "change_dns_ptr", &json!({ "ip": ip, "dns_ptr": name })).await?;
        self.finished(&answer).await
    }

    /// Newest first.
    pub async fn snapshots(&self, resource_id: &str) -> ConnectorResult<Vec<Snapshot>> {
        let id = Self::validate_server_id(resource_id)?;
        let path = format!("/images?type=snapshot&label_selector={SNAPSHOT_OF}={id}&sort=created:desc&per_page=50");
        let answer: Value = self.request(Method::GET, &path, None::<&()>).await?;
        Ok(answer["images"].as_array().map(Vec::as_slice).unwrap_or_default().iter().filter_map(read_snapshot).collect())
    }

    /// Copies its disk. That goes on after this returns, and takes some minutes.
    pub async fn make_snapshot(&self, resource_id: &str, name: &str) -> ConnectorResult<Snapshot> {
        let id = Self::validate_server_id(resource_id)?;
        let body = json!({ "type": "snapshot", "description": name, "labels": { SNAPSHOT_OF: id } });
        let answer = self.act(resource_id, "create_image", &body).await?;
        read_snapshot(&answer["image"]).ok_or_else(|| ConnectorError::Api("no snapshot in the answer".into()))
    }

    /// Fails with `NotFound` unless the snapshot was made from this server.
    async fn own_snapshot(&self, resource_id: &str, snapshot: i64) -> ConnectorResult<Snapshot> {
        self.snapshots(resource_id)
            .await?
            .into_iter()
            .find(|s| s.id == snapshot)
            .ok_or_else(|| ConnectorError::NotFound(format!("snapshot {snapshot}")))
    }

    pub async fn delete_snapshot(&self, resource_id: &str, snapshot: i64) -> ConnectorResult<Snapshot> {
        let found = self.own_snapshot(resource_id, snapshot).await?;
        self.remove(&format!("/images/{snapshot}")).await?;
        Ok(found)
    }

    /// Replaces the disk with the snapshot. Returns the new root password if there is one.
    pub async fn restore_snapshot(&self, resource_id: &str, snapshot: i64) -> ConnectorResult<(Snapshot, Option<String>)> {
        let found = self.own_snapshot(resource_id, snapshot).await?;
        let answer = self.act(resource_id, "rebuild", &json!({ "image": snapshot.to_string() })).await?;
        Ok((found, text(&answer["root_password"])))
    }
}

/// The comment of a key often names a person and their computer. The provider needs neither.
pub(crate) fn without_comment(key: &str) -> String {
    key.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Request, State};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::Json;

    fn server() -> Value {
        json!({
            "id": 48210937, "name": "web-prod", "status": "running", "locked": false, "rescue_enabled": false,
            "public_net": {
                "ipv4": { "id": 1, "ip": "203.0.113.24", "blocked": false, "dns_ptr": "web-prod.example.com" },
                "ipv6": { "id": 2, "ip": "2001:db8:12:34::/64", "blocked": false,
                          "dns_ptr": [{ "ip": "2001:db8:12:34::1", "dns_ptr": "web-prod.example.com" }] },
                "floating_ips": [], "firewalls": []
            },
            "server_type": { "cores": 4, "memory": 8.0, "disk": 80, "architecture": "x86", "cpu_type": "shared" },
            "location": { "city": "Falkenstein", "country": "DE" },
            "image": { "name": "debian-12", "description": "Debian 12", "type": "system" },
            "iso": null, "primary_disk_size": 80,
            "ingoing_traffic": 1200, "outgoing_traffic": 3400, "included_traffic": 21990232555520i64
        })
    }

    #[test]
    fn a_server_is_read() {
        let s = read_server(&server());
        assert_eq!((s.status.as_str(), s.cores, s.memory_gb, s.disk_gb), ("running", 4.0, 8.0, 80.0));
        assert_eq!((s.city.as_str(), s.country.as_str(), s.system.as_deref()), ("Falkenstein", "DE", Some("Debian 12")));
        assert_eq!(s.addresses.len(), 2);
        assert_eq!(s.addresses[1].names[0].name, "web-prod.example.com");
        assert_eq!((s.traffic_in, s.traffic_out, s.traffic_included), (Some(1200), Some(3400), Some(21990232555520)));
    }

    #[test]
    fn a_server_without_addresses_or_image_is_read_too() {
        let s = read_server(&json!({ "status": "off", "public_net": { "ipv4": null, "ipv6": null }, "image": null }));
        assert_eq!((s.status.as_str(), s.addresses.len(), s.system), ("off", 0, None));
        assert_eq!(read_server(&Value::Null).status, "unknown");
    }

    #[test]
    fn series_are_joined_by_their_time() {
        let points = read_metrics(&json!({ "time_series": {
            "cpu": { "values": [[1766800000.4, "42.5"], [1766800600, "NaN"]] },
            "network.0.bandwidth.out": { "values": [[1766800000, "1000"], [1766800600, "2000"]] }
        }}));
        assert_eq!(points.len(), 2);
        assert_eq!((points[0].1.cpu_percent, points[0].1.network_out, points[0].1.disk_read), (Some(42.5), Some(1000.0), None));
        assert_eq!((points[1].1.cpu_percent, points[1].1.network_out), (None, Some(2000.0)));
        assert!(read_metrics(&Value::Null).is_empty());
    }

    #[test]
    fn the_reason_of_a_refusal_is_read() {
        let e = ConnectorError::Api(r#"423 Locked: {"error":{"code":"locked","message":"Item is locked"}}"#.into());
        assert_eq!(error_code(&e).as_deref(), Some("locked"));
        assert_eq!(error_code(&ConnectorError::Api("no json".into())), None);
        assert_eq!(error_code(&ConnectorError::RateLimited), None);
    }

    type Seen = Arc<Mutex<Vec<(String, Value)>>>;

    /// Answers like Hetzner, and keeps what it was asked.
    async fn stand_in(seen: Seen) -> HetznerCloud {
        async fn answer(State(seen): State<Seen>, req: Request) -> axum::response::Response {
            let line = format!("{} {}", req.method(), req.uri());
            let body = axum::body::to_bytes(req.into_body(), 65536).await.unwrap();
            seen.lock().unwrap().push((line.clone(), serde_json::from_slice(&body).unwrap_or(Value::Null)));
            let done = json!({ "id": 7, "status": "success", "progress": 100 });
            let image = |id: i64| json!({ "id": id, "type": "snapshot", "status": "available", "description": "before the update",
                                          "image_size": 2.4, "created": "2026-12-20T08:00:00+00:00" });
            match line.as_str() {
                l if l.ends_with("/actions/enable_rescue") => {
                    Json(json!({ "root_password": "rescue-pass", "action": { "id": 6, "status": "running" } })).into_response()
                }
                "POST /ssh_keys" => Json(json!({ "ssh_key": { "id": 88 } })).into_response(),
                l if l.starts_with("GET /actions?id=6") => Json(json!({ "actions": [done] })).into_response(),
                l if l.ends_with("/actions/reset_password") => {
                    Json(json!({ "root_password": "new-pass", "action": done })).into_response()
                }
                l if l.ends_with("/actions/rebuild") => Json(json!({ "root_password": null, "action": done })).into_response(),
                l if l.ends_with("/actions/change_dns_ptr") => {
                    (StatusCode::LOCKED, Json(json!({ "error": { "code": "locked", "message": "Item is locked" } }))).into_response()
                }
                l if l.contains("/actions/") => Json(json!({ "action": done })).into_response(),
                l if l.starts_with("GET /images?type=snapshot") => Json(json!({ "images": [image(11), image(12)] })).into_response(),
                l if l.starts_with("GET /images?type=system") => Json(json!({ "images": [
                    { "name": "debian-12", "description": "Debian 12", "deprecation": null },
                    { "name": "debian-11", "description": "Debian 11", "deprecation": { "announced": "2026-08-31T00:00:00Z" } }
                ]})).into_response(),
                l if l.starts_with("DELETE /images/") => StatusCode::NO_CONTENT.into_response(),
                "GET /servers?per_page=50&page=1" => Json(json!({
                    "servers": [{ "id": 42, "status": "running" }], "meta": { "pagination": { "next_page": 2 } }
                })).into_response(),
                "GET /servers?per_page=50&page=2" => Json(json!({
                    "servers": [{ "id": 43, "status": "off" }], "meta": { "pagination": { "next_page": null } }
                })).into_response(),
                "DELETE /servers/42" => Json(json!({ "action": done })).into_response(),
                l if l.starts_with("GET /servers/42") => Json(json!({ "server": { "status": "running" } })).into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
        let app = axum::Router::new().fallback(answer).with_state(seen);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        HetznerCloud::with_base("token".into(), address)
    }

    #[tokio::test]
    async fn the_rescue_system_is_switched_on_before_the_restart() {
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        assert_eq!(api.start_rescue("42", &[]).await.unwrap(), "rescue-pass");
        let asked: Vec<String> = seen.lock().unwrap().iter().map(|(line, _)| line.clone()).collect();
        assert_eq!(asked, [
            "POST /servers/42/actions/enable_rescue",
            "GET /actions?id=6",
            "GET /servers/42",
            "POST /servers/42/actions/reset",
        ]);
        assert_eq!(api.new_root_password("42").await.unwrap(), "new-pass");
    }

    #[tokio::test]
    async fn the_rescue_system_knows_the_keys_that_were_chosen() {
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        api.start_rescue("42", &["ssh-ed25519 AAAA robin@laptop".into()]).await.unwrap();
        let seen = seen.lock().unwrap();
        // Who owns it is nobody's business but the customer's.
        assert_eq!((seen[0].0.as_str(), &seen[0].1["public_key"]), ("POST /ssh_keys", &json!("ssh-ed25519 AAAA")));
        assert_eq!(seen[1], ("POST /servers/42/actions/enable_rescue".to_string(), json!({ "type": "linux64", "ssh_keys": [88] })));
    }

    #[tokio::test]
    async fn only_own_snapshots_can_be_used() {
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        assert_eq!(api.snapshots("42").await.unwrap().len(), 2);
        assert!(seen.lock().unwrap()[0].0.contains("label_selector=vaultscope_server=42"));
        assert_eq!(api.delete_snapshot("42", 11).await.unwrap().name, "before the update");
        assert_eq!(api.restore_snapshot("42", 12).await.unwrap().1, None);
        assert_eq!(seen.lock().unwrap().last().unwrap().1, json!({ "image": "12" }));
        seen.lock().unwrap().clear();
        assert!(matches!(api.delete_snapshot("42", 99).await, Err(ConnectorError::NotFound(_))));
        assert!(matches!(api.restore_snapshot("42", 99).await, Err(ConnectorError::NotFound(_))));
        assert!(seen.lock().unwrap().iter().all(|(line, _)| line.starts_with("GET ")));
    }

    #[tokio::test]
    async fn all_servers_are_read_page_by_page() {
        let (all, requests) = stand_in(Seen::default()).await.servers().await.unwrap();
        assert_eq!(requests, 2);
        assert_eq!((all["42"].status.as_str(), all["43"].status.as_str()), ("running", "off"));
    }

    #[tokio::test]
    async fn the_snapshots_go_with_the_server() {
        use crate::ProvisioningProvider;
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        api.delete("42").await.unwrap();
        let asked: Vec<String> = seen.lock().unwrap().iter().map(|(line, _)| line.clone()).collect();
        assert_eq!(asked[1..], ["DELETE /images/11", "DELETE /images/12", "DELETE /servers/42"]);
        // One that is gone already is no reason to try again and again.
        assert!(api.delete("41").await.is_ok());
    }

    #[tokio::test]
    async fn old_systems_are_left_out_and_refusals_are_told() {
        let api = stand_in(Seen::default()).await;
        assert_eq!(api.systems("x86").await.unwrap(), [Choice { id: "debian-12".into(), name: "Debian 12".into() }]);
        let refused = api.set_reverse_name("42", "203.0.113.24", None).await.unwrap_err();
        assert_eq!(error_code(&refused).as_deref(), Some("locked"));
        assert!(api.server("42/actions/reset").await.is_err());
    }
}
