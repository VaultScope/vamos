//! Dedicated servers at Hetzner, through the Robot webservice.
//!
//! Staff rents them and gives them back in Robot, never this program. What it does is look after a
//! server that a customer already has: restart it, start it into the rescue system, install it
//! again, and set the names its addresses have in the DNS.
//!
//! Robot blocks our address for ten minutes after three wrong logins and counts requests per
//! route and hour, so callers keep answers for a while.

use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use vaultscope_common::types::{PowerAction, ProvisionParams, ProvisionResult, ReinstallParams, ResourceStatus};

use crate::catalog::HETZNER_ROBOT_API;
use crate::hetzner_live::{Address, Choice, ReverseName};
use crate::{ConnectorError, ConnectorResult, ProvisioningProvider};

#[derive(Clone)]
pub struct HetznerRobot {
    client: Client,
    user: String,
    password: String,
    base_url: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RobotServer {
    pub main_ip: String,
    pub product: String,
    pub city: String,
    pub country: String,
    /// Addresses and networks, the main address first.
    pub addresses: Vec<Address>,
    /// Ways to restart it: `sw`, `hw`, `power`, `power_long` or `man`.
    pub resets: Vec<String>,
    /// `None` if this server can't tell.
    pub running: Option<bool>,
    pub can_rescue: bool,
    /// The next start leads into the rescue system, or it runs there right now.
    pub rescue: bool,
}

/// What went in and out on one day of a month, in GB.
#[derive(Debug, Clone, PartialEq)]
pub struct DayTraffic {
    pub day: u32,
    pub received_gb: f64,
    pub sent_gb: f64,
}

/// `FSN1-DC14` stands in Falkenstein.
fn place(data_center: &str) -> (&'static str, &'static str) {
    match data_center.get(..3).map(str::to_ascii_uppercase).as_deref() {
        Some("FSN") => ("Falkenstein", "DE"),
        Some("NBG") => ("Nuremberg", "DE"),
        Some("HEL") => ("Helsinki", "FI"),
        _ => ("", ""),
    }
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        // Once chosen, there is only the one left.
        Value::String(one) => vec![one.clone()],
        Value::Array(all) => all.iter().filter_map(|s| s.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn read_server(server: &Value, reset: &Value, names: &Value, rescue: bool) -> RobotServer {
    let main_ip = server["server_ip"].as_str().unwrap_or_default().to_string();
    let named: Vec<ReverseName> = names
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            Some(ReverseName { ip: n["rdns"]["ip"].as_str()?.to_string(), name: n["rdns"]["ptr"].as_str()?.to_string() })
        })
        .collect();
    let mut addresses = Vec::new();
    let mut singles: Vec<String> = strings(&server["ip"]);
    if !main_ip.is_empty() {
        singles.retain(|ip| *ip != main_ip);
        singles.insert(0, main_ip.clone());
    }
    for ip in singles {
        addresses.push(Address { names: named.iter().filter(|n| n.ip == ip).cloned().collect(), ip });
    }
    for net in server["subnet"].as_array().into_iter().flatten() {
        let (Some(ip), Some(mask)) = (net["ip"].as_str(), net["mask"].as_str()) else { continue };
        let network = format!("{ip}/{mask}");
        let names = named.iter().filter(|n| in_network(&n.ip, &network)).cloned().collect();
        addresses.push(Address { ip: network, names });
    }
    let (city, country) = place(server["dc"].as_str().unwrap_or_default());
    RobotServer {
        main_ip,
        product: server["product"].as_str().unwrap_or_default().to_string(),
        city: city.into(),
        country: country.into(),
        addresses,
        resets: strings(&reset["type"]),
        running: match reset["operating_status"].as_str() {
            Some("running") => Some(true),
            Some("shut off") => Some(false),
            _ => None,
        },
        can_rescue: server["rescue"].as_bool().unwrap_or(false),
        rescue,
    }
}

/// Whether an address belongs to a network such as `2001:db8:12:34::/64`. An address on its own
/// is a network of one.
pub fn in_network(ip: &str, network: &str) -> bool {
    use std::net::IpAddr;
    let (net, mask) = network.split_once('/').unwrap_or((network, ""));
    let (Ok(ip), Ok(net)) = (ip.trim().parse::<IpAddr>(), net.trim().parse::<IpAddr>()) else { return false };
    let bits = |a: IpAddr| match a {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => u128::from(a),
    };
    let width = match (ip, net) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 32,
        (IpAddr::V6(_), IpAddr::V6(_)) => 128,
        _ => return false,
    };
    let Ok(mask) = (if mask.is_empty() { Ok(width) } else { mask.trim().parse::<u32>() }) else { return false };
    if mask > width {
        return false;
    }
    let free = width - mask;
    free == 128 || bits(ip) >> free == bits(net) >> free
}

impl HetznerRobot {
    pub fn new(user: String, password: String) -> Self {
        // A stand-in for the real one, for trying things out without renting servers.
        let base_url = std::env::var("HETZNER_ROBOT_URL").ok().filter(|u| !u.trim().is_empty());
        Self::with_base(user, password, base_url.unwrap_or_else(|| HETZNER_ROBOT_API.to_string()))
    }

    pub fn with_base(user: String, password: String, base_url: String) -> Self {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { client, user, password, base_url: base_url.trim().trim_end_matches('/').to_string() }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Robot calls its servers by number.
    pub fn number(resource_id: &str) -> ConnectorResult<&str> {
        let id = resource_id.trim();
        if id.is_empty() || id.len() > 12 || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConnectorError::Api("invalid Robot server number".into()));
        }
        Ok(id)
    }

    pub(crate) async fn call(&self, method: Method, path: &str, form: &[(&str, &str)]) -> ConnectorResult<Value> {
        if self.user.is_empty() || self.password.is_empty() {
            return Err(ConnectorError::BadConfig);
        }
        let mut request = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .basic_auth(&self.user, Some(&self.password));
        if !form.is_empty() {
            request = request.form(form);
        }
        let response = request.send().await?;
        let status = response.status();
        let body: Value = serde_json::from_str(&response.text().await?).unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(body);
        }
        let code = body["error"]["code"].as_str().unwrap_or_default().to_string();
        Err(match status {
            StatusCode::UNAUTHORIZED => ConnectorError::AuthFailed,
            StatusCode::FORBIDDEN if code == "RATE_LIMIT_EXCEEDED" => ConnectorError::RateLimited,
            StatusCode::NOT_FOUND => ConnectorError::NotFound(if code.is_empty() { path.to_string() } else { code }),
            _ => ConnectorError::Api(format!("{status}: {body}")),
        })
    }

    /// What this server doesn't have is answered with "not found".
    async fn maybe(&self, path: &str) -> ConnectorResult<Value> {
        match self.call(Method::GET, path, &[]).await {
            Err(ConnectorError::NotFound(_)) => Ok(Value::Null),
            other => other,
        }
    }

    pub async fn server(&self, resource_id: &str) -> ConnectorResult<RobotServer> {
        let n = Self::number(resource_id)?;
        let server = self.call(Method::GET, &format!("/server/{n}"), &[]).await?["server"].clone();
        let ip = server["server_ip"].as_str().unwrap_or_default();
        let (reset, names, rescue) =
            (format!("/reset/{n}"), format!("/rdns?server_ip={ip}"), format!("/boot/{n}/rescue"));
        let can_rescue = server["rescue"].as_bool() == Some(true);
        let (reset, names, rescue) = tokio::try_join!(
            self.maybe(&reset),
            async { if ip.is_empty() { Ok(Value::Null) } else { self.maybe(&names).await } },
            async { if can_rescue { self.maybe(&rescue).await } else { Ok(Value::Null) } },
        )?;
        Ok(read_server(&server, &reset["reset"], &names, rescue["rescue"]["active"].as_bool().unwrap_or(false)))
    }

    async fn presses(&self, resource_id: &str, kind: &str) -> ConnectorResult<bool> {
        let answer = self.maybe(&format!("/reset/{}", Self::number(resource_id)?)).await?;
        Ok(answer["reset"]["type"].as_array().is_some_and(|all| all.iter().any(|k| k == kind)))
    }

    /// `hw` is the reset button of the machine, `power` its power button, `sw` Ctrl+Alt+Del.
    pub async fn reset(&self, resource_id: &str, kind: &str) -> ConnectorResult<()> {
        let n = Self::number(resource_id)?;
        self.call(Method::POST, &format!("/reset/{n}"), &[("type", kind)]).await.map(|_| ())
    }

    /// Restarts it into the rescue system, a small Linux that runs from memory, and returns the
    /// password for `root` there. The next restart after that starts the installed system again.
    /// With keys, only they open it: then there is no password.
    pub async fn start_rescue(&self, resource_id: &str, keys: &[String]) -> ConnectorResult<Option<String>> {
        let n = Self::number(resource_id)?;
        let path = format!("/boot/{n}/rescue");
        let mut prints = Vec::new();
        for key in keys {
            prints.push(self.store_key(&crate::hetzner_live::without_comment(key)).await?);
        }
        let mut answer = self.call(Method::GET, &path, &[]).await?;
        let mut active = answer["rescue"]["active"].as_bool() == Some(true);
        if active && !prints.is_empty() {
            // It was prepared without these keys.
            self.call(Method::DELETE, &path, &[]).await?;
            active = false;
        }
        if !active {
            let mut form = vec![("os", "linux")];
            form.extend(prints.iter().map(|p| ("authorized_key[]", p.as_str())));
            answer = self.call(Method::POST, &path, &form).await?;
        }
        let password = answer["rescue"]["password"].as_str().filter(|p| !p.is_empty()).map(str::to_string);
        if password.is_none() && prints.is_empty() {
            return Err(ConnectorError::Api("no password for the rescue system".into()));
        }
        self.reset(n, "hw").await?;
        Ok(password)
    }

    /// Robot takes only keys it has stored. Returns the fingerprint it knows this one by.
    async fn store_key(&self, line: &str) -> ConnectorResult<String> {
        let print = |key: &Value| key["key"]["fingerprint"].as_str().map(str::to_string);
        let body = line.split_whitespace().nth(1).unwrap_or_default();
        let known = match self.call(Method::GET, "/key", &[]).await {
            Ok(all) => all.as_array().into_iter().flatten().find(|k| k["key"]["data"].as_str().and_then(|d| d.split_whitespace().nth(1)) == Some(body)).and_then(print),
            // It answers so while none is stored.
            Err(ConnectorError::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        if let Some(known) = known {
            return Ok(known);
        }
        let name = format!("vs-{}", uuid::Uuid::now_v7().simple());
        let made = self.call(Method::POST, "/key", &[("name", &name), ("data", line)]).await?;
        print(&made).ok_or_else(|| ConnectorError::Api("no fingerprint for the SSH key".into()))
    }

    /// The next start leads into the installed system again.
    pub async fn stop_rescue(&self, resource_id: &str) -> ConnectorResult<()> {
        let n = Self::number(resource_id)?;
        self.call(Method::DELETE, &format!("/boot/{n}/rescue"), &[]).await.map(|_| ())
    }

    /// The systems Robot can install on this server.
    pub async fn systems(&self, resource_id: &str) -> ConnectorResult<Vec<Choice>> {
        let n = Self::number(resource_id)?;
        let answer = self.maybe(&format!("/boot/{n}/linux")).await?;
        Ok(strings(&answer["linux"]["dist"]).into_iter().map(|d| Choice { id: d.clone(), name: d }).collect())
    }

    /// Wipes the drives, installs the system and returns the new password for `root`. The
    /// installation begins with the restart that this asks for.
    pub async fn install(&self, resource_id: &str, system: &str) -> ConnectorResult<Option<String>> {
        let n = Self::number(resource_id)?;
        let answer = self
            .call(Method::POST, &format!("/boot/{n}/linux"), &[("dist", system), ("lang", "en")])
            .await?;
        self.reset(n, "hw").await?;
        Ok(answer["linux"]["password"].as_str().filter(|p| !p.is_empty()).map(str::to_string))
    }

    /// Without a name, the address has none any more.
    pub async fn set_reverse_name(&self, ip: &str, name: Option<&str>) -> ConnectorResult<()> {
        let ip: std::net::IpAddr = ip.trim().parse().map_err(|_| ConnectorError::Api("not an address".into()))?;
        let path = format!("/rdns/{ip}");
        match name {
            Some(name) => self.call(Method::POST, &path, &[("ptr", name)]).await.map(|_| ()),
            None => match self.call(Method::DELETE, &path, &[]).await {
                Ok(_) | Err(ConnectorError::NotFound(_)) => Ok(()),
                Err(e) => Err(e),
            },
        }
    }

    /// Day by day, all addresses of the server together. Robot knows a day once it is over.
    pub async fn traffic(&self, server: &RobotServer, year: i32, month: u32) -> ConnectorResult<Vec<DayTraffic>> {
        let last = (28..=31).rev().find(|d| chrono::NaiveDate::from_ymd_opt(year, month, *d).is_some()).unwrap_or(28);
        let (from, to) = (format!("{year}-{month:02}-01"), format!("{year}-{month:02}-{last}"));
        let mut form = vec![("type", "month"), ("from", from.as_str()), ("to", to.as_str()), ("single_values", "true")];
        for address in &server.addresses {
            match address.ip.split_once('/') {
                Some((net, _)) => form.push(("subnet[]", net)),
                None => form.push(("ip[]", address.ip.as_str())),
            }
        }
        let answer = match self.call(Method::POST, "/traffic", &form).await {
            Err(ConnectorError::NotFound(_)) => return Ok(Vec::new()),
            other => other?,
        };
        Ok(read_traffic(&answer["traffic"]["data"]))
    }
}

pub(crate) fn read_traffic(data: &Value) -> Vec<DayTraffic> {
    let mut days = std::collections::BTreeMap::<u32, (f64, f64)>::new();
    let number = |v: &Value| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or(0.0);
    for address in data.as_object().into_iter().flat_map(|o| o.values()) {
        for (day, sums) in address.as_object().into_iter().flatten() {
            let Ok(day) = day.parse::<u32>() else { continue };
            let entry = days.entry(day).or_default();
            entry.0 += number(&sums["in"]);
            entry.1 += number(&sums["out"]);
        }
    }
    days.into_iter().map(|(day, (received_gb, sent_gb))| DayTraffic { day, received_gb, sent_gb }).collect()
}

#[async_trait]
impl ProvisioningProvider for HetznerRobot {
    fn name(&self) -> &'static str {
        "hetzner_robot"
    }

    async fn test_connection(&self) -> ConnectorResult<()> {
        self.call(Method::GET, "/server", &[]).await.map(|_| ())
    }

    /// Staff orders the server in Robot and enters its number and address at the service. Until
    /// then there is neither, and the service stays in the making.
    async fn provision(&self, params: &ProvisionParams) -> ConnectorResult<ProvisionResult> {
        Ok(ProvisionResult {
            resource_id: String::new(),
            ip: String::new(),
            hostname: params.name.clone(),
            raw_response: json!({ "ordered_by": "staff" }),
        })
    }

    async fn power_action(&self, resource_id: &str, action: PowerAction) -> ConnectorResult<()> {
        let kind = match action {
            PowerAction::Start | PowerAction::Stop => "power",
            // Ctrl+Alt+Del, which lets the system shut down first. Not every machine can be sent it.
            PowerAction::Restart if self.presses(resource_id, "sw").await? => "sw",
            PowerAction::Restart | PowerAction::Reset => "hw",
        };
        self.reset(resource_id, kind).await
    }

    async fn status(&self, resource_id: &str) -> ConnectorResult<ResourceStatus> {
        let n = Self::number(resource_id)?;
        let answer = self.maybe(&format!("/reset/{n}")).await?;
        Ok(match answer["reset"]["operating_status"].as_str() {
            Some("running") => ResourceStatus::Running,
            Some("shut off") => ResourceStatus::Stopped,
            _ => ResourceStatus::Unknown,
        })
    }

    /// Giving a rented server back can't be undone, so a person does it.
    async fn delete(&self, resource_id: &str) -> ConnectorResult<()> {
        Err(ConnectorError::Api(format!("Cancel server {} in Hetzner Robot by hand.", Self::number(resource_id)?)))
    }

    async fn reinstall(&self, resource_id: &str, params: &ReinstallParams) -> ConnectorResult<()> {
        self.install(resource_id, &params.image).await.map(|_| ())
    }

    async fn reinstall_returning_password(
        &self,
        resource_id: &str,
        params: &ReinstallParams,
    ) -> ConnectorResult<Option<String>> {
        self.install(resource_id, &params.image).await
    }

    async fn modify(&self, _resource_id: &str, _params: &Value) -> ConnectorResult<()> {
        Ok(())
    }

    async fn console(&self, _resource_id: &str) -> ConnectorResult<Value> {
        Err(ConnectorError::Api(json!({ "error": { "code": "no_console" } }).to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Request, State};
    use axum::response::IntoResponse;
    use axum::Json;

    fn server() -> Value {
        json!({
            "server_ip": "198.51.100.17", "server_ipv6_net": "2001:db8:aa:bb::", "server_number": 321,
            "server_name": "db-01", "product": "AX102", "dc": "FSN1-DC14", "traffic": "unlimited",
            "status": "ready", "cancelled": false, "ip": ["198.51.100.17"],
            "subnet": [{ "ip": "2001:db8:aa:bb::", "mask": "64" }],
            "reset": true, "rescue": true, "vnc": true, "windows": false, "wol": true
        })
    }

    #[test]
    fn addresses_belong_to_their_networks() {
        assert!(in_network("2001:db8:12:34::7", "2001:db8:12:34::/64"));
        assert!(!in_network("2001:db8:12:35::7", "2001:db8:12:34::/64"));
        assert!(in_network("203.0.113.9", "203.0.113.8/29"));
        assert!(in_network("203.0.113.9", "203.0.113.9"));
        assert!(!in_network("203.0.113.10", "203.0.113.9"));
        assert!(!in_network("203.0.113.9", "2001:db8::/0"));
        assert!(in_network("::1", "::/0"));
        assert!(!in_network("nonsense", "203.0.113.9"));
        assert!(!in_network("203.0.113.9", "203.0.113.9/64"));
    }

    #[test]
    fn a_server_is_read_with_its_names() {
        let names = json!([
            { "rdns": { "ip": "198.51.100.17", "ptr": "db-01.example.com" } },
            { "rdns": { "ip": "2001:db8:aa:bb::2", "ptr": "db-01.example.com" } }
        ]);
        let reset = json!({ "type": ["sw", "hw", "man", "power"], "operating_status": "running" });
        let s = read_server(&server(), &reset, &names, false);
        assert_eq!((s.city.as_str(), s.country.as_str(), s.running), ("Falkenstein", "DE", Some(true)));
        assert_eq!(s.addresses.len(), 2);
        assert_eq!(s.addresses[0].names[0].name, "db-01.example.com");
        assert_eq!((s.addresses[1].ip.as_str(), s.addresses[1].names.len()), ("2001:db8:aa:bb::/64", 1));
        let bare = read_server(&json!({ "server_ip": "198.51.100.17", "dc": "X" }), &Value::Null, &Value::Null, false);
        assert_eq!((bare.addresses.len(), bare.resets.len(), bare.running, bare.city.as_str()), (1, 0, None, ""));
    }

    #[test]
    fn traffic_of_all_addresses_is_added_up_by_day() {
        let days = read_traffic(&json!({
            "198.51.100.17": { "01": { "in": 1.5, "out": 10.0, "sum": 11.5 }, "02": { "in": 2.0, "out": 20.0, "sum": 22.0 } },
            "2001:db8:aa:bb::/64": { "02": { "in": "0.5", "out": 1.0, "sum": 1.5 } }
        }));
        assert_eq!(days, [
            DayTraffic { day: 1, received_gb: 1.5, sent_gb: 10.0 },
            DayTraffic { day: 2, received_gb: 2.5, sent_gb: 21.0 },
        ]);
        // Without any traffic Robot sends an empty list instead of an object.
        assert!(read_traffic(&json!([])).is_empty());
    }

    type Seen = Arc<Mutex<Vec<String>>>;

    async fn stand_in(seen: Seen) -> HetznerRobot {
        async fn answer(State(seen): State<Seen>, req: Request) -> axum::response::Response {
            let mut line = format!("{} {}", req.method(), req.uri());
            let body = axum::body::to_bytes(req.into_body(), 65536).await.unwrap();
            if !body.is_empty() {
                line = format!("{line} {}", String::from_utf8_lossy(&body));
            }
            seen.lock().unwrap().push(line.clone());
            let missing = |code: &str| {
                (StatusCode::NOT_FOUND, Json(json!({ "error": { "status": 404, "code": code, "message": "" } }))).into_response()
            };
            match line.as_str() {
                "GET /server/321" => Json(json!({ "server": server() })).into_response(),
                "GET /reset/321" => Json(json!({ "reset": { "type": ["hw"], "operating_status": "not supported" } })).into_response(),
                "GET /reset/322" => Json(json!({ "reset": { "type": ["sw", "hw"], "operating_status": "running" } })).into_response(),
                l if l.starts_with("GET /rdns") => missing("NOT_FOUND"),
                "GET /boot/321/rescue" => Json(json!({ "rescue": { "active": false, "password": null } })).into_response(),
                "POST /boot/321/rescue os=linux" => {
                    Json(json!({ "rescue": { "active": true, "password": "rescue-pass" } })).into_response()
                }
                l if l.starts_with("POST /boot/321/rescue os=linux&authorized_key") => {
                    Json(json!({ "rescue": { "active": true, "password": null } })).into_response()
                }
                "GET /key" => Json(json!([{ "key": { "name": "a", "fingerprint": "aa:01", "data": "ssh-ed25519 KNOWN" } }])).into_response(),
                l if l.starts_with("POST /key ") => Json(json!({ "key": { "fingerprint": "bb:02" } })).into_response(),
                "GET /boot/321/linux" => {
                    Json(json!({ "linux": { "dist": ["Debian 12 base", "Ubuntu 24.04 LTS base"], "active": false } })).into_response()
                }
                l if l.starts_with("POST /boot/321/linux") => {
                    Json(json!({ "linux": { "active": true, "password": "new-pass" } })).into_response()
                }
                l if l.starts_with("POST /reset/") => Json(json!({ "reset": { "type": "hw" } })).into_response(),
                l if l.starts_with("DELETE /rdns") => missing("RDNS_NOT_FOUND"),
                _ => (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": { "status": 403, "code": "RATE_LIMIT_EXCEEDED", "message": "" } })),
                )
                    .into_response(),
            }
        }
        let app = axum::Router::new().fallback(answer).with_state(seen);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        HetznerRobot::with_base("user".into(), "password".into(), address)
    }

    #[tokio::test]
    async fn rescue_and_installation_begin_with_a_restart() {
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        assert_eq!(api.start_rescue("321", &[]).await.unwrap().as_deref(), Some("rescue-pass"));
        assert_eq!(api.install("321", "Debian 12 base").await.unwrap().as_deref(), Some("new-pass"));
        assert_eq!(*seen.lock().unwrap(), [
            "GET /boot/321/rescue",
            "POST /boot/321/rescue os=linux",
            "POST /reset/321 type=hw",
            "POST /boot/321/linux dist=Debian+12+base&lang=en",
            "POST /reset/321 type=hw",
        ]);
    }

    #[tokio::test]
    async fn a_restart_lets_the_system_shut_down_where_the_machine_can() {
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        for (server, action) in [("322", PowerAction::Restart), ("322", PowerAction::Reset), ("321", PowerAction::Restart)] {
            api.power_action(server, action).await.unwrap();
        }
        let pressed: Vec<String> = seen.lock().unwrap().iter().filter(|l| l.starts_with("POST")).cloned().collect();
        assert_eq!(pressed, ["POST /reset/322 type=sw", "POST /reset/322 type=hw", "POST /reset/321 type=hw"]);
    }

    #[tokio::test]
    async fn with_keys_the_rescue_system_has_no_password() {
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        assert_eq!(api.start_rescue("321", &["ssh-ed25519 KNOWN me@home".into(), "ssh-ed25519 NEW me@work".into()]).await.unwrap(), None);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.iter().filter(|l| l.starts_with("POST /key ")).count(), 1, "{seen:?}");
        assert!(seen.iter().any(|l| l == "POST /boot/321/rescue os=linux&authorized_key%5B%5D=aa%3A01&authorized_key%5B%5D=bb%3A02"), "{seen:?}");
        assert!(!seen.iter().any(|l| l.contains("home") || l.contains("work")), "{seen:?}");
    }

    #[tokio::test]
    async fn missing_parts_are_no_error_but_limits_are() {
        let api = stand_in(Seen::default()).await;
        let server = api.server("321").await.unwrap();
        assert_eq!((server.resets.as_slice(), server.running, server.addresses[0].names.len()), (["hw".to_string()].as_slice(), None, 0));
        assert_eq!(api.systems("321").await.unwrap().len(), 2);
        assert!(api.set_reverse_name("198.51.100.17", None).await.is_ok());
        assert!(matches!(api.set_reverse_name("198.51.100.17", Some("db.example.com")).await, Err(ConnectorError::RateLimited)));
        assert!(api.set_reverse_name("198.51.100.17/../key", None).await.is_err());
        assert!(api.server("321/../322").await.is_err());
    }

    #[tokio::test]
    async fn a_rented_server_is_never_given_back_or_ordered_from_here() {
        let seen = Seen::default();
        let api = stand_in(seen.clone()).await;
        assert!(api.delete("321").await.is_err());
        let order = ProvisionParams {
            server_type: "AX102".into(),
            location: String::new(),
            image: String::new(),
            ssh_keys: vec![],
            name: "db-01".into(),
            extra: Value::Null,
        };
        let made = api.provision(&order).await.unwrap();
        assert_eq!((made.resource_id.as_str(), made.ip.as_str(), made.hostname.as_str()), ("", "", "db-01"));
        assert!(seen.lock().unwrap().is_empty());
        let nobody = HetznerRobot::with_base(String::new(), String::new(), api.base_url().into());
        assert!(matches!(nobody.server("321").await, Err(ConnectorError::BadConfig)));
        assert!(seen.lock().unwrap().is_empty());
    }
}
