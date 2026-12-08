//! Read-only provider catalogs: what each upstream provider currently sells.
//!
//! Everything here only reads offers and prices. Nothing orders, provisions or
//! changes anything at the provider. Parsing works on `serde_json::Value` so a
//! field the provider adds, renames or drops degrades one offer, not the sync.

use std::str::FromStr;

use reqwest::Client;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{ConnectorError, ConnectorResult};

pub const HETZNER_CLOUD_API: &str = "https://api.hetzner.cloud/v1";
pub const HETZNER_ROBOT_API: &str = "https://robot-ws.your-server.de";

/// One thing a provider sells, normalised across providers. Prices are net, per month.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProviderOffer {
    /// Provider-side id: a Cloud server type (`cx22`), a Robot product (`EX44`) or `market-<id>`.
    pub offer_id: String,
    /// `cloud`, `dedicated` or `auction`.
    pub kind: String,
    pub name: String,
    /// Normalised specs (`cpu`, `cores`, `ram`, `disk`, `traffic`, `architecture`, ...).
    pub specs: Value,
    /// Locations where the offer can be ordered right now.
    pub locations: Vec<String>,
    /// Cheapest monthly net price across orderable locations.
    pub monthly_net: Option<Decimal>,
    pub setup_net: Option<Decimal>,
    pub hourly_net: Option<Decimal>,
    pub currency: String,
    /// Per-location prices: `[{location, monthly_net, setup_net, hourly_net, available}]`.
    pub prices: Value,
    pub available: bool,
    pub deprecated: bool,
}

const MAX_TEXT: usize = 300;

fn text(v: &Value) -> Option<String> {
    let s = match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if s.is_empty() {
        return None;
    }
    Some(s.chars().take(MAX_TEXT).collect())
}

fn dec(v: &Value) -> Option<Decimal> {
    match v {
        Value::String(s) => Decimal::from_str(s.trim()).ok(),
        Value::Number(n) => Decimal::from_str(&n.to_string()).ok(),
        _ => None,
    }
    .map(|d| d.round_dp(4))
}

/// Provider ids end up in URLs and product targets: keep them to a safe alphabet.
fn safe_id(raw: &str) -> Option<String> {
    let id: String = raw.trim().chars().take(64).collect();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return None;
    }
    Some(id)
}

fn min_dec(values: impl Iterator<Item = Option<Decimal>>) -> Option<Decimal> {
    values.flatten().min()
}

fn string_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(text).collect())
        .unwrap_or_default()
}

// ── Hetzner Cloud ────────────────────────────────────────────────────────────

/// Builds offers from `GET /server_types` (all pages merged into one array).
///
/// Availability comes from each server type's `locations[]` (`available`, `deprecation`).
/// Hetzner removed `GET /datacenters` on 2026-06-02; `datacenters` is still read when given,
/// for older API answers and tests, and may be empty.
pub fn parse_hetzner_cloud(server_types: &[Value], datacenters: &[Value]) -> Vec<ProviderOffer> {
    // server type id -> locations where it is available right now
    let mut available_at: std::collections::HashMap<i64, Vec<String>> = Default::default();
    for dc in datacenters {
        let Some(loc) = dc.pointer("/location/name").and_then(text) else { continue };
        for id in dc
            .pointer("/server_types/available")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_i64)
        {
            let list = available_at.entry(id).or_default();
            if !list.contains(&loc) {
                list.push(loc.clone());
            }
        }
    }
    let have_availability = !datacenters.is_empty();

    let mut out = Vec::new();
    for st in server_types {
        let Some(name) = st.get("name").and_then(text).and_then(|n| safe_id(&n)) else { continue };
        let id = st.get("id").and_then(Value::as_i64).unwrap_or(-1);
        let deprecated = st.get("deprecated").and_then(Value::as_bool).unwrap_or(false)
            || st.get("deprecation").map(|d| !d.is_null()).unwrap_or(false);
        let per_type = st.get("locations").and_then(Value::as_array);
        let have_availability = per_type.is_some() || have_availability;
        let mut locations = match per_type {
            Some(list) => list
                .iter()
                .filter(|l| l.get("available").and_then(Value::as_bool).unwrap_or(false))
                .filter(|l| l.get("deprecation").is_none_or(Value::is_null))
                .filter_map(|l| l.get("name").and_then(text))
                .collect(),
            None => available_at.remove(&id).unwrap_or_default(),
        };
        locations.sort();
        locations.dedup();

        let prices: Vec<Value> = st
            .get("prices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| {
                let loc = p.get("location").and_then(text)?;
                let available = !have_availability || locations.contains(&loc);
                Some(json!({
                    "location": loc,
                    "monthly_net": p.pointer("/price_monthly/net").and_then(dec),
                    "hourly_net": p.pointer("/price_hourly/net").and_then(dec),
                    "setup_net": Decimal::ZERO,
                    "included_traffic_tb": p.get("included_traffic").and_then(Value::as_f64).map(|b| (b / 1e12).round()),
                    "available": available,
                }))
            })
            .collect();
        if !have_availability {
            locations = prices.iter().filter_map(|p| p.get("location").and_then(text)).collect();
            locations.sort();
        }
        let orderable = || prices.iter().filter(|p| p["available"].as_bool().unwrap_or(false));
        let monthly = min_dec(orderable().map(|p| dec(&p["monthly_net"])));
        let hourly = min_dec(orderable().map(|p| dec(&p["hourly_net"])));
        let traffic_tb = prices.iter().find_map(|p| p["included_traffic_tb"].as_f64());

        let cores = st.get("cores").and_then(Value::as_i64);
        let memory = st.get("memory").and_then(Value::as_f64);
        let disk = st.get("disk").and_then(Value::as_f64);
        let cpu_type = st.get("cpu_type").and_then(text).unwrap_or_default();
        let arch = st.get("architecture").and_then(text).unwrap_or_default();
        let storage = st.get("storage_type").and_then(text).unwrap_or_default();
        let specs = json!({
            "cores": cores,
            "cpu": cores.map(|c| format!("{c} vCPU ({} {})", if cpu_type == "dedicated" { "dedicated" } else { "shared" }, if arch == "arm" { "Arm64" } else { "x86" })),
            "ram": memory.map(|m| format!("{m} GB RAM")),
            "memory_gb": memory,
            "disk": disk.map(|d| format!("{d} GB {}", if storage == "network" { "Ceph" } else { "NVMe" })),
            "disk_gb": disk,
            "traffic": traffic_tb.map(|t| format!("{t} TB included")),
            "architecture": arch,
            "cpu_type": cpu_type,
            "description": st.get("description").and_then(text),
        });

        out.push(ProviderOffer {
            name: format!("Hetzner Cloud {}", name.to_uppercase()),
            offer_id: name,
            kind: "cloud".into(),
            specs,
            available: !deprecated && !locations.is_empty() && monthly.is_some(),
            locations,
            monthly_net: monthly,
            setup_net: Some(Decimal::ZERO),
            hourly_net: hourly,
            currency: "EUR".into(),
            prices: Value::Array(prices),
            deprecated,
        });
    }
    out.sort_by(|a, b| a.monthly_net.cmp(&b.monthly_net).then(a.offer_id.cmp(&b.offer_id)));
    out
}

// ── Hetzner Robot ────────────────────────────────────────────────────────────

/// Reads `GET /order/server/product`: Hetzner's standard dedicated servers.
pub fn parse_robot_products(body: &Value) -> Vec<ProviderOffer> {
    let mut out = Vec::new();
    for item in body.as_array().into_iter().flatten() {
        let p = item.get("product").unwrap_or(item);
        let Some(id) = p.get("id").and_then(text).and_then(|i| safe_id(&i)) else { continue };
        let description = string_list(&p["description"]);
        let mut locations = string_list(&p["location"]);
        locations.sort();
        let prices: Vec<Value> = p
            .get("prices")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|pr| {
                let loc = pr.get("location").and_then(text)?;
                Some(json!({
                    "location": loc,
                    "monthly_net": pr.pointer("/price/net").and_then(dec),
                    "hourly_net": pr.pointer("/price/hourly_net").and_then(dec),
                    "setup_net": pr.pointer("/price_setup/net").and_then(dec),
                    "available": locations.contains(&loc),
                }))
            })
            .collect();
        let orderable = || prices.iter().filter(|p| p["available"].as_bool().unwrap_or(false));
        let monthly = min_dec(orderable().map(|p| dec(&p["monthly_net"])));
        let setup = min_dec(orderable().map(|p| dec(&p["setup_net"])));
        let hourly = min_dec(orderable().map(|p| dec(&p["hourly_net"])));
        let line = |needle: &[&str]| {
            description
                .iter()
                .find(|l| needle.iter().any(|n| l.to_lowercase().contains(n)))
                .cloned()
        };
        let specs = json!({
            "cpu": description.first().cloned(),
            "ram": line(&["ram", "ddr"]),
            "disk": line(&["nvme", "ssd", "hdd", "sata"]),
            "uplink": line(&["gbit", "bandwidth"]),
            "traffic": p.get("traffic").and_then(text),
            "description": description,
        });
        out.push(ProviderOffer {
            name: p.get("name").and_then(text).unwrap_or_else(|| format!("Dedicated {id}")),
            offer_id: id,
            kind: "dedicated".into(),
            specs,
            available: !locations.is_empty() && monthly.is_some(),
            locations,
            monthly_net: monthly,
            setup_net: setup,
            hourly_net: hourly,
            currency: "EUR".into(),
            prices: Value::Array(prices),
            deprecated: false,
        });
    }
    out.sort_by(|a, b| a.monthly_net.cmp(&b.monthly_net).then(a.offer_id.cmp(&b.offer_id)));
    out
}

/// Reads `GET /order/server_market/product`: one-off used servers in the auction.
pub fn parse_robot_market(body: &Value) -> Vec<ProviderOffer> {
    let mut out = Vec::new();
    for item in body.as_array().into_iter().flatten() {
        let p = item.get("product").unwrap_or(item);
        let Some(raw_id) = p.get("id").and_then(text).and_then(|i| safe_id(&i)) else { continue };
        let datacenter = p.get("datacenter").and_then(text);
        let location = datacenter
            .as_deref()
            .map(|d| d.split('-').next().unwrap_or(d).to_uppercase());
        let monthly = p.get("price").and_then(dec);
        let setup = p.get("price_setup").and_then(dec);
        let hourly = p.get("price_hourly").and_then(dec);
        let memory = p.get("memory_size").and_then(Value::as_f64);
        let hdd_size = p.get("hdd_size").and_then(Value::as_f64);
        let hdd_count = p.get("hdd_count").and_then(Value::as_f64);
        let specs = json!({
            "cpu": p.get("cpu").and_then(text),
            "cpu_benchmark": p.get("cpu_benchmark").and_then(Value::as_i64),
            "ram": memory.map(|m| format!("{m} GB RAM")),
            "memory_gb": memory,
            "disk": p.get("hdd_text").and_then(text).or_else(|| match (hdd_count, hdd_size) {
                (Some(c), Some(s)) => Some(format!("{c} x {s} GB")),
                _ => None,
            }),
            "uplink": p.get("network_speed").and_then(text),
            "traffic": p.get("traffic").and_then(text),
            "datacenter": datacenter,
            "fixed_price": p.get("fixed_price").and_then(Value::as_bool),
            "next_price_drop_seconds": p.get("next_reduce").and_then(Value::as_i64),
            "description": string_list(&p["description"]),
        });
        let locations: Vec<String> = location.clone().into_iter().collect();
        out.push(ProviderOffer {
            name: p
                .get("name")
                .and_then(text)
                .map(|n| format!("Server Auction {n} #{raw_id}"))
                .unwrap_or_else(|| format!("Server Auction #{raw_id}")),
            offer_id: format!("market-{raw_id}"),
            kind: "auction".into(),
            specs,
            available: monthly.is_some(),
            prices: json!([{
                "location": location,
                "monthly_net": monthly,
                "hourly_net": hourly,
                "setup_net": setup,
                "available": true,
            }]),
            locations,
            monthly_net: monthly,
            setup_net: setup,
            hourly_net: hourly,
            currency: "EUR".into(),
            deprecated: false,
        });
    }
    out.sort_by(|a, b| a.monthly_net.cmp(&b.monthly_net).then(a.offer_id.cmp(&b.offer_id)));
    out
}

// ── HTTP clients ─────────────────────────────────────────────────────────────

fn http_client() -> Client {
    Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("VaultScope-Catalog/1.0")
        .build()
        .unwrap_or_else(|_| Client::new())
}

async fn read_json(resp: reqwest::Response) -> ConnectorResult<Value> {
    let status = resp.status();
    match status.as_u16() {
        401 => return Err(ConnectorError::AuthFailed),
        429 => return Err(ConnectorError::RateLimited),
        _ => {}
    }
    let body = resp.text().await?;
    if !status.is_success() {
        // Robot answers 403 RATE_LIMIT_EXCEEDED for throttling.
        if body.contains("RATE_LIMIT") {
            return Err(ConnectorError::RateLimited);
        }
        let snippet: String = body.chars().take(200).collect();
        return Err(ConnectorError::Api(format!("{status}: {snippet}")));
    }
    serde_json::from_str(&body).map_err(|e| ConnectorError::Api(format!("invalid JSON: {e}")))
}

/// Fetches the full Hetzner Cloud catalog (server types plus per-location availability).
pub async fn fetch_hetzner_cloud(token: &str) -> ConnectorResult<Vec<ProviderOffer>> {
    if token.trim().is_empty() {
        return Err(ConnectorError::BadConfig);
    }
    let client = http_client();
    let pages = |path: &'static str, key: &'static str| {
        let client = client.clone();
        let token = token.trim().to_string();
        async move {
            let mut all = Vec::new();
            let mut page = 1;
            // Hetzner paginates at 50 per page; 20 pages is far beyond any real catalog.
            while page <= 20 {
                let resp = client
                    .get(format!("{HETZNER_CLOUD_API}{path}?per_page=50&page={page}"))
                    .bearer_auth(&token)
                    .send()
                    .await?;
                let body = read_json(resp).await?;
                all.extend(body.get(key).and_then(Value::as_array).cloned().unwrap_or_default());
                match body.pointer("/meta/pagination/next_page").and_then(Value::as_i64) {
                    Some(next) if next > page => page = next,
                    _ => break,
                }
            }
            Ok::<_, ConnectorError>(all)
        }
    };
    // Availability is part of each server type since Hetzner removed /datacenters (2026-06-02).
    let types = pages("/server_types", "server_types").await?;
    Ok(parse_hetzner_cloud(&types, &[]))
}

/// Fetches Hetzner Robot standard products and, optionally, the server auction.
pub async fn fetch_hetzner_robot(user: &str, password: &str, include_market: bool) -> ConnectorResult<Vec<ProviderOffer>> {
    if user.trim().is_empty() || password.is_empty() {
        return Err(ConnectorError::BadConfig);
    }
    let client = http_client();
    let get = |path: &'static str| {
        client
            .get(format!("{HETZNER_ROBOT_API}{path}"))
            .basic_auth(user.trim(), Some(password))
            .send()
    };
    // Robot answers 401 on /order/* when the login is valid but ordering is not enabled
    // for the webservice user, so tell those two cases apart with a plain read.
    let explain = |e: ConnectorError| async {
        match e {
            ConnectorError::AuthFailed => match get("/server").await {
                Ok(r) if r.status().is_success() => ConnectorError::Api(ROBOT_ORDERING_DISABLED.into()),
                _ => ConnectorError::AuthFailed,
            },
            other => other,
        }
    };
    let products = match read_json(get("/order/server/product").await?).await {
        Ok(body) => body,
        Err(e) => return Err(explain(e).await),
    };
    let mut offers = parse_robot_products(&products);
    if include_market {
        match read_json(get("/order/server_market/product").await?).await {
            Ok(body) => offers.extend(parse_robot_market(&body)),
            Err(e) => return Err(explain(e).await),
        }
    }
    Ok(offers)
}

/// Shown when the Robot login works but the order catalog is refused.
pub const ROBOT_ORDERING_DISABLED: &str = "the login works, but Hetzner only shows the order catalog when \
    'Ordering' is enabled for the webservice user (Robot > Settings > Webservice and app settings > Ordering)";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hetzner_cloud_uses_cheapest_orderable_location() {
        let types = vec![json!({
            "id": 22, "name": "cx22", "description": "CX22", "cores": 2, "memory": 4.0, "disk": 40,
            "deprecated": false, "deprecation": null, "storage_type": "local", "cpu_type": "shared", "architecture": "x86",
            "prices": [
                {"location": "fsn1", "price_hourly": {"net": "0.0060"}, "price_monthly": {"net": "3.7900"}, "included_traffic": 21990232555520u64},
                {"location": "ash", "price_hourly": {"net": "0.0050"}, "price_monthly": {"net": "3.2900"}, "included_traffic": 1099511627776u64}
            ]
        })];
        // Only fsn1 has stock, so the cheaper ash price must not be used.
        let dcs = vec![
            json!({"location": {"name": "fsn1"}, "server_types": {"available": [22]}}),
            json!({"location": {"name": "ash"}, "server_types": {"available": []}}),
        ];
        let offers = parse_hetzner_cloud(&types, &dcs);
        assert_eq!(offers.len(), 1);
        let o = &offers[0];
        assert_eq!(o.offer_id, "cx22");
        assert_eq!(o.locations, vec!["fsn1"]);
        assert_eq!(o.monthly_net, Some(Decimal::from_str("3.79").unwrap()));
        assert!(o.available);
        assert_eq!(o.specs["traffic"], "22 TB included");
    }

    #[test]
    fn hetzner_cloud_reads_per_type_locations() {
        // Current API format: no /datacenters, availability inside each server type.
        let types = vec![json!({
            "id": 104, "name": "cpx22", "cores": 2, "memory": 4.0, "disk": 80, "deprecation": null,
            "locations": [
                {"id": 1, "name": "fsn1", "available": false, "deprecation": null},
                {"id": 2, "name": "nbg1", "available": true, "deprecation": null},
                {"id": 3, "name": "hel1", "available": true,
                 "deprecation": {"announced": "2025-10-16T06:00:00Z", "unavailable_after": "2025-12-31T23:59:59Z"}}
            ],
            "prices": [
                {"location": "fsn1", "price_monthly": {"net": "6.4900000000"}, "price_hourly": {"net": "0.0110000000"}},
                {"location": "nbg1", "price_monthly": {"net": "7.4900000000"}, "price_hourly": {"net": "0.0120000000"}},
                {"location": "hel1", "price_monthly": {"net": "5.4900000000"}, "price_hourly": {"net": "0.0090000000"}}
            ]
        })];
        let offers = parse_hetzner_cloud(&types, &[]);
        let o = &offers[0];
        assert_eq!(o.locations, vec!["nbg1"], "unstocked and deprecated locations are excluded");
        assert_eq!(o.monthly_net, Some(Decimal::from_str("7.49").unwrap()));
        assert!(o.available);
    }

    #[test]
    fn deprecated_or_unstocked_cloud_types_are_unavailable() {
        let types = vec![
            json!({"id": 1, "name": "cx11", "cores": 1, "memory": 2.0, "disk": 20, "deprecated": true,
                   "prices": [{"location": "fsn1", "price_monthly": {"net": "3.29"}}]}),
            json!({"id": 2, "name": "ccx13", "cores": 2, "memory": 8.0, "disk": 80,
                   "prices": [{"location": "fsn1", "price_monthly": {"net": "12.49"}}]}),
            json!({"id": 3, "name": "bad id!", "prices": []}),
        ];
        let dcs = vec![json!({"location": {"name": "fsn1"}, "server_types": {"available": [1]}})];
        let offers = parse_hetzner_cloud(&types, &dcs);
        assert_eq!(offers.len(), 2, "unsafe ids are skipped");
        assert!(offers.iter().all(|o| !o.available));
        assert!(offers.iter().find(|o| o.offer_id == "cx11").unwrap().deprecated);
    }

    #[test]
    fn robot_products_parse_prices_and_specs() {
        let body = json!([{"product": {
            "id": "EX44", "name": "Dedicated Root Server EX44",
            "description": ["Intel Core i5-13500", "64 GB DDR4 RAM", "2 x 512 GB NVMe SSD", "1 Gbit/s bandwidth"],
            "traffic": "unlimited", "location": ["FSN1", "HEL1"],
            "prices": [
                {"location": "FSN1", "price": {"net": "44.0000", "hourly_net": "0.0705"}, "price_setup": {"net": "99.0000"}},
                {"location": "HEL1", "price": {"net": "39.0000"}, "price_setup": {"net": "0.0000"}},
                {"location": "NBG1", "price": {"net": "1.0000"}, "price_setup": {"net": "0.0000"}}
            ]
        }}]);
        let offers = parse_robot_products(&body);
        let o = &offers[0];
        assert_eq!(o.offer_id, "EX44");
        assert_eq!(o.kind, "dedicated");
        // NBG1 is listed with a price but cannot be ordered there.
        assert_eq!(o.monthly_net, Some(Decimal::from_str("39").unwrap()));
        assert_eq!(o.setup_net, Some(Decimal::ZERO));
        assert_eq!(o.specs["ram"], "64 GB DDR4 RAM");
        assert_eq!(o.specs["disk"], "2 x 512 GB NVMe SSD");
    }

    #[test]
    fn robot_market_offers_are_auction_kind() {
        let body = json!([{"product": {
            "id": 2761130, "name": "SB110", "cpu": "Intel Xeon E5-1650V3", "memory_size": 128,
            "hdd_text": "2x 480 GB SSD", "datacenter": "FSN1-DC21", "network_speed": "1 Gbit/s",
            "price": "79.8319", "price_setup": "0.0000", "fixed_price": false, "next_reduce": 3540
        }}]);
        let offers = parse_robot_market(&body);
        assert_eq!(offers[0].offer_id, "market-2761130");
        assert_eq!(offers[0].kind, "auction");
        assert_eq!(offers[0].locations, vec!["FSN1"]);
        assert_eq!(offers[0].specs["ram"], "128 GB RAM");
    }

    #[test]
    fn garbage_input_yields_no_offers() {
        assert!(parse_robot_products(&json!({"error": {"code": "UNAUTHORIZED"}})).is_empty());
        assert!(parse_robot_market(&json!(null)).is_empty());
        assert!(parse_hetzner_cloud(&[json!("x")], &[]).is_empty());
    }
}
