//! Which connections a server takes. The rules are written once and put onto cloud servers and
//! dedicated ones, which know very different firewalls.
//!
//! The one of the cloud remembers connections. The one of Robot looks at each packet on its own, so
//! answers have to be let in too, and it has ten rules in all.

use std::net::IpAddr;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::hetzner_cloud::HetznerCloud;
use crate::hetzner_live::error_code;
use crate::hetzner_robot::HetznerRobot;
use crate::{ConnectorError, ConnectorResult};

/// Connections that are let in. Everything else is turned away.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    /// `tcp`, `udp` or `icmp`.
    pub protocol: String,
    /// `443` or `8000-8100`. None for `icmp`.
    pub ports: Option<String>,
    /// Addresses and networks. Empty for everybody.
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub note: String,
}

/// What Robot takes for one direction.
const ROBOT_RULES: usize = 10;
/// Where answers to connections from the server itself come in.
const ANSWERS: &str = "32768-65535";

#[derive(Debug, PartialEq)]
pub enum Unfit {
    /// More than Robot takes. How many there would be, and how many are possible.
    TooMany(usize, usize),
    /// Robot can't tell IPv6 senders apart.
    Ipv6Source,
}

/// `203.0.113.7/24` becomes `203.0.113.0/24`: with anything behind the network, Hetzner refuses it.
pub fn network(text: &str) -> Option<String> {
    let (ip, length) = text.trim().split_once('/').map_or((text.trim(), None), |(ip, n)| (ip, Some(n)));
    let ip: IpAddr = ip.trim().parse().ok()?;
    let most = if ip.is_ipv4() { 32 } else { 128 };
    let length = match length {
        Some(n) => n.trim().parse::<u32>().ok().filter(|n| *n <= most)?,
        None => most,
    };
    let start: IpAddr = match ip {
        IpAddr::V4(a) => (u32::from(a) & u32::MAX.checked_shl(32 - length).unwrap_or(0)).to_be_bytes().into(),
        IpAddr::V6(a) => (u128::from(a) & u128::MAX.checked_shl(128 - length).unwrap_or(0)).to_be_bytes().into(),
    };
    Some(format!("{start}/{length}"))
}

fn for_cloud(rules: &[Rule]) -> Value {
    rules
        .iter()
        .map(|r| {
            let everybody = ["0.0.0.0/0".to_string(), "::/0".to_string()];
            let mut rule = json!({ "direction": "in", "protocol": r.protocol, "source_ips": if r.sources.is_empty() { &everybody[..] } else { &r.sources[..] } });
            if let Some(ports) = &r.ports {
                rule["port"] = json!(ports);
            }
            rule
        })
        .collect()
}

/// The fields of one rule, as Robot's form has them.
type Fields = Vec<(&'static str, String)>;

/// The same for Robot, in front of them what lets answers in. Its IPv6 filter is on, or everything would be open there.
fn for_robot(rules: &[Rule]) -> Result<Vec<Fields>, Unfit> {
    let rule = |version: &str, protocol: &str, ports: Option<&str>, source: Option<&str>, flags: Option<&str>| -> Fields {
        let mut fields = vec![("ip_version", version.to_string()), ("protocol", protocol.to_string())];
        fields.extend(ports.map(|p| ("dst_port", p.to_string())));
        fields.extend(source.map(|s| ("src_ip", s.to_string())));
        fields.extend(flags.map(|f| ("tcp_flags", f.to_string())));
        fields.push(("action", "accept".to_string()));
        fields
    };
    let mut all = vec![
        rule("ipv4", "tcp", Some(ANSWERS), None, Some("ack")),
        rule("ipv6", "tcp", Some(ANSWERS), None, Some("ack")),
        rule("ipv4", "udp", Some(ANSWERS), None, None),
    ];
    let own = all.len();
    for r in rules {
        let ports = r.ports.as_deref();
        for source in &r.sources {
            if source.contains(':') {
                return Err(Unfit::Ipv6Source);
            }
            all.push(rule("ipv4", &r.protocol, ports, Some(source), None));
        }
        if r.sources.is_empty() {
            all.push(rule("ipv4", &r.protocol, ports, None, None));
            // The IPv6 kind of ICMP always gets through.
            if r.protocol != "icmp" {
                all.push(rule("ipv6", &r.protocol, ports, None, None));
            }
        }
    }
    if all.len() > ROBOT_RULES {
        return Err(Unfit::TooMany(all.len() - own, ROBOT_RULES - own));
    }
    Ok(all)
}

/// Whether a dedicated server can have these rules.
pub fn fits_robot(rules: &[Rule]) -> Result<(), Unfit> {
    for_robot(rules).map(|_| ())
}

fn firewall_id(id: &str) -> ConnectorResult<&str> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConnectorError::Api("invalid firewall id".into()));
    }
    Ok(id)
}

impl HetznerCloud {
    /// Returns the id of the new firewall. No server has it yet.
    pub async fn create_firewall(&self, name: &str, rules: &[Rule]) -> ConnectorResult<String> {
        let body = json!({ "name": name, "labels": { "source": "vaultscope" }, "rules": for_cloud(rules) });
        let answer: Value = self.request(Method::POST, "/firewalls", Some(&body)).await?;
        answer["firewall"]["id"].as_i64().map(|id| id.to_string()).ok_or_else(|| ConnectorError::Api("no id for the firewall".into()))
    }

    async fn change_firewall(&self, id: &str, action: &str, body: &Value) -> ConnectorResult<()> {
        let path = format!("/firewalls/{}/actions/{action}", firewall_id(id)?);
        let answer: Value = self.request(Method::POST, &path, Some(body)).await?;
        for action in answer["actions"].as_array().into_iter().flatten() {
            self.finished(&json!({ "action": action })).await?;
        }
        Ok(())
    }

    /// All servers that have it follow at once.
    pub async fn set_firewall_rules(&self, id: &str, rules: &[Rule]) -> ConnectorResult<()> {
        self.change_firewall(id, "set_rules", &json!({ "rules": for_cloud(rules) })).await
    }

    pub async fn put_firewall_on(&self, id: &str, server: &str) -> ConnectorResult<()> {
        let server: i64 = Self::validate_server_id(server)?.parse().map_err(|_| ConnectorError::Api("invalid server id".into()))?;
        let body = json!({ "apply_to": [{ "type": "server", "server": { "id": server } }] });
        match self.change_firewall(id, "apply_to_resources", &body).await {
            Err(e) if error_code(&e).as_deref() == Some("firewall_already_applied") => Ok(()),
            other => other,
        }
    }

    pub async fn take_firewall_off(&self, id: &str, server: &str) -> ConnectorResult<()> {
        let server: i64 = Self::validate_server_id(server)?.parse().map_err(|_| ConnectorError::Api("invalid server id".into()))?;
        let body = json!({ "remove_from": [{ "type": "server", "server": { "id": server } }] });
        match self.change_firewall(id, "remove_from_resources", &body).await {
            Err(ConnectorError::NotFound(_)) => Ok(()),
            Err(e) if matches!(error_code(&e).as_deref(), Some("firewall_already_removed" | "firewall_resource_not_found")) => Ok(()),
            other => other,
        }
    }

    /// Hetzner refuses it while a server has it.
    pub async fn delete_firewall(&self, id: &str) -> ConnectorResult<()> {
        self.remove(&format!("/firewalls/{}", firewall_id(id)?)).await
    }
}

impl HetznerRobot {
    /// `None` switches the firewall off.
    pub async fn set_firewall(&self, resource_id: &str, rules: Option<&[Rule]>) -> ConnectorResult<()> {
        let path = format!("/firewall/{}", Self::number(resource_id)?);
        let mut form = vec![("status".to_string(), if rules.is_some() { "active" } else { "disabled" }.to_string())];
        if let Some(rules) = rules {
            let rules = for_robot(rules).map_err(|e| ConnectorError::Api(format!("the rules don't fit: {e:?}")))?;
            // Its rescue system, name servers and monitoring stay able to reach the server.
            form.extend([("whitelist_hos".to_string(), "true".to_string()), ("filter_ipv6".to_string(), "true".to_string())]);
            for (i, fields) in rules.into_iter().enumerate() {
                form.push((format!("rules[input][{i}][name]"), format!("rule {}", i + 1)));
                form.extend(fields.into_iter().map(|(field, value)| (format!("rules[input][{i}][{field}]"), value)));
            }
            form.push(("rules[output][0][name]".into(), "all".into()));
            form.push(("rules[output][0][action]".into(), "accept".into()));
        }
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        self.call(Method::POST, &path, &form).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(protocol: &str, ports: Option<&str>, sources: &[&str]) -> Rule {
        Rule { protocol: protocol.into(), ports: ports.map(Into::into), sources: sources.iter().map(|s| s.to_string()).collect(), note: String::new() }
    }

    #[test]
    fn a_network_begins_at_its_first_address() {
        assert_eq!(network(" 203.0.113.7/24 ").as_deref(), Some("203.0.113.0/24"));
        assert_eq!(network("203.0.113.7").as_deref(), Some("203.0.113.7/32"));
        assert_eq!(network("10.1.2.3/0").as_deref(), Some("0.0.0.0/0"));
        assert_eq!(network("2001:db8:1:2:3::9/64").as_deref(), Some("2001:db8:1:2::/64"));
        assert_eq!(network("2001:db8::1").as_deref(), Some("2001:db8::1/128"));
        for wrong in ["", "example.com", "1.2.3.4/33", "1.2.3", "::1/129", "1.2.3.4/-1"] {
            assert_eq!(network(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn the_cloud_opens_a_port_to_everybody_or_to_some() {
        let all = for_cloud(&[rule("tcp", Some("22"), &["203.0.113.7/32"]), rule("icmp", None, &[])]);
        assert_eq!(all[0], json!({ "direction": "in", "protocol": "tcp", "port": "22", "source_ips": ["203.0.113.7/32"] }));
        assert_eq!(all[1], json!({ "direction": "in", "protocol": "icmp", "source_ips": ["0.0.0.0/0", "::/0"] }));
    }

    #[test]
    fn robot_lets_answers_in_and_says_when_it_is_full() {
        let web = [rule("tcp", Some("22"), &["203.0.113.7/32"]), rule("tcp", Some("80"), &[]), rule("tcp", Some("443"), &[]), rule("icmp", None, &[])];
        let all = for_robot(&web).unwrap();
        assert_eq!(all.len(), 3 + 1 + 2 + 2 + 1);
        assert!(all[0].contains(&("tcp_flags", "ack".into())));
        assert!(all.iter().all(|r| r.iter().any(|(k, _)| *k == "ip_version")), "a protocol needs one");
        let more = [&web[..], &[rule("udp", Some("443"), &[])]].concat();
        assert_eq!(for_robot(&more), Err(Unfit::TooMany(8, 7)));
        assert_eq!(for_robot(&[rule("tcp", Some("22"), &["2001:db8::/64"])]), Err(Unfit::Ipv6Source));
    }
}
