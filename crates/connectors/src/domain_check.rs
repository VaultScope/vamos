//! What public DNS says about an address right now, and the certificate it is served with.

use std::net::SocketAddr;
use std::time::Duration;

use serde::Serialize;
use utoipa::ToSchema;
use x509_cert::der::Decode;

/// Cloudflare's public resolver. Another one only in tests.
pub(crate) fn dns_url() -> String {
    std::env::var("DNS_QUERY_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| "https://cloudflare-dns.com/dns-query".into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RecordCheck {
    /// `TXT`, `CNAME`, `A`, `AAAA` or `SRV`
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub name: String,
    /// Any one of these is right. Empty: there should be no such record.
    pub expected: Vec<String>,
    pub found: Vec<String>,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Certificate {
    /// Such as "Let's Encrypt".
    pub issuer: String,
    pub valid_until: chrono::DateTime<chrono::Utc>,
}

/// Where an address should lead.
pub struct Wanted<'a> {
    pub domain: &'a str,
    /// The host behind the CNAME, if one can be used.
    pub host: Option<&'a str>,
    pub ipv4: &'a str,
    /// Name and value of the TXT record, while it is still needed.
    pub proof: Option<(&'a str, &'a str)>,
    /// Service and port of the SRV record of a game.
    pub srv: Option<(&'a str, i32)>,
}

fn clean(data: &str) -> String {
    data.trim().trim_matches('"').trim_end_matches('.').to_ascii_lowercase()
}

/// The answers of one type, or nothing if the resolver can't be reached.
async fn ask(client: &reqwest::Client, name: &str, kind: &str) -> Option<Vec<String>> {
    let number = match kind {
        "A" => 1,
        "CNAME" => 5,
        "TXT" => 16,
        "AAAA" => 28,
        _ => 33,
    };
    let answer: serde_json::Value =
        client.get(dns_url()).query(&[("name", name), ("type", kind)]).header("Accept", "application/dns-json").send().await.ok()?.error_for_status().ok()?.json().await.ok()?;
    let all = answer["Answer"].as_array().map(Vec::as_slice).unwrap_or_default();
    // Asked for an address, it also names the CNAMEs on the way there.
    Some(all.iter().filter(|a| a["type"].as_i64() == Some(number)).filter_map(|a| a["data"].as_str().map(clean)).collect())
}

/// The records of an address as they are and as they should be. Nothing if DNS can't be asked right now.
pub async fn look(client: &reqwest::Client, want: &Wanted<'_>) -> Option<Vec<RecordCheck>> {
    let none = async { Some(Vec::new()) };
    let (cname, a, aaaa) = tokio::join!(ask(client, want.domain, "CNAME"), ask(client, want.domain, "A"), ask(client, want.domain, "AAAA"));
    let (cname, a, aaaa) = (cname?, a?, aaaa?);
    let ours6 = match want.host {
        Some(host) if !aaaa.is_empty() => ask(client, host, "AAAA").await?,
        _ => none.await?,
    };
    let mut all = Vec::new();
    if let Some((name, value)) = want.proof {
        let found = ask(client, name, "TXT").await?;
        all.push(RecordCheck { kind: "TXT", name: name.into(), expected: vec![value.into()], ok: found.iter().any(|f| f.eq_ignore_ascii_case(value)), found });
    }
    // A CNAME counts by where it ends, because it may lead there over another name.
    let ok = !a.is_empty() && a.iter().all(|ip| ip == want.ipv4);
    all.push(if !cname.is_empty() || (a.is_empty() && want.host.is_some()) {
        RecordCheck { kind: "CNAME", name: want.domain.into(), expected: want.host.iter().map(|h| h.to_ascii_lowercase()).collect(), found: cname, ok }
    } else {
        RecordCheck { kind: "A", name: want.domain.into(), expected: vec![want.ipv4.into()], found: a, ok }
    });
    // A forgotten one sends everybody with IPv6 elsewhere, and the certificate authority too.
    if !aaaa.is_empty() {
        all.push(RecordCheck { kind: "AAAA", name: want.domain.into(), ok: aaaa.iter().all(|ip| ours6.contains(ip)), expected: ours6, found: aaaa });
    }
    if let Some((service, port)) = want.srv {
        let name = format!("{service}.{}", want.domain);
        let found = ask(client, &name, "SRV").await?;
        // Priority and weight don't matter with one record.
        let ok = found.iter().any(|f| f.split_whitespace().skip(2).eq([port.to_string().as_str(), want.domain]));
        all.push(RecordCheck { kind: "SRV", name, expected: vec![format!("0 5 {port} {}", want.domain)], found, ok });
    }
    Some(all)
}

/// The certificate that the ingress shows for a name, even one that has expired.
pub async fn certificate(domain: &str, ingress: SocketAddr) -> Option<Certificate> {
    let client = reqwest::Client::builder()
        .resolve(domain, ingress)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .tls_info(true)
        // Only looked at. Whether browsers accept it is for `https_ready` to say.
        .danger_accept_invalid_certs(true)
        .build()
        .ok()?;
    let answer = client.head(format!("https://{domain}:{}/", ingress.port())).send().await.ok()?;
    read(answer.extensions().get::<reqwest::tls::TlsInfo>()?.peer_certificate()?)
}

fn read(der: &[u8]) -> Option<Certificate> {
    let certificate = x509_cert::Certificate::from_der(der).ok()?;
    let inner = certificate.tbs_certificate();
    let until = inner.validity().not_after.to_unix_duration().as_secs();
    // "CN=R12,O=Let's Encrypt,C=US"
    let name = inner.issuer().to_string();
    let part = |key: &str| name.split(',').find_map(|p| p.trim().strip_prefix(key)).map(|v| v.replace('\\', ""));
    Some(Certificate {
        issuer: part("O=").or_else(|| part("CN=")).unwrap_or_default(),
        valid_until: chrono::DateTime::from_timestamp(until as i64, 0)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::Json;
    use serde_json::{json, Value};
    use std::collections::HashMap;

    async fn dns(Query(asked): Query<HashMap<String, String>>) -> Json<Value> {
        let (cname, a, txt, aaaa, srv) = (5, 1, 16, 28, 33);
        let answers = match (asked["name"].as_str(), asked["type"].as_str()) {
            ("app.example.com", "CNAME") => vec![(cname, "FSN1.vaultscope.dev.")],
            ("app.example.com", "A") => vec![(cname, "fsn1.vaultscope.dev."), (a, "192.0.2.1")],
            ("old.example.com", "A") => vec![(a, "198.51.100.1")],
            ("old.example.com", "AAAA") => vec![(aaaa, "2001:db8::1")],
            ("_vaultscope-challenge.old.example.com", "TXT") => vec![(txt, "\"vs-abc\"")],
            ("play.example.com", "A") => vec![(a, "192.0.2.9")],
            ("_minecraft._tcp.play.example.com", "SRV") => vec![(srv, "10 0 25570 play.example.com.")],
            _ => vec![],
        };
        Json(json!({ "Status": 0, "Answer": answers.iter().map(|(t, d)| json!({ "type": t, "data": d })).collect::<Vec<_>>() }))
    }

    #[tokio::test]
    async fn records_are_compared_with_what_they_should_be() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        std::env::set_var("DNS_QUERY_URL", format!("http://{}/", listener.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(listener, axum::Router::new().fallback(dns)).await.unwrap() });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let app = |domain, proof| Wanted { domain, host: Some("fsn1.vaultscope.dev"), ipv4: "192.0.2.1", proof, srv: None };
        let short = |all: Vec<RecordCheck>| all.into_iter().map(|r| (r.kind, r.found.join(" "), r.ok)).collect::<Vec<_>>();

        assert_eq!(short(look(&client, &app("app.example.com", None)).await.unwrap()), [("CNAME", "fsn1.vaultscope.dev".into(), true)]);
        // Points elsewhere, over IPv6 too.
        let old = look(&client, &app("old.example.com", Some(("_vaultscope-challenge.old.example.com", "vs-ABC")))).await.unwrap();
        assert_eq!(short(old), [("TXT", "vs-abc".into(), true), ("A", "198.51.100.1".into(), false), ("AAAA", "2001:db8::1".into(), false)]);
        let missing = look(&client, &app("none.example.com", None)).await.unwrap();
        assert_eq!((missing[0].kind, missing[0].expected[0].as_str(), missing[0].ok), ("CNAME", "fsn1.vaultscope.dev", false));

        let game = |port| Wanted { domain: "play.example.com", host: None, ipv4: "192.0.2.9", proof: None, srv: Some(("_minecraft._tcp", port)) };
        assert!(look(&client, &game(25570)).await.unwrap().iter().all(|r| r.ok));
        assert!(!look(&client, &game(25565)).await.unwrap()[1].ok, "another port");
    }

    #[test]
    fn a_certificate_says_who_issued_it_and_how_long_it_lasts() {
        let c = read(include_bytes!("../tests/leaf.der")).unwrap();
        assert_eq!((c.issuer.as_str(), c.valid_until.to_rfc3339().as_str()), ("Let's Encrypt", "2027-03-01T12:00:00+00:00"));
        assert!(read(b"nothing").is_none());
    }
}
