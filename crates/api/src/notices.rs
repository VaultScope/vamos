//! Notices: what CAMOS tells customers in their dashboard, and who gets to see which one.
//! Also which nodes don't answer, so that the pages of the services on them can say so.

use std::collections::HashMap;
use std::sync::RwLock;

use chrono::{DateTime, Duration, Utc};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Drawn by the dashboard and by CAMOS; both know the same names.
pub const ICONS: &[&str] = &["info", "megaphone", "wrench", "alert", "shield", "server", "gift", "sparkles"];
pub const COLORS: &[&str] = &["violet", "gray", "green", "amber", "red"];

/// How long a notice stays on the page with all notices once it is over.
pub const KEPT_DAYS: i64 = 90;

#[derive(Debug, Clone, FromRow)]
pub struct Notice {
    pub id: Uuid,
    pub title_en: String,
    pub title_de: String,
    pub text_en: String,
    pub text_de: String,
    pub link: Option<String>,
    pub link_en: Option<String>,
    pub link_de: Option<String>,
    pub icon: String,
    pub color: String,
    pub categories: Vec<String>,
    pub places: Vec<String>,
    pub nodes: Vec<i64>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// What decides whether a notice is for the owner of a service.
#[derive(Debug, Clone, FromRow)]
pub struct Target {
    pub service_id: Uuid,
    pub customer_id: Uuid,
    pub category: String,
    /// As the plan words it, see [`place`].
    pub location: Option<String>,
    pub nodes: Vec<i64>,
}

/// Plans name the same data center in several ways ("fsn1", "Falkenstein, DE (DE-FSN1)").
pub fn place(location: &str) -> String {
    const KNOWN: &[(&str, &[&str])] = &[
        ("Falkenstein", &["fsn", "falkenstein"]),
        ("Nuremberg", &["nbg", "nuremberg", "nürnberg"]),
        ("Helsinki", &["hel1", "helsinki"]),
        ("Amsterdam", &["amsterdam"]),
        ("Ashburn", &["ash", "ashburn"]),
        ("Hillsboro", &["hil", "hillsboro"]),
        ("Singapore", &["sin", "singapore"]),
    ];
    let words = location.to_lowercase();
    // ReliableSite's only site in the Netherlands.
    if words.trim() == "nl" {
        return "Amsterdam".into();
    }
    KNOWN
        .iter()
        .find(|(_, names)| words.split(|c: char| !c.is_alphanumeric()).any(|w| names.iter().any(|n| w.starts_with(n))))
        .map(|(name, _)| name.to_string())
        .unwrap_or_else(|| location.split([',', '(']).next().unwrap_or("").trim().to_string())
}

/// Plans for storage are filed under two names.
pub fn category(of_product: &str) -> String {
    let c = of_product.trim().to_lowercase();
    if c.contains("storage") || c.contains("sftp") { "storage".into() } else { c }
}

pub fn fits(categories: &[String], places: &[String], nodes: &[i64], t: &Target) -> bool {
    (categories.is_empty() || categories.contains(&category(&t.category)))
        && (places.is_empty() || t.location.as_deref().is_some_and(|l| places.contains(&place(l))))
        && (nodes.is_empty() || t.nodes.iter().any(|n| nodes.contains(n)))
}

impl Notice {
    /// Whether it is for someone with these services. A notice for everybody needs none.
    pub fn is_for(&self, services: &[Target]) -> bool {
        self.is_for_everybody() || services.iter().any(|t| self.is_about(t))
    }

    pub fn is_for_everybody(&self) -> bool {
        self.categories.is_empty() && self.places.is_empty() && self.nodes.is_empty()
    }

    pub fn is_about(&self, service: &Target) -> bool {
        fits(&self.categories, &self.places, &self.nodes, service)
    }

    pub fn is_on(&self, now: DateTime<Utc>) -> bool {
        self.starts_at <= now && self.ends_at.is_none_or(|end| end > now)
    }
}

/// The services that aren't over, of one customer or of all.
pub async fn targets(db: &PgPool, customer: Option<Uuid>) -> Result<Vec<Target>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id AS service_id, s.customer_id, p.category,
                COALESCE(NULLIF(s.config->>'location', ''), NULLIF(p.specs->>'location', ''), p.specs->>'datacenter') AS location,
                ARRAY(SELECT DISTINCT sp.node_id::bigint FROM service_ports sp WHERE sp.service_id = s.id) AS nodes
         FROM services s
         JOIN products p ON p.id = s.product_id
         JOIN customers c ON c.id = s.customer_id
         WHERE ($1::uuid IS NULL OR s.customer_id = $1)
           AND s.status::text <> 'terminated' AND c.lifecycle_state = 'active'",
    )
    .bind(customer)
    .fetch_all(db)
    .await
}

/// Nodes that didn't answer when their use was last measured, and since when.
static SILENT: RwLock<Option<HashMap<i64, DateTime<Utc>>>> = RwLock::new(None);

/// One missed answer can be a restart of the node's service. The next measurement is five minutes later.
const DOWN_AFTER: Duration = Duration::minutes(4);

/// Remembers which nodes didn't answer just now. All others are fine again.
pub fn note_silent(nodes: &[i64], now: DateTime<Utc>) {
    let mut silent = SILENT.write().unwrap_or_else(|e| e.into_inner());
    let known = silent.take().unwrap_or_default();
    *silent = Some(nodes.iter().map(|n| (*n, known.get(n).copied().unwrap_or(now))).collect());
}

/// Since when one of these nodes hasn't answered. None while it does, or if it only just stopped.
pub fn down_since(nodes: &[i64], now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let silent = SILENT.read().unwrap_or_else(|e| e.into_inner());
    let since = nodes.iter().filter_map(|n| silent.as_ref()?.get(n).copied()).min()?;
    (now - since >= DOWN_AFTER).then_some(since)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(category: &str, location: Option<&str>, nodes: &[i64]) -> Target {
        Target { service_id: Uuid::nil(), customer_id: Uuid::nil(), category: category.into(), location: location.map(Into::into), nodes: nodes.to_vec() }
    }
    fn list(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn one_data_center_has_one_name() {
        for name in ["fsn1", "Falkenstein, DE", "Falkenstein, DE (DE-FSN1)"] {
            assert_eq!(place(name), "Falkenstein", "{name}");
        }
        assert_eq!(place("NL"), "Amsterdam");
        assert_eq!(place("Amsterdam, NL"), "Amsterdam");
        assert_eq!(place("nbg1-dc3"), "Nuremberg");
        assert_eq!(place("New York, US"), "New York");
        assert_eq!(category("Storage"), category("sftp"));
    }

    #[test]
    fn a_node_is_down_once_it_missed_two_measurements() {
        let start = Utc::now();
        let later = |minutes| start + Duration::minutes(minutes);
        note_silent(&[9001], start);
        assert_eq!(down_since(&[9001], later(1)), None);
        note_silent(&[9001, 9002], later(5));
        assert_eq!(down_since(&[1, 9001], later(5)), Some(start));
        assert_eq!(down_since(&[9002], later(5)), None);
        note_silent(&[], later(10));
        assert_eq!(down_since(&[9001, 9002], later(20)), None);
    }

    #[test]
    fn one_service_has_to_fit_everything() {
        let app = target("odp", Some("Falkenstein, DE (DE-FSN1)"), &[1]);
        let server = target("dedicated", Some("Amsterdam, NL"), &[]);
        assert!(fits(&[], &[], &[], &server));
        assert!(fits(&list(&["odp"]), &list(&["Falkenstein"]), &[1], &app));
        assert!(!fits(&list(&["odp"]), &list(&["Amsterdam"]), &[], &app));
        // An app in Falkenstein and a server in Amsterdam are no app in Amsterdam.
        assert!(![app, server.clone()].iter().any(|t| fits(&list(&["odp"]), &list(&["Amsterdam"]), &[], t)));
        assert!(!fits(&[], &[], &[2], &server));
        assert!(!fits(&[], &list(&["Falkenstein"]), &[], &target("vps", None, &[])));
    }
}
