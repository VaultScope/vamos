//! Marketing analytics: anonymous visit counts and campaign attribution.
//!
//! * Visits: the storefront sends one request when a visitor lands (UTM parameters,
//!   referrer host, landing path). We store a daily count per source, medium, campaign and
//!   landing page; no IP address, user agent or identifier is kept.
//! * Conversions: with the visitor's analytics consent, the storefront remembers the campaign
//!   for the open tab and sends it with sign-up and order; we record which campaign the
//!   sign-up or order came from.

use rust_decimal::Decimal;
use serde::Deserialize;
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

/// Longest stored source, medium or campaign.
const MAX_LABEL: usize = 64;
/// Longest stored landing path.
const MAX_PATH: usize = 120;
/// Distinct rows per day before new combinations are folded into "(other)".
const MAX_ROWS_PER_DAY: i64 = 5_000;

const SEARCH_ENGINES: &[&str] = &["google.", "bing.", "duckduckgo.", "ecosia.", "yahoo.", "yandex.", "baidu.", "qwant.", "startpage."];
const SOCIAL: &[&str] = &[
    "facebook.", "instagram.", "t.co", "twitter.", "x.com", "linkedin.", "reddit.", "youtube.", "tiktok.",
    "discord.", "github.com", "news.ycombinator.com",
];

/// Lower-cases, keeps `a-z 0-9 . _ - +` (others become `-`), trims and truncates.
pub fn clean_label(raw: &str) -> Option<String> {
    let mut out = String::new();
    for ch in raw.trim().chars().flat_map(char::to_lowercase) {
        if out.len() >= MAX_LABEL {
            break;
        }
        let c = if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '+') { ch } else { '-' };
        if c == '-' && out.ends_with('-') {
            continue;
        }
        out.push(c);
    }
    let out = out.trim_matches('-').to_string();
    (!out.is_empty()).then_some(out)
}

fn looks_like_id(segment: &str) -> bool {
    let hex = segment.chars().filter(|c| c.is_ascii_hexdigit()).count();
    (segment.len() >= 16 && hex * 10 >= segment.len() * 8) || (segment.len() >= 6 && segment.chars().all(|c| c.is_ascii_digit()))
}

/// Keeps only the path of a landing page; ids become `:id` so the table stays small.
pub fn clean_path(raw: &str) -> String {
    let path = raw.split(['?', '#']).next().unwrap_or("").trim();
    if !path.starts_with('/') {
        return "/".into();
    }
    let mut out = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        let seg = if looks_like_id(seg) {
            ":id".to_string()
        } else {
            seg.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .take(40)
                .collect::<String>()
                .to_ascii_lowercase()
        };
        if seg.is_empty() {
            continue;
        }
        if out.len() + seg.len() + 1 > MAX_PATH {
            break;
        }
        out.push('/');
        out.push_str(&seg);
    }
    if out.is_empty() { "/".into() } else { out }
}

/// Where a visitor came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub source: String,
    pub medium: String,
    pub campaign: String,
}

/// UTM parameters win; otherwise the referrer host (search, social, referral); otherwise direct.
/// Links within VaultScope itself count as direct.
pub fn classify(
    utm_source: Option<&str>,
    utm_medium: Option<&str>,
    utm_campaign: Option<&str>,
    referrer_host: Option<&str>,
) -> Source {
    let campaign = utm_campaign.and_then(clean_label).unwrap_or_else(|| "(none)".into());
    if let Some(source) = utm_source.and_then(clean_label) {
        return Source {
            source,
            medium: utm_medium.and_then(clean_label).unwrap_or_else(|| "(none)".into()),
            campaign,
        };
    }
    let host = referrer_host
        .map(|h| h.trim().trim_start_matches("www.").to_ascii_lowercase())
        .and_then(|h| clean_label(&h))
        .filter(|h| !(h == "vaultscope.de" || h.ends_with(".vaultscope.de") || h == "localhost"));
    match host {
        Some(h) => {
            let medium = if SEARCH_ENGINES.iter().any(|s| h.contains(s)) {
                "organic"
            } else if SOCIAL.iter().any(|s| h.contains(s)) {
                "social"
            } else {
                "referral"
            };
            Source { source: h, medium: medium.into(), campaign }
        }
        None => Source { source: "(direct)".into(), medium: "(none)".into(), campaign },
    }
}

/// True for requests from crawlers, which are not counted.
pub fn is_bot(user_agent: &str) -> bool {
    let ua = user_agent.to_ascii_lowercase();
    ua.is_empty()
        || ["bot", "crawl", "spider", "slurp", "headless", "lighthouse", "preview", "curl/", "wget", "python-", "go-http"]
            .iter()
            .any(|b| ua.contains(b))
}

/// Adds one visit to today's count.
pub async fn record_visit(db: &PgPool, src: &Source, landing: &str) -> Result<(), sqlx::Error> {
    let rows_today: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM analytics_visits_daily WHERE day = CURRENT_DATE")
        .fetch_one(db)
        .await?;
    let (campaign, landing) = if rows_today >= MAX_ROWS_PER_DAY {
        ("(other)".to_string(), "(other)".to_string())
    } else {
        (src.campaign.clone(), landing.to_string())
    };
    sqlx::query(
        r#"INSERT INTO analytics_visits_daily (day, source, medium, campaign, landing, visits)
           VALUES (CURRENT_DATE, $1, $2, $3, $4, 1)
           ON CONFLICT (day, source, medium, campaign, landing) DO UPDATE SET visits = analytics_visits_daily.visits + 1"#,
    )
    .bind(&src.source)
    .bind(&src.medium)
    .bind(&campaign)
    .bind(&landing)
    .execute(db)
    .await?;
    Ok(())
}

/// Campaign the storefront remembered for this visit (sent only with analytics consent).
#[derive(Debug, Clone, Deserialize, serde::Serialize, ToSchema, Default)]
pub struct Attribution {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub medium: Option<String>,
    #[serde(default)]
    pub campaign: Option<String>,
}

impl Attribution {
    /// Cleaned values, or None when no source was sent.
    pub fn cleaned(&self) -> Option<Source> {
        let source = self.source.as_deref().and_then(clean_label)?;
        Some(Source {
            source,
            medium: self.medium.as_deref().and_then(clean_label).unwrap_or_else(|| "(none)".into()),
            campaign: self.campaign.as_deref().and_then(clean_label).unwrap_or_else(|| "(none)".into()),
        })
    }
}

/// Records a sign-up or order for a campaign. Failures are logged, never shown to the customer.
pub async fn record_conversion(
    db: &PgPool,
    kind: &str,
    customer_id: Uuid,
    service_id: Option<Uuid>,
    product_id: Option<Uuid>,
    src: &Source,
    amount_net: Decimal,
) {
    let res = sqlx::query(
        r#"INSERT INTO analytics_conversions (kind, customer_id, service_id, product_id, source, medium, campaign, amount_net)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT DO NOTHING"#,
    )
    .bind(kind)
    .bind(customer_id)
    .bind(service_id)
    .bind(product_id)
    .bind(&src.source)
    .bind(&src.medium)
    .bind(&src.campaign)
    .bind(amount_net.max(Decimal::ZERO).round_dp(2))
    .execute(db)
    .await;
    if let Err(e) = res {
        tracing::warn!(kind, "recording analytics conversion failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_cleaned() {
        assert_eq!(clean_label("  Newsletter Spring!  ").as_deref(), Some("newsletter-spring"));
        assert_eq!(clean_label("<script>").as_deref(), Some("script"));
        assert_eq!(clean_label("   "), None);
        assert_eq!(clean_label(&"a".repeat(200)).unwrap().len(), MAX_LABEL);
    }

    #[test]
    fn paths_drop_queries_and_ids() {
        assert_eq!(clean_path("/de/game-servers?utm_source=x#top"), "/de/game-servers");
        assert_eq!(clean_path("/blog/0193c9a2-7b1e-7cc2-9b4a-112233445566"), "/blog/:id");
        assert_eq!(clean_path("https://evil.example/x"), "/");
        assert_eq!(clean_path("/a/<b>/c"), "/a/b/c");
        assert_eq!(clean_path(""), "/");
    }

    #[test]
    fn sources_are_classified() {
        let s = classify(Some("Newsletter"), Some("Email"), Some("Spring 26"), Some("google.com"));
        assert_eq!((s.source.as_str(), s.medium.as_str(), s.campaign.as_str()), ("newsletter", "email", "spring-26"));
        let s = classify(None, None, None, Some("www.google.de"));
        assert_eq!((s.source.as_str(), s.medium.as_str()), ("google.de", "organic"));
        let s = classify(None, None, None, Some("reddit.com"));
        assert_eq!(s.medium, "social");
        let s = classify(None, None, None, Some("blog.example.org"));
        assert_eq!(s.medium, "referral");
        let s = classify(None, None, None, Some("vaultscope.de"));
        assert_eq!(s.source, "(direct)");
        let s = classify(None, None, None, None);
        assert_eq!((s.source.as_str(), s.medium.as_str()), ("(direct)", "(none)"));
    }

    #[test]
    fn bots_are_skipped() {
        assert!(is_bot("Mozilla/5.0 (compatible; Googlebot/2.1)"));
        assert!(is_bot(""));
        assert!(!is_bot("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36"));
    }
}
