//! App versions for OCD: the latest release of every catalog app, the version a customer's
//! server runs, and whether an update exists.
//!
//! Three kinds of apps:
//! - `release`: single-binary apps on the VaultScope Apps egg. The latest upstream release is
//!   cached in `ocd_app_versions` (refreshed every few hours); the installed one is in the
//!   server's `.vs-app-version` file. Updating reinstalls at the new release and keeps data.
//! - `runtime`: language runtimes whose egg offers several images (Node.js 26, 24, ...). The
//!   newest image is the latest version; updating swaps the image and restarts.
//! - `fixed`: one version per egg (databases, Nodvard Deck). No in-place update: a database
//!   major upgrade needs a dump and restore.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::RwLock;
use utoipa::ToSchema;
use vaultscope_db::models::OcdAppTemplate;

/// Where an app's versions come from, read from `compose_template.version_source`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSource {
    Release { host: String, repo: String },
    /// One version only (e.g. the static site container): never "runtime", even when its egg
    /// offers several images.
    Fixed,
    Egg,
}

pub fn source_of(t: &OcdAppTemplate) -> VersionSource {
    let src = t.compose_template.get("version_source");
    let kind = src.and_then(|s| s.get("kind")).and_then(Value::as_str).unwrap_or("");
    let host = src.and_then(|s| s.get("host")).and_then(Value::as_str).unwrap_or("");
    let repo = src.and_then(|s| s.get("repo")).and_then(Value::as_str).unwrap_or("");
    if kind == "release" && !repo.is_empty() && matches!(host, "github" | "codeberg" | "wordpress") {
        VersionSource::Release { host: host.to_string(), repo: repo.to_string() }
    } else if kind == "fixed" {
        VersionSource::Fixed
    } else {
        VersionSource::Egg
    }
}

// ---------------------------------------------------------------------------------------
// Version strings
// ---------------------------------------------------------------------------------------

/// The first dotted number in a label: "Python 3.14" → "3.14", "Nodejs 26" → "26",
/// "Nodvard Deck 0.14.3 für Pelican" → "0.14.3". "Rust latest" → "latest".
pub fn version_in_label(label: &str) -> Option<String> {
    let lower = label.to_ascii_lowercase();
    let chars: Vec<char> = label.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let s: String = chars[start..i].iter().collect();
            return Some(s.trim_end_matches('.').to_string());
        }
        i += 1;
    }
    if lower.contains("latest") {
        Some("latest".into())
    } else if lower.contains("stable") {
        Some("stable".into())
    } else {
        None
    }
}

fn numeric_parts(v: &str) -> Vec<u64> {
    v.trim_start_matches('v')
        .split(['.', '-', '+'])
        .map_while(|p| p.parse::<u64>().ok())
        .collect()
}

/// True when `latest` is a newer release than `deployed` ("28.4.0" > "1.22.4", "26" > "22").
/// Unparseable versions are never reported as updates.
pub fn is_newer(latest: &str, deployed: &str) -> bool {
    let (a, b) = (numeric_parts(latest), numeric_parts(deployed));
    if a.is_empty() || b.is_empty() {
        return false;
    }
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

fn is_prerelease_label(label: &str, image: &str) -> bool {
    let t = format!("{label} {image}").to_ascii_lowercase();
    ["canary", "beta", "nightly", "alpha", "-rc", "_rc", "preview"].iter().any(|w| t.contains(w))
}

/// The egg's images as `(label, image)`, prereleases left out.
pub fn egg_images(egg: &Value) -> Vec<(String, String)> {
    egg.get("docker_images")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(label, img)| img.as_str().map(|i| (label.clone(), i.to_string())))
                .filter(|(label, img)| !is_prerelease_label(label, img))
                .collect()
        })
        .unwrap_or_default()
}

/// The newest image of a runtime egg: a rolling "latest"/"stable" image if there is one,
/// otherwise the highest numbered one. `None` for eggs with a single image.
pub fn newest_runtime_image(egg: &Value) -> Option<(String, String)> {
    // Runtime vs single-version egg is decided on all images (a "Latest" + "Canary" egg is a
    // runtime); the pick itself only considers stable images.
    let all = egg.get("docker_images").and_then(Value::as_object).map_or(0, |m| m.len());
    let images = egg_images(egg);
    if all < 2 || images.is_empty() {
        return None;
    }
    if let Some(rolling) = images
        .iter()
        .find(|(l, _)| matches!(version_in_label(l).as_deref(), Some("latest") | Some("stable")))
    {
        return Some(rolling.clone());
    }
    images
        .iter()
        .filter(|(l, _)| version_in_label(l).is_some_and(|v| !numeric_parts(&v).is_empty()))
        .max_by(|(a, _), (b, _)| {
            let (va, vb) = (version_in_label(a).unwrap_or_default(), version_in_label(b).unwrap_or_default());
            if is_newer(&va, &vb) {
                std::cmp::Ordering::Greater
            } else if is_newer(&vb, &va) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .cloned()
}

/// Version shown for a single-version egg: from the egg name ("PostgreSQL 16" → "16"), else
/// from its only image label ("Nodvard Deck 0.14.3 für Pelican" → "0.14.3").
pub fn fixed_egg_version(egg: &Value) -> Option<String> {
    let from_name = egg
        .get("name")
        .and_then(Value::as_str)
        .and_then(version_in_label)
        .filter(|v| !numeric_parts(v).is_empty());
    from_name.or_else(|| {
        let images = egg_images(egg);
        (images.len() == 1)
            .then(|| version_in_label(&images[0].0))
            .flatten()
            .filter(|v| !numeric_parts(v).is_empty())
    })
}

/// The label of `image` in the egg's image list ("ghcr.io/…:nodejs_22" → "Nodejs 22").
pub fn image_label(egg: &Value, image: &str) -> Option<String> {
    egg.get("docker_images")
        .and_then(Value::as_object)?
        .iter()
        .find(|(_, v)| v.as_str() == Some(image))
        .map(|(k, _)| k.clone())
}

// ---------------------------------------------------------------------------------------
// Eggs (cached: the public catalog must not call the panel on every request)
// ---------------------------------------------------------------------------------------

type EggCache = RwLock<Option<(Instant, Vec<Value>)>>;
static EGG_CACHE: OnceLock<EggCache> = OnceLock::new();
const EGG_CACHE_TTL: Duration = Duration::from_secs(600);

pub async fn cached_eggs(state: &crate::state::AppState) -> Vec<Value> {
    let cache = EGG_CACHE.get_or_init(|| RwLock::new(None));
    if let Some((at, eggs)) = cache.read().await.as_ref() {
        if at.elapsed() < EGG_CACHE_TTL {
            return eggs.clone();
        }
    }
    match crate::routes::storefront::ocd::prefetch_eggs_for_order(state).await {
        Some(eggs) => {
            *cache.write().await = Some((Instant::now(), eggs.clone()));
            eggs
        }
        None => cache.read().await.as_ref().map(|(_, e)| e.clone()).unwrap_or_default(),
    }
}

/// The egg a catalog entry uses: by `pelican_egg_uuid`, else by `pelican_egg_id`.
pub fn egg_for_template<'a>(eggs: &'a [Value], t: &OcdAppTemplate) -> Option<&'a Value> {
    let uuid = t.compose_template.get("pelican_egg_uuid").and_then(Value::as_str);
    let id = t.compose_template.get("pelican_egg_id").and_then(Value::as_i64);
    eggs.iter().find(|e| {
        uuid.is_some_and(|u| e.get("uuid").and_then(Value::as_str).is_some_and(|x| x.eq_ignore_ascii_case(u)))
    })
    .or_else(|| id.and_then(|i| eggs.iter().find(|e| e.get("id").and_then(Value::as_i64) == Some(i))))
}

pub fn egg_by_id(eggs: &[Value], id: i64) -> Option<&Value> {
    eggs.iter().find(|e| e.get("id").and_then(Value::as_i64) == Some(id))
}

// ---------------------------------------------------------------------------------------
// Latest releases (GitHub / Codeberg), cached in `ocd_app_versions`
// ---------------------------------------------------------------------------------------

fn is_safe_repo_slug(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let valid_segment = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    valid_segment(owner) && valid_segment(name)
}

/// The release version in a release host's reply: GitHub/Codeberg `tag_name`, or the first
/// offer of the WordPress version API.
fn release_tag<'a>(host: &str, body: &'a Value) -> &'a str {
    let raw = if host == "wordpress" {
        body.get("offers")
            .and_then(Value::as_array)
            .and_then(|offers| offers.first())
            .and_then(|o| o.get("current"))
            .and_then(Value::as_str)
    } else {
        body.get("tag_name").and_then(Value::as_str)
    };
    raw.unwrap_or("").trim().trim_start_matches('v')
}

pub async fn fetch_latest_release(client: &reqwest::Client, host: &str, repo: &str) -> Result<String, String> {
    let repo = repo.trim();
    if !is_safe_repo_slug(repo) {
        return Err("invalid release repository slug".into());
    }
    let url = match host {
        "github" => format!("https://api.github.com/repos/{repo}/releases/latest"),
        "codeberg" => format!("https://codeberg.org/api/v1/repos/{repo}/releases/latest"),
        // WordPress publishes no GitHub releases; its own version API names the current release.
        "wordpress" => "https://api.wordpress.org/core/version-check/1.7/".to_string(),
        _ => return Err("unknown release host".into()),
    };
    let resp = client
        .get(&url)
        .header("User-Agent", "VaultScope-OCD-version-check")
        .header("Accept", "application/json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("{} returned {}", host, resp.status()));
    }
    let body: Value = resp.json().await.map_err(|e| e.to_string())?;
    let tag = release_tag(host, &body);
    if vaultscope_connectors::egg_env::is_valid_app_version(tag) {
        Ok(tag.to_string())
    } else {
        Err("release has no usable tag".into())
    }
}

/// Looks up the latest release of every `release` app and stores it. Returns how many were updated.
pub async fn refresh_latest_releases(db: &PgPool) -> usize {
    let templates: Vec<OcdAppTemplate> = match sqlx::query_as("SELECT * FROM ocd_app_templates").fetch_all(db).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("OCD version check: loading templates failed: {e}");
            return 0;
        }
    };
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
    else {
        return 0;
    };
    let mut updated = 0;
    for t in &templates {
        let VersionSource::Release { host, repo } = source_of(t) else { continue };
        match fetch_latest_release(&client, &host, &repo).await {
            Ok(version) => {
                let res = sqlx::query(
                    r#"INSERT INTO ocd_app_versions (slug, latest_version, source, checked_at)
                       VALUES ($1, $2, $3, now())
                       ON CONFLICT (slug) DO UPDATE SET latest_version = EXCLUDED.latest_version,
                           source = EXCLUDED.source, checked_at = now()"#,
                )
                .bind(&t.slug)
                .bind(&version)
                .bind(format!("{host}:{repo}"))
                .execute(db)
                .await;
                if res.is_ok() {
                    updated += 1;
                }
            }
            Err(e) => tracing::warn!(app = %t.slug, "OCD version check failed: {e}"),
        }
    }
    updated
}

/// Background task: checks for new releases shortly after start, then every 6 hours.
pub fn spawn_release_refresher(db: PgPool) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        loop {
            let n = refresh_latest_releases(&db).await;
            tracing::info!("OCD version check: {n} app release(s) refreshed");
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
}

pub async fn latest_releases(db: &PgPool) -> HashMap<String, String> {
    sqlx::query_as::<_, (String, String)>("SELECT slug, latest_version FROM ocd_app_versions")
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect()
}

// ---------------------------------------------------------------------------------------
// Catalog and instance views
// ---------------------------------------------------------------------------------------

/// The version a new server of this app gets, for the store.
pub fn latest_for_template(t: &OcdAppTemplate, eggs: &[Value], releases: &HashMap<String, String>) -> Option<String> {
    match source_of(t) {
        VersionSource::Release { .. } => releases.get(&t.slug).cloned(),
        VersionSource::Fixed => None,
        VersionSource::Egg => {
            let egg = egg_for_template(eggs, t)?;
            match newest_runtime_image(egg) {
                Some((label, _)) => version_in_label(&label),
                None => fixed_egg_version(egg),
            }
        }
    }
}

/// For runtime apps: the image new servers should start with (the newest one).
pub fn newest_image_for_template(t: &OcdAppTemplate, eggs: &[Value]) -> Option<String> {
    if source_of(t) != VersionSource::Egg {
        return None;
    }
    egg_for_template(eggs, t).and_then(newest_runtime_image).map(|(_, img)| img)
}

#[derive(Debug, Clone, Serialize, ToSchema, PartialEq, Eq)]
pub struct InstanceVersion {
    /// `release`, `runtime` or `fixed`.
    pub kind: String,
    pub deployed: Option<String>,
    pub latest: Option<String>,
    pub update_available: bool,
    /// Explains why there is no in-place update, when that matters.
    pub note: Option<String>,
    #[serde(skip)]
    pub latest_image: Option<String>,
}

/// Works out a server's version state. `installed_release` is the content of the server's
/// `.vs-app-version` file (release apps), `env_version` its `APP_VERSION` setting.
pub fn instance_version(
    t: Option<&OcdAppTemplate>,
    server_egg: Option<&Value>,
    catalog_egg: Option<&Value>,
    server_image: Option<&str>,
    installed_release: Option<&str>,
    env_version: Option<&str>,
    releases: &HashMap<String, String>,
) -> InstanceVersion {
    let release_source = t.map(source_of).filter(|s| matches!(s, VersionSource::Release { .. }));
    if let (Some(_), Some(t)) = (release_source, t) {
        // Only the version file written at the end of a successful install counts: the
        // APP_VERSION setting says what was asked for, not what is installed.
        let _ = env_version;
        let deployed = installed_release
            .map(str::trim)
            .filter(|s| vaultscope_connectors::egg_env::is_valid_app_version(s) && *s != "static")
            .map(|s| s.trim_start_matches('v').to_string());
        let latest = releases.get(&t.slug).cloned();
        let update_available = matches!((&latest, &deployed), (Some(l), Some(d)) if is_newer(l, d));
        let note = deployed
            .is_none()
            .then(|| "The installed version couldn't be read. If the app doesn't start, reinstall it.".to_string());
        return InstanceVersion { kind: "release".into(), deployed, latest, update_available, note, latest_image: None };
    }

    let fixed_app = t.is_some_and(|t| source_of(t) == VersionSource::Fixed);
    let Some(egg) = server_egg.filter(|_| !fixed_app) else {
        return InstanceVersion { kind: "fixed".into(), deployed: None, latest: None, update_available: false, note: None, latest_image: None };
    };
    if let Some((latest_label, latest_img)) = newest_runtime_image(egg) {
        let deployed_label = server_image.and_then(|img| image_label(egg, img));
        let deployed = deployed_label.as_deref().and_then(version_in_label);
        let latest = version_in_label(&latest_label);
        let rolling = matches!(latest.as_deref(), Some("latest") | Some("stable"));
        let update_available = server_image.is_some_and(|img| img != latest_img)
            && match (&latest, &deployed) {
                (Some(l), Some(d)) => rolling || is_newer(l, d),
                _ => false,
            };
        return InstanceVersion {
            kind: "runtime".into(),
            deployed,
            latest,
            update_available,
            note: None,
            latest_image: Some(latest_img),
        };
    }

    let deployed = fixed_egg_version(egg);
    // The catalog may have moved on to a newer egg (PostgreSQL 14 → 16): say so, but don't offer
    // an in-place switch.
    let catalog_version = catalog_egg
        .filter(|c| c.get("id") != egg.get("id"))
        .and_then(fixed_egg_version);
    let note = match (&catalog_version, &deployed) {
        (Some(c), Some(d)) if is_newer(c, d) => Some(format!(
            "Version {c} is available for new apps. Major database versions can't be upgraded in place: create a new app and move your data with a dump and restore."
        )),
        _ => None,
    };
    InstanceVersion { kind: "fixed".into(), deployed: deployed.clone(), latest: deployed, update_available: false, note, latest_image: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tag_reads_github_tags_and_the_wordpress_version_api() {
        let gh = serde_json::json!({ "tag_name": "v1.24.2" });
        assert_eq!(release_tag("github", &gh), "1.24.2");
        let wp = serde_json::json!({ "offers": [
            { "response": "upgrade", "current": "7.2", "version": "7.2" },
            { "response": "autoupdate", "current": "7.1.1" }
        ] });
        assert_eq!(release_tag("wordpress", &wp), "7.2");
        assert_eq!(release_tag("wordpress", &serde_json::json!({})), "");
        assert_eq!(release_tag("wordpress", &gh), "");
    }

    #[test]
    fn latest_plus_canary_egg_is_a_rolling_runtime() {
        let egg = serde_json::json!({ "name": "Bun", "docker_images": { "Bun Latest": "ghcr.io/pelican-eggs/yolks:bun_latest", "Bun Canary": "ghcr.io/pelican-eggs/yolks:bun_canary" } });
        let (label, img) = newest_runtime_image(&egg).expect("runtime");
        assert_eq!(label, "Bun Latest");
        assert_eq!(img, "ghcr.io/pelican-eggs/yolks:bun_latest");
    }

    #[test]
    fn fixed_source_is_never_a_runtime() {
        let t: OcdAppTemplate = serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::nil(), "slug": "docker-container", "name": "Static", "category": "Web & Networking",
            "description": "", "description_de": "", "image_repo": "ghcr.io/parkervcp/yolks", "default_tag": "debian",
            "default_port": 8080, "spdx_license": "MIT", "license_tier": "osi_permissive", "source_code_url": "",
            "is_first_party": false, "allow_managed_commercial": true, "allow_byo_vps": true,
            "compose_template": { "version_source": { "kind": "fixed" } }, "env_schema": {}, "volumes_schema": {},
            "min_cpu_cores": "1", "min_ram_mb": 256, "min_disk_gb": 1, "featured": false,
            "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
        }))
        .unwrap_or_else(|e| panic!("template json: {e}"));
        assert_eq!(source_of(&t), VersionSource::Fixed);
        let egg = serde_json::json!({ "docker_images": { "Debian": "ghcr.io/parkervcp/yolks:debian", "Node.js 22": "ghcr.io/pelican-eggs/yolks:nodejs_22" } });
        let v = instance_version(Some(&t), Some(&egg), Some(&egg), Some("ghcr.io/parkervcp/yolks:debian"), None, None, &HashMap::new());
        assert_eq!(v.kind, "fixed");
        assert!(!v.update_available);
        assert_eq!(newest_image_for_template(&t, &[]), None);
    }
    use serde_json::json;

    fn node_egg() -> Value {
        json!({"id": 27, "name": "Node.js", "docker_images": {
            "Nodejs 26": "y:nodejs_26", "Nodejs 24": "y:nodejs_24", "Nodejs 22": "y:nodejs_22", "Nodejs 18": "y:nodejs_18"}})
    }

    #[test]
    fn versions_in_labels() {
        assert_eq!(version_in_label("Python 3.14").as_deref(), Some("3.14"));
        assert_eq!(version_in_label("Nodejs 26").as_deref(), Some("26"));
        assert_eq!(version_in_label("Dart_stable").as_deref(), Some("stable"));
        assert_eq!(version_in_label("Rust latest").as_deref(), Some("latest"));
        assert_eq!(version_in_label("Nodvard Deck 0.14.3 für Pelican").as_deref(), Some("0.14.3"));
        assert_eq!(version_in_label("Debian"), None);
    }

    #[test]
    fn newer_compares_numerically() {
        assert!(is_newer("28.4.0", "1.22.4"));
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(is_newer("26", "22"));
        assert!(is_newer("2.5.13", "2.5.9"));
        assert!(!is_newer("2.5.13", "2.5.13"));
        assert!(!is_newer("1.0", "1.0.0"));
        assert!(!is_newer("latest", "22"));
        assert!(!is_newer("1.2", "unknown"));
    }

    #[test]
    fn newest_runtime_image_prefers_rolling_then_highest_and_skips_prereleases() {
        assert_eq!(newest_runtime_image(&node_egg()).unwrap().1, "y:nodejs_26");
        let rust = json!({"docker_images": {"Rust 1.60": "y:rust_1.60", "Rust latest": "y:rust_latest", "Rust 1.56": "y:rust_1.56"}});
        assert_eq!(newest_runtime_image(&rust).unwrap().1, "y:rust_latest");
        let bun = json!({"docker_images": {"Bun Latest": "y:bun_latest", "Bun Canary": "y:bun_canary"}});
        assert_eq!(newest_runtime_image(&bun).unwrap().1, "y:bun_latest", "canary is never picked");
        let py = json!({"docker_images": {"Python 3.9": "a", "Python 3.14": "b", "Python 3.13": "c"}});
        assert_eq!(newest_runtime_image(&py).unwrap().1, "b");
    }

    #[test]
    fn runtime_instance_offers_the_newest_image() {
        let v = instance_version(None, Some(&node_egg()), None, Some("y:nodejs_22"), None, None, &HashMap::new());
        assert_eq!(v.kind, "runtime");
        assert_eq!(v.deployed.as_deref(), Some("22"));
        assert_eq!(v.latest.as_deref(), Some("26"));
        assert!(v.update_available);
        assert_eq!(v.latest_image.as_deref(), Some("y:nodejs_26"));
        let current = instance_version(None, Some(&node_egg()), None, Some("y:nodejs_26"), None, None, &HashMap::new());
        assert!(!current.update_available);
    }

    #[test]
    fn fixed_egg_versions() {
        assert_eq!(fixed_egg_version(&json!({"name": "PostgreSQL 16", "docker_images": {"x": "y"}})).as_deref(), Some("16"));
        assert_eq!(
            fixed_egg_version(&json!({"name": "Nodvard Deck", "docker_images": {"Nodvard Deck 0.14.3 für Pelican": "z"}})).as_deref(),
            Some("0.14.3")
        );
        assert_eq!(fixed_egg_version(&json!({"name": "Deno", "docker_images": {"Debian": "d"}})), None);
        let v = instance_version(None, Some(&json!({"name": "Redis 7", "docker_images": {"r": "r7"}})), None, Some("r7"), None, None, &HashMap::new());
        assert_eq!((v.kind.as_str(), v.deployed.as_deref(), v.update_available), ("fixed", Some("7"), false));
        let pg14 = json!({"id": 15, "name": "PostgreSQL 14", "docker_images": {"p": "p14"}});
        let pg16 = json!({"id": 17, "name": "PostgreSQL 16", "docker_images": {"p": "p16"}});
        let old = instance_version(None, Some(&pg14), Some(&pg16), Some("p14"), None, None, &HashMap::new());
        assert!(!old.update_available);
        assert!(old.note.unwrap().contains("16"));
    }
}
