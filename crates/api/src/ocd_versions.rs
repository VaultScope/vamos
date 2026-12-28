//! App versions for OCD: the latest release of every catalog app, the version a customer's
//! server runs, and whether an update exists.
//!
//! Every kind of app says differently what it runs:
//! - `release`: single-binary apps on the VaultScope Apps egg. The latest upstream release is
//!   cached in `ocd_app_versions` (refreshed every few hours); the installed one is in the
//!   server's `.vs-app-version` file. Updating reinstalls at the new release and keeps data.
//! - `runtime`: language runtimes whose egg offers several images (Node.js 26, 24, ...). The
//!   newest image is the latest version; updating swaps the image and restarts.
//! - `fixed`: one image per egg (databases, Nodvard Deck). It is loaded again at every start, so a
//!   restart brings the newest build. The start time says which build runs (`ocd_images`). A new
//!   major version of a database needs a dump and restore.
//! - `game`: games from Steam name their build in a file of Steam's, Minecraft names its version at
//!   the top of its log.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::RwLock;
use utoipa::ToSchema;
use vaultscope_db::models::OcdAppTemplate;

use crate::ocd_images::{self, Build, Builds};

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

/// Where the newest version of a game comes from: the host and what it is called there. None when
/// nobody can say, as with modpacks, where each server has another one.
fn game_source(slug: &str) -> Option<(&'static str, &'static str)> {
    Some(match slug {
        "game-rust" => ("steam", "258550"),
        "game-palworld" => ("steam", "2394010"),
        "game-satisfactory" => ("steam", "1690800"),
        "game-minecraft-vanilla" => ("mojang", "minecraft"),
        "game-minecraft-paper" => ("papermc", "paper"),
        "game-minecraft-purpur" => ("purpurmc", "purpur"),
        "game-minecraft-fabric" => ("fabricmc", "fabric"),
        "game-minecraft-forge" => ("minecraftforge", "forge"),
        _ => return None,
    })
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

fn is_runtime(egg: &Value) -> bool {
    newest_runtime_image(egg).is_some()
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

fn highest<'a>(versions: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    versions.filter(|v| !v.is_empty() && v.split('.').all(|p| p.parse::<u64>().is_ok())).max_by_key(|v| numeric_parts(v))
}

/// The newest version in a host's reply. Test versions do not count.
fn newest_in<'a>(host: &str, id: &str, body: &'a Value) -> Option<&'a str> {
    let text = |path: &str| body.pointer(path).and_then(Value::as_str);
    let keys = |path: &str| body.pointer(path).and_then(Value::as_object).into_iter().flat_map(|m| m.keys().map(String::as_str));
    match host {
        "wordpress" => text("/offers/0/current"),
        "steam" => text(&format!("/data/{id}/depots/branches/public/buildid")),
        "mojang" => text("/latest/release"),
        "papermc" => highest(body.get("versions")?.as_object()?.values().filter_map(Value::as_array).flatten().filter_map(Value::as_str)),
        "purpurmc" => highest(body.get("versions")?.as_array()?.iter().filter_map(Value::as_str)),
        "fabricmc" => highest(body.as_array()?.iter().filter(|v| v.get("stable") == Some(&Value::Bool(true))).filter_map(|v| v.get("version")?.as_str())),
        "minecraftforge" => highest(keys("/promos").filter_map(|k| k.strip_suffix("-latest"))),
        _ => text("/tag_name"),
    }
}

pub async fn fetch_latest_release(client: &reqwest::Client, host: &str, repo: &str) -> Result<String, String> {
    let repo = repo.trim();
    let url = match host {
        "github" | "codeberg" if !is_safe_repo_slug(repo) => return Err("invalid release repository slug".into()),
        "github" => format!("https://api.github.com/repos/{repo}/releases/latest"),
        "codeberg" => format!("https://codeberg.org/api/v1/repos/{repo}/releases/latest"),
        // WordPress publishes no GitHub releases; its own version API names the current release.
        "wordpress" => "https://api.wordpress.org/core/version-check/1.7/".to_string(),
        // Steam itself offers no list of builds. This one is read from it.
        "steam" if repo.bytes().all(|b| b.is_ascii_digit()) => format!("https://api.steamcmd.net/v1/info/{repo}"),
        "mojang" => "https://launchermeta.mojang.com/mc/game/version_manifest.json".to_string(),
        "papermc" => "https://fill.papermc.io/v3/projects/paper".to_string(),
        "purpurmc" => "https://api.purpurmc.org/v2/purpur".to_string(),
        "fabricmc" => "https://meta.fabricmc.net/v2/versions/game".to_string(),
        "minecraftforge" => "https://files.minecraftforge.net/net/minecraftforge/forge/promotions_slim.json".to_string(),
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
    let tag = newest_in(host, repo, &body).unwrap_or("").trim().trim_start_matches('v');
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
        let (host, repo) = match (source_of(t), game_source(&t.slug)) {
            (VersionSource::Release { host, repo }, _) => (host, repo),
            (_, Some((host, id))) => (host.to_string(), id.to_string()),
            _ => continue,
        };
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

/// The images apps can run: those the catalog's eggs offer.
fn images_to_watch(templates: &[OcdAppTemplate], eggs: &[Value]) -> BTreeSet<String> {
    let own = templates.iter().filter(|t| source_of(t) == VersionSource::Egg && game_source(&t.slug).is_none() && !is_minecraft(&t.slug));
    own.filter_map(|t| egg_for_template(eggs, t)).flat_map(egg_images).map(|(_, image)| image).collect()
}

/// Background task: checks for new versions shortly after start, then every hour.
pub fn spawn_release_refresher(state: crate::state::AppState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        loop {
            let releases = refresh_latest_releases(&state.db).await;
            let templates: Vec<OcdAppTemplate> = sqlx::query_as("SELECT * FROM ocd_app_templates").fetch_all(&state.db).await.unwrap_or_default();
            let images = images_to_watch(&templates, &cached_eggs(&state).await);
            let builds = ocd_images::refresh(&state.db, &images).await;
            tracing::info!("OCD version check: {releases} app release(s) refreshed, {builds} new build(s) of {} images", images.len());
            tokio::time::sleep(Duration::from_secs(3600)).await;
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
pub fn latest_for_template(t: &OcdAppTemplate, eggs: &[Value], releases: &HashMap<String, String>, builds: &Builds) -> Option<String> {
    if let Some((host, _)) = game_source(&t.slug) {
        return releases.get(&t.slug).map(|v| if host == "steam" { format!("Build {v}") } else { v.clone() });
    }
    match source_of(t) {
        VersionSource::Release { .. } => releases.get(&t.slug).cloned(),
        VersionSource::Fixed => None,
        VersionSource::Egg if is_minecraft(&t.slug) => None,
        VersionSource::Egg => {
            let egg = egg_for_template(eggs, t)?;
            let (label, image) = newest_runtime_image(egg).or_else(|| egg_images(egg).into_iter().next())?;
            let build = builds.get(&image).and_then(|b| b.first());
            build.and_then(|b| b.version.clone()).or_else(|| if is_runtime(egg) { version_in_label(&label) } else { fixed_egg_version(egg) })
        }
    }
}

/// The image new servers start with: the newest one of a runtime, or the only one an app has.
pub fn newest_image_for_template(t: &OcdAppTemplate, eggs: &[Value]) -> Option<String> {
    if source_of(t) != VersionSource::Egg {
        return None;
    }
    let egg = egg_for_template(eggs, t)?;
    newest_runtime_image(egg).or_else(|| {
        let mut images = egg_images(egg);
        if images.len() == 1 { images.pop() } else { None }
    }).map(|(_, img)| img)
}

/// How an app gets to the newest version.
#[derive(Debug, Clone, Copy, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateBy {
    /// Installs it again and keeps its files.
    Reinstall,
    /// Switches to another image and restarts.
    Image,
    /// Restarts, which loads the newest build.
    Restart,
}

#[derive(Debug, Clone, Default, Serialize, ToSchema, PartialEq, Eq)]
pub struct InstanceVersion {
    /// `release`, `runtime`, `fixed` or `game`.
    pub kind: String,
    /// What is installed. Null when it is not known for sure.
    pub deployed: Option<String>,
    pub latest: Option<String>,
    pub update_available: bool,
    /// What the update does. Null when it can't be done from here.
    pub update_by: Option<UpdateBy>,
    /// Explains what is unknown, or why there is no in-place update.
    pub note: Option<String>,
    #[serde(skip)]
    pub latest_image: Option<String>,
    #[serde(skip)]
    pub automatic: Automatic,
}

/// Whether a server can be brought to the newest version, and back, without anybody there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Automatic {
    Yes,
    /// It loads the newest version at every start, so there is no way back.
    #[default]
    AtStart,
    /// Its settings name a version.
    Chosen,
}

/// What is known about a server.
#[derive(Default)]
pub struct Instance<'a> {
    pub template: Option<&'a OcdAppTemplate>,
    pub egg: Option<&'a Value>,
    /// The egg new apps of this kind get.
    pub catalog_egg: Option<&'a Value>,
    pub image: Option<&'a str>,
    pub env: Option<&'a BTreeMap<String, String>>,
    /// When it was started. None while it is off.
    pub started: Option<DateTime<Utc>>,
    /// The file that names the version, see `version_file`.
    pub file: Option<&'a str>,
}

fn is_minecraft(slug: &str) -> bool {
    slug.starts_with("game-minecraft-")
}

/// The file on the server that names the installed version, for apps that have one.
pub fn version_file(t: &OcdAppTemplate) -> Option<String> {
    match game_source(&t.slug) {
        Some(("steam", app)) => Some(format!("steamapps/appmanifest_{app}.acf")),
        _ if is_minecraft(&t.slug) => Some("logs/latest.log".into()),
        _ => matches!(source_of(t), VersionSource::Release { .. }).then(|| ".vs-app-version".into()),
    }
}

/// `"buildid"  "25329704"` in Steam's list of what it installed.
fn steam_build(manifest: &str) -> Option<&str> {
    let line = manifest.lines().find_map(|l| l.trim().strip_prefix("\"buildid\""))?;
    let id = line.trim().trim_matches('"');
    (!id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit())).then_some(id)
}

/// Every Minecraft server names its version in the first lines of its log, each in its own words.
fn minecraft_version(log: &str) -> Option<&str> {
    const BEFORE: &[&str] = &["Starting minecraft server version ", "Loading Minecraft ", " for Minecraft ", "--fml.mcVersion, ", "--fml.mcVersion "];
    BEFORE.iter().find_map(|words| {
        let v = log.split_once(words)?.1.split(|c: char| c.is_whitespace() || matches!(c, ',' | ']' | ')')).next()?.trim_end_matches('.');
        (v.starts_with(|c: char| c.is_ascii_digit()) && vaultscope_connectors::egg_env::is_valid_app_version(v)).then_some(v)
    })
}

fn game_version(i: &Instance, t: &OcdAppTemplate, releases: &HashMap<String, String>) -> InstanceVersion {
    let env = |name: &str| i.env.and_then(|e| e.get(name)).map(|v| v.trim()).filter(|v| !v.is_empty());
    let known = releases.get(&t.slug).map(String::as_str);
    let mut v = InstanceVersion { kind: "game".into(), ..Default::default() };
    if let Some(("steam", _)) = game_source(&t.slug) {
        let installed = i.file.and_then(steam_build);
        // A test branch has builds of its own, which say nothing about the public one.
        let latest = known.filter(|_| env("SRCDS_BETAID").is_none_or(|b| b == "public"));
        // Rust checks for updates at every start, the others only while the setting is on.
        let by_restart = t.slug == "game-rust" || env("AUTO_UPDATE") == Some("1");
        v.automatic = if by_restart { Automatic::AtStart } else { Automatic::Yes };
        v.update_available = matches!((latest, installed), (Some(l), Some(d)) if is_newer(l, d));
        if v.update_available {
            v.update_by = Some(if by_restart { UpdateBy::Restart } else { UpdateBy::Reinstall });
            if by_restart && i.started.is_none() {
                (v.update_available, v.update_by) = (false, None);
                v.note = latest.map(|l| format!("Build {l} is loaded at the next start."));
            }
        }
        v.deployed = installed.map(|b| format!("Build {b}"));
        v.latest = latest.map(|b| format!("Build {b}"));
        return v;
    }
    let installed = i.file.and_then(minecraft_version);
    v.deployed = installed.map(str::to_string);
    v.latest = known.map(str::to_string);
    v.update_available = matches!((known, installed), (Some(l), Some(d)) if is_newer(l, d));
    let chosen = ["MINECRAFT_VERSION", "MC_VERSION", "VANILLA_VERSION"].into_iter().find_map(env).filter(|set| *set != "latest" && vaultscope_connectors::egg_env::is_valid_app_version(set));
    v.automatic = if chosen.is_some() { Automatic::Chosen } else { Automatic::Yes };
    if v.update_available {
        match chosen {
            Some(set) => {
                v.note = Some(format!("Version {set} is chosen in the settings of this server. Choose another one there to update."));
            }
            _ => v.update_by = Some(UpdateBy::Reinstall),
        }
    } else if installed.is_none() {
        v.note = Some("The version is shown after the first start.".into());
    }
    v
}

/// Works out a server's version state.
pub fn instance_version(i: &Instance, releases: &HashMap<String, String>, builds: &Builds) -> InstanceVersion {
    if let Some(t) = i.template.filter(|t| game_source(&t.slug).is_some() || is_minecraft(&t.slug)) {
        return game_version(i, t, releases);
    }
    if let Some(t) = i.template.filter(|t| matches!(source_of(t), VersionSource::Release { .. })) {
        // Only the version file written at the end of a successful install counts: the
        // APP_VERSION setting says what was asked for, not what is installed.
        let deployed = i.file
            .map(str::trim)
            .filter(|s| vaultscope_connectors::egg_env::is_valid_app_version(s) && *s != "static")
            .map(|s| s.trim_start_matches('v').to_string());
        let latest = releases.get(&t.slug).cloned();
        let update_available = matches!((&latest, &deployed), (Some(l), Some(d)) if is_newer(l, d));
        let note = deployed
            .is_none()
            .then(|| "The installed version couldn't be read. If the app doesn't start, reinstall it.".to_string());
        return InstanceVersion { kind: "release".into(), deployed, latest, update_available, update_by: update_available.then_some(UpdateBy::Reinstall), note, latest_image: None, automatic: Automatic::Yes };
    }

    let fixed_app = i.template.is_some_and(|t| source_of(t) == VersionSource::Fixed);
    let Some(egg) = i.egg.filter(|_| !fixed_app) else {
        return InstanceVersion { kind: "fixed".into(), ..Default::default() };
    };
    let runtime = is_runtime(egg);
    let of_image = i.image.and_then(|img| builds.get(img)).map(Vec::as_slice).unwrap_or_default();
    let newest = of_image.first();
    let runs = i.started.and_then(|at| ocd_images::running(of_image, at));
    // What the egg calls the image is right only where the image is named after a version, such as
    // `nodejs_26`. An image such as `latest` has long moved on from it.
    let label = if runtime { i.image.and_then(|img| image_label(egg, img)).as_deref().and_then(version_in_label) } else { fixed_egg_version(egg) };
    let label = label.filter(|l| newest.is_none() || i.image.and_then(|img| img.rsplit_once(':')).is_some_and(|(_, tag)| tag.contains(l.as_str()) && !numeric_parts(l).is_empty()));

    let mut v = InstanceVersion {
        kind: if runtime { "runtime" } else { "fixed" }.into(),
        deployed: runs.map(Build::name).or(label.clone()),
        ..Default::default()
    };
    if let Some((better_label, better)) = newest_runtime_image(egg).filter(|(_, img)| i.image.is_some_and(|have| have != img)) {
        let better_version = version_in_label(&better_label);
        let rolling = matches!(better_version.as_deref(), Some("latest") | Some("stable"));
        let newer = match (&better_version, &label) {
            (Some(b), Some(have)) => rolling || is_newer(b, have),
            _ => false,
        };
        if newer {
            v.latest = builds.get(&better).and_then(|b| b.first()).map(Build::name).or(better_version);
            (v.update_available, v.update_by, v.latest_image) = (true, Some(UpdateBy::Image), Some(better));
            return v;
        }
    }
    match newest {
        // It was started before the oldest build we know, or a newer build is another version.
        Some(new) if i.started.is_some() => {
            v.latest = Some(new.name());
            if runs.is_none_or(|have| have.name() != new.name()) {
                (v.update_available, v.update_by) = (true, Some(UpdateBy::Restart));
            }
        }
        Some(new) => {
            v.latest = Some(new.name());
            v.note = Some(format!("Version {} is loaded at the next start.", new.name()));
        }
        None => v.latest = v.deployed.clone(),
    }
    // The catalog may have moved on to a newer egg (PostgreSQL 14 → 16): say so, but don't offer
    // an in-place switch.
    if !runtime {
        let catalog_version = i.catalog_egg.filter(|c| c.get("id") != egg.get("id")).and_then(fixed_egg_version);
        if let (Some(c), Some(d)) = (catalog_version, fixed_egg_version(egg)) {
            if is_newer(&c, &d) {
                v.note = Some(format!(
                    "Version {c} is available for new apps. Major database versions can't be upgraded in place: create a new app and move your data with a dump and restore."
                ));
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(slug: &str, compose: Value) -> OcdAppTemplate {
        serde_json::from_value(json!({
            "id": uuid::Uuid::nil(), "slug": slug, "name": slug, "category": "", "description": "", "description_de": "",
            "image_repo": "", "default_tag": "", "default_port": 8080, "spdx_license": "MIT", "license_tier": "osi_permissive",
            "source_code_url": "", "is_first_party": false, "allow_managed_commercial": true, "allow_byo_vps": true,
            "compose_template": compose, "env_schema": {}, "volumes_schema": {}, "min_cpu_cores": "1", "min_ram_mb": 256,
            "min_disk_gb": 1, "featured": false, "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"
        }))
        .unwrap_or_else(|e| panic!("template json: {e}"))
    }

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn builds(image: &str, all: &[(&str, &str)]) -> Builds {
        let list = all.iter().map(|(v, t)| Build { image: image.into(), digest: format!("{v}{t}"), version: (!v.is_empty()).then(|| v.to_string()), built_at: at(t) }).collect();
        HashMap::from([(image.to_string(), list)])
    }

    #[test]
    fn every_host_names_its_newest_version_in_its_own_way() {
        let gh = json!({ "tag_name": "v1.24.2" });
        assert_eq!(newest_in("github", "", &gh), Some("v1.24.2"));
        let wp = json!({ "offers": [{ "current": "7.2" }, { "current": "7.1.1" }] });
        assert_eq!(newest_in("wordpress", "", &wp), Some("7.2"));
        assert_eq!(newest_in("wordpress", "", &gh), None);
        let paper = json!({ "versions": { "26.4": ["26.4.1", "26.4", "26.4-rc-2"], "1.21": ["1.21.11", "1.21.9"], "26.10": ["26.10"] } });
        assert_eq!(newest_in("papermc", "", &paper), Some("26.10"));
        assert_eq!(newest_in("purpurmc", "", &json!({ "versions": ["1.21.11", "26.4.1", "26.3"] })), Some("26.4.1"));
        assert_eq!(newest_in("fabricmc", "", &json!([{ "version": "26.5", "stable": false }, { "version": "26.4.1", "stable": true }])), Some("26.4.1"));
        assert_eq!(newest_in("minecraftforge", "", &json!({ "promos": { "1.21-latest": "1", "26.4.1-latest": "2", "latest-1.7.10": "3" } })), Some("26.4.1"));
        assert_eq!(newest_in("steam", "258550", &json!({ "data": { "258550": { "depots": { "branches": { "public": { "buildid": "27502668" } } } } } })), Some("27502668"));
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
        let t = template("docker-container", json!({ "version_source": { "kind": "fixed" } }));
        assert_eq!(source_of(&t), VersionSource::Fixed);
        let egg = serde_json::json!({ "docker_images": { "Debian": "ghcr.io/parkervcp/yolks:debian", "Node.js 22": "ghcr.io/pelican-eggs/yolks:nodejs_22" } });
        let v = instance_version(&Instance { template: Some(&t), egg: Some(&egg), catalog_egg: Some(&egg), image: Some("ghcr.io/parkervcp/yolks:debian"), ..Default::default() }, &HashMap::new(), &Builds::new());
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
        let v = instance_version(&Instance { egg: Some(&node_egg()), catalog_egg: None, image: Some("y:nodejs_22"), ..Default::default() }, &HashMap::new(), &Builds::new());
        assert_eq!(v.kind, "runtime");
        assert_eq!(v.deployed.as_deref(), Some("22"));
        assert_eq!(v.latest.as_deref(), Some("26"));
        assert!(v.update_available);
        assert_eq!(v.latest_image.as_deref(), Some("y:nodejs_26"));
        let current = instance_version(&Instance { egg: Some(&node_egg()), catalog_egg: None, image: Some("y:nodejs_26"), ..Default::default() }, &HashMap::new(), &Builds::new());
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
        let v = instance_version(&Instance { egg: Some(&json!({"name": "Redis 7", "docker_images": {"r": "r7"}})), catalog_egg: None, image: Some("r7"), ..Default::default() }, &HashMap::new(), &Builds::new());
        assert_eq!((v.kind.as_str(), v.deployed.as_deref(), v.update_available), ("fixed", Some("7"), false));
        let pg14 = json!({"id": 15, "name": "PostgreSQL 14", "docker_images": {"p": "p14"}});
        let pg16 = json!({"id": 17, "name": "PostgreSQL 16", "docker_images": {"p": "p16"}});
        let old = instance_version(&Instance { egg: Some(&pg14), catalog_egg: Some(&pg16), image: Some("p14"), ..Default::default() }, &HashMap::new(), &Builds::new());
        assert!(!old.update_available);
        assert!(old.note.unwrap().contains("16"));
    }

    #[test]
    fn an_image_called_latest_shows_what_was_loaded_at_the_last_start() {
        // The name in the panel stayed behind: every app was shown as 0.15.2.
        let egg = json!({"name": "Nodvard Deck", "docker_images": {"Nodvard Deck 0.15.2": "ghcr.io/nodvard/deck-pelican:latest"}});
        let known = builds("ghcr.io/nodvard/deck-pelican:latest", &[("0.16.3", "2026-12-27T10:50:45Z"), ("0.16.2", "2026-12-23T11:36:40Z")]);
        let of = |started: Option<&str>| instance_version(&Instance { egg: Some(&egg), image: Some("ghcr.io/nodvard/deck-pelican:latest"), started: started.map(at), ..Default::default() }, &HashMap::new(), &known);

        let old = of(Some("2026-12-27T02:38:16Z"));
        assert_eq!((old.deployed.as_deref(), old.latest.as_deref(), old.update_by), (Some("0.16.2"), Some("0.16.3"), Some(UpdateBy::Restart)));
        let new = of(Some("2026-12-27T22:41:42Z"));
        assert_eq!((new.deployed.as_deref(), new.update_available), (Some("0.16.3"), false));
        // Older than every build we know: that it is old is certain, its version is not.
        let ancient = of(Some("2026-11-01T00:00:00Z"));
        assert_eq!((ancient.deployed, ancient.update_available), (None, true));
        let off = of(None);
        assert_eq!((off.deployed, off.latest.as_deref(), off.update_available), (None, Some("0.16.3"), false));
        assert!(off.note.unwrap().contains("0.16.3"));
    }

    #[test]
    fn runtimes_and_databases_show_their_full_version() {
        let node = json!({"docker_images": {"Nodejs 26": "y:nodejs_26", "Nodejs 24": "y:nodejs_24"}});
        let mut known = builds("y:nodejs_26", &[("26.15.1", "2026-12-20T00:00:00Z"), ("26.15.1", "2026-12-13T00:00:00Z"), ("26.14.0", "2026-12-01T00:00:00Z")]);
        known.extend(builds("y:nodejs_24", &[("24.24.0", "2026-12-20T00:00:00Z")]));
        let of = |image: &str, started: &str| instance_version(&Instance { egg: Some(&node), image: Some(image), started: Some(at(started)), ..Default::default() }, &HashMap::new(), &known);
        let v = of("y:nodejs_26", "2026-12-05T00:00:00Z");
        assert_eq!((v.deployed.as_deref(), v.latest.as_deref(), v.update_by), (Some("26.14.0"), Some("26.15.1"), Some(UpdateBy::Restart)));
        // The same version built again is no update.
        assert!(!of("y:nodejs_26", "2026-12-15T00:00:00Z").update_available);
        let v = of("y:nodejs_24", "2026-12-22T00:00:00Z");
        assert_eq!((v.deployed.as_deref(), v.latest.as_deref(), v.update_by), (Some("24.24.0"), Some("26.15.1"), Some(UpdateBy::Image)));
        // Started before the oldest build we know: the image's own name still holds.
        assert_eq!(of("y:nodejs_24", "2026-11-01T00:00:00Z").deployed.as_deref(), Some("24"));

        let pg = json!({"id": 1, "name": "PostgreSQL 16", "docker_images": {"p": "y:postgres_16"}});
        let known = builds("y:postgres_16", &[("16.16", "2026-12-20T00:00:00Z"), ("16.15", "2026-11-02T00:00:00Z")]);
        let v = instance_version(&Instance { egg: Some(&pg), image: Some("y:postgres_16"), started: Some(at("2026-12-01T00:00:00Z")), ..Default::default() }, &HashMap::new(), &known);
        assert_eq!((v.deployed.as_deref(), v.latest.as_deref(), v.update_by), (Some("16.15"), Some("16.16"), Some(UpdateBy::Restart)));
    }

    #[test]
    fn games_show_their_own_version_and_not_that_of_java() {
        let java = json!({"docker_images": {"Java 21": "y:java_21", "Java 25": "y:java_25"}});
        let releases = HashMap::from([("game-minecraft-paper".to_string(), "26.4.1".to_string()), ("game-satisfactory".to_string(), "27395949".to_string())]);
        let paper = template("game-minecraft-paper", json!({}));
        let of = |log: Option<&str>, set: &str| {
            let env = BTreeMap::from([("MINECRAFT_VERSION".to_string(), set.to_string())]);
            instance_version(&Instance { template: Some(&paper), egg: Some(&java), image: Some("y:java_21"), env: Some(&env), file: log, ..Default::default() }, &releases, &Builds::new())
        };
        let log = "[12:00:01] [ServerMain/INFO]: Loading Paper 26.3-88-main@abc (2026-11-01) for Minecraft 26.3\n";
        let v = of(Some(log), "latest");
        assert_eq!((v.kind.as_str(), v.deployed.as_deref(), v.latest.as_deref(), v.update_by), ("game", Some("26.3"), Some("26.4.1"), Some(UpdateBy::Reinstall)));
        // A version the customer chose is not changed behind their back.
        let v = of(Some(log), "26.3");
        assert!(v.update_available && v.update_by.is_none() && v.note.unwrap().contains("26.3"));
        assert!(of(None, "latest").note.unwrap().contains("first start"));

        let satisfactory = template("game-satisfactory", json!({}));
        let env = BTreeMap::from([("AUTO_UPDATE".to_string(), "1".to_string())]);
        let acf = "\"AppState\"\n{\n\t\"appid\"\t\t\"1690800\"\n\t\"buildid\"\t\t\"27000000\"\n}";
        let of = |on: bool| instance_version(&Instance { template: Some(&satisfactory), env: Some(&env), file: Some(acf), started: on.then(Utc::now), ..Default::default() }, &releases, &Builds::new());
        assert_eq!((of(true).deployed.as_deref(), of(true).latest.as_deref(), of(true).update_by), (Some("Build 27000000"), Some("Build 27395949"), Some(UpdateBy::Restart)));
        assert!(!of(false).update_available);
    }

    #[test]
    fn minecraft_logs_of_every_kind() {
        for (log, v) in [
            ("[main/INFO]: Starting minecraft server version 26.4.1\n", Some("26.4.1")),
            ("[main/INFO]: Loading Minecraft 1.21.4 with Fabric Loader 0.16.9\n", Some("1.21.4")),
            ("ModLauncher running: args [--launchTarget, forgeserver, --fml.mcVersion, 1.21.1, --fml.mcpVersion, x]", Some("1.21.1")),
            ("for Minecraft <script>", None),
            ("", None),
        ] {
            assert_eq!(minecraft_version(log), v, "{log}");
        }
    }
}
