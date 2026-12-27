//! Container images: which version is inside, and which build an app runs.
//!
//! Tags such as `latest` or `nodejs_26` are moved to a new build all the time, so a tag never
//! says what an app runs. Wings loads the image again at every start, though, and each build says
//! when it was made. The newest build that existed at the app's last start is the one it runs.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use serde_json::Value;
use sqlx::PgPool;

/// One published build of an image.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Build {
    pub image: String,
    pub digest: String,
    /// None when the image does not say.
    pub version: Option<String>,
    pub built_at: DateTime<Utc>,
}

impl Build {
    /// The version, or the day it was made for images that name none.
    pub fn name(&self) -> String {
        self.version.clone().unwrap_or_else(|| self.built_at.date_naive().to_string())
    }
}

/// The known builds of each image, the newest first.
pub type Builds = HashMap<String, Vec<Build>>;

pub async fn known(db: &PgPool) -> Builds {
    let rows: Vec<Build> = sqlx::query_as("SELECT image, digest, version, built_at FROM ocd_image_builds ORDER BY built_at DESC")
        .fetch_all(db)
        .await
        .unwrap_or_default();
    let mut all = Builds::new();
    for b in rows {
        all.entry(b.image.clone()).or_default().push(b);
    }
    all
}

/// The build that was the newest when the app started. None if it is older than all known ones.
pub fn running(builds: &[Build], started: DateTime<Utc>) -> Option<&Build> {
    builds.iter().filter(|b| b.built_at <= started).max_by_key(|b| b.built_at)
}

/// `ghcr.io/owner/name:tag` as `(owner/name, tag)`. Other registries are not asked.
fn on_ghcr(image: &str) -> Option<(&str, &str)> {
    let (repo, tag) = image.trim().strip_prefix("ghcr.io/")?.rsplit_once(':')?;
    let fine = |s: &str| !s.is_empty() && s.len() <= 200 && !s.contains("..") && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b));
    (fine(repo) && repo.contains('/') && fine(tag) && !tag.contains('/')).then_some((repo, tag))
}

/// What the image is for decides which of its settings holds the version: the image of a database
/// also names the version of its helpers, and one of a runtime that of its Linux.
fn version_in(tag: &str, repo: &str, config: &Value) -> Option<String> {
    let env = |name: &str| {
        let list = config.pointer("/config/Env")?.as_array()?;
        list.iter().filter_map(Value::as_str).find_map(|e| e.strip_prefix(name)?.strip_prefix('=').map(str::to_string))
    };
    let label = || config.pointer("/config/Labels/org.opencontainers.image.version").and_then(Value::as_str).map(str::to_string);
    const RUNTIMES: &[(&str, &str)] = &[
        ("nodejs", "NODE_VERSION"),
        ("python", "PYTHON_VERSION"),
        ("java", "JAVA_VERSION"),
        ("postgres", "PG_VERSION"),
        ("mariadb", "MARIADB_VERSION"),
        ("redis", "REDIS_VERSION"),
        ("mongodb", "MONGO_VERSION"),
        ("rust", "RUST_VERSION"),
        ("elixir", "ELIXIR_VERSION"),
        ("go", "GOLANG_VERSION"),
    ];
    let shared = repo.ends_with("/yolks") || repo.ends_with("/games") || repo.ends_with("/steamcmd");
    let raw = match RUNTIMES.iter().find(|(family, _)| tag.split('_').next() == Some(family)) {
        Some((_, name)) if shared => env(name),
        _ if shared && tag.starts_with("bun_") => label(),
        _ if shared => None,
        _ => label(),
    }?;
    // "jdk-21.0.13.1+2", "1:11.4.13+maria~ubu2404" and "v1.20.5" are 21.0.13.1, 11.4.13 and 1.20.5.
    let v = raw.rsplit_once(':').map_or(raw.as_str(), |(_, v)| v);
    let v = v.trim_start_matches("jdk-").trim_start_matches('v').split(['+', '~']).next()?;
    (v.starts_with(|c: char| c.is_ascii_digit()) && vaultscope_connectors::egg_env::is_valid_app_version(v)).then(|| v.to_string())
}

struct Registry<'a> {
    client: &'a reqwest::Client,
    base: &'a str,
    repo: &'a str,
    token: String,
}

impl<'a> Registry<'a> {
    async fn open(client: &'a reqwest::Client, base: &'a str, repo: &'a str) -> Result<Registry<'a>, String> {
        let answer = client.get(format!("{base}/token")).query(&[("service", "ghcr.io"), ("scope", &format!("repository:{repo}:pull"))]).send().await;
        let body: Value = answer.and_then(|r| r.error_for_status()).map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
        let token = body.get("token").and_then(Value::as_str).ok_or("no token")?.to_string();
        Ok(Registry { client, base, repo, token })
    }

    async fn get(&self, path: &str) -> Result<(Option<String>, Value), String> {
        const KINDS: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/json";
        let url = format!("{}/v2/{}/{path}", self.base, self.repo);
        let answer = self.client.get(url).header(AUTHORIZATION, format!("Bearer {}", self.token)).header(ACCEPT, KINDS).send().await;
        let answer = answer.and_then(|r| r.error_for_status()).map_err(|e| e.to_string())?;
        let digest = answer.headers().get("docker-content-digest").and_then(|v| v.to_str().ok()).map(str::to_string);
        Ok((digest, answer.json().await.map_err(|e| e.to_string())?))
    }

    /// The build behind a tag, unless it is `known` already.
    async fn build(&self, image: &str, tag: &str, known: &BTreeSet<String>) -> Result<Option<Build>, String> {
        let (digest, mut manifest) = self.get(&format!("manifests/{tag}")).await?;
        let digest = digest.ok_or("no digest")?;
        if known.contains(&digest) {
            return Ok(None);
        }
        if let Some(list) = manifest.get("manifests").and_then(Value::as_array) {
            let amd = list.iter().find(|m| m.pointer("/platform/architecture").and_then(Value::as_str) == Some("amd64"));
            let one = amd.and_then(|m| m.get("digest")).and_then(Value::as_str).ok_or("no build for amd64")?.to_string();
            manifest = self.get(&format!("manifests/{one}")).await?.1;
        }
        let config = manifest.pointer("/config/digest").and_then(Value::as_str).ok_or("no config")?;
        let config = self.get(&format!("blobs/{config}")).await?.1;
        let built_at = config.get("created").and_then(Value::as_str).and_then(|c| DateTime::parse_from_rfc3339(c).ok()).ok_or("no build time")?.with_timezone(&Utc);
        // Builds made to be reproducible carry a date such as 1970.
        if built_at.date_naive() < NaiveDate::from_ymd_opt(2015, 1, 1).unwrap_or_default() {
            return Err("the build has no real date".into());
        }
        Ok(Some(Build { image: image.into(), digest, version: version_in(tag, self.repo, &config), built_at }))
    }
}

/// Builds of this image that are not known yet. For an app's own image also the releases before
/// the current one, so that apps which started earlier are recognised.
async fn new_builds(client: &reqwest::Client, base: &str, image: &str, known: &BTreeSet<String>) -> Result<Vec<Build>, String> {
    let (repo, tag) = on_ghcr(image).ok_or("not on ghcr.io")?;
    let registry = Registry::open(client, base, repo).await?;
    let Some(current) = registry.build(image, tag, known).await? else { return Ok(Vec::new()) };
    let mut out = vec![current];
    if matches!(tag, "latest" | "stable") {
        let tags = registry.get("tags/list?n=1000").await?.1;
        let parts = |t: &str| -> Option<Vec<u64>> { t.split('.').map(|p| p.parse().ok()).collect() };
        let mut releases: Vec<(Vec<u64>, &str)> = tags.get("tags").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).filter_map(|t| Some((parts(t)?, t))).filter(|(p, _)| p.len() == 3).collect();
        releases.sort();
        for (_, release) in releases.iter().rev().take(10) {
            match registry.build(image, release, known).await {
                Ok(Some(b)) if !out.iter().any(|have| have.digest == b.digest) => out.push(b),
                Ok(_) => {}
                Err(e) => tracing::warn!("Image check: {image}, release {release}: {e}"),
            }
        }
    }
    Ok(out)
}

/// Asks the registry for new builds of these images and stores them. Returns how many are new.
pub async fn refresh(db: &PgPool, images: &BTreeSet<String>) -> usize {
    refresh_from(db, "https://ghcr.io", images).await
}

pub async fn refresh_from(db: &PgPool, base: &str, images: &BTreeSet<String>) -> usize {
    let Ok(client) = reqwest::Client::builder().user_agent("VaultScope-OCD-version-check").connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).build() else {
        return 0;
    };
    let have = known(db).await;
    let mut count = 0;
    for image in images.iter().filter(|i| on_ghcr(i).is_some()) {
        let digests = have.get(image).into_iter().flatten().map(|b| b.digest.clone()).collect();
        match new_builds(&client, base, image, &digests).await {
            Ok(builds) => {
                for b in builds {
                    let saved = sqlx::query("INSERT INTO ocd_image_builds (image, digest, version, built_at) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
                        .bind(b.image)
                        .bind(b.digest)
                        .bind(b.version)
                        .bind(b.built_at)
                        .execute(db)
                        .await;
                    count += saved.map_or(0, |r| r.rows_affected() as usize);
                }
            }
            Err(e) => tracing::warn!("Image check failed for {image}: {e}"),
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_version_comes_from_what_the_image_is_for() {
        let v = |tag: &str, repo: &str, env: &[&str], label: Option<&str>| version_in(tag, repo, &json!({ "config": { "Env": env, "Labels": { "org.opencontainers.image.version": label } } }));
        let yolks = "pelican-eggs/yolks";
        assert_eq!(v("nodejs_26", yolks, &["PATH=/bin", "NODE_VERSION=26.15.1"], None).as_deref(), Some("26.15.1"));
        assert_eq!(v("java_21", yolks, &["JAVA_VERSION=jdk-21.0.13.1+2"], Some("24.04")).as_deref(), Some("21.0.13.1"));
        assert_eq!(v("mariadb_11.4", yolks, &["GOSU_VERSION=1.19", "MARIADB_VERSION=1:11.4.13+maria~ubu2404"], None).as_deref(), Some("11.4.13"));
        assert_eq!(v("elixir_latest", yolks, &["OTP_VERSION=29.1.2", "ELIXIR_VERSION=v1.20.5"], Some("29.1.2")).as_deref(), Some("1.20.5"));
        assert_eq!(v("bun_latest", yolks, &[], Some("1.4.4")).as_deref(), Some("1.4.4"));
        assert_eq!(v("latest", "nodvard/deck-pelican", &["PYTHON_VERSION=3.12.16"], Some("0.16.3")).as_deref(), Some("0.16.3"));
        // The version of the Linux inside is not one of the app.
        assert_eq!(v("ubuntu", yolks, &[], Some("24.04")), None);
        assert_eq!(v("dart_stable", yolks, &[], Some("12")), None);
    }

    #[test]
    fn only_images_on_ghcr_are_asked_for() {
        assert_eq!(on_ghcr("ghcr.io/nodvard/deck-pelican:latest"), Some(("nodvard/deck-pelican", "latest")));
        for odd in ["docker.io/library/redis:7", "ghcr.io/../x:latest", "ghcr.io/a/b", "ghcr.io.example.com/a/b:c", "ghcr.io/a/b:c?d"] {
            assert_eq!(on_ghcr(odd), None, "{odd}");
        }
    }

    #[test]
    fn an_app_runs_the_newest_build_of_its_last_start() {
        let at = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
        let b = |v: &str, t: &str| Build { image: "i".into(), digest: v.into(), version: Some(v.into()), built_at: at(t) };
        let all = [b("0.16.3", "2026-12-27T10:50:45Z"), b("0.16.2", "2026-12-23T11:36:40Z")];
        let run = |t: &str| running(&all, at(t)).map(Build::name);
        assert_eq!(run("2026-12-27T22:41:42Z").as_deref(), Some("0.16.3"));
        assert_eq!(run("2026-12-27T02:38:16Z").as_deref(), Some("0.16.2"));
        assert_eq!(run("2026-12-01T00:00:00Z"), None);
    }
}
