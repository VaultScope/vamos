//! Live end-to-end test of every customer-facing OCD feature, through the real router against a
//! real Pelican panel. Ignored by default; nothing here runs in CI.
//!
//! Safety:
//! - Runs on the local *test* database (TEST_DATABASE_URL), never the dev or production DB.
//! - No Stripe, SMTP or Cloudflare: the test config has none, and the test refuses to start if
//!   Cloudflare is configured in the process env or the test DB settings.
//! - Before every job run, queued jobs that don't belong to this run are cancelled, so the job
//!   runner can never act on a stale job against the real panel.
//! - Every panel server it creates is named `vs-feat-…` and deleted at the end (sweep included).
//!
//! Run:
//!   OCD_FEATURES_URL=https://panel… OCD_FEATURES_KEY_FILE=/path/.key OCD_FEATURES_OUT=out.json \
//!   cargo test -p vaultscope-api --test ocd_features_live -- --ignored --nocapture

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tokio::sync::{Mutex, Semaphore};
use tower::ServiceExt;
use uuid::Uuid;
use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;
use vaultscope_connectors::ocd_engine::OcdEngine;
use vaultscope_connectors::ProvisioningProvider;
use vaultscope_jobs::runner::{ConnectorRegistry, JobRunner};

const NAME_PREFIX: &str = "vs-feat-";
const PUBLIC_DEFAULTS: &[&str] = &["Pl3453Ch4n63M3!", "P@55w0rd"];

struct TestRegistry {
    state: AppState,
}

#[async_trait::async_trait]
impl ConnectorRegistry for TestRegistry {
    async fn get(&self, provider: &str) -> Option<Arc<dyn ProvisioningProvider>> {
        match provider {
            "ocd_engine" | "odp" | "ocd" | "pelican" => {
                let engine = self.state.config.ocd_engine_connector(Some(&self.state.db)).await;
                Some(Arc::new(engine))
            }
            // Anything else is refused: this run only touches the OCD panel.
            _ => None,
        }
    }
}

struct Ctx {
    app: Router,
    state: AppState,
    engine: OcdEngine,
    runner: JobRunner,
    cookie: String,
    csrf: String,
    product_id: Uuid,
    mine: Mutex<HashSet<Uuid>>,
    job_lock: Mutex<()>,
}

impl Ctx {
    async fn call(&self, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf);
        let body = match body {
            Some(b) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let resp = self.app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 16 * 1024 * 1024).await.unwrap();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&bytes).chars().take(300).collect::<String>() }));
        (status, v)
    }

    /// Runs queued jobs for this run's services until none of `service` are queued or running.
    async fn drain_jobs(&self, service: Uuid, limit: Duration) -> Vec<(String, String, Option<String>)> {
        let t = Instant::now();
        loop {
            {
                let _g = self.job_lock.lock().await;
                let mine: Vec<Uuid> = self.mine.lock().await.iter().copied().collect();
                // Never let the runner touch a job this run didn't create.
                sqlx::query(
                    "UPDATE jobs SET status = 'cancelled'::job_status, completed_at = now()
                     WHERE status = 'queued'::job_status AND (service_id IS NULL OR NOT (service_id = ANY($1)))",
                )
                .bind(&mine)
                .execute(&self.state.db)
                .await
                .expect("could not fence off foreign jobs; stopping before the runner can touch them");
                let _ = self.runner.run_one_inline().await;
            }
            let pending: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM jobs WHERE service_id = $1 AND status IN ('queued'::job_status, 'in_progress'::job_status)",
            )
            .bind(service)
            .fetch_one(&self.state.db)
            .await
            .unwrap_or(0);
            if pending == 0 || t.elapsed() > limit {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        sqlx::query_as(
            "SELECT task, status::text, error FROM jobs WHERE service_id = $1 ORDER BY created_at",
        )
        .bind(service)
        .fetch_all(&self.state.db)
        .await
        .unwrap_or_default()
    }

    async fn customer(&self, tag: &str) -> (Uuid, String) {
        let id = Uuid::now_v7();
        let short = id.simple().to_string();
        let tail = &short[short.len() - 10..];
        sqlx::query(
            "INSERT INTO customers (id, external_id, username, name, email, status, email_verified)
             VALUES ($1, $2, $3, 'OCD Feature Test', $4, 'active', true)",
        )
        .bind(id)
        .bind(format!("cust_feat_{short}"))
        .bind(format!("featt{tail}"))
        .bind(format!("feat-{tag}-{tail}@test.local"))
        .execute(&self.state.db)
        .await
        .unwrap();
        let claims = Claims {
            sub: id,
            email: format!("feat-{tag}-{tail}@test.local"),
            role: "customer".into(),
            audience: Audience::Storefront,
            iat: chrono::Utc::now().timestamp(),
            exp: (chrono::Utc::now() + chrono::Duration::hours(6)).timestamp(),
            auth_version: Some(1),
            jti: None,
        };
        (id, jwt::sign(&claims, &self.state.config.jwt_secret).unwrap())
    }

    async fn wings_state(&self, sid: i64) -> String {
        self.engine.get_wings_server_state(sid).await.unwrap_or_else(|_| "err".into())
    }

    async fn wait_state(&self, sid: i64, want: &str, limit: Duration) -> String {
        let t = Instant::now();
        let mut s = self.wings_state(sid).await;
        while s != want && t.elapsed() < limit {
            tokio::time::sleep(Duration::from_secs(4)).await;
            s = self.wings_state(sid).await;
        }
        s
    }

    /// Waits until the panel reports an install in progress (a reinstall really started).
    async fn wait_install_started(&self, sid: i64, limit: Duration) -> bool {
        let t = Instant::now();
        while t.elapsed() < limit {
            if let Ok(s) = self.engine.get_server(sid).await {
                if matches!(s.status.as_ref().and_then(|v| v.as_str()), Some("installing") | Some("reinstalling")) {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        false
    }

    async fn wait_installed(&self, sid: i64, limit: Duration) -> String {
        let t = Instant::now();
        loop {
            match self.engine.get_server(sid).await {
                Ok(s) => match s.status.as_ref().and_then(|v| v.as_str()) {
                    Some("installing") | Some("reinstalling") => {}
                    Some(o) => return o.to_string(),
                    None => return "installed".into(),
                },
                // The panel can answer 5xx for a moment while it works; only a lasting error counts.
                Err(e) if t.elapsed() > limit => return format!("error: {}", short(&e.to_string())),
                Err(_) => {}
            }
            if t.elapsed() > limit {
                return "timeout".into();
            }
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
    }

    async fn panel_env(&self, sid: i64) -> serde_json::Map<String, Value> {
        self.engine
            .get_server(sid)
            .await
            .ok()
            .and_then(|s| s.container.get("environment").and_then(|v| v.as_object()).cloned())
            .unwrap_or_default()
    }
}

fn short(s: &str) -> String {
    s.chars().take(220).collect()
}

fn err_text(v: &Value) -> String {
    short(v.get("error").or(v.get("message")).and_then(|x| x.as_str()).unwrap_or(&v.to_string()))
}

/// True when the status is a clean, intended answer (not a crash).
fn clean(code: StatusCode) -> bool {
    !code.is_server_error()
}

fn template_env(t: &Value) -> serde_json::Map<String, Value> {
    let mut env = serde_json::Map::new();
    for e in t["env_schema"].as_array().cloned().unwrap_or_default() {
        if let Some(k) = e["key"].as_str() {
            env.insert(k.to_string(), json!(e["default"].as_str().unwrap_or("")));
        }
    }
    env
}

/// An older stable release of a release-tracked app (the second-newest), so the test can
/// install it and then update to the latest.
async fn older_release(host: &str, repo: &str) -> Option<String> {
    let url = match host {
        "github" => format!("https://api.github.com/repos/{repo}/releases?per_page=15"),
        "codeberg" => format!("https://codeberg.org/api/v1/repos/{repo}/releases?limit=15"),
        _ => return None,
    };
    let list: Value = reqwest::Client::new()
        .get(url)
        .header("User-Agent", "VaultScope-OCD-feature-test")
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    let stable: Vec<String> = list
        .as_array()?
        .iter()
        .filter(|r| !r["prerelease"].as_bool().unwrap_or(false) && !r["draft"].as_bool().unwrap_or(false))
        .filter_map(|r| r["tag_name"].as_str().map(|t| t.trim_start_matches('v').to_string()))
        .filter(|t| vaultscope_connectors::egg_env::is_valid_app_version(t))
        .collect();
    let latest = stable.first()?.clone();
    stable.into_iter().find(|t| vaultscope_api::ocd_versions::is_newer(&latest, t))
}

/// The per-app feature run: order → provision → info → logs → power → env → reinstall →
/// databases → credentials → cancel (deletes the panel server).
async fn run_app(ctx: Arc<Ctx>, template: Value) -> Value {
    let slug = template["slug"].as_str().unwrap_or("?").to_string();
    let mut r = json!({ "slug": slug });
    let mut problems: Vec<String> = vec![];
    let (_cust, tok) = ctx.customer(&slug).await;
    let rand = vaultscope_common::crypto::generate_random_secret(5).to_ascii_lowercase();
    let host = format!("{NAME_PREFIX}{}-{rand}", slug.replace('_', "-"));

    // 0. Release apps: pretend the latest release is an older one, so the server installs that
    //    and the update step later has something to update to.
    let release_src = template["compose_template"]["version_source"].clone();
    let mut pinned_old: Option<String> = None;
    if release_src["kind"] == "release" {
        if let Some(old) = older_release(release_src["host"].as_str().unwrap_or(""), release_src["repo"].as_str().unwrap_or("")).await {
            let _ = sqlx::query(
                "INSERT INTO ocd_app_versions (slug, latest_version, source) VALUES ($1, $2, 'feature-test')
                 ON CONFLICT (slug) DO UPDATE SET latest_version = EXCLUDED.latest_version",
            )
            .bind(&slug)
            .bind(&old)
            .execute(&ctx.state.db)
            .await;
            r["installed_release"] = json!(old);
            pinned_old = Some(old);
        }
    }

    // 1. Order (trial product, no payment), exactly like the storefront sends it.
    let mut config = json!({ "app_slug": slug, "env": template_env(&template) });
    if slug == "custom-compose" {
        config["custom_compose_yaml"] =
            json!("services:\n  web:\n    image: traefik/whoami:latest\n    ports:\n      - \"8080:80\"\n");
    }
    let (code, body) = ctx
        .call(&tok, "POST", "/api/storefront/orders", Some(json!({
            "product_id": ctx.product_id, "hostname": host, "billing_cycle": "monthly", "config": config
        })))
        .await;
    r["order"] = json!(code.as_u16());
    let Some(service) = body["service_id"].as_str().or(body["id"].as_str()).and_then(|s| Uuid::parse_str(s).ok()) else {
        r["order_error"] = json!(err_text(&body));
        problems.push(format!("order {}: {}", code.as_u16(), err_text(&body)));
        r["problems"] = json!(problems);
        return r;
    };
    ctx.mine.lock().await.insert(service);

    // 2. Provisioning job, run inline.
    let jobs = ctx.drain_jobs(service, Duration::from_secs(300)).await;
    r["provision_jobs"] = json!(jobs.iter().map(|j| format!("{}={}", j.0, j.1)).collect::<Vec<_>>());
    if let Some(j) = jobs.iter().find(|j| j.1 != "completed") {
        problems.push(format!("job {} {}: {}", j.0, j.1, short(j.2.as_deref().unwrap_or(""))));
    }
    let (status, resource): (String, String) =
        sqlx::query_as("SELECT status::text, provider_resource_id FROM services WHERE id = $1")
            .bind(service)
            .fetch_one(&ctx.state.db)
            .await
            .unwrap();
    r["service_status"] = json!(status);
    let Some(sid) = ctx.engine.parse_pelican_server_id(&resource) else {
        problems.push(format!("no panel server (status {status})"));
        r["problems"] = json!(problems);
        return r;
    };
    r["server_id"] = json!(sid);

    // 3. Install, then running.
    let install = ctx.wait_installed(sid, Duration::from_secs(600)).await;
    r["install"] = json!(install);
    let state = if install == "installed" { ctx.wait_state(sid, "running", Duration::from_secs(240)).await } else { "skipped".into() };
    r["running"] = json!(state);
    if state != "running" {
        problems.push(format!("not running after install ({install}/{state})"));
        if let Ok(Some(log)) = ctx.engine.wings_read_small_file(sid, ".vs-install.log").await {
            r["install_log"] = json!(log.lines().collect::<Vec<_>>());
        }
        if let Ok(lines) = ctx.engine.fetch_wings_server_logs(sid).await {
            r["console_tail"] = json!(lines.iter().rev().take(25).rev().cloned().collect::<Vec<_>>());
        }
    }
    let env_now = ctx.panel_env(sid).await;
    let leaked: Vec<String> = env_now
        .iter()
        .filter(|(k, v)| vaultscope_connectors::egg_env::is_secret_variable(k) && v.as_str().is_some_and(|s| PUBLIC_DEFAULTS.contains(&s)))
        .map(|(k, _)| k.clone())
        .collect();
    if !leaked.is_empty() {
        problems.push(format!("public default password kept in {leaked:?}"));
    }

    // 4. Service detail + credentials.
    let (c, _) = ctx.call(&tok, "GET", &format!("/api/storefront/services/{service}"), None).await;
    r["service_detail"] = json!(c.as_u16());
    let (c, creds) = ctx.call(&tok, "GET", &format!("/api/storefront/services/{service}/credentials"), None).await;
    r["credentials"] = json!(c.as_u16());
    if !c.is_success() {
        problems.push(format!("credentials {}: {}", c.as_u16(), err_text(&creds)));
    }

    // 4b. Database apps: log in from outside with the credentials the customer gets, and make
    //     sure a wrong password is refused. Needs OCD_FEATURES_AUTHCHECK=<path to authcheck.py>.
    if let Ok(script) = std::env::var("OCD_FEATURES_AUTHCHECK") {
        let env = config["env"].clone();
        let pick = |k: &str| env[k].as_str().filter(|s| !s.is_empty()).map(str::to_string);
        let customer_pw = creds["password"].as_str().map(str::to_string);
        let check = match slug.as_str() {
            "mariadb" => Some(("mysql", pick("MARIADB_USER").unwrap_or_else(|| "vaultscope".into()), pick("MARIADB_PASSWORD").or(customer_pw))),
            "postgres" => Some(("postgres", ctx.panel_env(sid).await.get("PGUSER").and_then(|v| v.as_str()).unwrap_or("pelican").to_string(),
                ctx.panel_env(sid).await.get("PGPASSWORD").and_then(|v| v.as_str()).map(str::to_string))),
            "redis" => Some(("redis", String::new(), ctx.panel_env(sid).await.get("SERVER_PASSWORD").and_then(|v| v.as_str()).map(str::to_string))),
            _ => None,
        };
        if let Some((kind, user, Some(pw))) = check {
            let ip: String = sqlx::query_scalar("SELECT COALESCE(ip, '') FROM services WHERE id = $1")
                .bind(service)
                .fetch_one(&ctx.state.db)
                .await
                .unwrap_or_default();
            let (h, p) = ip.rsplit_once(':').unwrap_or(("176.9.0.167", ""));
            let out = std::process::Command::new("python")
                .args([script.as_str(), kind, h, p, user.as_str()])
                .env("AUTH_GOOD", &pw)
                .env("AUTH_BAD", format!("{pw}-wrong"))
                .output();
            let line = out
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|e| format!("error {e}"));
            r["db_login"] = json!(format!("{kind} {h}:{p} user={user} {line}"));
            if !out.map(|o| o.status.success()).unwrap_or(false) {
                problems.push(format!("database login check failed: {line}"));
            }
        } else if check.is_some() {
            problems.push("database login check: no password known to the customer".into());
        }
    }

    // 5. Panel info: egg variables listed, secret values never sent to the browser.
    let (c, info) = ctx.call(&tok, "GET", &format!("/api/storefront/ocd/instances/{service}/pelican"), None).await;
    r["pelican_info"] = json!(c.as_u16());
    let info_text = info.to_string();
    let secret_values: Vec<&str> = env_now
        .iter()
        .filter(|(k, _)| vaultscope_connectors::egg_env::is_secret_variable(k))
        .filter_map(|(_, v)| v.as_str())
        .filter(|s| s.len() >= 6)
        .collect();
    if secret_values.iter().any(|s| info_text.contains(s)) {
        problems.push("panel info response contains a secret value".into());
    }
    r["egg_variables"] = json!(info["egg_variables"].as_array().map(|a| a.len()));
    if !c.is_success() || info["egg_variables"].is_null() {
        problems.push(format!("pelican info {} / egg_variables missing", c.as_u16()));
    }

    // 6. Logs.
    let (c, logs) = ctx.call(&tok, "GET", &format!("/api/storefront/ocd/instances/{service}/logs"), None).await;
    r["logs"] = json!(format!("{} source={}", c.as_u16(), logs["source"].as_str().unwrap_or("?")));
    if !c.is_success() || logs["source"] == "unavailable" {
        problems.push(format!("logs {} source={}", c.as_u16(), logs["source"]));
    }

    // 7. Power: stop, start, restart, kill, start, each confirmed on Wings.
    let mut power = vec![];
    for (action, want) in [("stop", "offline"), ("start", "running"), ("restart", "running"), ("kill", "offline"), ("start", "running")] {
        let (c, b) = ctx.call(&tok, "POST", &format!("/api/storefront/services/{service}/{action}"), Some(json!({}))).await;
        if action == "restart" {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let got = ctx.wait_state(sid, want, Duration::from_secs(150)).await;
        power.push(format!("{action}:{}→{got}", c.as_u16()));
        if !c.is_success() || got != want {
            problems.push(format!("power {action}: http {} ({}) wings {got}", c.as_u16(), err_text(&b)));
        }
    }
    r["power"] = json!(power);

    // 8. Settings editor.
    let vars = info["egg_variables"].as_array().cloned().unwrap_or_default();
    let mut env_report = vec![];
    // 8a. A key the app doesn't read: saved, not applied, and the call succeeds.
    let (c, b) = ctx
        .call(&tok, "PUT", &format!("/api/storefront/ocd/instances/{service}/env"), Some(json!({ "env": { "VS_FEATURE_TEST": "1" } })))
        .await;
    let applied = ctx.panel_env(sid).await.contains_key("VS_FEATURE_TEST");
    env_report.push(format!("unknown-key:{} applied={applied}", c.as_u16()));
    if applied || !(c.is_success() || c == StatusCode::BAD_REQUEST) {
        problems.push(format!("env unknown key: http {} ({}) applied={applied}", c.as_u16(), err_text(&b)));
    }
    // 8a'. Catalog settings the app doesn't read: saved for the bundle, never applied, and
    //      flagged by the dashboard (egg_variables lacks them).
    let egg_keys: HashSet<String> =
        info["egg_variables"].as_array().into_iter().flatten().filter_map(|v| v["env_variable"].as_str().map(String::from)).collect();
    let unread: Vec<String> = template_env(&template).keys().filter(|k| !egg_keys.contains(*k)).cloned().collect();
    env_report.push(format!("catalog-keys-not-read-by-app={unread:?}"));
    // 8b. Reserved key is never applied.
    let before = ctx.panel_env(sid).await.get("OCD_APP_SLUG").cloned();
    let (c, _) = ctx
        .call(&tok, "PUT", &format!("/api/storefront/ocd/instances/{service}/env"), Some(json!({ "env": { "OCD_APP_SLUG": "rust" } })))
        .await;
    let after = ctx.panel_env(sid).await.get("OCD_APP_SLUG").cloned();
    env_report.push(format!("reserved:{} unchanged={}", c.as_u16(), before == after));
    if before != after {
        problems.push("OCD_APP_SLUG changed through the settings editor".into());
    }
    // 8c. A secret variable with a max length: valid value applied, overlong value refused.
    if let Some(v) = vars.iter().find(|v| v["secret"] == true && v["editable"] == true) {
        let key = v["env_variable"].as_str().unwrap_or("").to_string();
        let max = v["rules"]
            .as_array()
            .and_then(|a| a.iter().filter_map(|x| x.as_str()).find_map(|x| x.strip_prefix("max:")?.parse::<usize>().ok()))
            .unwrap_or(64);
        let good = vaultscope_common::crypto::generate_random_secret(max.min(16));
        let (c, b) = ctx
            .call(&tok, "PUT", &format!("/api/storefront/ocd/instances/{service}/env"), Some(json!({ "env": { key.clone(): good.clone() } })))
            .await;
        let ok = ctx.panel_env(sid).await.get(&key).and_then(|x| x.as_str()) == Some(good.as_str());
        env_report.push(format!("{key} valid:{} applied={ok}", c.as_u16()));
        if !c.is_success() || !ok {
            problems.push(format!("env {key} valid value: http {} ({}) applied={ok}", c.as_u16(), err_text(&b)));
        }
        if max < 64 {
            let long = vaultscope_common::crypto::generate_random_secret(max + 5);
            let (c, _) = ctx
                .call(&tok, "PUT", &format!("/api/storefront/ocd/instances/{service}/env"), Some(json!({ "env": { key.clone(): long } })))
                .await;
            let kept = ctx.panel_env(sid).await.get(&key).and_then(|x| x.as_str()) == Some(good.as_str());
            env_report.push(format!("{key} overlong:{} panel-kept={kept}", c.as_u16()));
            if c != StatusCode::BAD_REQUEST || !kept {
                problems.push(format!("env {key} overlong: http {} panel-kept={kept}", c.as_u16()));
            }
        }
    }
    if let Some(v) = vars.iter().find(|v| v["editable"] == false && v["env_variable"] != "OCD_APP_SLUG") {
        let key = v["env_variable"].as_str().unwrap_or("").to_string();
        let before = ctx.panel_env(sid).await.get(&key).cloned();
        let (c, _) = ctx
            .call(&tok, "PUT", &format!("/api/storefront/ocd/instances/{service}/env"), Some(json!({ "env": { key.clone(): "changed1" } })))
            .await;
        let after = ctx.panel_env(sid).await.get(&key).cloned();
        env_report.push(format!("{key} locked:{} unchanged={}", c.as_u16(), before == after));
        if before != after || c.is_success() {
            problems.push(format!("locked variable {key} changed via editor (http {})", c.as_u16()));
        }
    }
    r["env"] = json!(env_report);
    // The app must still come back after settings changes.
    let _ = ctx.engine.wings_power_action(sid, "restart").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let st = ctx.wait_state(sid, "running", Duration::from_secs(150)).await;
    r["running_after_env"] = json!(st);
    if st != "running" {
        problems.push(format!("not running after settings change ({st})"));
    }

    // 9. Reinstall.
    let (c, b) = ctx.call(&tok, "POST", &format!("/api/storefront/ocd/instances/{service}/reinstall"), Some(json!({}))).await;
    let _ = ctx.drain_jobs(service, Duration::from_secs(120)).await;
    let started = ctx.wait_install_started(sid, Duration::from_secs(90)).await;
    let inst = ctx.wait_installed(sid, Duration::from_secs(600)).await;
    let st = if inst == "installed" { ctx.wait_state(sid, "running", Duration::from_secs(300)).await } else { "skipped".into() };
    r["reinstall"] = json!(format!("{} install_started={started} install={inst} state={st}", c.as_u16()));
    if !c.is_success() || st != "running" || !started {
        problems.push(format!("reinstall: http {} ({}) install={inst} state={st}", c.as_u16(), err_text(&b)));
    }

    // 10. Databases (the panel has no database host, so creation must fail cleanly).
    let (c1, _) = ctx.call(&tok, "GET", &format!("/api/storefront/ocd/instances/{service}/databases"), None).await;
    let (c2, b2) = ctx
        .call(&tok, "POST", &format!("/api/storefront/ocd/instances/{service}/databases"), Some(json!({ "database": "feattest" })))
        .await;
    r["databases"] = json!(format!("list {} create {} ({})", c1.as_u16(), c2.as_u16(), err_text(&b2)));
    if !c1.is_success() || !clean(c2) {
        problems.push(format!("databases list {} create {}", c1.as_u16(), c2.as_u16()));
    }

    // 10b. Version: deployed and latest are shown; an update to the latest works and keeps the
    //      app running.
    if release_src["kind"] == "release" {
        // The real latest release becomes known (as the API's version check would do).
        let n = vaultscope_api::ocd_versions::refresh_latest_releases(&ctx.state.db).await;
        r["releases_refreshed"] = json!(n);
    } else if release_src["kind"] == "fixed" {
        r["version_kind"] = json!("fixed");
    } else if let Ok(srv) = ctx.engine.get_server(sid).await {
        // Runtimes start on the newest image; move to an older one so there is an update.
        let eggs = vaultscope_api::ocd_versions::cached_eggs(&ctx.state).await;
        if let Some(egg) = vaultscope_api::ocd_versions::egg_by_id(&eggs, srv.egg) {
            let newest = vaultscope_api::ocd_versions::newest_runtime_image(egg).map(|(_, i)| i);
            let current = srv.container["image"].as_str().map(str::to_string);
            r["started_on_newest_image"] = json!(newest.is_some().then(|| newest == current));
            if newest.is_some() && newest != current {
                problems.push(format!("new server did not get the newest image ({current:?} vs {newest:?})"));
            }
            let older = vaultscope_api::ocd_versions::egg_images(egg)
                .into_iter()
                .map(|(_, i)| i)
                .find(|i| Some(i) != newest.as_ref() && !i.contains("latest") && !i.contains("stable"));
            r["older_image_available"] = json!(older.is_some());
            if let (Some(_), Some(older)) = (&newest, older) {
                let env: std::collections::BTreeMap<String, String> = srv.container["environment"]
                    .as_object()
                    .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
                    .unwrap_or_default();
                let _ = ctx.engine.update_server_startup(sid, None, &env, srv.egg, Some(&older)).await;
                let _ = ctx.engine.wings_power_action(sid, "restart").await;
                let _ = ctx.wait_state(sid, "running", Duration::from_secs(150)).await;
            }
        }
    }
    let (c, v) = ctx.call(&tok, "GET", &format!("/api/storefront/ocd/instances/{service}/version"), None).await;
    r["version"] = json!(format!("{} kind={} deployed={} latest={} update={}", c.as_u16(), v["kind"], v["deployed"], v["latest"], v["update_available"]));
    if !c.is_success() {
        problems.push(format!("version {}: {}", c.as_u16(), err_text(&v)));
    }
    if pinned_old.is_some() && v["deployed"].as_str() != pinned_old.as_deref() {
        problems.push(format!("deployed version {} isn't the installed release {:?}", v["deployed"], pinned_old));
    }
    if v["update_available"] == true {
        // Without the risk confirmation the update is refused.
        let (c0, _) = ctx.call(&tok, "POST", &format!("/api/storefront/ocd/instances/{service}/update"), Some(json!({}))).await;
        if c0 != StatusCode::BAD_REQUEST {
            problems.push(format!("update without confirmation returned {}", c0.as_u16()));
        }
        let (c, b) = ctx
            .call(&tok, "POST", &format!("/api/storefront/ocd/instances/{service}/update"), Some(json!({ "accept_risks": true })))
            .await;
        let started = if v["kind"] == "release" { ctx.wait_install_started(sid, Duration::from_secs(90)).await } else { true };
        if !started {
            problems.push("update: no reinstall started".into());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        let inst = ctx.wait_installed(sid, Duration::from_secs(900)).await;
        let st = ctx.wait_state(sid, "running", Duration::from_secs(400)).await;
        let (_, after) = ctx.call(&tok, "GET", &format!("/api/storefront/ocd/instances/{service}/version"), None).await;
        r["update"] = json!(format!("{} {} install={inst} state={st} now={} update_left={}", c.as_u16(), b["message"].as_str().unwrap_or(""), after["deployed"], after["update_available"]));
        if !c.is_success() || st != "running" || after["update_available"] != false || after["deployed"] != v["latest"] {
            problems.push(format!("update: http {} ({}) state={st} after={after}", c.as_u16(), err_text(&b)));
            if let Ok(lines) = ctx.engine.fetch_wings_server_logs(sid).await {
                r["console_after_update"] = json!(lines.iter().rev().take(25).rev().cloned().collect::<Vec<_>>());
            }
        }
    } else if v["kind"] != "fixed" && r["older_image_available"] != false {
        problems.push(format!("no update offered for {} after preparing an older version", v["kind"]));
    }

    // 11. Cancel immediately: the delete job must remove the panel server.
    let (c, b) = ctx
        .call(&tok, "POST", &format!("/api/storefront/services/{service}/cancel"), Some(json!({ "mode": "immediate", "reason": "feature test" })))
        .await;
    let jobs = ctx.drain_jobs(service, Duration::from_secs(180)).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let gone = ctx.engine.get_server(sid).await.is_err();
    r["cancel"] = json!(format!("{} jobs={:?} panel_server_gone={gone}", c.as_u16(), jobs.iter().map(|j| format!("{}={}", j.0, j.1)).collect::<Vec<_>>()));
    if !c.is_success() || !gone {
        problems.push(format!("cancel: http {} ({}) gone={gone}", c.as_u16(), err_text(&b)));
        let _ = ctx.engine.delete_server(sid, true).await;
    }

    r["problems"] = json!(problems);
    r
}

/// Account-level features, run once with one live app (caddy).
async fn run_account_features(ctx: Arc<Ctx>, caddy: Value, postgres: Option<Value>) -> Value {
    let mut r = json!({});
    let mut problems: Vec<String> = vec![];
    let (_a, tok) = ctx.customer("acct").await;
    let (_b, other) = ctx.customer("other").await;

    // Catalog: only deployable apps are listed, in a small set of categories; removed and
    // own-server-only apps are refused at order time.
    let (c, apps) = ctx.call(&tok, "GET", "/api/storefront/ocd/apps", None).await;
    let list = apps.as_array().cloned().unwrap_or_default();
    let slugs: Vec<String> = list.iter().filter_map(|x| x["slug"].as_str().map(String::from)).collect();
    let categories: HashSet<String> = list.iter().filter_map(|x| x["category"].as_str().map(String::from)).collect();
    let not_deployable: Vec<&str> = list.iter().filter(|x| x["deployable"] != true).filter_map(|x| x["slug"].as_str()).collect();
    let no_version: Vec<&str> = list
        .iter()
        .filter(|x| x["latest_version"].is_null() && !matches!(x["slug"].as_str(), Some("docker-container" | "deno" | "go" | "luvit")))
        .filter_map(|x| x["slug"].as_str())
        .collect();
    let removed_listed = slugs.iter().any(|s| matches!(s.as_str(), "rethinkdb" | "custom-compose" | "nextcloud"));
    r["catalog"] = json!(format!(
        "{} apps={} categories={} not_deployable={not_deployable:?} without_version={no_version:?}",
        c.as_u16(), slugs.len(), categories.len()
    ));
    if !c.is_success() || removed_listed || !not_deployable.is_empty() || categories.len() > 10 {
        problems.push(format!("catalog lists non-deployable apps or too many categories ({categories:?})"));
    }
    if !no_version.is_empty() {
        problems.push(format!("catalog apps without a latest version: {no_version:?}"));
    }
    let mut refused = vec![];
    for app in ["rethinkdb", "nextcloud", "custom-compose"] {
        let (c, b) = ctx
            .call(&tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": ctx.product_id, "hostname": format!("{NAME_PREFIX}refused"), "config": { "app_slug": app, "env": {} } })))
            .await;
        refused.push(format!("{app}:{} {}", c.as_u16(), err_text(&b)));
        if c.is_success() {
            problems.push(format!("{app} order was accepted on managed hosting"));
        }
    }
    r["order_unavailable_apps"] = json!(refused);
    // Order-time egg rule check: Postgres password over the egg's limit is refused before payment.
    if let Some(pg) = postgres {
        let mut env = template_env(&pg);
        env.insert("POSTGRES_PASSWORD".into(), json!(vaultscope_common::crypto::generate_random_secret(30)));
        let before: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs").fetch_one(&ctx.state.db).await.unwrap();
        let (c, b) = ctx
            .call(&tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": ctx.product_id, "hostname": format!("{NAME_PREFIX}pglong"), "config": { "app_slug": "postgres", "env": env } })))
            .await;
        let after: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs").fetch_one(&ctx.state.db).await.unwrap();
        r["order_overlong_password"] = json!(format!("{} jobs_created={} {}", c.as_u16(), after - before, err_text(&b)));
        if c != StatusCode::BAD_REQUEST || after != before {
            problems.push(format!("overlong Postgres password order: http {} jobs {}", c.as_u16(), after - before));
        }
    }

    // Compose parser.
    let (c, b) = ctx
        .call(&tok, "POST", "/api/storefront/ocd/parse-compose", Some(json!({ "yaml": "services:\n  web:\n    image: nginx:alpine\n    environment:\n      - FOO=bar\n    ports:\n      - \"8080:80\"\n" })))
        .await;
    r["parse_compose"] = json!(c.as_u16());
    if !c.is_success() {
        problems.push(format!("parse-compose {} {}", c.as_u16(), err_text(&b)));
    }

    // One live app for the group / migration / domain / isolation checks.
    let rand = vaultscope_common::crypto::generate_random_secret(5).to_ascii_lowercase();
    let (c, body) = ctx
        .call(&tok, "POST", "/api/storefront/orders", Some(json!({ "product_id": ctx.product_id, "hostname": format!("{NAME_PREFIX}acct-{rand}"), "billing_cycle": "monthly", "config": { "app_slug": "caddy", "env": template_env(&caddy) } })))
        .await;
    let Some(service) = body["service_id"].as_str().or(body["id"].as_str()).and_then(|s| Uuid::parse_str(s).ok()) else {
        problems.push(format!("account app order {}: {}", c.as_u16(), err_text(&body)));
        r["problems"] = json!(problems);
        return r;
    };
    ctx.mine.lock().await.insert(service);
    ctx.drain_jobs(service, Duration::from_secs(300)).await;
    let resource: String = sqlx::query_scalar("SELECT provider_resource_id FROM services WHERE id = $1")
        .bind(service)
        .fetch_one(&ctx.state.db)
        .await
        .unwrap();
    let sid = ctx.engine.parse_pelican_server_id(&resource);
    if let Some(sid) = sid {
        ctx.wait_installed(sid, Duration::from_secs(600)).await;
        ctx.wait_state(sid, "running", Duration::from_secs(240)).await;
    } else {
        problems.push("account app has no panel server".into());
    }

    // Isolation: another customer can't see or control this app.
    let mut iso = vec![];
    for (m, path, body) in [
        ("GET", format!("/api/storefront/ocd/instances/{service}/pelican"), None),
        ("GET", format!("/api/storefront/ocd/instances/{service}/logs"), None),
        ("PUT", format!("/api/storefront/ocd/instances/{service}/env"), Some(json!({ "env": { "X": "1" } }))),
        ("POST", format!("/api/storefront/ocd/instances/{service}/reinstall"), Some(json!({}))),
        ("GET", format!("/api/storefront/ocd/instances/{service}/databases"), None),
        ("POST", format!("/api/storefront/services/{service}/stop"), Some(json!({}))),
        ("GET", format!("/api/storefront/services/{service}/credentials"), None),
        ("POST", format!("/api/storefront/services/{service}/cancel"), Some(json!({ "mode": "immediate" }))),
        ("GET", format!("/api/storefront/ocd/export?scope=app&service_id={service}"), None),
    ] {
        let (c, _) = ctx.call(&other, m, &path, body).await;
        iso.push(format!("{m} {}→{}", path.rsplit('/').next().unwrap_or(""), c.as_u16()));
        if c.is_success() {
            problems.push(format!("ISOLATION: other customer got {} on {m} {path}", c.as_u16()));
        }
    }
    r["isolation"] = json!(iso);
    if let Some(sid) = sid {
        let st = ctx.wings_state(sid).await;
        if st != "running" {
            problems.push(format!("ISOLATION: app state changed to {st} after other customer's calls"));
        }
    }

    // Groups: create with the app, group restart really restarts it, then delete.
    let (c, g) = ctx
        .call(&tok, "POST", "/api/storefront/ocd/groups", Some(json!({ "name": "feature-test", "service_ids": [service] })))
        .await;
    let gid = g["id"].as_str().map(String::from);
    let mut groups = vec![format!("create:{}", c.as_u16())];
    if let Some(gid) = gid.clone() {
        let (c, _) = ctx.call(&tok, "POST", &format!("/api/storefront/ocd/instances/{service}/assign-group"), Some(json!({ "group_id": gid }))).await;
        groups.push(format!("assign:{}", c.as_u16()));
        let (c, b) = ctx.call(&tok, "POST", &format!("/api/storefront/ocd/groups/{gid}/action"), Some(json!({ "action": "stop" }))).await;
        let st = match sid { Some(s) => ctx.wait_state(s, "offline", Duration::from_secs(120)).await, None => "-".into() };
        groups.push(format!("stop:{} affected={} wings={st}", c.as_u16(), b["affected_instances"]));
        if !c.is_success() || st != "offline" || b["affected_instances"] != 1 {
            problems.push(format!("group stop: http {} affected {} wings {st}", c.as_u16(), b["affected_instances"]));
        }
        let (c, b) = ctx.call(&tok, "POST", &format!("/api/storefront/ocd/groups/{gid}/action"), Some(json!({ "action": "start" }))).await;
        let st = match sid { Some(s) => ctx.wait_state(s, "running", Duration::from_secs(150)).await, None => "-".into() };
        groups.push(format!("start:{} wings={st}", c.as_u16()));
        if !c.is_success() || st != "running" {
            problems.push(format!("group start: http {} ({}) wings {st}", c.as_u16(), err_text(&b)));
        }
        let (c, _) = ctx.call(&other, "POST", &format!("/api/storefront/ocd/groups/{gid}/action"), Some(json!({ "action": "stop" }))).await;
        groups.push(format!("other-customer-action:{}", c.as_u16()));
        if c.is_success() {
            problems.push("ISOLATION: other customer could act on the group".into());
        }
        let (c, _) = ctx.call(&tok, "GET", "/api/storefront/ocd/groups", None).await;
        groups.push(format!("list:{}", c.as_u16()));
        let (c, _) = ctx.call(&tok, "DELETE", &format!("/api/storefront/ocd/groups/{gid}"), None).await;
        groups.push(format!("delete:{}", c.as_u16()));
    } else {
        problems.push(format!("group create {}: {}", c.as_u16(), err_text(&g)));
    }
    r["groups"] = json!(groups);

    // Target servers: the SSH key is never stored, verification is honest.
    let (c, n) = ctx
        .call(&tok, "POST", "/api/storefront/ocd/nodes", Some(json!({ "name": "feature-test-vps", "node_type": "external_vps", "host_ip": "203.0.113.10", "ssh_port": 22, "ssh_user": "root", "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTONLY\n-----END OPENSSH PRIVATE KEY-----" })))
        .await;
    let mut nodes = vec![format!("create:{}", c.as_u16())];
    if let Some(nid) = n["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) {
        let (key, st): (Option<String>, String) = sqlx::query_as("SELECT encrypted_ssh_key, status FROM ocd_target_nodes WHERE id = $1")
            .bind(nid)
            .fetch_one(&ctx.state.db)
            .await
            .unwrap();
        nodes.push(format!("key_stored={} status={st}", key.as_deref().is_some_and(|k| !k.is_empty())));
        if key.as_deref().is_some_and(|k| !k.is_empty()) || st == "ready" {
            problems.push(format!("target node stored a key or claims ready ({st})"));
        }
        let (c, _) = ctx.call(&tok, "POST", &format!("/api/storefront/ocd/nodes/{nid}/verify"), Some(json!({}))).await;
        nodes.push(format!("verify:{}", c.as_u16()));
        if c.is_success() {
            problems.push("target node verify claims success".into());
        }
        let (c, _) = ctx.call(&tok, "DELETE", &format!("/api/storefront/ocd/nodes/{nid}"), None).await;
        nodes.push(format!("delete:{}", c.as_u16()));
    } else {
        problems.push(format!("target node create {}: {}", c.as_u16(), err_text(&n)));
    }
    r["target_nodes"] = json!(nodes);

    // Migration / portable bundle.
    let mut mig = vec![];
    let (c, _) = ctx
        .call(&tok, "POST", "/api/storefront/ocd/migrate", Some(json!({ "scope": "app", "service_ids": [service], "group_ids": [], "destination_type": "external_vps", "include_volumes": false })))
        .await;
    mig.push(format!("direct:{}", c.as_u16()));
    if c != StatusCode::BAD_REQUEST {
        problems.push(format!("direct migration not refused ({})", c.as_u16()));
    }
    let (c, m) = ctx
        .call(&tok, "POST", "/api/storefront/ocd/migrate", Some(json!({ "scope": "app", "service_ids": [service], "group_ids": [], "destination_type": "export_bundle", "include_volumes": false })))
        .await;
    mig.push(format!("bundle:{}", c.as_u16()));
    if !c.is_success() {
        problems.push(format!("bundle migration {}: {}", c.as_u16(), err_text(&m)));
    }
    let (c, list) = ctx.call(&tok, "GET", "/api/storefront/ocd/migrations", None).await;
    mig.push(format!("list:{} n={}", c.as_u16(), list.as_array().map(|a| a.len()).unwrap_or(0)));
    if let Some(mid) = m["id"].as_str().or(m["migration_id"].as_str()) {
        let (c, _) = ctx.call(&tok, "GET", &format!("/api/storefront/ocd/migrations/{mid}"), None).await;
        mig.push(format!("get:{}", c.as_u16()));
        let (c, _) = ctx.call(&other, "GET", &format!("/api/storefront/ocd/migrations/{mid}"), None).await;
        if c.is_success() {
            problems.push("ISOLATION: other customer can read the migration".into());
        }
    }
    let (c, bundle) = ctx.call(&tok, "GET", &format!("/api/storefront/ocd/export?scope=app&service_id={service}"), None).await;
    let compose = bundle.to_string();
    mig.push(format!("export:{} has_compose={}", c.as_u16(), compose.contains("services")));
    if !c.is_success() {
        problems.push(format!("export {}: {}", c.as_u16(), err_text(&bundle)));
    }
    r["migration"] = json!(mig);

    // Domains (Cloudflare is off in this run): subdomain, custom domain without the add-on,
    // verify, delete, and the add-on payment intent (no Stripe → clean refusal).
    let mut dom = vec![];
    let (_, existing) = ctx.call(&tok, "GET", "/api/storefront/ocd/domains", None).await;
    dom.push(format!("before: {}", short(&existing.to_string())));
    let (c, d) = ctx
        .call(&tok, "POST", "/api/storefront/ocd/domains", Some(json!({ "service_id": service, "domain_type": "vaultscope_subdomain", "domain": format!("feat{rand}"), "target_port": null })))
        .await;
    dom.push(format!("subdomain:{} {}", c.as_u16(), if c.is_success() { String::new() } else { err_text(&d) }));
    if !clean(c) {
        problems.push(format!("subdomain create crashed {}: {}", c.as_u16(), err_text(&d)));
    }
    if let Some(did) = d["id"].as_str() {
        let (c, _) = ctx.call(&tok, "POST", &format!("/api/storefront/ocd/domains/{did}/verify"), Some(json!({}))).await;
        dom.push(format!("verify:{}", c.as_u16()));
        if !clean(c) {
            problems.push(format!("domain verify crashed {}", c.as_u16()));
        }
        let (c, _) = ctx.call(&other, "DELETE", &format!("/api/storefront/ocd/domains/{did}"), None).await;
        if c.is_success() {
            problems.push("ISOLATION: other customer deleted a domain".into());
        }
        let (c, _) = ctx.call(&tok, "DELETE", &format!("/api/storefront/ocd/domains/{did}"), None).await;
        dom.push(format!("delete:{}", c.as_u16()));
    }
    let (c, d) = ctx
        .call(&tok, "POST", "/api/storefront/ocd/domains", Some(json!({ "service_id": service, "domain_type": "custom_domain", "domain": "feature-test.example.com" })))
        .await;
    dom.push(format!("custom-without-addon:{} {}", c.as_u16(), err_text(&d)));
    if c != StatusCode::BAD_REQUEST {
        problems.push(format!("custom domain without add-on not refused ({})", c.as_u16()));
    }
    let (c, _) = ctx.call(&tok, "GET", "/api/storefront/ocd/domains", None).await;
    dom.push(format!("list:{}", c.as_u16()));
    let (c, d) = ctx.call(&tok, "POST", "/api/storefront/ocd/domains/addon/payment-intent", Some(json!({}))).await;
    dom.push(format!("addon-intent:{} {}", c.as_u16(), err_text(&d)));
    if !clean(c) {
        problems.push(format!("add-on payment intent crashed {}", c.as_u16()));
    }
    r["domains"] = json!(dom);

    // Clean up the account app through the customer flow.
    let (c, _) = ctx.call(&tok, "POST", &format!("/api/storefront/services/{service}/cancel"), Some(json!({ "mode": "immediate", "reason": "feature test" }))).await;
    ctx.drain_jobs(service, Duration::from_secs(180)).await;
    if let Some(sid) = sid {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let gone = ctx.engine.get_server(sid).await.is_err();
        r["cancel"] = json!(format!("{} gone={gone}", c.as_u16()));
        if !gone {
            problems.push("account app not deleted on cancel".into());
            let _ = ctx.engine.delete_server(sid, true).await;
        }
    }
    r["problems"] = json!(problems);
    r
}

#[tokio::test]
#[ignore = "live: needs OCD_FEATURES_URL and OCD_FEATURES_KEY_FILE, creates real panel servers"]
async fn ocd_features_live() {
    for k in ["CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_ID", "STRIPE_SECRET_KEY", "SMTP_HOST"] {
        assert!(std::env::var(k).map(|v| v.trim().is_empty()).unwrap_or(true), "{k} must be unset for this test");
    }
    let url = std::env::var("OCD_FEATURES_URL").expect("OCD_FEATURES_URL");
    let key = std::fs::read_to_string(std::env::var("OCD_FEATURES_KEY_FILE").expect("OCD_FEATURES_KEY_FILE"))
        .expect("key file")
        .trim()
        .to_string();
    let out_path = std::env::var("OCD_FEATURES_OUT").unwrap_or_else(|_| "ocd_features.json".into());
    let concurrency: usize = std::env::var("OCD_FEATURES_CONCURRENCY").ok().and_then(|v| v.parse().ok()).unwrap_or(3);

    let pool = common::setup_test_db().await;
    // Refuse to run if the test DB carries panel / DNS settings that would override ours.
    let overrides: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM settings WHERE key IN ('cloudflare_api_token','cloudflare_zone_id','pelican_url','pelican_app_api_key') AND COALESCE(value::text,'') NOT IN ('', 'null', '\"\"')",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or(0);
    assert_eq!(overrides, 0, "test DB has panel/DNS settings rows; refusing to run");

    let mut config = common::test_config();
    config.pelican_url = url;
    config.pelican_app_api_key = Some(key);
    config.dev_mode = false;
    let (ticket_bus, _) = tokio::sync::broadcast::channel(16);
    let state = AppState {
        db: pool.clone(),
        config: Arc::new(config),
        csrf_config: axum_csrf::CsrfConfig::default(),
        redis: None,
        ticket_bus,
        sse_tickets: vaultscope_api::state::new_sse_tickets(),
        impersonation_codes: vaultscope_api::state::new_impersonation_codes(),
    };
    let engine = state.config.ocd_engine_connector(Some(&pool)).await;
    assert!(engine.is_live_pelican(), "panel not configured");

    // Trial product sized like the Standard plan, so every app's minimum fits.
    let product_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO products (id, name, category, provider, target, specs, cost, price, setup_fee, stock, user_limit, billing_cycle, hidden, trial_days)
         VALUES ($1, 'OCD Feature Test', 'odp', 'ocd_engine', 'ocd-standard',
                 '{\"cpu_cores\":2,\"ram_mb\":4096,\"disk_gb\":40,\"cpu\":\"2 vCPU\",\"ram\":\"4 GB\",\"disk\":\"40 GB\"}'::jsonb,
                 0, 5.99, 0, -1, 0, 'monthly', false, 7)",
    )
    .bind(product_id)
    .execute(&pool)
    .await
    .unwrap();

    let app = vaultscope_api::routes::build_router(state.clone());
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let csrf_body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 65536).await.unwrap()).unwrap();
    let csrf = csrf_body["token"].as_str().unwrap().to_string();

    let runner = JobRunner::new(pool.clone(), Arc::new(TestRegistry { state: state.clone() }), Duration::from_secs(3600))
        .with_encryption_key(state.config.encryption_key_bytes());
    let ctx = Arc::new(Ctx {
        app,
        state: state.clone(),
        engine,
        runner,
        cookie,
        csrf,
        product_id,
        mine: Mutex::new(HashSet::new()),
        job_lock: Mutex::new(()),
    });

    let templates: Vec<Value> = sqlx::query_scalar::<_, Value>("SELECT to_jsonb(t) FROM ocd_app_templates t ORDER BY slug")
        .fetch_all(&pool)
        .await
        .unwrap();
    let wanted: Option<HashSet<String>> =
        std::env::var("OCD_FEATURES_APPS").ok().map(|s| s.split(',').map(|x| x.trim().to_string()).collect());
    let managed: Vec<Value> = templates
        .iter()
        .filter(|t| t["allow_managed_commercial"] == true && t["compose_template"]["managed_unavailable"].is_null())
        .filter(|t| wanted.as_ref().is_none_or(|w| w.contains(t["slug"].as_str().unwrap_or(""))))
        .cloned()
        .collect();
    let by_slug = |s: &str| templates.iter().find(|t| t["slug"] == s).cloned();

    // All live work runs in its own task, so a panic anywhere still reaches the sweep below.
    let caddy = by_slug("caddy").expect("caddy template");
    let postgres = by_slug("postgres");
    let work_ctx = ctx.clone();
    let work = tokio::spawn(async move {
        let mut results = vec![];
        if std::env::var("OCD_FEATURES_SKIP_ACCOUNT").is_err() {
            let acct_ctx = work_ctx.clone();
            let acct = tokio::spawn(run_account_features(acct_ctx, caddy, postgres))
                .await
                .unwrap_or_else(|e| json!({ "panic": e.to_string() }));
            println!("ACCOUNT {}", acct);
            results.push(json!({ "account": acct }));
        }
        let sem = Arc::new(Semaphore::new(concurrency));
        let mut set = tokio::task::JoinSet::new();
        for t in managed {
            let (ctx, sem) = (work_ctx.clone(), sem.clone());
            set.spawn(async move {
                let _p = sem.acquire_owned().await.unwrap();
                run_app(ctx, t).await
            });
        }
        while let Some(res) = set.join_next().await {
            let r = res.unwrap_or_else(|e| json!({ "panic": e.to_string() }));
            println!("APP {}", r);
            results.push(r);
        }
        results
    });
    let mut results = work.await.unwrap_or_else(|e| vec![json!({ "panic": e.to_string() })]);

    // Sweep: delete any panel server this run left behind, and its panel users.
    let mut swept = vec![];
    if let Ok(servers) = ctx.engine.list_servers(Some(NAME_PREFIX)).await {
        for s in servers {
            if s.name.starts_with(NAME_PREFIX) {
                let _ = ctx.engine.delete_server(s.id, true).await;
                swept.push(s.name.clone());
            }
        }
    }
    let customers: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM customers WHERE email LIKE 'feat-%@test.local'")
        .fetch_all(&pool)
        .await
        .unwrap_or_default();
    let mut users_removed = 0;
    for c in &customers {
        if ctx.engine.delete_user_by_external_id(&c.to_string()).await.is_ok() {
            users_removed += 1;
        }
    }
    println!("SWEEP servers={swept:?} panel_users_removed={users_removed}");
    results.push(json!({ "sweep": { "servers": swept, "panel_users_removed": users_removed } }));
    std::fs::write(&out_path, serde_json::to_string_pretty(&results).unwrap()).unwrap();
}
