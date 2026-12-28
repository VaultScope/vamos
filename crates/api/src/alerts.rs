//! Alerts customers set up themselves: what is watched, whom it is told, and how it gets there.
//!
//! [`watch_apps`] looks at every measurement of the apps and game servers. [`run`] looks at storages,
//! backups and invoices every half hour and sends what is due.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;
use vaultscope_common::crypto::decrypt_secret_string;
use vaultscope_connectors::ocd_engine::OcdEngine;
use vaultscope_connectors::ocd_live::ServerUsage;

use crate::error::ApiError;
use crate::outbound_webhooks as hooks;
use crate::state::AppState;

/// What a channel can be told about.
pub const EVENTS: &[&str] = &["storage", "crash", "backup", "update", "invoice"];

const POLL: Duration = Duration::from_secs(5);
const LOOK_EVERY: i64 = 30;
const ATTEMPTS: i32 = 6;
/// A server that crashes again and again is reported once in this time.
const CRASH_AGAIN: &str = "1 hour";
/// Once this much below the limit, a storage counts as having room again.
const ROOM: i64 = 5;

/// Something a customer may want to know, in both languages: title and text.
pub struct News {
    pub event: &'static str,
    pub subject: String,
    pub service: Option<Uuid>,
    pub en: (String, String),
    pub de: (String, String),
    pub path: String,
}

/// Queues the news for every channel that wants it. `used` is how full a storage is, in percent.
pub async fn tell(db: &PgPool, customer: Uuid, news: &News, used: Option<i64>) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO customer_alerts (channel_id, event, service_id, subject, title, body, path)
         SELECT c.id, $2, $3, $4,
                CASE c.language WHEN 'de' THEN $7 ELSE $5 END, CASE c.language WHEN 'de' THEN $8 ELSE $6 END, $9
         FROM customer_alert_channels c
         WHERE c.customer_id = $1 AND c.enabled AND $2 = ANY(c.events) AND ($10::bigint IS NULL OR c.storage_percent <= $10)
         ON CONFLICT (channel_id, subject) WHERE open DO NOTHING",
    )
    .bind(customer)
    .bind(news.event)
    .bind(news.service)
    .bind(&news.subject)
    .bind(&news.en.0)
    .bind(&news.en.1)
    .bind(&news.de.0)
    .bind(&news.de.1)
    .bind(&news.path)
    .bind(used)
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}

/// It is over: the next time counts as something new.
async fn over(db: &PgPool, subject: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE customer_alerts SET open = false WHERE subject = $1 AND open").bind(subject).execute(db).await?;
    Ok(())
}

/// A service somebody wants to hear about.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Watched {
    id: Uuid,
    customer_id: Uuid,
    name: String,
    resource: String,
    provider: String,
    kind: String,
    events: Vec<String>,
}

impl Watched {
    fn wants(&self, event: &str) -> bool {
        self.events.iter().any(|e| e == event)
    }
    fn page(&self, part: &str) -> String {
        format!("/dashboard/{}/{}{part}", self.kind, self.id)
    }
}

async fn watched(db: &PgPool) -> Result<Vec<Watched>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id, s.customer_id, s.name, s.provider_resource_id AS resource, p.provider, w.events,
                CASE WHEN lower(p.category) LIKE 'game%' THEN 'games'
                     WHEN p.provider = 'ocd_engine' OR lower(p.category) IN ('odp', 'ocd') THEN 'odp'
                     WHEN p.provider = 'sftpgo' OR lower(p.category) IN ('storage', 'sftp') THEN 'sftp'
                     WHEN lower(p.category) LIKE '%dedicated%' OR lower(p.category) = 'ds' THEN 'ds'
                     ELSE 'vps' END AS kind
         FROM services s
         JOIN products p ON p.id = s.product_id
         JOIN (SELECT c.customer_id, array_agg(DISTINCT e) AS events
               FROM customer_alert_channels c, unnest(c.events) e WHERE c.enabled GROUP BY c.customer_id) w ON w.customer_id = s.customer_id
         WHERE s.status = 'running'::service_status AND s.provider_resource_id <> ''
         ORDER BY s.id",
    )
    .fetch_all(db)
    .await
}

// ---------------------------------------------------------------------------------------
// Apps and game servers: full storage, crashes and nodes that don't answer
// ---------------------------------------------------------------------------------------

/// What an app was like when it was last measured.
#[derive(Debug, Clone)]
struct Seen {
    running: bool,
    at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fall {
    /// It is off now.
    Down,
    /// It went off and is on again.
    Back,
}

/// Whether an app that ran has stopped since.
fn fell(before: &Seen, now: &ServerUsage, at: DateTime<Utc>) -> Option<Fall> {
    if !before.running {
        return None;
    }
    match now.state.as_str() {
        "offline" => Some(Fall::Down),
        // It started after we last saw it running.
        "running" | "starting" if now.uptime_seconds + 5 < (at - before.at).num_seconds() => Some(Fall::Back),
        _ => None,
    }
}

/// Whether this entry of the panel's log explains why a server stopped.
fn explains(event: &str, what: Option<&str>) -> bool {
    const STOPS: &[&str] = &["stop", "end", "exit", "quit", "shutdown", "restart", "reboot", "reload"];
    match event {
        "server:console.command" => what.is_some_and(|c| {
            let word = c.trim().trim_start_matches('/').split([' ', '(']).next().unwrap_or("").to_lowercase();
            // Minecraft knows `minecraft:stop`, FiveM and Rust `server.stop`.
            STOPS.contains(&word.rsplit([':', '.']).next().unwrap_or(""))
        }),
        _ => ["server:power", "server:reinstall", "server:backup.restore", "server:startup", "server:settings"].iter().any(|p| event.starts_with(p)),
    }
}

/// Whether somebody stopped or changed the server since then, or a schedule did.
async fn asked_for(state: &AppState, engine: &OcdEngine, service: Uuid, identifier: &str, since: DateTime<Utc>) -> Result<bool, ApiError> {
    let since = since - chrono::Duration::minutes(2);
    let ours: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM activity_log WHERE target = $1::text AND created_at > $2)
             OR EXISTS (SELECT 1 FROM jobs WHERE service_id = $1 AND COALESCE(completed_at, started_at, created_at) > $2)",
    )
    .bind(service)
    .bind(since)
    .fetch_one(&state.db)
    .await?;
    if ours {
        return Ok(true);
    }
    let unknown = |e| ApiError::Internal(format!("the panel doesn't say why {service} stopped: {e:?}"));
    let after = |at: &str| at.parse::<DateTime<Utc>>().is_ok_and(|at| at > since);
    if engine.panel_events(identifier).await.map_err(unknown)?.iter().any(|e| after(&e.at) && explains(&e.event, e.what.as_deref())) {
        return Ok(true);
    }
    // The panel keeps no log of what schedules do.
    Ok(engine.list_schedules(identifier).await.map_err(unknown)?.iter().any(|s| {
        s.last_at.as_deref().is_some_and(after)
            && s.plan.steps.iter().any(|step| step.action == "power" || (step.action == "command" && explains("server:console.command", Some(&step.payload))))
    }))
}

fn full_storage(s: &Watched, used: i64) -> News {
    News {
        event: "storage",
        subject: format!("storage:{}", s.id),
        service: Some(s.id),
        en: (format!("{} is {used} % full", s.name), format!("The storage of “{}” is {used} % full. Once it is full, nothing more can be saved there. Delete files you no longer need.", s.name)),
        de: (format!("{} ist zu {used} % voll", s.name), format!("Der Speicher von „{}“ ist zu {used} % belegt. Ist er voll, lässt sich dort nichts mehr speichern. Löschen Sie Dateien, die Sie nicht mehr brauchen.", s.name)),
        path: s.page(if s.kind == "sftp" { "" } else { "?tab=files" }),
    }
}

async fn storage_use(db: &PgPool, s: &Watched, used: i64, limit: i64) -> Result<(), sqlx::Error> {
    // Without a limit there is nothing to fill.
    if limit <= 0 || !s.wants("storage") {
        return Ok(());
    }
    let percent = used.saturating_mul(100) / limit;
    let subject = format!("storage:{}", s.id);
    sqlx::query(
        "UPDATE customer_alerts a SET open = false FROM customer_alert_channels c
         WHERE c.id = a.channel_id AND a.subject = $1 AND a.open AND $2 < c.storage_percent - $3",
    )
    .bind(&subject)
    .bind(percent)
    .bind(ROOM)
    .execute(db)
    .await?;
    tell(db, s.customer_id, &full_storage(s, percent), Some(percent)).await?;
    Ok(())
}

fn crash(s: &Watched, fall: Fall) -> News {
    let (en, de) = match fall {
        Fall::Down => (
            (format!("{} has stopped", s.name), format!("“{}” is off, and nobody stopped it in the dashboard. It may have crashed. The last lines in the console usually say why.", s.name)),
            (format!("{} ist ausgefallen", s.name), format!("„{}“ ist aus, ohne dass es jemand im Dashboard gestoppt hat. Vermutlich ist es abgestürzt. Die letzten Zeilen der Konsole zeigen meist, warum.", s.name)),
        ),
        Fall::Back => (
            (format!("{} has restarted by itself", s.name), format!("“{}” stopped, although nobody stopped it in the dashboard, and is running again. It may have crashed. The console may say why.", s.name)),
            (format!("{} ist von selbst neu gestartet", s.name), format!("„{}“ war kurz aus, ohne dass es jemand im Dashboard gestoppt hat, und läuft wieder. Vermutlich ist es abgestürzt. Der Grund steht vielleicht in der Konsole.", s.name)),
        ),
    };
    News { event: "crash", subject: format!("crash:{}", s.id), service: Some(s.id), en, de, path: s.page("?tab=logs") }
}

fn silent_node(s: &Watched) -> News {
    News {
        event: "crash",
        subject: format!("node:{}", s.id),
        service: Some(s.id),
        en: (format!("{} can’t be reached", s.name), format!("The machine “{}” runs on isn’t answering us. We are looking into it, and you don’t need to do anything.", s.name)),
        de: (format!("{} ist nicht erreichbar", s.name), format!("Die Maschine, auf der „{}“ läuft, antwortet uns nicht. Wir kümmern uns darum, Sie müssen nichts tun.", s.name)),
        path: s.page(""),
    }
}

fn memory() -> &'static Mutex<HashMap<Uuid, Seen>> {
    static SEEN: OnceLock<Mutex<HashMap<Uuid, Seen>>> = OnceLock::new();
    SEEN.get_or_init(Default::default)
}

/// Compares the newest measurement of all apps and game servers with the one before. `usage` goes by
/// the first eight characters of a server's ID in the panel.
pub async fn watch_apps(state: &AppState, engine: &OcdEngine, usage: &HashMap<String, ServerUsage>, at: DateTime<Utc>) -> Result<(), ApiError> {
    let all: Vec<Watched> = watched(&state.db).await?.into_iter().filter(|s| s.kind == "odp" || s.kind == "games").collect();
    memory().lock().unwrap_or_else(|e| e.into_inner()).retain(|id, _| all.iter().any(|s| s.id == *id));
    if all.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE customer_alerts SET open = false WHERE event = 'crash' AND open AND subject LIKE 'crash:%' AND created_at < now() - $1::interval")
        .bind(CRASH_AGAIN)
        .execute(&state.db)
        .await?;
    let nodes: HashMap<Uuid, Vec<i64>> =
        sqlx::query_as::<_, (Uuid, Vec<i64>)>("SELECT service_id, array_agg(DISTINCT node_id::bigint) FROM service_ports WHERE service_id = ANY($1) GROUP BY service_id")
            .bind(all.iter().map(|s| s.id).collect::<Vec<_>>())
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();

    for s in &all {
        let Some(server) = engine.parse_pelican_server_id(&s.resource) else { continue };
        let node = nodes.get(&s.id).map(Vec::as_slice).unwrap_or_default();
        if s.wants("crash") && crate::notices::down_since(node, at).is_some() {
            tell(&state.db, s.customer_id, &silent_node(s), None).await?;
            continue;
        }
        let Ok(link) = engine.server_link(server).await else { continue };
        let short: String = link.uuid.chars().take(8).collect();
        let Some(now) = usage.get(&short) else { continue };
        over(&state.db, &format!("node:{}", s.id)).await?;
        storage_use(&state.db, s, now.disk_bytes, link.disk_limit_bytes).await?;

        let before = memory().lock().unwrap_or_else(|e| e.into_inner()).get(&s.id).cloned();
        if let Some((before, fall)) = before.and_then(|b| fell(&b, now, at).map(|f| (b, f))).filter(|_| s.wants("crash")) {
            match asked_for(state, engine, s.id, &short, before.at).await {
                Ok(true) => {}
                Ok(false) => {
                    tell(&state.db, s.customer_id, &crash(s, fall), None).await?;
                }
                // Not remembered, so it is asked again next time.
                Err(e) => {
                    tracing::warn!("{e:?}");
                    continue;
                }
            }
        }
        memory().lock().unwrap_or_else(|e| e.into_inner()).insert(s.id, Seen { running: now.state == "running", at });
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Storages, backups and invoices
// ---------------------------------------------------------------------------------------

fn no_backup(s: &Watched, subject: String, en: String, de: String) -> News {
    News {
        event: "backup",
        subject,
        service: Some(s.id),
        en: (format!("A backup of {} failed", s.name), en),
        de: (format!("Ein Backup von {} ist fehlgeschlagen", s.name), de),
        path: s.page("?tab=backups"),
    }
}

async fn look_at_storages(state: &AppState, all: &[Watched]) -> Result<(), ApiError> {
    let Some(files) = crate::servers::sftpgo(&state.config) else { return Ok(()) };
    for s in all.iter().filter(|s| s.provider == "sftpgo" && s.wants("storage")) {
        match files.storage(s.resource.trim()).await {
            Ok(u) => storage_use(&state.db, s, u.used_bytes, u.quota_bytes).await?,
            Err(e) => tracing::warn!("storage of service {} can't be read for its alerts: {e}", s.id),
        }
    }
    Ok(())
}

async fn look_at_backups(state: &AppState, all: &[Watched]) -> Result<(), ApiError> {
    let wanted: Vec<&Watched> = all.iter().filter(|s| s.wants("backup")).collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = wanted.iter().map(|s| s.id).collect();
    let of = |id: Uuid| wanted.iter().find(|s| s.id == id).copied();

    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if engine.can_manage_backups() {
        for s in wanted.iter().filter(|s| s.kind == "odp" || s.kind == "games") {
            let Some(server) = engine.parse_pelican_server_id(&s.resource) else { continue };
            let Ok(link) = engine.server_link(server).await else { continue };
            let short: String = link.uuid.chars().take(8).collect();
            let Ok(backups) = engine.list_backups(&short).await else { continue };
            let yesterday = Utc::now() - chrono::Duration::hours(24);
            for b in backups.iter().filter(|b| !b.is_successful && b.completed_at.as_deref().and_then(|at| at.parse::<DateTime<Utc>>().ok()).is_some_and(|at| at > yesterday)) {
                let news = no_backup(
                    s,
                    format!("backup:{}", b.uuid),
                    format!("A backup of “{}” could not be made. You can start another one on the page with its backups.", s.name),
                    format!("Ein Backup von „{}“ konnte nicht erstellt werden. Auf der Seite mit den Backups können Sie ein neues starten.", s.name),
                );
                tell(&state.db, s.customer_id, &news, None).await?;
            }
        }
    }

    let copies: Vec<(Uuid, Uuid, bool)> = sqlx::query_as(
        "SELECT service_id, backup_id, problem = 'full' FROM backup_copies
         WHERE service_id = ANY($1) AND state = 'failed' AND problem IN ('full', 'failed')
           AND (attempts >= $2 OR NOT automatic) AND finished_at > now() - interval '24 hours'",
    )
    .bind(&ids)
    .bind(crate::routes::storefront::backup_copies::ATTEMPTS)
    .fetch_all(&state.db)
    .await?;
    for (service, backup, full) in copies {
        let Some(s) = of(service) else { continue };
        let (en, de) = if full {
            (
                format!("A backup of “{}” could not be copied to your SFTP storage because there is no room left. The backup itself is fine.", s.name),
                format!("Ein Backup von „{}“ konnte nicht in Ihren SFTP-Speicher kopiert werden, weil dort kein Platz mehr ist. Das Backup selbst ist in Ordnung.", s.name),
            )
        } else {
            (
                format!("A backup of “{}” could not be copied to your SFTP storage. The backup itself is fine.", s.name),
                format!("Ein Backup von „{}“ konnte nicht in Ihren SFTP-Speicher kopiert werden. Das Backup selbst ist in Ordnung.", s.name),
            )
        };
        tell(&state.db, s.customer_id, &no_backup(s, format!("copy:{backup}"), en, de), None).await?;
    }

    // Servers that back themselves up: the last night failed, or they no longer report at all.
    let nightly: Vec<(Uuid, bool, bool)> = sqlx::query_as(
        "SELECT service_id, COALESCE(last_failed_at > connected_at AND last_failed_at > COALESCE(last_ok_at, 'epoch'), false),
                GREATEST(connected_at, last_ok_at, last_failed_at) < now() - interval '50 hours'
         FROM server_backups WHERE service_id = ANY($1) AND connected_at IS NOT NULL",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    for (service, failed, silent) in nightly {
        let Some(s) = of(service) else { continue };
        let subject = format!("nightly:{service}");
        let news = if silent {
            News {
                en: (
                    format!("No backup of {} for two days", s.name),
                    format!("“{}” hasn’t reported a backup for more than two days. Check that the server is on and has a connection to the internet.", s.name),
                ),
                de: (
                    format!("Seit zwei Tagen kein Backup von {}", s.name),
                    format!("„{}“ hat seit mehr als zwei Tagen kein Backup mehr gemeldet. Prüfen Sie, ob der Server läuft und eine Internetverbindung hat.", s.name),
                ),
                ..no_backup(s, subject, String::new(), String::new())
            }
        } else if failed {
            no_backup(
                s,
                subject,
                format!("The nightly backup of “{}” failed. The page with its backups says how to find out why.", s.name),
                format!("Das nächtliche Backup von „{}“ ist fehlgeschlagen. Auf der Seite mit den Backups steht, wie Sie den Grund finden.", s.name),
            )
        } else {
            over(&state.db, &subject).await?;
            continue;
        };
        tell(&state.db, s.customer_id, &news, None).await?;
    }
    Ok(())
}

async fn look_at_invoices(db: &PgPool) -> Result<(), sqlx::Error> {
    let due: Vec<(Uuid, Uuid, String, rust_decimal::Decimal, NaiveDate, bool)> = sqlx::query_as(
        "SELECT i.id, i.customer_id, i.invoice_number, i.total, i.due_date, i.due_date < CURRENT_DATE
         FROM invoices i
         WHERE i.status::text IN ('pending', 'overdue') AND i.total > 0 AND i.due_date BETWEEN CURRENT_DATE - 7 AND CURRENT_DATE + 3
           AND EXISTS (SELECT 1 FROM customer_alert_channels c WHERE c.customer_id = i.customer_id AND c.enabled AND 'invoice' = ANY(c.events))",
    )
    .fetch_all(db)
    .await?;
    for (id, customer, number, total, date, late) in due {
        let (euro, euro_de) = (format!("€{total:.2}"), format!("{total:.2} €").replace('.', ","));
        let (day, day_de) = (date.format("%-d %B %Y"), date.format("%d.%m.%Y"));
        let news = if late {
            News {
                en: (format!("Invoice {number} is overdue"), format!("Invoice {number} for {euro} was due on {day}. Please pay it so that your services keep running.")),
                de: (format!("Rechnung {number} ist überfällig"), format!("Die Rechnung {number} über {euro_de} war am {day_de} fällig. Bitte bezahlen Sie sie, damit Ihre Dienste weiterlaufen.")),
                event: "invoice",
                subject: format!("invoice:{id}:late"),
                service: None,
                path: "/dashboard/billing".into(),
            }
        } else {
            News {
                en: (format!("Invoice {number} is due soon"), format!("Invoice {number} for {euro} is due on {day}.")),
                de: (format!("Rechnung {number} ist bald fällig"), format!("Die Rechnung {number} über {euro_de} ist am {day_de} fällig.")),
                event: "invoice",
                subject: format!("invoice:{id}"),
                service: None,
                path: "/dashboard/billing".into(),
            }
        };
        tell(db, customer, &news, None).await?;
    }
    Ok(())
}

/// Looks at everything that isn't measured anyway.
pub async fn look(state: &AppState) -> Result<(), ApiError> {
    let all = watched(&state.db).await?;
    look_at_invoices(&state.db).await?;
    look_at_backups(state, &all).await?;
    look_at_storages(state, &all).await
}

// ---------------------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Channel {
    pub id: Uuid,
    pub customer_id: Uuid,
    pub kind: String,
    pub encrypted_url: Option<String>,
    pub encrypted_secret: Option<String>,
    pub language: String,
}

pub struct Message {
    pub id: Uuid,
    pub event: String,
    pub service: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub path: String,
    pub at: DateTime<Utc>,
}

impl Message {
    pub fn test(language: &str) -> Self {
        let (title, body) = match language {
            "de" => ("Testnachricht von VaultScope", "So sehen Ihre Benachrichtigungen aus. Es ist nichts passiert."),
            _ => ("Test message from VaultScope", "This is what your alerts look like. Nothing has happened."),
        };
        Self { id: Uuid::now_v7(), event: "test".into(), service: None, title: title.into(), body: body.into(), path: "/dashboard/notifications".into(), at: Utc::now() }
    }
}

/// Why a message didn't arrive. The words are stored and explained in the dashboard.
#[derive(Debug, PartialEq)]
pub struct Problem {
    pub why: &'static str,
    /// Trying again won't help.
    pub for_good: bool,
    pub wait: Option<f64>,
}

const fn later(why: &'static str) -> Problem {
    Problem { why, for_good: false, wait: None }
}
const fn never(why: &'static str) -> Problem {
    Problem { why, for_good: true, wait: None }
}

/// The address of an ntfy topic: the server, and the topic itself.
pub fn ntfy_topic(url: &str) -> Option<(String, String)> {
    let url = reqwest::Url::parse(url.trim()).ok()?;
    let topic = url.path().trim_matches('/').to_string();
    let good = url.scheme() == "https"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && (1..=64).contains(&topic.len())
        && topic.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    good.then(|| (url.origin().ascii_serialization(), topic))
}

/// Debug builds can send everything to one local address instead, to try it out without the outside.
#[cfg(debug_assertions)]
fn stand_in() -> Option<String> {
    std::env::var("ALERT_STAND_IN").ok().filter(|v| !v.trim().is_empty())
}
#[cfg(not(debug_assertions))]
fn stand_in() -> Option<String> {
    None
}

/// A request to an address the customer chose: public ones only, and always the one that was checked.
async fn outside(url: &str) -> Result<reqwest::RequestBuilder, Problem> {
    if let Some(base) = stand_in() {
        return Ok(hooks::client_builder().build().map_err(|_| later("unreachable"))?.post(base).header("X-Meant-For", url));
    }
    let (host, addresses) = crate::routes::admin::settings::resolve_pinned_external_https_url(url).await.map_err(|_| later("unreachable"))?;
    let client = hooks::client_builder().resolve_to_addrs(&host, &addresses).build().map_err(|_| later("unreachable"))?;
    Ok(client.post(url))
}

async fn carry(request: reqwest::RequestBuilder) -> Result<(), Problem> {
    let answer = request.send().await.map_err(|_| later("unreachable"))?;
    let status = answer.status().as_u16();
    let wait = answer.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(never("refused")),
        404 | 410 => Err(never("gone")),
        429 => Err(Problem { why: "too_many", for_good: false, wait }),
        400..=499 => Err(never("refused")),
        _ => Err(later("unreachable")),
    }
}

fn embed(m: &Message, link: &str) -> Value {
    let color = match m.event.as_str() {
        "test" => 0x7c5cff,
        "crash" => 0xe5484d,
        _ => 0xf5a524,
    };
    json!({
        "embeds": [{ "title": m.title, "description": m.body, "url": link, "color": color, "timestamp": m.at.to_rfc3339() }],
        "allowed_mentions": { "parse": [] },
    })
}

/// Sends one message to one channel.
pub async fn send(state: &AppState, channel: &Channel, m: &Message) -> Result<(), Problem> {
    let key = state.config.encryption_key_bytes();
    let open = |v: &Option<String>| v.as_deref().and_then(|v| decrypt_secret_string(&key, v).ok());
    let german = channel.language == "de";
    let link = format!("{}{}{}", state.config.storefront_url.trim_end_matches('/'), if german { "/de" } else { "" }, m.path);
    let url = || open(&channel.encrypted_url).ok_or(never("refused"));

    match channel.kind.as_str() {
        "email" => {
            let (name, address): (String, String) = sqlx::query_as("SELECT name, email FROM customers WHERE id = $1")
                .bind(channel.customer_id)
                .fetch_one(&state.db)
                .await
                .map_err(|_| later("unreachable"))?;
            let settings = format!("{}{}/dashboard/notifications?tab=alerts", state.config.storefront_url.trim_end_matches('/'), if german { "/de" } else { "" });
            let body = if german {
                format!("Guten Tag {name},\n\n{}\n\n{link}\n\nViele Grüße\nIhr VaultScope-Team\n\nWelche Nachrichten Sie bekommen, stellen Sie hier ein:\n{settings}", m.body)
            } else {
                format!("Hello {name},\n\n{}\n\n{link}\n\nBest regards,\nThe VaultScope team\n\nYou can choose which messages you get here:\n{settings}", m.body)
            };
            match crate::mailer::send_email(state, &address, &m.title, &body, None).await {
                true => Ok(()),
                false => Err(later("unreachable")),
            }
        }
        "discord" => {
            let mut url = hooks::validate_discord_url(&url()?).map_err(|_| never("gone"))?;
            url.query_pairs_mut().append_pair("wait", "true");
            let mut body = embed(m, &link);
            body["username"] = json!("VaultScope");
            carry(outside(url.as_str()).await?.json(&body)).await
        }
        "discord_dm" => {
            let to: Option<String> = sqlx::query_scalar("SELECT discord_user_id FROM discord_links WHERE customer_id = $1")
                .bind(channel.customer_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|_| later("unreachable"))?;
            crate::discord_roles::direct_message(state, &to.ok_or(never("not_linked"))?, &embed(m, &link)).await
        }
        "ntfy" => {
            let (server, topic) = ntfy_topic(&url()?).ok_or(never("gone"))?;
            let mut request = outside(&server).await?.json(&json!({
                "topic": topic, "title": m.title, "message": m.body, "click": link,
                "priority": if m.event == "crash" { 4 } else { 3 },
                "tags": [match m.event.as_str() { "test" => "wave", "crash" => "rotating_light", _ => "warning" }],
            }));
            if let Some(token) = open(&channel.encrypted_secret) {
                request = request.bearer_auth(token);
            }
            carry(request).await
        }
        _ => {
            let body = serde_json::to_vec(&json!({
                "id": m.id, "event": m.event, "service_id": m.service, "title": m.title, "text": m.body, "url": link, "created_at": m.at,
            }))
            .unwrap_or_default();
            let now = Utc::now().timestamp();
            let secret = open(&channel.encrypted_secret).ok_or(never("refused"))?;
            let request = outside(&url()?)
                .await?
                .header("Content-Type", "application/json")
                .header("X-VaultScope-Event", &m.event)
                .header("X-VaultScope-Delivery", m.id.to_string())
                .header("X-VaultScope-Timestamp", now.to_string())
                .header("X-VaultScope-Signature", hooks::sign(&secret, now, &body))
                .body(body);
            carry(request).await
        }
    }
}

/// Remembers how the last message to a channel went.
pub async fn note(db: &PgPool, channel: Uuid, sent: &Result<(), Problem>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE customer_alert_channels SET last_problem = $2, last_sent_at = CASE WHEN $2 IS NULL THEN now() ELSE last_sent_at END WHERE id = $1")
        .bind(channel)
        .bind(sent.as_ref().err().map(|p| p.why))
        .execute(db)
        .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Due {
    alert_id: Uuid,
    event: String,
    service_id: Option<Uuid>,
    title: String,
    body: String,
    path: String,
    created_at: DateTime<Utc>,
    attempts: i32,
    #[sqlx(flatten)]
    channel: Channel,
}

/// Sends what is waiting. Gives back how many it tried.
pub async fn send_due(state: &AppState) -> Result<usize, sqlx::Error> {
    // Left behind by a process that ended while it was sending.
    sqlx::query("UPDATE customer_alerts SET state = 'pending' WHERE state = 'sending' AND next_attempt_at < now() - interval '10 minutes'").execute(&state.db).await?;
    let due: Vec<Due> = sqlx::query_as(
        "WITH mine AS (
             UPDATE customer_alerts SET state = 'sending', attempts = attempts + 1, next_attempt_at = now()
             WHERE id IN (SELECT id FROM customer_alerts WHERE state = 'pending' AND next_attempt_at <= now()
                          ORDER BY next_attempt_at LIMIT 20 FOR UPDATE SKIP LOCKED)
             RETURNING *)
         SELECT m.id AS alert_id, m.event, m.service_id, m.title, m.body, m.path, m.created_at, m.attempts,
                c.id, c.customer_id, c.kind, c.encrypted_url, c.encrypted_secret, c.language
         FROM mine m JOIN customer_alert_channels c ON c.id = m.channel_id ORDER BY m.created_at",
    )
    .fetch_all(&state.db)
    .await?;
    let tried = due.len();
    for d in due {
        let message = Message { id: d.alert_id, event: d.event, service: d.service_id, title: d.title, body: d.body, path: d.path, at: d.created_at };
        let sent = send(state, &d.channel, &message).await;
        let (next, wait) = match &sent {
            Ok(()) => ("sent", 0.0),
            Err(p) if p.for_good || d.attempts >= ATTEMPTS => ("failed", 0.0),
            Err(p) => ("pending", hooks::backoff_secs(d.attempts, p.wait)),
        };
        sqlx::query("UPDATE customer_alerts SET state = $2, next_attempt_at = now() + make_interval(secs => $3) WHERE id = $1")
            .bind(message.id)
            .bind(next)
            .bind(wait)
            .execute(&state.db)
            .await?;
        note(&state.db, d.channel.id, &sent).await?;
    }
    Ok(tried)
}

/// Sends every few seconds, looks every half hour, and forgets old alerts once a day.
pub async fn run(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut looked: Option<DateTime<Utc>> = None;
    let mut cleaned: Option<DateTime<Utc>> = None;
    loop {
        let since = |t: Option<DateTime<Utc>>, minutes| t.is_none_or(|t| Utc::now() - t >= chrono::Duration::minutes(minutes));
        if since(looked, LOOK_EVERY) {
            looked = Some(Utc::now());
            if let Err(e) = look(&state).await {
                tracing::warn!("Not everything customers have alerts for could be looked at: {e:?}");
            }
        }
        if since(cleaned, 24 * 60) {
            cleaned = Some(Utc::now());
            // One about a storage that is still full stays, or it would be told again.
            let _ = sqlx::query("DELETE FROM customer_alerts WHERE created_at < now() - interval '90 days' AND NOT (open AND event IN ('storage', 'backup'))").execute(&state.db).await;
        }
        if let Err(e) = send_due(&state).await {
            tracing::warn!("Alerts of customers were not sent: {e}");
        }
        tokio::select! {
            _ = tokio::time::sleep(POLL) => {}
            _ = shutdown.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(state: &str, uptime: i64) -> ServerUsage {
        ServerUsage { state: state.into(), cpu_percent: 0.0, memory_bytes: 0, disk_bytes: 0, network_rx_bytes: 0, network_tx_bytes: 0, uptime_seconds: uptime }
    }

    #[test]
    fn only_something_that_ran_can_fall() {
        let at = Utc::now();
        let ran = Seen { running: true, at: at - chrono::Duration::seconds(300) };
        assert_eq!(fell(&ran, &usage("offline", 0), at), Some(Fall::Down));
        assert_eq!(fell(&ran, &usage("running", 40), at), Some(Fall::Back));
        assert_eq!(fell(&ran, &usage("running", 9000), at), None);
        assert_eq!(fell(&ran, &usage("running", 299), at), None);
        // Somebody is stopping it right now.
        assert_eq!(fell(&ran, &usage("stopping", 9000), at), None);
        assert_eq!(fell(&Seen { running: false, ..ran }, &usage("offline", 0), at), None);
    }

    #[test]
    fn a_stop_somebody_asked_for_is_no_crash() {
        assert!(explains("server:power.stop", None));
        assert!(explains("server:console.command", Some("stop")));
        assert!(explains("server:console.command", Some("/minecraft:stop now")));
        assert!(explains("server:console.command", Some("quit()")));
        assert!(!explains("server:console.command", Some("say stop it")));
        assert!(!explains("server:file.write", Some("stop.txt")));
        assert!(!explains("server:backup.start", None));
    }

    #[test]
    fn an_ntfy_topic_is_one_word_on_a_server() {
        assert_eq!(ntfy_topic("https://ntfy.sh/my-servers_1"), Some(("https://ntfy.sh".into(), "my-servers_1".into())));
        assert_eq!(ntfy_topic(" https://push.example.com:8443/abc/ "), Some(("https://push.example.com:8443".into(), "abc".into())));
        for wrong in ["http://ntfy.sh/a", "https://ntfy.sh", "https://ntfy.sh/a/b", "https://ntfy.sh/a?auth=x", "https://me:pw@ntfy.sh/a", "ntfy.sh/a"] {
            assert_eq!(ntfy_topic(wrong), None, "{wrong}");
        }
    }
}
