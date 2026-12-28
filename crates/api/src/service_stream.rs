//! Changes to a customer's services as they happen, for their open dashboards. Triggers in the
//! database (migration 0112) report what is stored; whether a container runs is asked of the panel
//! for a while after someone started or stopped it. Pages still ask by themselves now and then, so a
//! lost connection costs time and nothing else.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use axum::response::sse::{Event, KeepAlive, Sse};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use utoipa::ToSchema;
use uuid::Uuid;

use vaultscope_connectors::ocd_engine::OcdEngine;

use crate::auth::Claims;
use crate::sessions;
use crate::state::AppState;

const CHANNEL: &str = "service_change";

#[derive(Debug, Clone, Deserialize)]
struct Change {
    customer: Uuid,
    service: Uuid,
    #[serde(default)]
    state: Option<String>,
}

/// What a dashboard gets.
#[derive(Serialize, ToSchema)]
pub(crate) struct ServiceEvent {
    service: Uuid,
    /// How the container is doing: `starting`, `running`, `stopping` or `offline`. Missing when
    /// something else about the service changed, or when all of them should be loaded again.
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
}

static CHANGES: LazyLock<broadcast::Sender<Change>> = LazyLock::new(|| broadcast::channel(256).0);

/// By service: whether its container ran when it was last seen on its way, and when that was.
type Seen = HashMap<Uuid, (bool, DateTime<Utc>)>;
static SEEN: LazyLock<Mutex<Seen>> = LazyLock::new(Mutex::default);

/// What is known of a container after it was started or stopped. Usage is only measured every five minutes.
pub(crate) fn seen(service: Uuid) -> Option<(bool, DateTime<Utc>)> {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).get(&service).copied()
}

fn remember(service: Uuid, state: &str) {
    let mut all = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|_, (_, at)| Utc::now() - *at < chrono::Duration::minutes(15));
    all.insert(service, (matches!(state, "running" | "starting"), Utc::now()));
}

/// Hands the reports of the database on to the open connections. With several API processes each one
/// hears all of them.
pub async fn run(database_url: String, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            result = hear(&database_url) => {
                if let Err(e) = result {
                    tracing::warn!("Changes to services aren't heard: {e}");
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

async fn hear(database_url: &str) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect(database_url).await?;
    listener.listen(CHANNEL).await?;
    loop {
        // `None`: the connection was gone for a moment. The pages catch up by themselves.
        let Some(report) = listener.try_recv().await? else { continue };
        if let Ok(change) = serde_json::from_str::<Change>(report.payload()) {
            if let Some(state) = &change.state {
                remember(change.service, state);
            }
            let _ = CHANGES.send(change);
        }
    }
}

pub(crate) fn listen(state: AppState, who: Claims) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (to, from) = tokio::sync::mpsc::channel(16);
    let mut changes = CHANGES.subscribe();
    tokio::spawn(async move {
        loop {
            let change = tokio::select! {
                change = changes.recv() => change,
                _ = to.closed() => return,
            };
            let change = match change {
                Ok(change) if change.customer == who.sub => change,
                Ok(_) | Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return,
            };
            // The pass was checked once. Since then the session may have ended.
            if !sessions::still_on(&state.db, &who).await {
                return;
            }
            let Ok(data) = serde_json::to_string(&ServiceEvent { service: change.service, state: change.state }) else { continue };
            if to.send(Ok(Event::default().event("message").data(data))).await.is_err() {
                return;
            }
        }
    });
    Sse::new(ReceiverStream::new(from)).keep_alive(KeepAlive::default())
}

/// How long a container is watched after it was told to start or stop.
const WATCHED: Duration = Duration::from_secs(120);

/// Reports how a container does after `signal`, until it has got there.
pub(crate) fn follow(db: PgPool, engine: OcdEngine, server: i64, service: Uuid, signal: &str) {
    let goal = if matches!(signal, "start" | "restart") { "running" } else { "offline" };
    tokio::spawn(async move {
        let begun = Instant::now();
        let mut last = None;
        while begun.elapsed() < WATCHED {
            if let Ok(now) = engine.get_wings_server_state(server).await {
                if last.as_ref() != Some(&now) {
                    let _ = sqlx::query("SELECT pg_notify($1, json_build_object('customer', customer_id, 'service', id, 'state', $3::text)::text) FROM services WHERE id = $2")
                        .bind(CHANNEL)
                        .bind(service)
                        .bind(&now)
                        .execute(&db)
                        .await;
                }
                // A restart begins with a container that runs. It may also be too quick to be seen.
                let moved = last.is_some_and(|before| before != now);
                if now == goal && (moved || goal == "offline" || begun.elapsed() > Duration::from_secs(15)) {
                    return;
                }
                last = Some(now);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}
