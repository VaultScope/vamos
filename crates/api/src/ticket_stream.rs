//! New messages of a ticket as they arrive, for as long as whoever listens is signed in.

use std::convert::Infallible;

use axum::response::sse::{Event, KeepAlive, Sse};
use tokio::sync::broadcast::error::RecvError;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use uuid::Uuid;

use crate::auth::{verify_admin_live, Audience, Claims};
use crate::sessions;
use crate::state::AppState;

/// `internal`: also the notes that only staff may read.
pub fn listen(state: AppState, who: Claims, ticket: Uuid, internal: bool) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (to, from) = tokio::sync::mpsc::channel(16);
    let mut messages = state.ticket_bus.subscribe();
    tokio::spawn(async move {
        loop {
            let event = tokio::select! {
                event = messages.recv() => event,
                _ = to.closed() => return,
            };
            let event = match event {
                Ok(event) => event,
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return,
            };
            if event.ticket_id != ticket || (event.message.internal && !internal) {
                continue;
            }
            // The ticket that opened this stream was checked once. Since then the session may have ended.
            let still = match who.audience {
                Audience::Admin => verify_admin_live(&state, &who).await.is_ok(),
                Audience::Storefront => sessions::still_on(&state.db, &who).await,
            };
            if !still {
                return;
            }
            let Ok(data) = serde_json::to_string(&event.message) else { continue };
            if to.send(Ok(Event::default().event("message").data(data))).await.is_err() {
                return;
            }
        }
    });
    Sse::new(ReceiverStream::new(from)).keep_alive(KeepAlive::default())
}
