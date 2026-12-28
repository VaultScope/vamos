//! Other people on a server: whom the panel lets in besides its owner, and what was done there.

use reqwest::Method;
use serde_json::{json, Value};

use crate::ocd_engine::OcdEngine;
use crate::ocd_live::PanelError;
use crate::ConnectorError;

/// What a guest can be allowed to do, and the panel's permissions for it. None of them lets a guest
/// bring others in, delete backups, or rename and reinstall the server.
pub const RIGHTS: &[(&str, &[&str])] = &[
    ("console", &["control.console", "control.start", "control.stop", "control.restart", "activity.read"]),
    ("files", &["file.read", "file.read-content", "file.create", "file.update", "file.delete", "file.archive", "file.sftp"]),
    ("backups", &["backup.read", "backup.create", "backup.download", "backup.restore"]),
    ("schedules", &["schedule.read", "schedule.create", "schedule.update", "schedule.delete"]),
    ("databases", &["database.read", "database.create", "database.update", "database.view-password"]),
    ("settings", &["startup.read", "startup.update", "allocation.read"]),
];

/// The panel's permissions for these rights. Unknown ones count for nothing.
pub fn permissions(rights: &[String]) -> Vec<&'static str> {
    RIGHTS.iter().filter(|(name, _)| rights.iter().any(|r| r == name)).flat_map(|(_, all)| all.iter().copied()).collect()
}

/// An entry of the panel's own log for one server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelEvent {
    pub id: String,
    /// Such as `server:console.command`.
    pub event: String,
    /// The email address of who did it. Empty for the panel itself.
    pub by: Option<String>,
    pub at: String,
    /// The command, the file or whatever else it was about.
    pub what: Option<String>,
}

fn event(row: &Value) -> Option<PanelEvent> {
    let a = row.get("attributes")?;
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let about = a.get("properties");
    Some(PanelEvent {
        id: text(a.get("id"))?,
        event: text(a.get("event"))?,
        by: text(a.pointer("/relationships/actor/attributes/email")),
        at: text(a.get("timestamp"))?,
        // Values of variables can be secrets, so only their names are taken.
        what: ["command", "file", "files", "to", "directory", "name", "variable", "allocation", "email"]
            .iter()
            .find_map(|key| text(about.and_then(|p| p.get(key)))),
    })
}

impl OcdEngine {
    /// Lets a user of the panel in, or changes what they may do if they are in already. Gives back their ID.
    pub async fn admit_guest(&self, server_identifier: &str, email: &str, rights: &[String]) -> Result<String, PanelError> {
        let find = |list: Value| {
            list.get("data").and_then(Value::as_array).into_iter().flatten().find_map(|row| {
                let a = row.get("attributes")?;
                (a.get("email")?.as_str()?.eq_ignore_ascii_case(email)).then(|| a.get("uuid")?.as_str().map(str::to_string))?
            })
        };
        if let Some(known) = find(self.ask_client_api(Method::GET, server_identifier, "/users", None).await?) {
            self.change_guest(server_identifier, &known, rights).await?;
            return Ok(known);
        }
        let made = self
            .ask_client_api(Method::POST, server_identifier, "/users", Some(json!({ "email": email, "permissions": permissions(rights) })))
            .await?;
        made.pointer("/attributes/uuid")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| PanelError::Panel(ConnectorError::Api("the panel gave no ID for the new user".into())))
    }

    pub async fn change_guest(&self, server_identifier: &str, user: &str, rights: &[String]) -> Result<(), PanelError> {
        let path = guest_path(user)?;
        self.ask_client_api(Method::POST, server_identifier, &path, Some(json!({ "permissions": permissions(rights) }))).await?;
        Ok(())
    }

    /// Shuts a guest out. Fine if they weren't in any more.
    pub async fn dismiss_guest(&self, server_identifier: &str, user: &str) -> Result<(), PanelError> {
        match self.ask_client_api(Method::DELETE, server_identifier, &guest_path(user)?, None).await {
            Ok(_) | Err(PanelError::NotFound) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The latest entries of the panel's log for a server.
    pub async fn panel_events(&self, server_identifier: &str) -> Result<Vec<PanelEvent>, PanelError> {
        let answer = self
            .ask_client_api(Method::GET, server_identifier, "/activity?sort=-timestamp&per_page=50&include=actor", None)
            .await?;
        Ok(answer.get("data").and_then(Value::as_array).into_iter().flatten().filter_map(event).collect())
    }
}

fn guest_path(user: &str) -> Result<String, PanelError> {
    match user.len() == 36 && user.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        true => Ok(format!("/users/{user}")),
        false => Err(PanelError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_never_reach_further_than_their_part() {
        let all: Vec<String> = RIGHTS.iter().map(|(name, _)| name.to_string()).collect();
        let keys = permissions(&all);
        assert!(!keys.iter().any(|k| k.starts_with("user.") || k.starts_with("settings.") || *k == "backup.delete"), "{keys:?}");
        assert_eq!(permissions(&["schedules".into(), "everything".into()]).len(), 4);
        assert!(permissions(&[]).is_empty());
    }

    #[test]
    fn values_of_variables_are_left_out() {
        let row = json!({ "attributes": {
            "id": "a1", "event": "server:startup.edit", "is_api": false, "timestamp": "2026-12-01T10:00:00+00:00",
            "properties": { "variable": "RCON_PASSWORD", "old": "hunter2", "new": "hunter3" },
            "relationships": { "actor": { "object": "user", "attributes": { "username": "kim", "email": "kim@example.com" } } },
        } });
        let e = event(&row).unwrap();
        assert_eq!((e.what.as_deref(), e.by.as_deref()), (Some("RCON_PASSWORD"), Some("kim@example.com")));
        assert!(guest_path("../../admin").is_err());
    }
}
