//! Environment variables of the customer's own, such as `DISCORD_TOKEN`, for apps that run their code.
//!
//! The panel hands a container only the variables its egg knows. The others are kept in a file on the
//! server, which the start command reads before anything else.

use std::collections::{BTreeMap, HashSet};

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::egg_env::egg_variables;
use vaultscope_connectors::ocd_live::PanelError;

use super::ocd::{is_disallowed_ocd_env_key, require_running_ocd_service};
use super::ocd_backups::managed_server;
use super::ocd_files::explain;
use super::ocd_startup::{container, environment};
use super::ocd_usage::managed_server_id;
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::OkResponse;
use crate::state::AppState;

const FILE: &str = ".vs-variables";
/// Goes before the start command. The images run that with `eval`, so what is set here reaches the app.
/// No double braces and no backslashes: the images replace those.
pub(crate) const LOAD: &str = "if [ -f .vs-variables ]; then set -a; . ./.vs-variables; set +a; fi; ";
const MOST: usize = 64;
const MOST_VALUE: usize = 8192;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_own_variables, set_own_variables))
}

#[derive(Debug, Default, Serialize, ToSchema)]
pub(crate) struct OwnVariables {
    /// Name and value of each.
    variables: BTreeMap<String, String>,
    /// Why there are none to manage: `not_for_this_app` for ready-made apps and games, `changed_by_hand` if
    /// `.vs-variables` can't be read any more, or `own_server`, `not_set_up` or `unreachable`, as for files.
    unavailable: Option<&'static str>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct SetOwnVariables {
    /// Name and value, at most 64. Replaces the whole set. Settings of the app itself are not accepted.
    variables: BTreeMap<String, String>,
}

/// As a shell reads it back unchanged.
fn write(variables: &BTreeMap<String, String>) -> String {
    let mut text = String::from("# Written by the VaultScope dashboard (Settings, Your own variables). Change them there.\n");
    for (name, value) in variables {
        text += &format!("{name}='{}'\n", value.replace('\'', r"'\''"));
    }
    text
}

/// Reads what `write` wrote, and simple lines that someone added by hand. `None` if there is anything else.
fn read(text: &str) -> Option<BTreeMap<String, String>> {
    let mut found = BTreeMap::new();
    let mut rest = text;
    while !rest.is_empty() {
        if rest.starts_with('#') || rest.starts_with('\n') {
            rest = rest.split_once('\n').map_or("", |(_, next)| next);
            continue;
        }
        let (name, mut left) = rest.strip_prefix("export ").unwrap_or(rest).split_once('=')?;
        if is_disallowed_ocd_env_key(name) || name.trim() != name {
            return None;
        }
        let mut value = String::new();
        loop {
            if let Some(quoted) = left.strip_prefix('\'') {
                let (part, next) = quoted.split_once('\'')?;
                value += part;
                left = next;
            } else if let Some(next) = left.strip_prefix(r"\'") {
                value.push('\'');
                left = next;
            } else if left.is_empty() || left.starts_with('\n') {
                break;
            } else {
                let c = left.chars().next().filter(|c| c.is_alphanumeric() || "_-./:@%+,=".contains(*c))?;
                value.push(c);
                left = &left[c.len_utf8()..];
            }
        }
        found.insert(name.to_string(), value);
        rest = left;
    }
    Some(found)
}

/// Names that would break the start command instead of reaching the app.
fn is_of_the_shell(name: &str) -> bool {
    matches!(name, "IFS" | "PWD" | "OLDPWD" | "UID" | "EUID" | "PPID" | "BASHOPTS" | "SHELLOPTS" | "BASH_ENV" | "BASH_VERSINFO")
}

fn check(variables: &BTreeMap<String, String>, of_the_app: &HashSet<String>) -> Result<(), String> {
    if variables.len() > MOST {
        return Err(format!("At most {MOST} variables are possible."));
    }
    for (name, value) in variables {
        if of_the_app.contains(name) {
            return Err(format!("{name} is a setting of this app. Change it with the app's other settings."));
        }
        if is_disallowed_ocd_env_key(name) || is_of_the_shell(name) {
            return Err(format!("\"{name}\" can't be used as a name. Letters, digits and _ are possible, up to 64, and not a digit first. Some names are reserved."));
        }
        if value.len() > MOST_VALUE {
            return Err(format!("The value of {name} is longer than {MOST_VALUE} characters."));
        }
        if value.contains('\0') {
            return Err(format!("The value of {name} contains a character that isn't possible."));
        }
    }
    Ok(())
}

async fn runs_own_code(state: &AppState, slug: Option<&str>) -> Result<bool, ApiError> {
    let category: Option<String> = sqlx::query_scalar("SELECT category FROM ocd_app_templates WHERE slug = $1").bind(slug).fetch_optional(&state.db).await?;
    Ok(category.as_deref() == Some("Developer Runtimes"))
}

/// The variables a customer added to an app that runs their own code.
#[utoipa::path(
    get,
    path = "/instances/{id}/variables",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    responses((status = 200, body = OwnVariables))
)]
pub(crate) async fn get_own_variables(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OwnVariables>, ApiError> {
    let none = |why| Ok(Json(OwnVariables { unavailable: Some(why), ..Default::default() }));
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    if !runs_own_code(&state, srv.ocd_template_slug.as_deref()).await? {
        return none("not_for_this_app");
    }
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if managed_server_id(&engine, &srv).is_none() {
        return none("own_server");
    }
    if !engine.can_manage_backups() {
        return none("not_set_up");
    }
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    match engine.read_file(&identifier, FILE).await {
        Ok(bytes) => match std::str::from_utf8(&bytes).ok().and_then(read) {
            Some(variables) => Ok(Json(OwnVariables { variables, unavailable: None })),
            None => none("changed_by_hand"),
        },
        Err(PanelError::NotFound) => Ok(Json(OwnVariables::default())),
        Err(PanelError::Refused) => {
            tracing::error!("The panel refused the client API key: it has to belong to an administrator.");
            none("not_set_up")
        }
        Err(PanelError::Panel(e)) => {
            tracing::warn!("Variables of {} are not available: {e}", srv.id);
            none("unreachable")
        }
        Err(e) => Err(explain(e, "variables")),
    }
}

/// Sets the customer's own variables. They take effect with the next start.
#[utoipa::path(
    put,
    path = "/instances/{id}/variables",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SetOwnVariables,
    responses((status = 200, description = "Saved", body = OkResponse), (status = 400, body = crate::openapi::ErrorResponse))
)]
pub(crate) async fn set_own_variables(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<SetOwnVariables>,
) -> Result<Json<OkResponse>, ApiError> {
    let (engine, srv, server, identifier) = managed_server(&state, auth.0.sub, id).await?;
    if !runs_own_code(&state, srv.ocd_template_slug.as_deref()).await? {
        return Err(ApiError::BadRequest("Only apps that run your own code take variables of your own.".into()));
    }
    let now = engine.get_server(server).await?;
    if now.status.as_ref().and_then(Value::as_str).is_some() {
        return Err(explain(PanelError::Busy, "variables"));
    }
    let of_the_app = egg_variables(&engine.get_egg_raw_with_variables(now.egg).await?).into_iter().map(|v| v.env_variable).collect();
    check(&payload.variables, &of_the_app).map_err(ApiError::BadRequest)?;

    // What someone wrote there by hand is not lost to a save from here.
    let before = match engine.read_file(&identifier, FILE).await {
        Ok(bytes) => Some(std::str::from_utf8(&bytes).ok().and_then(read).ok_or_else(|| {
            ApiError::BadRequest(format!("{FILE} was changed by hand and can't be read here. Correct or delete it under Files."))
        })?),
        Err(PanelError::NotFound) => None,
        Err(e) => return Err(explain(e, "variables")),
    };
    // The command first: without the file it does nothing, but a file that nobody reads would look saved.
    let command = container(&now, "startup_command").ok_or_else(|| ApiError::Internal(format!("server {server} has no start command")))?;
    if !payload.variables.is_empty() && !command.starts_with(LOAD) {
        let set = engine.update_server_startup(server, Some(&format!("{LOAD}{command}")), &environment(&now), now.egg, None).await?;
        if !container(&set, "startup_command").is_some_and(|c| c.starts_with(LOAD)) {
            return Err(ApiError::Internal(format!("the panel did not take the start command of server {server}")));
        }
    }
    if payload.variables.is_empty() {
        if before.is_some() {
            engine.delete_files(&identifier, "/", &[FILE.to_string()]).await.map_err(|e| explain(e, "variables"))?;
        }
    } else {
        engine.write_file(&identifier, FILE, write(&payload.variables).into_bytes()).await.map_err(|e| explain(e, "variables"))?;
    }
    by_customer(&state, &auth.0, "services", "variables_changed", id, format!("Changed the variables of \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(all: &[(&str, &str)]) -> BTreeMap<String, String> {
        all.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn values_come_back_as_they_were() {
        let all = map(&[("A", "it's $HOME `x` \"y\" \\ {{Z}} #"), ("B", "-----BEGIN-----\nab=\n-----END-----\n"), ("C", ""), ("D", "''"), ("E", "grün")]);
        assert_eq!(read(&write(&all)), Some(all));
        assert_eq!(write(&map(&[("A", "it's")])).lines().last(), Some(r"A='it'\''s'"));
    }

    #[test]
    fn takes_simple_lines_by_hand_and_gives_up_on_the_rest() {
        assert_eq!(read("export A=1\n\n# note\nB=https://x.test/?a=1"), None);
        assert_eq!(read("export A=1\n\n# note\nB=https://x.test/a"), Some(map(&[("A", "1"), ("B", "https://x.test/a")])));
        for bad in ["A='open\n", "A=$(id)\n", "A=\"x\"\n", "A=a b\n", "just text\n", "PATH='/x'\n", "A='1'\r\n"] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn refuses_names_that_belong_to_the_app_or_the_system() {
        let app = HashSet::from(["MAIN_FILE".to_string()]);
        assert!(check(&map(&[("DISCORD_TOKEN", "x"), ("TZ", "UTC")]), &app).is_ok());
        assert!(check(&map(&[("MAIN_FILE", "x")]), &app).unwrap_err().contains("setting of this app"));
        for name in ["PATH", "SERVER_PORT", "IFS", "1A", "A-B", "A B", ""] {
            assert!(check(&map(&[(name, "x")]), &app).is_err(), "{name}");
        }
        assert!(check(&(0..65).map(|n| (format!("V{n}"), String::new())).collect(), &app).is_err());
        assert!(check(&map(&[("A", &"x".repeat(8193))]), &app).is_err() && check(&map(&[("A", "a\0")]), &app).is_err());
    }
}
