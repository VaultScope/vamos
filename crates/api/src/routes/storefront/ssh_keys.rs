//! The SSH keys and start scripts a customer keeps. Both are chosen from when a server is ordered or a key is needed.

use axum::extract::{Path, State};
use axum::Json;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_common::crypto::{decrypt_secret_string, encrypt_secret_string};

use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::{ErrorResponse, OkResponse};
use crate::state::AppState;

const MOST_KEYS: i64 = 50;
const MOST_SCRIPTS: i64 = 20;
/// What Hetzner takes as user data.
const LONGEST_SCRIPT: usize = 32 * 1024;

pub fn keys() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_ssh_keys, add_ssh_key)).routes(routes!(rename_ssh_key, delete_ssh_key))
}

pub fn scripts() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_scripts, add_script)).routes(routes!(change_script, delete_script))
}

/// A public key, read and checked.
pub(crate) struct PublicKey {
    /// The line without options, with its comment.
    pub line: String,
    pub kind: String,
    pub comment: Option<String>,
    /// As `ssh-keygen -lf` prints it: `SHA256:...`
    pub fingerprint: String,
}

/// Reads one line in the format of `~/.ssh/authorized_keys`, without options in front of the key.
pub(crate) fn read_key(line: &str) -> Option<PublicKey> {
    const KINDS: [&str; 7] = [
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ];
    let mut parts = line.trim().splitn(3, char::is_whitespace);
    let (kind, body) = (parts.next()?, parts.next()?);
    if !KINDS.contains(&kind) || body.len() > 4096 {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(body).ok()?;
    // The kind stands inside the key once more, with its length in front.
    let length = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    if bytes.get(4..4 + length)? != kind.as_bytes() || bytes.len() < 4 + length + 32 {
        return None;
    }
    let comment: String = parts.next().unwrap_or("").chars().filter(|c| !c.is_control()).take(100).collect();
    let comment = Some(comment.trim().to_string()).filter(|c| !c.is_empty());
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&bytes));
    Some(PublicKey {
        line: match &comment {
            Some(c) => format!("{kind} {body} {c}"),
            None => format!("{kind} {body}"),
        },
        kind: kind.to_string(),
        comment,
        fingerprint: format!("SHA256:{digest}"),
    })
}

/// Reads a key somebody pasted, and says what is wrong with it.
pub(crate) fn pasted_key(line: &str) -> Result<PublicKey, ApiError> {
    if line.contains("PRIVATE KEY") {
        return Err(ApiError::BadRequest(
            "That is a private key, which should never leave your computer. Paste the public one: the file that ends in .pub.".into(),
        ));
    }
    read_key(line).ok_or_else(|| ApiError::BadRequest("That isn't a public SSH key. It is one line that begins with ssh-ed25519 or ssh-rsa.".into()))
}

/// The keys with these ids, as lines. An id of somebody else is refused.
pub(crate) async fn chosen_keys(state: &AppState, customer: Uuid, ids: &[Uuid]) -> Result<Vec<String>, ApiError> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let lines: Vec<String> = sqlx::query_scalar("SELECT public_key FROM customer_ssh_keys WHERE customer_id = $1 AND id = ANY($2) ORDER BY created_at")
        .bind(customer)
        .bind(&ids)
        .fetch_all(&state.db)
        .await?;
    if lines.len() != ids.len() {
        return Err(no_key());
    }
    Ok(lines)
}

/// The text of a start script.
pub(crate) async fn chosen_script(state: &AppState, customer: Uuid, id: Uuid) -> Result<String, ApiError> {
    let stored: Option<String> = sqlx::query_scalar("SELECT content FROM customer_scripts WHERE id = $1 AND customer_id = $2").bind(id).bind(customer).fetch_optional(&state.db).await?;
    open(state, &stored.ok_or_else(no_script)?)
}

fn open(state: &AppState, stored: &str) -> Result<String, ApiError> {
    decrypt_secret_string(&state.config.encryption_key_bytes(), stored).map_err(|e| ApiError::Internal(format!("start script: {e}")))
}

fn no_key() -> ApiError {
    ApiError::NotFound("This SSH key doesn't exist any more.".into())
}

fn no_script() -> ApiError {
    ApiError::NotFound("This start script doesn't exist any more.".into())
}

fn name_of(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("Give it a name of up to 60 characters.".into()));
    }
    Ok(name.to_string())
}

/// What cloud-init understands. Anything else would be ignored by the server without a word.
fn script_of(raw: &str) -> Result<String, ApiError> {
    let text = raw.replace("\r\n", "\n");
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.len() > LONGEST_SCRIPT {
        return Err(ApiError::BadRequest("A start script can have 32 KB at most.".into()));
    }
    let first = text.lines().next().unwrap_or("").trim_end();
    if !(first == "#cloud-config" || first.starts_with("#!") || first == "#include" || first == "## template: jinja") {
        return Err(ApiError::BadRequest("A start script begins with #cloud-config or #!/bin/bash.".into()));
    }
    Ok(format!("{text}\n"))
}

#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
pub(crate) struct SshKey {
    id: Uuid,
    name: String,
    /// The public key, one line.
    public_key: String,
    fingerprint: String,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct NewSshKey {
    /// Left out, it is called what stands behind the key.
    name: Option<String>,
    public_key: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = RenameSshKey)]
pub(crate) struct NewName {
    name: String,
}

/// The saved SSH keys.
#[utoipa::path(get, path = "/", tag = "Storefront SSH Keys", security(("bearer_auth" = [])), responses((status = 200, body = Vec<SshKey>)))]
pub(crate) async fn list_ssh_keys(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Vec<SshKey>>, ApiError> {
    let all = sqlx::query_as("SELECT id, name, public_key, fingerprint, created_at FROM customer_ssh_keys WHERE customer_id = $1 ORDER BY lower(name), created_at")
        .bind(auth.0.sub)
        .fetch_all(&state.db)
        .await?;
    Ok(Json(all))
}

/// Saves a public SSH key. That alone opens no server.
#[utoipa::path(
    post,
    path = "/",
    tag = "Storefront SSH Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = NewSshKey,
    responses((status = 200, body = SshKey), (status = 400, description = "Not a public key, or saved already", body = ErrorResponse))
)]
pub(crate) async fn add_ssh_key(auth: AuthCustomer, State(state): State<AppState>, Json(payload): Json<NewSshKey>) -> Result<Json<SshKey>, ApiError> {
    let key = pasted_key(&payload.public_key)?;
    let name = match payload.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => name_of(name)?,
        None => key.comment.clone().unwrap_or_else(|| key.kind.clone()).chars().take(60).collect(),
    };
    let made: Option<SshKey> = sqlx::query_as(
        "INSERT INTO customer_ssh_keys (id, customer_id, name, public_key, fingerprint)
         SELECT $1, $2, $3, $4, $5 WHERE (SELECT count(*) FROM customer_ssh_keys WHERE customer_id = $2) < $6
         ON CONFLICT (customer_id, fingerprint) DO NOTHING RETURNING id, name, public_key, fingerprint, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(auth.0.sub)
    .bind(&name)
    .bind(&key.line)
    .bind(&key.fingerprint)
    .bind(MOST_KEYS)
    .fetch_optional(&state.db)
    .await?;
    let Some(made) = made else {
        let known: Option<String> = sqlx::query_scalar("SELECT name FROM customer_ssh_keys WHERE customer_id = $1 AND fingerprint = $2").bind(auth.0.sub).bind(&key.fingerprint).fetch_optional(&state.db).await?;
        return Err(ApiError::BadRequest(if known.is_some() { "You have saved this key already.".into() } else { "You can save 50 SSH keys at most.".into() }));
    };
    by_customer(&state, &auth.0, "security", "ssh_key_added", &made.name, format!("Saved the SSH key \"{}\" ({})", made.name, made.fingerprint));
    Ok(Json(made))
}

/// Gives a saved SSH key another name.
#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Storefront SSH Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "ID of the key")),
    request_body = NewName,
    responses((status = 200, body = OkResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn rename_ssh_key(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>, Json(payload): Json<NewName>) -> Result<Json<OkResponse>, ApiError> {
    let done = sqlx::query("UPDATE customer_ssh_keys SET name = $3 WHERE id = $1 AND customer_id = $2").bind(id).bind(auth.0.sub).bind(name_of(&payload.name)?).execute(&state.db).await?;
    if done.rows_affected() == 0 {
        return Err(no_key());
    }
    Ok(Json(OkResponse { ok: true }))
}

/// Forgets a saved SSH key. Servers and storage that have it keep it.
#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront SSH Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "ID of the key")),
    responses((status = 200, body = OkResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn delete_ssh_key(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let name: String = sqlx::query_scalar("DELETE FROM customer_ssh_keys WHERE id = $1 AND customer_id = $2 RETURNING name").bind(id).bind(auth.0.sub).fetch_optional(&state.db).await?.ok_or_else(no_key)?;
    by_customer(&state, &auth.0, "security", "ssh_key_removed", &name, format!("Removed the SSH key \"{name}\""));
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct Script {
    id: Uuid,
    name: String,
    content: String,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct NewScript {
    name: String,
    /// Cloud-init (`#cloud-config`) or a shell script (`#!/bin/bash`), up to 32 KB.
    content: String,
}

/// The saved start scripts. A new VPS runs one when it starts for the first time.
#[utoipa::path(get, path = "/", tag = "Storefront SSH Keys", security(("bearer_auth" = [])), responses((status = 200, body = Vec<Script>)))]
pub(crate) async fn list_scripts(auth: AuthCustomer, State(state): State<AppState>) -> Result<Json<Vec<Script>>, ApiError> {
    let all: Vec<(Uuid, String, String, DateTime<Utc>)> = sqlx::query_as("SELECT id, name, content, updated_at FROM customer_scripts WHERE customer_id = $1 ORDER BY lower(name), created_at")
        .bind(auth.0.sub)
        .fetch_all(&state.db)
        .await?;
    // Our support sees that there are some, but not what they say.
    let hidden = crate::auth::is_impersonated_session(&auth.0);
    all.into_iter()
        .map(|(id, name, stored, updated_at)| Ok(Script { id, name, content: if hidden { String::new() } else { open(&state, &stored)? }, updated_at }))
        .collect::<Result<_, ApiError>>()
        .map(Json)
}

/// Saves a start script.
#[utoipa::path(
    post,
    path = "/",
    tag = "Storefront SSH Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    request_body = NewScript,
    responses((status = 200, body = Script), (status = 400, description = "Not a script cloud-init understands", body = ErrorResponse))
)]
pub(crate) async fn add_script(auth: AuthCustomer, State(state): State<AppState>, Json(payload): Json<NewScript>) -> Result<Json<Script>, ApiError> {
    let (name, content) = (name_of(&payload.name)?, script_of(&payload.content)?);
    let sealed = encrypt_secret_string(&state.config.encryption_key_bytes(), &content).map_err(|e| ApiError::Internal(format!("start script: {e}")))?;
    let made: Option<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        "INSERT INTO customer_scripts (id, customer_id, name, content)
         SELECT $1, $2, $3, $4 WHERE (SELECT count(*) FROM customer_scripts WHERE customer_id = $2) < $5 RETURNING id, updated_at",
    )
    .bind(Uuid::now_v7())
    .bind(auth.0.sub)
    .bind(&name)
    .bind(sealed)
    .bind(MOST_SCRIPTS)
    .fetch_optional(&state.db)
    .await?;
    let (id, updated_at) = made.ok_or_else(|| ApiError::BadRequest("You can save 20 start scripts at most.".into()))?;
    by_customer(&state, &auth.0, "account", "script_added", &name, format!("Saved the start script \"{name}\""));
    Ok(Json(Script { id, name, content, updated_at }))
}

/// Changes a start script. Servers that have run it stay as they are.
#[utoipa::path(
    put,
    path = "/{id}",
    tag = "Storefront SSH Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "ID of the script")),
    request_body = NewScript,
    responses((status = 200, body = OkResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn change_script(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>, Json(payload): Json<NewScript>) -> Result<Json<OkResponse>, ApiError> {
    let sealed = encrypt_secret_string(&state.config.encryption_key_bytes(), &script_of(&payload.content)?).map_err(|e| ApiError::Internal(format!("start script: {e}")))?;
    let done = sqlx::query("UPDATE customer_scripts SET name = $3, content = $4, updated_at = now() WHERE id = $1 AND customer_id = $2")
        .bind(id)
        .bind(auth.0.sub)
        .bind(name_of(&payload.name)?)
        .bind(sealed)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(no_script());
    }
    Ok(Json(OkResponse { ok: true }))
}

/// Deletes a start script.
#[utoipa::path(
    delete,
    path = "/{id}",
    tag = "Storefront SSH Keys",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "ID of the script")),
    responses((status = 200, body = OkResponse), (status = 404, body = ErrorResponse))
)]
pub(crate) async fn delete_script(auth: AuthCustomer, State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<OkResponse>, ApiError> {
    let name: String = sqlx::query_scalar("DELETE FROM customer_scripts WHERE id = $1 AND customer_id = $2 RETURNING name").bind(id).bind(auth.0.sub).fetch_optional(&state.db).await?.ok_or_else(no_script)?;
    by_customer(&state, &auth.0, "account", "script_removed", &name, format!("Deleted the start script \"{name}\""));
    Ok(Json(OkResponse { ok: true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_are_what_cloud_init_runs() {
        assert_eq!(script_of("\u{feff}#cloud-config\r\npackages: [nginx]\r\n").unwrap(), "#cloud-config\npackages: [nginx]\n");
        assert!(script_of("#!/bin/bash\napt update").is_ok());
        for wrong in ["", "packages: [nginx]", "# cloud-config\na: b", "#cloud-configs"] {
            assert!(script_of(wrong).is_err(), "{wrong}");
        }
        assert!(script_of(&format!("#!/bin/sh\n{}", "a".repeat(LONGEST_SCRIPT))).is_err());
        assert!(name_of(" web ").is_ok() && name_of(" ").is_err() && name_of("a\nb").is_err());
    }
}
