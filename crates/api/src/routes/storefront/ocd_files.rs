//! The files of OCD apps and game servers, and commands to their console.
//!
//! Files hold passwords and other people's data, so API keys need `ocd:manage` even to look, and
//! support sessions see none of it.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use vaultscope_connectors::ocd_files::{clean_path, is_file_name, ServerFile};
use vaultscope_connectors::ocd_live::PanelError;

use super::ocd::require_running_ocd_service;
use super::ocd_backups::managed_server;
use super::ocd_usage::managed_server_id;
use crate::activity::by_customer;
use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::OkResponse;
use crate::state::AppState;

/// The largest text the editor opens.
const MOST_TEXT: usize = 1024 * 1024;
/// The largest file that can be saved or uploaded from here.
const MOST_UPLOAD: usize = 20 * 1024 * 1024;
const MOST_NAMES: usize = 200;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(read_instance_file, write_instance_file))
        .layer(DefaultBodyLimit::max(MOST_UPLOAD))
        .routes(routes!(list_instance_files))
        .routes(routes!(create_instance_folder))
        .routes(routes!(rename_instance_file))
        .routes(routes!(delete_instance_files))
        .routes(routes!(compress_instance_files))
        .routes(routes!(extract_instance_file))
        .routes(routes!(create_file_download_link))
        .routes(routes!(send_instance_command))
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InstanceFile {
    name: String,
    folder: bool,
    /// Leads to another file or folder.
    link: bool,
    size_bytes: i64,
    /// Whether it can be opened as text.
    editable: bool,
    /// Whether it can be unpacked.
    archive: bool,
    changed_at: Option<String>,
}

fn is_archive(name: &str) -> bool {
    let name = name.to_lowercase();
    [".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar.zst", ".rar", ".7z", ".gz"].iter().any(|end| name.ends_with(end))
}

/// Text by its type, small enough for the editor. Nodes call many text files `inode/x-empty` or
/// `application/json`.
fn is_editable(f: &ServerFile) -> bool {
    let kind = f.mimetype.split(';').next().unwrap_or("").trim();
    f.is_file
        && f.size as u64 <= MOST_TEXT as u64
        && (kind.starts_with("text/")
            || matches!(
                kind,
                "" | "inode/x-empty" | "application/json" | "application/xml" | "application/javascript" | "application/x-yaml"
                    | "application/toml" | "application/x-sh" | "application/x-shellscript" | "application/sql" | "application/x-php"
            ))
}

impl From<ServerFile> for InstanceFile {
    fn from(f: ServerFile) -> Self {
        Self {
            editable: is_editable(&f),
            archive: f.is_file && is_archive(&f.name),
            folder: !f.is_file,
            link: f.is_symlink,
            size_bytes: if f.is_file { f.size } else { 0 },
            changed_at: f.modified_at,
            name: f.name,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct InstanceFiles {
    directory: String,
    /// Folders first, then files, each by name.
    files: Vec<InstanceFile>,
    /// Why there are none to manage: `own_server`, `not_set_up` or `unreachable`, as for backups.
    unavailable: Option<&'static str>,
}

pub(super) fn explain(e: PanelError, what: &str) -> ApiError {
    match e {
        PanelError::NotConfigured => ApiError::BadRequest("Files aren't available for this server yet.".into()),
        PanelError::Refused => {
            tracing::error!("The panel refused the client API key ({what}): it has to belong to an administrator.");
            ApiError::BadRequest("Files aren't available right now. Please contact support.".into())
        }
        PanelError::NotFound => ApiError::NotFound("This file or folder doesn't exist any more.".into()),
        PanelError::Busy => ApiError::BadRequest(
            "The server is being installed or restored right now. Try again once that is done.".into(),
        ),
        PanelError::TooSoon { .. } => ApiError::BadRequest("That was too often in a short time. Try again in a minute.".into()),
        PanelError::Offline => ApiError::BadRequest("The server is off. Start it to send commands.".into()),
        PanelError::File(why) => {
            tracing::info!("The panel refused a file ({what}): {why}");
            ApiError::BadRequest("That isn't possible with this file or folder.".into())
        }
        PanelError::LimitReached => ApiError::BadRequest("The limit of this server is reached.".into()),
        PanelError::Panel(e) => {
            tracing::warn!("File request failed ({what}): {e}");
            ApiError::Connector(e)
        }
    }
}

fn path_of(text: &str) -> Result<String, ApiError> {
    clean_path(text).ok_or_else(|| ApiError::BadRequest("That isn't a path on this server.".into()))
}

fn file_of(text: &str) -> Result<String, ApiError> {
    path_of(text).and_then(|p| if p == "/" { Err(ApiError::BadRequest("Name a file.".into())) } else { Ok(p) })
}

fn name_of(name: &str) -> Result<&str, ApiError> {
    if is_file_name(name) { Ok(name) } else { Err(ApiError::BadRequest("A name can have up to 255 characters, without a slash.".into())) }
}

fn names_of(names: &[String]) -> Result<(), ApiError> {
    if names.is_empty() || names.len() > MOST_NAMES {
        return Err(ApiError::BadRequest(format!("Choose between 1 and {MOST_NAMES} files.")));
    }
    names.iter().try_for_each(|n| name_of(n).map(|_| ()))
}

/// `"a.txt"`, or `3 files`: for the list of what happened.
fn counted(names: &[String]) -> String {
    match names {
        [one] => format!("\"{one}\""),
        more => format!("{} files", more.len()),
    }
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct InFolder {
    /// Left out: the folder the server starts in.
    #[serde(default)]
    directory: String,
}

/// What is in a folder of an app or game server.
#[utoipa::path(
    get,
    path = "/instances/{id}/files",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), InFolder),
    responses((status = 200, description = "Files and folders", body = InstanceFiles))
)]
pub(crate) async fn list_instance_files(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<InFolder>,
) -> Result<Json<InstanceFiles>, ApiError> {
    let directory = path_of(&query.directory)?;
    let none = |directory, why| Ok(Json(InstanceFiles { directory, files: vec![], unavailable: Some(why) }));
    let (srv, _) = require_running_ocd_service(&state.db, id, auth.0.sub).await?;
    let engine = state.config.ocd_engine_connector(Some(&state.db)).await;
    if managed_server_id(&engine, &srv).is_none() {
        return none(directory, "own_server");
    }
    if !engine.can_manage_backups() {
        return none(directory, "not_set_up");
    }
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    match engine.list_files(&identifier, &directory).await {
        Ok(files) => Ok(Json(InstanceFiles { directory, files: files.into_iter().map(Into::into).collect(), unavailable: None })),
        Err(PanelError::Refused) => {
            tracing::error!("The panel refused the client API key: it has to belong to an administrator.");
            none(directory, "not_set_up")
        }
        Err(PanelError::Panel(e)) => {
            tracing::warn!("Files of {} are not available: {e}", srv.id);
            none(directory, "unreachable")
        }
        Err(e) => Err(explain(e, "list")),
    }
}

#[derive(Deserialize, IntoParams)]
pub(crate) struct OneFile {
    path: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct FileText {
    path: String,
    text: String,
}

/// The text of a file, up to 1 MiB.
#[utoipa::path(
    get,
    path = "/instances/{id}/files/content",
    tag = "Storefront OCD",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), OneFile),
    responses((status = 200, description = "The text", body = FileText))
)]
pub(crate) async fn read_instance_file(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<OneFile>,
) -> Result<Json<FileText>, ApiError> {
    let path = file_of(&query.path)?;
    let (engine, _, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let bytes = engine.read_file(&identifier, &path).await.map_err(|e| explain(e, "read"))?;
    if bytes.len() > MOST_TEXT {
        return Err(ApiError::BadRequest("This file is too large to edit here. Download it instead.".into()));
    }
    let text = String::from_utf8(bytes)
        .ok()
        .filter(|t| !t.contains('\0'))
        .ok_or_else(|| ApiError::BadRequest("This isn't a text file. Download it instead.".into()))?;
    Ok(Json(FileText { path, text }))
}

/// Saves a file, or uploads one, up to 20 MiB. The body is the content as it is.
#[utoipa::path(
    put,
    path = "/instances/{id}/files/content",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID"), OneFile),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 200, description = "Saved", body = OkResponse))
)]
pub(crate) async fn write_instance_file(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<OneFile>,
    body: Bytes,
) -> Result<Json<OkResponse>, ApiError> {
    let path = file_of(&query.path)?;
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.write_file(&identifier, &path, body.to_vec()).await.map_err(|e| explain(e, "write"))?;
    by_customer(&state, &auth.0, "services", "file_saved", srv.id, format!("Saved \"{path}\" on \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct NewFolder {
    #[serde(default)]
    directory: String,
    name: String,
}

#[utoipa::path(
    post,
    path = "/instances/{id}/files/folder",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewFolder,
    responses((status = 200, description = "The folder is there", body = OkResponse))
)]
pub(crate) async fn create_instance_folder(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<NewFolder>,
) -> Result<Json<OkResponse>, ApiError> {
    let (directory, name) = (path_of(&payload.directory)?, name_of(payload.name.trim())?);
    let (engine, _, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.create_folder(&identifier, &directory, name).await.map_err(|e| explain(e, "folder"))?;
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Deserialize, ToSchema)]
#[schema(as = RenameFile)]
pub(crate) struct NewName {
    #[serde(default)]
    directory: String,
    from: String,
    to: String,
}

#[utoipa::path(
    post,
    path = "/instances/{id}/files/rename",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewName,
    responses((status = 200, description = "Renamed", body = OkResponse))
)]
pub(crate) async fn rename_instance_file(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<NewName>,
) -> Result<Json<OkResponse>, ApiError> {
    let (directory, from, to) = (path_of(&payload.directory)?, name_of(&payload.from)?, name_of(payload.to.trim())?);
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.rename_file(&identifier, &directory, from, to).await.map_err(|e| explain(e, "rename"))?;
    by_customer(&state, &auth.0, "services", "file_renamed", srv.id, format!("Renamed \"{from}\" to \"{to}\" on \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct SomeFiles {
    #[serde(default)]
    directory: String,
    /// Names in this folder, up to 200.
    names: Vec<String>,
}

/// Deletes files and folders for good.
#[utoipa::path(
    post,
    path = "/instances/{id}/files/delete",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SomeFiles,
    responses((status = 200, description = "Deleted", body = OkResponse))
)]
pub(crate) async fn delete_instance_files(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<SomeFiles>,
) -> Result<Json<OkResponse>, ApiError> {
    let directory = path_of(&payload.directory)?;
    names_of(&payload.names)?;
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.delete_files(&identifier, &directory, &payload.names).await.map_err(|e| explain(e, "delete"))?;
    let what = counted(&payload.names);
    by_customer(&state, &auth.0, "services", "files_deleted", srv.id, format!("Deleted {what} in \"{directory}\" on \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

/// Packs files and folders into an archive in the same folder.
#[utoipa::path(
    post,
    path = "/instances/{id}/files/compress",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = SomeFiles,
    responses((status = 200, description = "The archive is there", body = OkResponse))
)]
pub(crate) async fn compress_instance_files(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<SomeFiles>,
) -> Result<Json<OkResponse>, ApiError> {
    let directory = path_of(&payload.directory)?;
    names_of(&payload.names)?;
    let (engine, _, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.compress_files(&identifier, &directory, &payload.names).await.map_err(|e| explain(e, "compress"))?;
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct OneArchive {
    #[serde(default)]
    directory: String,
    name: String,
}

/// Unpacks an archive into its folder. Files of the same name are replaced.
#[utoipa::path(
    post,
    path = "/instances/{id}/files/extract",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = OneArchive,
    responses((status = 200, description = "Unpacked", body = OkResponse))
)]
pub(crate) async fn extract_instance_file(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<OneArchive>,
) -> Result<Json<OkResponse>, ApiError> {
    let (directory, name) = (path_of(&payload.directory)?, name_of(&payload.name)?);
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.extract_file(&identifier, &directory, name).await.map_err(|e| explain(e, "extract"))?;
    by_customer(&state, &auth.0, "services", "file_extracted", srv.id, format!("Unpacked \"{name}\" on \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

#[derive(Serialize, ToSchema)]
pub(crate) struct FileDownload {
    /// Works once and only for some minutes.
    url: String,
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct WhichFile {
    path: String,
}

/// An address to download a file from.
#[utoipa::path(
    post,
    path = "/instances/{id}/files/download-link",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = WhichFile,
    responses((status = 200, description = "One-time download address", body = FileDownload))
)]
pub(crate) async fn create_file_download_link(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<WhichFile>,
) -> Result<Json<FileDownload>, ApiError> {
    let path = file_of(&payload.path)?;
    let (engine, _, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    let url = engine.file_download_url(&identifier, &path).await.map_err(|e| explain(e, "download"))?;
    Ok(Json(FileDownload { url }))
}

#[derive(Deserialize, ToSchema)]
pub(crate) struct NewCommand {
    /// One line, up to 1000 characters.
    command: String,
}

/// Types a line into the console of a running server. What it answers stands in the log.
#[utoipa::path(
    post,
    path = "/instances/{id}/command",
    tag = "Storefront OCD",
    security(("bearer_auth" = []), ("csrf_token" = [])),
    params(("id" = Uuid, Path, description = "Service ID")),
    request_body = NewCommand,
    responses((status = 200, description = "Sent", body = OkResponse))
)]
pub(crate) async fn send_instance_command(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(payload): Json<NewCommand>,
) -> Result<Json<OkResponse>, ApiError> {
    let command = payload.command.trim();
    if command.is_empty() || command.chars().count() > 1000 || command.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("A command is one line with up to 1000 characters.".into()));
    }
    let (engine, srv, _, identifier) = managed_server(&state, auth.0.sub, id).await?;
    engine.send_command(&identifier, command).await.map_err(|e| explain(e, "command"))?;
    // Not the command itself: some have passwords in them.
    by_customer(&state, &auth.0, "services", "command_sent", srv.id, format!("Sent a command to \"{}\"", srv.name));
    Ok(Json(OkResponse { ok: true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, mimetype: &str, size: i64) -> InstanceFile {
        ServerFile { name: name.into(), size, is_file: true, is_symlink: false, mimetype: mimetype.into(), modified_at: None }.into()
    }

    #[test]
    fn small_text_files_can_be_edited_and_archives_unpacked() {
        assert!(file("server.properties", "text/plain; charset=utf-8", 1200).editable);
        assert!(file("ops.json", "application/json", 2).editable);
        assert!(!file("latest.log", "text/plain", 5_000_000).editable);
        assert!(!file("paper.jar", "application/java-archive", 100).editable);
        assert!(file("World.TAR.GZ", "application/gzip", 9).archive);
        assert!(!file("zip.txt", "text/plain", 9).archive);
    }

    #[test]
    fn odd_paths_and_names_are_refused() {
        assert!(path_of("../x").is_err() && file_of("/").is_err() && file_of("a.txt").is_ok());
        assert!(names_of(&[]).is_err() && names_of(&["a/b".into()]).is_err() && names_of(&["a".into()]).is_ok());
    }
}
