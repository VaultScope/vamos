//! The files of OCD servers, and commands to their console, through the panel's client API.
//!
//! The panel and the node keep every path inside the server's own folder. Paths are checked here
//! all the same, so that nothing odd is sent on.

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ocd_engine::OcdEngine;
use crate::ocd_live::{ClientBody, PanelError};
use crate::ConnectorError;

/// A file or folder as the panel lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerFile {
    pub name: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub is_file: bool,
    #[serde(default)]
    pub is_symlink: bool,
    #[serde(default)]
    pub mimetype: String,
    #[serde(default)]
    pub modified_at: Option<String>,
}

/// `plugins//config.yml` becomes `/plugins/config.yml`. `None` if it leads out of the folder or
/// has something in it that no path needs.
pub fn clean_path(path: &str) -> Option<String> {
    if path.len() > 1000 || path.chars().any(char::is_control) {
        return None;
    }
    let mut out = String::new();
    for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." {
            return None;
        }
        out.push('/');
        out.push_str(part);
    }
    Some(if out.is_empty() { "/".into() } else { out })
}

/// One name, without a path.
pub fn is_file_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 255 && name != "." && name != ".." && !name.contains('/') && !name.chars().any(char::is_control)
}

fn refused(path: &str) -> PanelError {
    PanelError::File(format!("not a path: {path:?}"))
}

fn checked(path: &str) -> Result<String, PanelError> {
    clean_path(path).ok_or_else(|| refused(path))
}

fn all_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), PanelError> {
    match names.into_iter().find(|n| !is_file_name(n)) {
        Some(name) => Err(refused(name)),
        None => Ok(()),
    }
}

impl OcdEngine {
    async fn change_files(&self, method: Method, server: &str, what: &str, body: Value) -> Result<(), PanelError> {
        self.send_client_api(method, server, what, &[], Some(ClientBody::Json(body))).await.map(|_| ())
    }

    /// What is in a folder: folders first, then files, each by name.
    pub async fn list_files(&self, server: &str, directory: &str) -> Result<Vec<ServerFile>, PanelError> {
        let directory = checked(directory)?;
        let answer = self.send_client_api(Method::GET, server, "/files/list", &[("directory", &directory)], None).await?;
        let answer: Value = serde_json::from_slice(&answer).unwrap_or(Value::Null);
        let rows = answer
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| PanelError::Panel(ConnectorError::Api("unreadable list of files from the panel".into())))?;
        let mut files: Vec<ServerFile> = rows
            .iter()
            .filter_map(|row| row.get("attributes"))
            .filter_map(|f| serde_json::from_value(f.clone()).ok())
            .collect();
        files.sort_by_cached_key(|f| (f.is_file, f.name.to_lowercase()));
        Ok(files)
    }

    pub async fn read_file(&self, server: &str, path: &str) -> Result<Vec<u8>, PanelError> {
        let path = checked(path)?;
        self.send_client_api(Method::GET, server, "/files/contents", &[("file", &path)], None).await
    }

    /// Writes a file. Folders on the way to it are made.
    pub async fn write_file(&self, server: &str, path: &str, content: Vec<u8>) -> Result<(), PanelError> {
        let path = checked(path)?;
        self.send_client_api(Method::POST, server, "/files/write", &[("file", &path)], Some(ClientBody::Raw(content))).await.map(|_| ())
    }

    pub async fn create_folder(&self, server: &str, directory: &str, name: &str) -> Result<(), PanelError> {
        all_names([name])?;
        self.change_files(Method::POST, server, "/files/create-folder", json!({ "root": checked(directory)?, "name": name })).await
    }

    pub async fn rename_file(&self, server: &str, directory: &str, from: &str, to: &str) -> Result<(), PanelError> {
        all_names([from, to])?;
        let body = json!({ "root": checked(directory)?, "files": [{ "from": from, "to": to }] });
        self.change_files(Method::PUT, server, "/files/rename", body).await
    }

    pub async fn delete_files(&self, server: &str, directory: &str, names: &[String]) -> Result<(), PanelError> {
        all_names(names.iter().map(String::as_str))?;
        self.change_files(Method::POST, server, "/files/delete", json!({ "root": checked(directory)?, "files": names })).await
    }

    /// Packs files into an archive beside them.
    pub async fn compress_files(&self, server: &str, directory: &str, names: &[String]) -> Result<(), PanelError> {
        all_names(names.iter().map(String::as_str))?;
        self.change_files(Method::POST, server, "/files/compress", json!({ "root": checked(directory)?, "files": names })).await
    }

    /// Unpacks an archive into the folder it is in.
    pub async fn extract_file(&self, server: &str, directory: &str, name: &str) -> Result<(), PanelError> {
        all_names([name])?;
        self.change_files(Method::POST, server, "/files/decompress", json!({ "root": checked(directory)?, "file": name })).await
    }

    /// A download address for a file. It works once and only for some minutes.
    pub async fn file_download_url(&self, server: &str, path: &str) -> Result<String, PanelError> {
        let path = checked(path)?;
        let answer = self.send_client_api(Method::GET, server, "/files/download", &[("file", &path)], None).await?;
        serde_json::from_slice::<Value>(&answer)
            .ok()
            .and_then(|a| a.pointer("/attributes/url").and_then(Value::as_str).map(str::to_string))
            .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
            .ok_or_else(|| PanelError::Panel(ConnectorError::Api("no download address from the panel".into())))
    }

    /// Types a line into the console of a running server.
    pub async fn send_command(&self, server: &str, command: &str) -> Result<(), PanelError> {
        self.change_files(Method::POST, server, "/command", json!({ "command": command })).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_inside_the_server() {
        assert_eq!(clean_path("").as_deref(), Some("/"));
        assert_eq!(clean_path("plugins//./config.yml").as_deref(), Some("/plugins/config.yml"));
        assert_eq!(clean_path("/..data/a b.txt").as_deref(), Some("/..data/a b.txt"));
        for bad in ["../etc/passwd", "/a/../../b", "a\0b", "a\nb"] {
            assert_eq!(clean_path(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_name_is_not_a_path() {
        assert!(is_file_name("server.properties") && is_file_name(".env"));
        for bad in ["", " ", ".", "..", "a/b", "a\tb"] {
            assert!(!is_file_name(bad), "{bad:?}");
        }
    }
}
