//! What the forum on the website and its page in CAMOS share. Anyone reads, signed-in customers
//! write, and a post only ever shows the username of whoever wrote it: neither the name nor the
//! e-mail address of the account leaves this module.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, PgPool};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

/// Part of the public addresses. The website and CAMOS have the names in both languages.
pub const CATEGORIES: &[&str] =
    &["infrastructure", "storage", "networking", "operations", "security", "automation", "feedback"];

pub const TITLE_CHARS: std::ops::RangeInclusive<usize> = 5..=140;
pub const MAX_BODY_CHARS: usize = 10_000;
pub const POSTS_PER_PAGE: i64 = 50;
/// How long a removed post can be restored, and staff can still see what it said.
pub const KEPT_DAYS: i32 = 90;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ForumAuthor {
    /// `null` once the account is closed.
    pub username: Option<String>,
    /// Belongs to the VaultScope team.
    pub team: bool,
}

pub fn check_category(raw: &str) -> Result<&'static str, ApiError> {
    CATEGORIES
        .iter()
        .find(|c| **c == raw.trim())
        .copied()
        .ok_or_else(|| ApiError::BadRequest("This category does not exist.".into()))
}

/// Characters that show nothing or turn the reading direction around are only good for tricks.
fn visible(c: char) -> bool {
    !(c.is_control()
        || matches!(c, '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'))
}

pub fn clean_title(raw: &str) -> Result<String, ApiError> {
    let title = raw
        .split_whitespace()
        .map(|w| w.chars().filter(|c| visible(*c)).collect::<String>())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if !TITLE_CHARS.contains(&title.chars().count()) {
        return Err(ApiError::BadRequest(format!(
            "The title must have {} to {} characters.",
            TITLE_CHARS.start(),
            TITLE_CHARS.end()
        )));
    }
    Ok(title)
}

pub fn clean_body(raw: &str) -> Result<String, ApiError> {
    let body: String = raw
        .replace("\r\n", "\n")
        .chars()
        .filter(|c| matches!(c, '\n' | '\t') || visible(*c))
        .collect();
    // Only whole empty lines: the first line may be indented on purpose.
    let body = body.trim_end().trim_start_matches('\n');
    if body.trim().is_empty() {
        return Err(ApiError::BadRequest("Your post is empty.".into()));
    }
    if body.chars().count() > MAX_BODY_CHARS {
        return Err(ApiError::BadRequest(format!("A post can have at most {MAX_BODY_CHARS} characters.")));
    }
    Ok(body.to_string())
}

/// The last part of a discussion's address: its title in plain letters, and six characters that
/// tell discussions of the same name apart.
pub fn slug_of(title: &str) -> String {
    let mut slug = String::new();
    for c in title.to_lowercase().chars() {
        match c {
            'a'..='z' | '0'..='9' => slug.push(c),
            'ä' => slug.push_str("ae"),
            'ö' => slug.push_str("oe"),
            'ü' => slug.push_str("ue"),
            'ß' => slug.push_str("ss"),
            _ if !slug.is_empty() && !slug.ends_with('-') => slug.push('-'),
            _ => {}
        }
    }
    if slug.len() > 60 {
        slug.truncate(60);
        if let Some(cut) = slug.rfind('-').filter(|at| *at > 20) {
            slug.truncate(cut);
        }
    }
    let slug = slug.trim_matches('-');
    let tail = &Uuid::new_v4().simple().to_string()[..6];
    if slug.is_empty() { format!("discussion-{tail}") } else { format!("{slug}-{tail}") }
}

/// A search text for `ILIKE`, with its own `%` and `_` taken literally.
pub fn like(raw: Option<&str>) -> Option<String> {
    let q: String = raw?.trim().chars().take(100).collect();
    if q.is_empty() {
        return None;
    }
    Some(format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")))
}

/// The page that was asked for, or the last one if there are fewer: `(page, pages)`.
pub fn page_of(asked: Option<i64>, total: i64, per_page: i64) -> (i64, i64) {
    let pages = ((total + per_page - 1) / per_page).max(1);
    (asked.unwrap_or(1).clamp(1, pages), pages)
}

/// The public address of a discussion, or of one post in it.
pub fn link(state: &AppState, category: &str, slug: &str, post: Option<Uuid>) -> String {
    let base = state.config.storefront_url.trim().trim_end_matches('/');
    match post {
        Some(id) => format!("{base}/resources/forum/{category}/{slug}?post={id}"),
        None => format!("{base}/resources/forum/{category}/{slug}"),
    }
}

/// The start of a post for a notification.
pub fn excerpt(body: &str) -> String {
    let line = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= 280 {
        return line;
    }
    format!("{}…", line.chars().take(279).collect::<String>().trim_end())
}

/// SQL for "this account belongs to someone on the team"; `c` is the customer.
pub const TEAM: &str = "EXISTS (SELECT 1 FROM staff st WHERE st.external_id = 'customer_' || c.id::text)";

/// After a post came or went: when a discussion was last written in, and whether its solution is
/// still there.
pub async fn settle(conn: &mut PgConnection, thread: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE forum_threads t
         SET last_activity_at = COALESCE((SELECT MAX(p.created_at) FROM forum_posts p
                                          WHERE p.thread_id = t.id AND p.deleted_at IS NULL), t.created_at),
             solution_post_id = (SELECT p.id FROM forum_posts p
                                 WHERE p.id = t.solution_post_id AND p.deleted_at IS NULL)
         WHERE t.id = $1",
    )
    .bind(thread)
    .execute(conn)
    .await?;
    Ok(())
}

/// Deletes for good what was removed long enough ago.
pub async fn purge(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let threads = sqlx::query("DELETE FROM forum_threads WHERE deleted_at < now() - make_interval(days => $1)")
        .bind(KEPT_DAYS)
        .execute(pool)
        .await?
        .rows_affected();
    let posts = sqlx::query("DELETE FROM forum_posts WHERE deleted_at < now() - make_interval(days => $1)")
        .bind(KEPT_DAYS)
        .execute(pool)
        .await?
        .rows_affected();
    Ok(threads + posts)
}

pub async fn run_purge(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        match purge(&state.db).await {
            Ok(0) => {}
            Ok(n) => tracing::info!("Deleted {n} forum posts and discussions that were removed over {KEPT_DAYS} days ago"),
            Err(e) => tracing::warn!("Removed forum posts were not deleted: {e}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)) => {}
            _ = shutdown.changed() => return,
        }
    }
}

/// One discussion in a list, for the website and for CAMOS.
#[derive(FromRow)]
pub struct ThreadRow {
    pub id: Uuid,
    pub slug: String,
    pub category: String,
    pub title: String,
    pub customer_id: Option<Uuid>,
    pub username: Option<String>,
    pub team: bool,
    pub locked: bool,
    pub solution_post_id: Option<Uuid>,
    pub replies: i64,
    pub created_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

/// `SELECT … FROM forum_threads t …` for [`ThreadRow`]; conditions and order follow.
pub fn threads_sql() -> String {
    format!(
        "SELECT t.id, t.slug, t.category, t.title, t.customer_id, NULLIF(c.username, '') AS username,
                COALESCE({TEAM}, false) AS team, t.locked, t.solution_post_id,
                (SELECT COUNT(*) FROM forum_posts p
                 WHERE p.thread_id = t.id AND NOT p.opening AND p.deleted_at IS NULL) AS replies,
                t.created_at, t.last_activity_at, t.deleted_at
         FROM forum_threads t
         LEFT JOIN customers c ON c.id = t.customer_id "
    )
}

/// Finds discussions by their title or by a post that is still there. `$n` holds the text.
pub fn matches_sql(n: usize) -> String {
    format!(
        "(${n}::text IS NULL OR t.title ILIKE ${n} OR EXISTS
           (SELECT 1 FROM forum_posts p WHERE p.thread_id = t.id AND p.deleted_at IS NULL AND p.body ILIKE ${n}))"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_plain_and_unique() {
        let a = slug_of("Wie groß darf ein Backup für größere Server sein?");
        assert!(a.starts_with("wie-gross-darf-ein-backup-fuer-groessere-server-sein-"), "{a}");
        assert_ne!(a, slug_of("Wie groß darf ein Backup für größere Server sein?"));
        assert!(slug_of("日本語のタイトル").starts_with("discussion-"));
        let long = slug_of(&"word ".repeat(28));
        assert!(long.len() <= 67 && !long.contains("--"), "{long}");
    }

    #[test]
    fn titles_and_posts_are_cleaned() {
        assert_eq!(clean_title("  Two\n lines \u{202E}here ").unwrap(), "Two lines here");
        assert!(clean_title("abc").is_err());
        assert!(clean_title(&"a".repeat(141)).is_err());
        assert_eq!(clean_body("\r\n    code\r\n\u{200B}end \n\n").unwrap(), "    code\nend");
        assert!(clean_body(" \n\t ").is_err());
        assert!(clean_body(&"ü".repeat(MAX_BODY_CHARS)).is_ok());
        assert!(clean_body(&"ü".repeat(MAX_BODY_CHARS + 1)).is_err());
    }

    #[test]
    fn a_search_means_what_it_says() {
        assert_eq!(like(Some(" 100% a_b ")).as_deref(), Some("%100\\% a\\_b%"));
        assert_eq!(like(Some("  ")), None);
        assert_eq!(page_of(Some(9), 101, 50), (3, 3));
        assert_eq!(page_of(None, 0, 50), (1, 1));
    }
}
