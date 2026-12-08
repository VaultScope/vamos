use axum::extract::{Path, State};
use axum::response::Html;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::state::AppState;
use vaultscope_db::models::Partner;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_partner_meta))
        .routes(routes!(get_partner_meta_de))
        .routes(routes!(get_blog_meta))
        .routes(routes!(get_blog_meta_de))
        .routes(routes!(get_blog_meta_alias))
        .routes(routes!(get_blog_meta_alias_de))
}

const SITE_ORIGIN: &str = "https://vaultscope.de";
const DEFAULT_OG_IMAGE: &str = "https://vaultscope.de/seo/home.png";

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn is_safe_meta_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 128
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn build_dynamic_seo_image(locale_prefix: &str, section: &str, slug: &str) -> String {
    let clean_slug = slug.trim().trim_matches('/');
    if !is_safe_meta_slug(clean_slug) {
        return DEFAULT_OG_IMAGE.to_string();
    }
    format!("{SITE_ORIGIN}/seo{locale_prefix}/{section}/{clean_slug}.png")
}

/// Social crawlers (Discord, X, Slack, LinkedIn) reject relative `og:image` paths.
#[allow(dead_code)]
fn normalize_og_image_url(raw: Option<&str>) -> String {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_OG_IMAGE.to_string();
    };
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        return trimmed.to_string();
    }
    if trimmed.starts_with("//") {
        return format!("https:{trimmed}");
    }
    if trimmed.starts_with('/') {
        return format!("{SITE_ORIGIN}{trimmed}");
    }
    format!("{SITE_ORIGIN}/{trimmed}")
}

#[utoipa::path(
    get,
    path = "/ps/{slug}",
    tag = "Storefront Meta",
    params(("slug" = String, Path, description = "Partner campaign slug")),
    responses((status = 200, description = "Open Graph metadata HTML page", content_type = "text/html", body = String))
)]
pub(crate) async fn get_partner_meta(
    state: State<AppState>,
    path: Path<String>,
) -> Html<String> {
    get_partner_meta_inner(state, path, false).await
}

#[utoipa::path(
    get,
    path = "/de/ps/{slug}",
    tag = "Storefront Meta",
    params(("slug" = String, Path, description = "Partner campaign slug (German locale)")),
    responses((status = 200, description = "Open Graph metadata HTML page", content_type = "text/html", body = String))
)]
pub(crate) async fn get_partner_meta_de(
    state: State<AppState>,
    path: Path<String>,
) -> Html<String> {
    get_partner_meta_inner(state, path, true).await
}

async fn get_partner_meta_inner(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    is_de: bool,
) -> Html<String> {
    let clean_slug = slug.trim().to_lowercase();
    let locale_prefix = if is_de { "/de" } else { "" };
    if !is_safe_meta_slug(&clean_slug) {
        return Html(render_card(
            "Exclusive Partner Offer — VaultScope",
            "Claim exclusive high-performance cloud infrastructure and SFTP storage offers with VaultScope.",
            &format!("{SITE_ORIGIN}{locale_prefix}/partners"),
            DEFAULT_OG_IMAGE,
            "website",
            None,
        ));
    }
    let partner: Option<Partner> = sqlx::query_as(
        "SELECT * FROM partners WHERE LOWER(slug) = LOWER($1) AND active = true",
    )
    .bind(&clean_slug)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    let (title, description, canonical_url, image) = match partner {
        Some(p) => {
            let trial_days = p.trial_days_override.unwrap_or(60);
            let trial_quota = p.trial_quota_gb_override.unwrap_or(25);
            let title = format!("{} × VaultScope — Exclusive Partner Offer", p.name);
            let description = p
                .description
                .clone()
                .or(p.headline.clone())
                .unwrap_or_else(|| {
                    format!(
                        "Claim your free {}-day {}GB SFTP storage trial sponsored by {}. Enterprise performance with EU data sovereignty.",
                        trial_days, trial_quota, p.name
                    )
                });
            let canonical_url = format!("{SITE_ORIGIN}{locale_prefix}/ps/{}", p.slug);
            let image = build_dynamic_seo_image(locale_prefix, "ps", &p.slug);
            (title, description, canonical_url, image)
        }
        None => (
            "Exclusive Partner Offer — VaultScope".to_string(),
            "Claim exclusive high-performance cloud infrastructure and SFTP storage offers with VaultScope."
                .to_string(),
            format!("{SITE_ORIGIN}{locale_prefix}/ps/{clean_slug}"),
            build_dynamic_seo_image(locale_prefix, "ps", &clean_slug),
        ),
    };

    Html(render_card(
        &title,
        &description,
        &canonical_url,
        &image,
        "website",
        None,
    ))
}

#[derive(sqlx::FromRow)]
struct BlogMetaRow {
    title: String,
    slug: String,
    excerpt: String,
    published_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[utoipa::path(
    get,
    path = "/resources/blog/{slug}",
    tag = "Storefront Meta",
    params(("slug" = String, Path, description = "Blog post slug")),
    responses((status = 200, description = "Open Graph metadata HTML page for blog post", content_type = "text/html", body = String))
)]
pub(crate) async fn get_blog_meta(
    state: State<AppState>,
    path: Path<String>,
) -> Html<String> {
    get_blog_meta_inner(state, path, false).await
}

#[utoipa::path(
    get,
    path = "/de/resources/blog/{slug}",
    tag = "Storefront Meta",
    params(("slug" = String, Path, description = "Blog post slug (German locale)")),
    responses((status = 200, description = "Open Graph metadata HTML page for blog post", content_type = "text/html", body = String))
)]
pub(crate) async fn get_blog_meta_de(
    state: State<AppState>,
    path: Path<String>,
) -> Html<String> {
    get_blog_meta_inner(state, path, true).await
}

#[utoipa::path(
    get,
    path = "/blog/{slug}",
    tag = "Storefront Meta",
    params(("slug" = String, Path, description = "Blog post slug (short route)")),
    responses((status = 200, description = "Open Graph metadata HTML page for blog post", content_type = "text/html", body = String))
)]
pub(crate) async fn get_blog_meta_alias(
    state: State<AppState>,
    path: Path<String>,
) -> Html<String> {
    get_blog_meta_inner(state, path, false).await
}

#[utoipa::path(
    get,
    path = "/de/blog/{slug}",
    tag = "Storefront Meta",
    params(("slug" = String, Path, description = "Blog post slug (German short route)")),
    responses((status = 200, description = "Open Graph metadata HTML page for blog post", content_type = "text/html", body = String))
)]
pub(crate) async fn get_blog_meta_alias_de(
    state: State<AppState>,
    path: Path<String>,
) -> Html<String> {
    get_blog_meta_inner(state, path, true).await
}

async fn get_blog_meta_inner(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    is_de: bool,
) -> Html<String> {
    let clean_slug = slug.trim();
    let locale_prefix = if is_de { "/de" } else { "" };
    if !is_safe_meta_slug(clean_slug) {
        return Html(render_card(
            "VaultScope Engineering Blog",
            "Technical insights, engineering articles, and cloud infrastructure guides from the VaultScope team.",
            &format!("{SITE_ORIGIN}{locale_prefix}/resources/blog"),
            DEFAULT_OG_IMAGE,
            "article",
            None,
        ));
    }
    let post: Option<BlogMetaRow> = sqlx::query_as(
        "SELECT title, slug, excerpt, published_at FROM blog_posts WHERE slug = $1 AND status = 'published'",
    )
    .bind(clean_slug)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    let (title, description, canonical_url, image, published_at) = match post {
        Some(p) => {
            let title = format!("{} — VaultScope Blog", p.title);
            let description = if !p.excerpt.trim().is_empty() {
                p.excerpt
            } else {
                "Read the latest technical insights, infrastructure updates, and engineering deep dives from VaultScope."
                    .to_string()
            };
            let canonical_url = format!("{SITE_ORIGIN}{locale_prefix}/resources/blog/{}", p.slug);
            let image = build_dynamic_seo_image(locale_prefix, "resources/blog", &p.slug);
            (title, description, canonical_url, image, p.published_at)
        }
        None => (
            "VaultScope Engineering Blog".to_string(),
            "Technical insights, engineering articles, and cloud infrastructure guides from the VaultScope team."
                .to_string(),
            format!("{SITE_ORIGIN}{locale_prefix}/resources/blog/{clean_slug}"),
            build_dynamic_seo_image(locale_prefix, "resources/blog", clean_slug),
            None,
        ),
    };

    Html(render_card(
        &title,
        &description,
        &canonical_url,
        &image,
        "article",
        published_at.map(|t| t.to_rfc3339()).as_deref(),
    ))
}

fn render_card(
    title: &str,
    description: &str,
    canonical_url: &str,
    image: &str,
    og_type: &str,
    published_time: Option<&str>,
) -> String {
    let esc_title = escape_html(title);
    let esc_desc = escape_html(description);
    let esc_url = escape_html(canonical_url);
    let esc_image = escape_html(image);
    let article_meta = match published_time {
        Some(t) => {
            format!("<meta property=\"article:published_time\" content=\"{}\" />\n", escape_html(t))
        }
        None => String::new(),
    };

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>{esc_title}</title>
  <meta name="description" content="{esc_desc}" />
  <link rel="canonical" href="{esc_url}" />

  <!-- Theme color for Discord left border -->
  <meta name="theme-color" content="#8152F5" />
  <meta name="msapplication-TileColor" content="#8152F5" />

  <!-- Open Graph -->
  <meta property="og:site_name" content="VaultScope" />
  <meta property="og:type" content="{og_type}" />
  <meta property="og:url" content="{esc_url}" />
  <meta property="og:title" content="{esc_title}" />
  <meta property="og:description" content="{esc_desc}" />
  <meta property="og:image" content="{esc_image}" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="675" />
  {article_meta}
  <!-- Twitter / X -->
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:site" content="@vaultscope" />
  <meta name="twitter:title" content="{esc_title}" />
  <meta name="twitter:description" content="{esc_desc}" />
  <meta name="twitter:image" content="{esc_image}" />

  <meta name="robots" content="index, follow" />
  <meta http-equiv="refresh" content="0;url={esc_url}" />
</head>
<body>
  <h1>{esc_title}</h1>
  <p>{esc_desc}</p>
  <p><a href="{esc_url}">Continue to VaultScope</a></p>
</body>
</html>"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_relative_blog_og_images_to_absolute_https_urls() {
        assert_eq!(
            normalize_og_image_url(Some("/uploads/blog/cover.webp")),
            "https://vaultscope.de/uploads/blog/cover.webp"
        );
        assert_eq!(
            normalize_og_image_url(Some("uploads/blog/cover.webp")),
            "https://vaultscope.de/uploads/blog/cover.webp"
        );
        assert_eq!(
            normalize_og_image_url(Some("//cdn.vaultscope.de/banner.png")),
            "https://cdn.vaultscope.de/banner.png"
        );
        assert_eq!(
            normalize_og_image_url(Some("https://vaultscope.de/og-image.png")),
            "https://vaultscope.de/og-image.png"
        );
        assert_eq!(
            normalize_og_image_url(Some("   ")),
            "https://vaultscope.de/seo/home.png"
        );
        assert_eq!(
            normalize_og_image_url(None),
            "https://vaultscope.de/seo/home.png"
        );
    }

    #[test]
    fn builds_dynamic_route_seo_card_urls() {
        assert_eq!(
            build_dynamic_seo_image("", "ps", "fthr"),
            "https://vaultscope.de/seo/ps/fthr.png"
        );
        assert_eq!(
            build_dynamic_seo_image("/de", "resources/blog", "redesign-2026"),
            "https://vaultscope.de/seo/de/resources/blog/redesign-2026.png"
        );
    }
}
