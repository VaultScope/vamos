use axum::extract::{Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::FromRow;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthCustomer;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;

const MAX_PER_PAGE: i64 = 100;
const DEFAULT_PER_PAGE: i64 = 20;

/// What entries are about. The categories they are stored under grew over time, and some of
/// them mean the same.
const AREAS: [&str; 5] = ["services", "billing", "support", "security", "account"];

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list_mine))
}

#[derive(Deserialize, Default, IntoParams)]
pub struct ListActivityParams {
    /// Words in the action, the details, the target or the name of the service or the API key. An
    /// entry has to have all of them.
    pub search: Option<String>,
    /// For clients that show their own words for actions: the actions that a word of `search` finds
    /// as well, separated by commas. One such list for each word, separated by semicolons.
    pub search_actions: Option<String>,
    /// `services`, `billing`, `support`, `security` or `account`.
    pub area: Option<String>,
    /// Only entries about this service.
    pub service: Option<Uuid>,
    /// Only entries from this time on.
    pub from: Option<DateTime<Utc>>,
    /// Only entries before this time.
    pub to: Option<DateTime<Utc>>,
    pub category: Option<String>,
    pub action: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub limit: Option<i64>,
    pub paginate: Option<bool>,
}

#[derive(Serialize, FromRow, Clone, ToSchema)]
pub struct ActivityEntry {
    pub id: Uuid,
    pub category: String,
    pub area: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub created_at: DateTime<Utc>,
    /// The service it is about, by its current name.
    pub service_id: Option<Uuid>,
    pub service_name: Option<String>,
    /// Name of the API key that did it.
    pub api_key: Option<String>,
    /// VaultScope support did it, signed in for the customer.
    pub by_support: bool,
    /// Who did it: `you`, `api_key`, `support`, or `system` for what happens by itself.
    pub actor: String,
}

#[derive(Serialize, FromRow, ToSchema)]
pub struct ActivityAreaCount {
    pub area: String,
    pub count: i64,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
pub struct PaginatedActivityResponse {
    pub items: Vec<ActivityEntry>,
    pub total: usize,
    pub page: i64,
    pub per_page: i64,
    pub total_pages: i64,
    pub max_per_page: i64,
    /// How many entries each area has with the other filters. Areas without any are left out.
    pub areas: Vec<ActivityAreaCount>,
}

#[allow(dead_code)]
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum ActivityListOutcome {
    Paginated(PaginatedActivityResponse),
    List(Vec<ActivityEntry>),
}

/// The customer's entries that match everything but the area. `$1` to `$9` are bound in this
/// order: customer, category, action, service, from, to, the words searched for, the actions that
/// each of them stands for, customer as text.
const FOUND: &str = r#"
    SELECT a.id, a.category, a.action, a.target, a.detail, a.created_at, a.by_support,
           CASE WHEN a.category IN ('service', 'services', 'ocd', 'infrastructure') THEN 'services'
                WHEN a.category = 'billing' THEN 'billing'
                WHEN a.category IN ('support', 'ticket', 'forum') THEN 'support'
                WHEN a.category IN ('auth', 'security') THEN 'security'
                ELSE 'account' END AS area,
           CASE WHEN a.by_support OR a.actor_type = 'staff' THEN 'support'
                WHEN a.actor_type = 'system' OR a.actor_name = 'Billing System' THEN 'system'
                WHEN a.api_key_id IS NOT NULL THEN 'api_key'
                ELSE 'you' END AS actor,
           k.name AS api_key, s.id AS service_id, s.name AS service_name
    FROM activity_log a
    LEFT JOIN customer_api_keys k ON k.id = a.api_key_id
    LEFT JOIN services s ON s.customer_id = $1 AND s.id::text = a.target
    WHERE ((a.actor_id = $1 AND a.actor_type IN ('customer'::actor_type, 'system'::actor_type)) OR a.target = $9)
      AND ($2::text IS NULL OR lower(a.category) = $2)
      AND ($3::text IS NULL OR a.action ILIKE $3)
      AND ($4::uuid IS NULL OR s.id = $4)
      AND ($5::timestamptz IS NULL OR a.created_at >= $5)
      AND ($6::timestamptz IS NULL OR a.created_at < $6)
      AND NOT EXISTS (
          SELECT 1 FROM unnest($7::text[], $8::text[]) AS w(word, actions)
          WHERE concat_ws(E'\n', a.action, a.detail, a.target, a.category, s.name, k.name) NOT ILIKE w.word
            AND NOT a.action = ANY(string_to_array(COALESCE(w.actions, ''), ',')))"#;

struct Filters {
    customer: Uuid,
    category: Option<String>,
    action: Option<String>,
    service: Option<Uuid>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    search: Vec<String>,
    search_actions: Vec<String>,
}

/// So many words of a search count. More of them make it no narrower.
const MAX_WORDS: usize = 8;

macro_rules! bind_filters {
    ($query:expr, $f:expr) => {
        $query
            .bind($f.customer)
            .bind(&$f.category)
            .bind(&$f.action)
            .bind($f.service)
            .bind($f.from)
            .bind($f.to)
            .bind(&$f.search)
            .bind(&$f.search_actions)
            .bind($f.customer.to_string())
    };
}

impl Filters {
    fn new(customer: Uuid, p: &ListActivityParams) -> Self {
        let chosen = |raw: &Option<String>| {
            raw.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
                .map(str::to_lowercase)
        };
        let words = p.search.as_deref().unwrap_or_default().split_whitespace().take(MAX_WORDS);
        let search: Vec<String> = words.filter_map(|word| crate::forum::like(Some(word))).collect();
        // Without a word of its own a list would leave out every entry.
        let lists = p.search_actions.as_deref().unwrap_or_default().split(';').take(search.len());
        Self {
            customer,
            category: chosen(&p.category),
            action: crate::forum::like(chosen(&p.action).as_deref()),
            service: p.service,
            from: p.from,
            to: p.to,
            search_actions: lists.map(|list| list.chars().take(4000).collect()).collect(),
            search,
        }
    }

    fn none(&self) -> bool {
        self.category.is_none()
            && self.action.is_none()
            && self.service.is_none()
            && self.from.is_none()
            && self.to.is_none()
            && self.search.is_empty()
    }
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Storefront Activity",
    security(("bearer_auth" = [])),
    params(ListActivityParams),
    responses(
        (status = 200, description = "What happened in the account, newest first: a list, or one page of it when page or paginate is set", body = ActivityListOutcome),
        (status = 400, description = "Unknown area", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse)
    )
)]
pub(crate) async fn list_mine(
    auth: AuthCustomer,
    State(state): State<AppState>,
    Query(params): Query<ListActivityParams>,
) -> Result<Json<Value>, ApiError> {
    let filters = Filters::new(auth.0.sub, &params);
    let area = params.area.as_deref().map(str::trim).filter(|a| !a.is_empty() && *a != "all");
    if area.is_some_and(|a| !AREAS.contains(&a)) {
        return Err(ApiError::BadRequest("Unknown area".into()));
    }

    let by_page = params.paginate == Some(true) || params.page.is_some();
    let per_page = params
        .per_page
        .or(params.limit)
        .unwrap_or(if by_page { DEFAULT_PER_PAGE } else { MAX_PER_PAGE })
        .clamp(1, MAX_PER_PAGE);

    let count_sql = format!("SELECT area, COUNT(*) AS count FROM ({FOUND}) found GROUP BY area ORDER BY area");
    let mut areas: Vec<ActivityAreaCount> =
        bind_filters!(sqlx::query_as(&count_sql), filters).fetch_all(&state.db).await?;

    // An account from before anything was recorded still has its beginning.
    let beginning = if areas.is_empty() && filters.none() { opened(&state, &auth).await? } else { None };
    if let Some(entry) = &beginning {
        areas.push(ActivityAreaCount { area: entry.area.clone(), count: 1 });
    }

    let total: i64 = areas.iter().filter(|c| area.is_none_or(|a| a == c.area)).map(|c| c.count).sum();
    let (page, pages) = crate::forum::page_of(params.page.filter(|_| by_page), total, per_page);
    let items: Vec<ActivityEntry> = match beginning {
        Some(entry) if total > 0 => vec![entry],
        Some(_) => Vec::new(),
        None => {
            let sql = format!(
                "SELECT * FROM ({FOUND}) found WHERE $10::text IS NULL OR area = $10
                 ORDER BY created_at DESC, id DESC LIMIT $11 OFFSET $12"
            );
            bind_filters!(sqlx::query_as(&sql), filters)
                .bind(area)
                .bind(per_page)
                .bind((page - 1) * per_page)
                .fetch_all(&state.db)
                .await?
        }
    };

    if !by_page {
        return Ok(Json(json!(items)));
    }
    Ok(Json(json!({
        "items": items,
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": pages,
        "max_per_page": MAX_PER_PAGE,
        "areas": areas,
    })))
}

async fn opened(state: &AppState, auth: &AuthCustomer) -> Result<Option<ActivityEntry>, ApiError> {
    let created_at: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT created_at FROM customers WHERE id = $1")
        .bind(auth.0.sub)
        .fetch_optional(&state.db)
        .await?;
    Ok(created_at.map(|created_at| ActivityEntry {
        id: auth.0.sub,
        category: "account".to_string(),
        area: "account".to_string(),
        action: "Account Initialized".to_string(),
        target: "VaultScope Client Portal".to_string(),
        detail: format!("Account established for {}", auth.0.email),
        created_at,
        service_id: None,
        service_name: None,
        api_key: None,
        by_support: false,
        actor: "you".to_string(),
    }))
}
