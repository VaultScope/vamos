//! CAMOS > Analytics: traffic, conversions, products, customers and partners for a date range.

use axum::extract::{Query, State};
use axum::Json;
use chrono::{Duration, NaiveDate, Utc};
use rust_decimal::Decimal;
use serde::Deserialize;
use serde_json::{json, Value};
use utoipa::IntoParams;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::AuthAdmin;
use crate::error::ApiError;
use crate::openapi::ErrorResponse;
use crate::state::AppState;

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(report))
}

/// id, slug, name, active, clicks, conversions, product, orders in range, running, revenue.
type PartnerRow = (Uuid, String, String, bool, i32, i32, String, i64, i64, Decimal);

/// Longest range one report may cover.
const MAX_DAYS: i64 = 731;

#[derive(Deserialize, IntoParams)]
pub(crate) struct RangeQuery {
    /// First day (YYYY-MM-DD), default 30 days ago.
    #[serde(default)]
    from: Option<NaiveDate>,
    /// Last day, inclusive (YYYY-MM-DD), default today.
    #[serde(default)]
    to: Option<NaiveDate>,
}

fn range(q: &RangeQuery) -> Result<(NaiveDate, NaiveDate), ApiError> {
    let today = Utc::now().date_naive();
    let to = q.to.unwrap_or(today);
    let from = q.from.unwrap_or(to - Duration::days(29));
    if from > to {
        return Err(ApiError::BadRequest("The start date must be on or before the end date".into()));
    }
    if (to - from).num_days() > MAX_DAYS {
        return Err(ApiError::BadRequest("Choose a range of at most two years".into()));
    }
    Ok((from, to))
}

#[utoipa::path(
    get,
    path = "/",
    tag = "Admin Analytics",
    security(("bearer_auth" = [])),
    params(RangeQuery),
    responses(
        (status = 200, description = "Traffic, conversions, products, customers and partners for the range", body = Object),
        (status = 400, description = "Invalid range", body = ErrorResponse)
    )
)]
pub(crate) async fn report(
    auth: AuthAdmin,
    State(state): State<AppState>,
    Query(q): Query<RangeQuery>,
) -> Result<Json<Value>, ApiError> {
    crate::require_permission!(auth, state, "analytics.view");
    let (from, to) = range(&q)?;
    let db = &state.db;
    // Timestamps are compared as [from 00:00, to+1 00:00) in UTC.
    let end = to + Duration::days(1);

    // ── Traffic ─────────────────────────────────────────────────────────
    let daily: Vec<(NaiveDate, i64)> = sqlx::query_as(
        r#"SELECT d::date, COALESCE(SUM(v.visits), 0)::bigint
             FROM generate_series($1::date, $2::date, interval '1 day') d
             LEFT JOIN analytics_visits_daily v ON v.day = d::date
            GROUP BY d ORDER BY d"#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(db)
    .await?;
    let visits_total: i64 = daily.iter().map(|(_, v)| v).sum();
    let sources: Vec<(String, String, i64)> = sqlx::query_as(
        r#"SELECT source, medium, SUM(visits)::bigint FROM analytics_visits_daily
            WHERE day BETWEEN $1 AND $2 GROUP BY source, medium ORDER BY 3 DESC, 1 LIMIT 50"#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(db)
    .await?;
    let campaigns: Vec<(String, String, i64)> = sqlx::query_as(
        r#"SELECT campaign, source, SUM(visits)::bigint FROM analytics_visits_daily
            WHERE day BETWEEN $1 AND $2 AND campaign <> '(none)'
            GROUP BY campaign, source ORDER BY 3 DESC, 1 LIMIT 50"#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(db)
    .await?;
    let landings: Vec<(String, i64)> = sqlx::query_as(
        r#"SELECT landing, SUM(visits)::bigint FROM analytics_visits_daily
            WHERE day BETWEEN $1 AND $2 GROUP BY landing ORDER BY 2 DESC, 1 LIMIT 50"#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(db)
    .await?;

    // ── Conversions by source ───────────────────────────────────────────
    let by_source: Vec<(String, String, i64, i64, i64, Decimal)> = sqlx::query_as(
        r#"WITH v AS (
               SELECT source, medium, SUM(visits)::bigint AS visits FROM analytics_visits_daily
                WHERE day BETWEEN $1 AND $2 GROUP BY source, medium),
             c AS (
               SELECT source, medium,
                      COUNT(*) FILTER (WHERE kind = 'signup')::bigint AS signups,
                      COUNT(*) FILTER (WHERE kind = 'order')::bigint AS orders,
                      COALESCE(SUM(amount_net) FILTER (WHERE kind = 'order'), 0) AS revenue
                 FROM analytics_conversions WHERE created_at >= $1::date AND created_at < $3::date
                GROUP BY source, medium)
           SELECT COALESCE(v.source, c.source), COALESCE(v.medium, c.medium),
                  COALESCE(v.visits, 0), COALESCE(c.signups, 0), COALESCE(c.orders, 0), COALESCE(c.revenue, 0)
             FROM v FULL OUTER JOIN c ON c.source = v.source AND c.medium = v.medium
            ORDER BY 3 DESC, 5 DESC LIMIT 100"#,
    )
    .bind(from)
    .bind(to)
    .bind(end)
    .fetch_all(db)
    .await?;
    let (signups_total, orders_total, paid_orders_total): (i64, i64, i64) = sqlx::query_as(
        r#"SELECT (SELECT COUNT(*) FROM customers WHERE created_at >= $1::date AND created_at < $2::date),
                  (SELECT COUNT(*) FROM services WHERE created_at >= $1::date AND created_at < $2::date),
                  (SELECT COUNT(*) FROM services WHERE created_at >= $1::date AND created_at < $2::date AND NOT is_trial)"#,
    )
    .bind(from)
    .bind(end)
    .fetch_one(db)
    .await?;
    let attributed_signups: i64 = by_source.iter().map(|r| r.3).sum();
    let attributed_orders: i64 = by_source.iter().map(|r| r.4).sum();

    // ── Products ────────────────────────────────────────────────────────
    let products: Vec<(Uuid, String, String, i64, i64, i64, Decimal)> = sqlx::query_as(
        r#"SELECT p.id, p.name, p.category,
                  COUNT(s.id) FILTER (WHERE s.created_at >= $1::date AND s.created_at < $2::date)::bigint,
                  COUNT(s.id) FILTER (WHERE s.created_at >= $1::date AND s.created_at < $2::date AND s.is_trial)::bigint,
                  COUNT(s.id) FILTER (WHERE s.status = 'running')::bigint,
                  COALESCE((SELECT SUM(l.total) FROM invoice_line_items l
                              JOIN invoices i ON i.id = l.invoice_id
                              JOIN services s2 ON s2.id = l.service_id
                             WHERE s2.product_id = p.id AND i.status = 'paid'
                               AND i.paid_at >= $1::date AND i.paid_at < $2::date), 0)
             FROM products p LEFT JOIN services s ON s.product_id = p.id
            GROUP BY p.id, p.name, p.category
           HAVING COUNT(s.id) > 0
            ORDER BY 7 DESC, 4 DESC, 2 LIMIT 100"#,
    )
    .bind(from)
    .bind(end)
    .fetch_all(db)
    .await?;
    let product_sources: Vec<(Uuid, String, i64)> = sqlx::query_as(
        r#"SELECT product_id, source, COUNT(*)::bigint FROM analytics_conversions
            WHERE kind = 'order' AND product_id IS NOT NULL AND created_at >= $1::date AND created_at < $2::date
            GROUP BY product_id, source ORDER BY 3 DESC"#,
    )
    .bind(from)
    .bind(end)
    .fetch_all(db)
    .await?;

    // ── Customers ───────────────────────────────────────────────────────
    let new_customers: Vec<(NaiveDate, i64)> = sqlx::query_as(
        r#"SELECT d::date, COUNT(c.id)::bigint
             FROM generate_series($1::date, $2::date, interval '1 day') d
             LEFT JOIN customers c ON c.created_at >= d AND c.created_at < d + interval '1 day'
            GROUP BY d ORDER BY d"#,
    )
    .bind(from)
    .bind(to)
    .fetch_all(db)
    .await?;
    let (customers_total, customers_active, customers_paying): (i64, i64, i64) = sqlx::query_as(
        r#"SELECT (SELECT COUNT(*) FROM customers WHERE status = 'active'),
                  (SELECT COUNT(DISTINCT customer_id) FROM services WHERE status = 'running'),
                  (SELECT COUNT(DISTINCT customer_id) FROM services WHERE status = 'running' AND NOT is_trial AND price > 0)"#,
    )
    .fetch_one(db)
    .await?;
    let first_order_days: Option<f64> = sqlx::query_scalar(
        r#"SELECT AVG(EXTRACT(EPOCH FROM (f.first_order - c.created_at)) / 86400)::float8
             FROM customers c
             JOIN (SELECT customer_id, MIN(created_at) AS first_order FROM services GROUP BY customer_id) f
               ON f.customer_id = c.id
            WHERE c.created_at >= $1::date AND c.created_at < $2::date"#,
    )
    .bind(from)
    .bind(end)
    .fetch_one(db)
    .await?;

    // ── Partners ────────────────────────────────────────────────────────
    let partners: Vec<PartnerRow> = sqlx::query_as(
        r#"SELECT pa.id, pa.slug, pa.name, pa.active, pa.clicks, pa.conversions, COALESCE(p.name, ''),
                  COUNT(s.id) FILTER (WHERE s.created_at >= $1::date AND s.created_at < $2::date)::bigint,
                  COUNT(s.id) FILTER (WHERE s.status = 'running')::bigint,
                  COALESCE((SELECT SUM(l.total) FROM invoice_line_items l
                              JOIN invoices i ON i.id = l.invoice_id
                              JOIN services s2 ON s2.id = l.service_id
                             WHERE s2.partner_id = pa.id AND i.status = 'paid'
                               AND i.paid_at >= $1::date AND i.paid_at < $2::date), 0)
             FROM partners pa
             LEFT JOIN products p ON p.id = pa.product_id
             LEFT JOIN services s ON s.partner_id = pa.id
            GROUP BY pa.id, pa.slug, pa.name, pa.active, pa.clicks, pa.conversions, p.name
            ORDER BY 8 DESC, 6 DESC, 2"#,
    )
    .bind(from)
    .bind(end)
    .fetch_all(db)
    .await?;

    Ok(Json(json!({
        "from": from,
        "to": to,
        "traffic": {
            "visits": visits_total,
            "daily": daily.iter().map(|(d, v)| json!({ "day": d, "visits": v })).collect::<Vec<_>>(),
            "sources": sources.iter().map(|(s, m, v)| json!({ "source": s, "medium": m, "visits": v })).collect::<Vec<_>>(),
            "campaigns": campaigns.iter().map(|(c, s, v)| json!({ "campaign": c, "source": s, "visits": v })).collect::<Vec<_>>(),
            "landings": landings.iter().map(|(l, v)| json!({ "landing": l, "visits": v })).collect::<Vec<_>>(),
        },
        "conversions": {
            "signups": signups_total,
            "orders": orders_total,
            "paid_orders": paid_orders_total,
            "attributed_signups": attributed_signups,
            "attributed_orders": attributed_orders,
            "by_source": by_source.iter().map(|(s, m, v, su, o, r)| json!({
                "source": s, "medium": m, "visits": v, "signups": su, "orders": o, "revenue_net": r,
            })).collect::<Vec<_>>(),
        },
        "products": products.iter().map(|(id, name, cat, orders, trials, active, revenue)| {
            let top: Vec<Value> = product_sources.iter().filter(|(pid, _, _)| pid == id).take(3)
                .map(|(_, s, n)| json!({ "source": s, "orders": n })).collect();
            json!({ "id": id, "name": name, "category": cat, "orders": orders, "trials": trials,
                    "active": active, "revenue_net": revenue, "top_sources": top })
        }).collect::<Vec<_>>(),
        "customers": {
            "new": new_customers.iter().map(|(_, n)| n).sum::<i64>(),
            "daily": new_customers.iter().map(|(d, n)| json!({ "day": d, "customers": n })).collect::<Vec<_>>(),
            "total": customers_total,
            "with_services": customers_active,
            "paying": customers_paying,
            "avg_days_to_first_order": first_order_days.map(|d| (d * 10.0).round() / 10.0),
        },
        "partners": partners.iter().map(|(id, slug, name, active, clicks, conv, product, orders, running, revenue)| json!({
            "id": id, "slug": slug, "name": name, "active": active, "clicks": clicks, "conversions_total": conv,
            "product": product, "orders": orders, "active_services": running, "revenue_net": revenue,
        })).collect::<Vec<_>>(),
    })))
}
