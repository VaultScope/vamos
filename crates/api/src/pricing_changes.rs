//! Records every price change with old and new values and the products it affects, for the
//! CAMOS dashboard ("Pricing updates") and the `product.price_changed` /
//! `provider.price_changed` webhooks (Discord: a `diff` block plus an affected-products block).
//!
//! Callers take a [`snapshot`] of the products an operation can touch before and after it, and
//! hand the [`diff_products`] result to [`record`]. Provider syncs pass offer changes instead.

use std::collections::HashMap;

use rust_decimal::Decimal;
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;
use vaultscope_db::webhooks::{Severity, WebhookMessage};

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct PriceRow {
    pub id: Uuid,
    pub name: String,
    pub price: Decimal,
    pub cost: Decimal,
    pub setup_fee: Decimal,
}

pub enum Scope<'a> {
    Provider(&'a str),
    Ids(&'a [Uuid]),
}

/// Current price, cost and setup fee of the products in `scope`. Empty on a database error
/// (the change itself still goes ahead; it just isn't announced).
pub async fn snapshot<'e, E>(db: E, scope: Scope<'_>) -> HashMap<Uuid, PriceRow>
where
    E: sqlx::PgExecutor<'e>,
{
    let rows: Result<Vec<PriceRow>, sqlx::Error> = match scope {
        Scope::Provider(p) => {
            sqlx::query_as("SELECT id, name, price, cost, setup_fee FROM products WHERE provider = $1")
                .bind(p)
                .fetch_all(db)
                .await
        }
        Scope::Ids(ids) => {
            sqlx::query_as("SELECT id, name, price, cost, setup_fee FROM products WHERE id = ANY($1)")
                .bind(ids)
                .fetch_all(db)
                .await
        }
    };
    match rows {
        Ok(r) => r.into_iter().map(|p| (p.id, p)).collect(),
        Err(e) => {
            tracing::warn!(error = %e, "price snapshot failed; this change won't be announced");
            HashMap::new()
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Change {
    /// `product` or `offer` (a provider's catalog offer).
    pub kind: &'static str,
    pub id: String,
    pub name: String,
    /// `price`, `cost`, `setup_fee` or `provider_cost`.
    pub field: &'static str,
    pub old: Decimal,
    pub new: Decimal,
}

/// Price, cost and setup-fee changes of products present in both snapshots, by name.
pub fn diff_products(before: &HashMap<Uuid, PriceRow>, after: &HashMap<Uuid, PriceRow>) -> Vec<Change> {
    let mut out = vec![];
    for (id, a) in after {
        let Some(b) = before.get(id) else { continue };
        for (field, old, new) in [("price", b.price, a.price), ("cost", b.cost, a.cost), ("setup_fee", b.setup_fee, a.setup_fee)] {
            if old != new {
                out.push(Change { kind: "product", id: id.to_string(), name: a.name.clone(), field, old, new });
            }
        }
    }
    out.sort_by(|x, y| x.name.cmp(&y.name).then(x.field.cmp(y.field)));
    out
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Affected {
    pub id: Uuid,
    pub name: String,
    pub price: Decimal,
    pub cost: Decimal,
    /// For offer changes: the provider's new monthly price for the offer this product uses.
    pub provider_cost: Option<Decimal>,
    /// Price minus the cost that now applies (provider cost when known, else product cost).
    pub margin: Decimal,
    pub at_or_below_cost: bool,
}

fn affected(id: Uuid, name: String, price: Decimal, cost: Decimal, provider_cost: Option<Decimal>) -> Affected {
    let basis = provider_cost.unwrap_or(cost);
    let margin = (price - basis).round_dp(2);
    Affected { id, name, price, cost, provider_cost, margin, at_or_below_cost: basis > Decimal::ZERO && price <= basis }
}

/// The products whose own values changed, as they are now.
pub fn affected_from_snapshot(changes: &[Change], after: &HashMap<Uuid, PriceRow>) -> Vec<Affected> {
    let mut ids: Vec<Uuid> = changes.iter().filter_map(|c| Uuid::parse_str(&c.id).ok()).collect();
    ids.sort();
    ids.dedup();
    let mut out: Vec<Affected> = ids
        .into_iter()
        .filter_map(|id| after.get(&id))
        .map(|p| affected(p.id, p.name.clone(), p.price, p.cost, None))
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Products sold on top of the changed provider offers (matched like "apply costs": same
/// provider, `target` equal to the offer id).
pub async fn affected_by_offers(db: &PgPool, provider: &str, changes: &[Change]) -> Vec<Affected> {
    let new_cost: HashMap<String, Decimal> = changes.iter().map(|c| (c.id.to_lowercase(), c.new)).collect();
    let offers: Vec<String> = new_cost.keys().cloned().collect();
    let rows: Vec<(Uuid, String, Decimal, Decimal, String)> = sqlx::query_as(
        "SELECT id, name, price, cost, LOWER(TRIM(target)) FROM products WHERE provider = $1 AND LOWER(TRIM(target)) = ANY($2) ORDER BY name",
    )
    .bind(provider)
    .bind(&offers)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.into_iter()
        .map(|(id, name, price, cost, target)| {
            let pc = new_cost.get(&target).copied();
            affected(id, name, price, cost, pc)
        })
        .collect()
}

fn field_label(f: &str) -> &'static str {
    match f {
        "price" => "price",
        "cost" => "cost",
        "setup_fee" => "setup",
        _ => "provider",
    }
}

fn cut(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n { format!("{}…", t.chars().take(n - 1).collect::<String>()) } else { t }
}

/// `diff` code block body: the old value on a `-` line, the new one on a `+` line.
pub fn diff_block(changes: &[Change]) -> String {
    let mut out = String::new();
    for c in changes {
        let name = cut(&c.name, 34);
        let pct = if c.old != Decimal::ZERO {
            let p = ((c.new - c.old) / c.old * Decimal::from(100)).round_dp(1);
            format!("  ({}{p}%)", if p > Decimal::ZERO { "+" } else { "" })
        } else {
            String::new()
        };
        // A provider cost of 0 means the offer had (or now has) no price.
        let shown = |d: Decimal| {
            if d == Decimal::ZERO && c.field == "provider_cost" { "n/a".to_string() } else { d.round_dp(2).to_string() }
        };
        out.push_str(&format!("- {name:<34} {:<8} {:>10}\n", field_label(c.field), shown(c.old)));
        out.push_str(&format!("+ {name:<34} {:<8} {:>10}{pct}\n", field_label(c.field), shown(c.new)));
    }
    out
}

/// Plain code block body: one row per affected product with price, cost and margin.
pub fn affected_block(items: &[Affected]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let with_provider = items.iter().any(|a| a.provider_cost.is_some());
    let mut out = if with_provider {
        format!("{:<34} {:>9} {:>9} {:>9} {:>9}\n", "Product", "Price", "Cost", "Provider", "Margin")
    } else {
        format!("{:<34} {:>9} {:>9} {:>9}\n", "Product", "Price", "Cost", "Margin")
    };
    for a in items {
        let flag = if a.at_or_below_cost { "  ! at/below cost" } else { "" };
        if with_provider {
            let pc = a.provider_cost.map(|d| d.round_dp(2).to_string()).unwrap_or_else(|| "-".into());
            out.push_str(&format!(
                "{:<34} {:>9} {:>9} {:>9} {:>9}{flag}\n",
                cut(&a.name, 34),
                a.price.round_dp(2),
                a.cost.round_dp(2),
                pc,
                a.margin
            ));
        } else {
            out.push_str(&format!("{:<34} {:>9} {:>9} {:>9}{flag}\n", cut(&a.name, 34), a.price.round_dp(2), a.cost.round_dp(2), a.margin));
        }
    }
    out
}

pub fn source_label(source: &str) -> &'static str {
    match source {
        "staff_edit" => "Staff edit",
        "markup_setting" => "Markup setting",
        "reliablesite_sync" => "ReliableSite sync",
        "hetzner_cloud_sync" => "Hetzner Cloud sync",
        "hetzner_robot_sync" => "Hetzner Robot sync",
        "apply_costs" => "Applied provider costs",
        _ => "Other",
    }
}

/// Stores the change for the CAMOS dashboard and queues the webhook. No-op without changes.
pub async fn record(
    db: &PgPool,
    event: &'static str,
    source: &str,
    actor_email: Option<&str>,
    changes: Vec<Change>,
    affected_products: Vec<Affected>,
) {
    if changes.is_empty() {
        return;
    }
    let below = affected_products.iter().filter(|a| a.at_or_below_cost).count();
    let products_changed = {
        let mut ids: Vec<&str> = changes.iter().map(|c| c.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        ids.len()
    };
    let what = if changes.iter().all(|c| c.kind == "offer") { "offer" } else { "product" };
    let title = if products_changed == 1 {
        format!("Price change: {}", changes[0].name)
    } else {
        format!("{products_changed} {what} prices changed")
    };
    let title = format!("{title} ({})", source_label(source));

    let id = Uuid::now_v7();
    if let Err(e) = sqlx::query(
        "INSERT INTO price_change_events (id, source, title, actor_email, changes, affected_products) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(source)
    .bind(&title)
    .bind(actor_email)
    .bind(json!(changes))
    .bind(json!(affected_products))
    .execute(db)
    .await
    {
        tracing::warn!(error = %e, "could not store price change event");
    }

    let mut summary = format!(
        "{} change{} · {} product{} affected",
        changes.len(),
        if changes.len() == 1 { "" } else { "s" },
        affected_products.len(),
        if affected_products.len() == 1 { "" } else { "s" }
    );
    if below > 0 {
        summary.push_str(&format!(" · {below} now sell at or below cost"));
    }
    let mut msg = WebhookMessage::new(title, summary)
        .field("Source", source_label(source))
        .field("By", actor_email.unwrap_or("automatic"))
        .block("Price changes", "diff", diff_block(&changes))
        .block("Affected products", "", affected_block(&affected_products))
        .details(json!({ "event_id": id, "source": source, "changes": changes, "affected_products": affected_products }))
        .link(if event == "provider.price_changed" { "/providers" } else { "/products" })
        .severity(if below > 0 { Severity::Warning } else { Severity::Info });
    msg.fields.truncate(4);
    vaultscope_db::webhooks::enqueue_logged(db, event, msg).await;
}

/// [`record`] without delaying the caller.
pub fn spawn_record(
    db: PgPool,
    event: &'static str,
    source: &'static str,
    actor_email: Option<String>,
    changes: Vec<Change>,
    affected_products: Vec<Affected>,
) {
    if changes.is_empty() {
        return;
    }
    tokio::spawn(async move { record(&db, event, source, actor_email.as_deref(), changes, affected_products).await });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn d(s: &str) -> Decimal {
        Decimal::from_str(s).unwrap()
    }

    fn row(id: Uuid, name: &str, price: &str, cost: &str) -> PriceRow {
        PriceRow { id, name: name.into(), price: d(price), cost: d(cost), setup_fee: Decimal::ZERO }
    }

    #[test]
    fn diff_lists_only_real_changes_and_flags_products_below_cost() {
        let (a, b, c) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let before: HashMap<_, _> = [(a, row(a, "Ryzen 9950X", "633.14", "520")), (b, row(b, "CX22", "6.99", "4.59")), (c, row(c, "Same", "1", "1"))].into();
        let after: HashMap<_, _> = [(a, row(a, "Ryzen 9950X", "651.20", "535")), (b, row(b, "CX22", "6.99", "7.10")), (c, row(c, "Same", "1", "1"))].into();
        let changes = diff_products(&before, &after);
        assert_eq!(changes.len(), 3);
        assert!(changes.iter().all(|x| x.name != "Same"));
        let aff = affected_from_snapshot(&changes, &after);
        assert_eq!(aff.len(), 2);
        let cx = aff.iter().find(|x| x.name == "CX22").unwrap();
        assert!(cx.at_or_below_cost && cx.margin == d("-0.11"));

        let block = diff_block(&changes);
        assert!(block.lines().any(|l| l.starts_with("- Ryzen 9950X") && l.contains("price") && l.contains("633.14")));
        assert!(block.lines().any(|l| l.starts_with("+ Ryzen 9950X") && l.contains("651.20") && l.contains("(+2.9%)")));
        assert!(block.lines().all(|l| l.starts_with("- ") || l.starts_with("+ ")));
        let table = affected_block(&aff);
        assert!(table.starts_with("Product") && table.contains("! at/below cost"));
    }

    #[test]
    fn missing_provider_price_shows_as_na() {
        let c = Change { kind: "offer", id: "ex44".into(), name: "EX44 (ex44)".into(), field: "provider_cost", old: Decimal::ZERO, new: d("39.00") };
        let block = diff_block(&[c]);
        assert!(block.lines().next().unwrap().trim_end().ends_with("n/a"), "{block}");
        assert!(block.lines().nth(1).unwrap().contains("39.00"), "{block}");
    }

    #[test]
    fn provider_cost_drives_margin_for_offer_changes() {
        let a = affected(Uuid::nil(), "CX22".into(), d("6.99"), d("4.59"), Some(d("7.50")));
        assert!(a.at_or_below_cost && a.margin == d("-0.51"));
        assert!(affected_block(&[a]).contains("Provider"));
        let free = affected(Uuid::nil(), "Free tier".into(), d("0"), d("0"), None);
        assert!(!free.at_or_below_cost, "zero-cost products are not flagged");
    }
}
