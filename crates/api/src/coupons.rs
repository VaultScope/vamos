//! Coupon checks and redemptions for storefront orders.
//!
//! Flow:
//! * `evaluate` checks a code against an order (product, category, amount, customer) and
//!   returns the discount. Every price is computed here; clients only send the code.
//! * Paid orders: `create-payment-intent` calls `reserve`, which holds one use of the code
//!   (counted against all limits) until the order is placed or the hold expires. The order
//!   then calls `take_reservation` + `mark_applied`, so a customer who paid the discounted
//!   amount is never refused because the last use was taken in the meantime.
//! * Orders that cost nothing after the discount call `evaluate` with the coupon row locked
//!   and `insert_applied` in the order's transaction.

use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use sqlx::PgConnection;
use uuid::Uuid;
use vaultscope_db::coupon_math::discount_for;
use vaultscope_db::models::{Coupon, CouponDiscountType, CouponStatus};

use crate::error::ApiError;
use crate::middleware::rate_limit::RateLimiter;

/// How long a reservation holds a use while the customer pays.
pub const RESERVATION_MINUTES: i64 = 120;
/// Open reservations one customer may hold for the same code.
pub const MAX_RESERVATIONS_PER_CUSTOMER: i64 = 3;
/// Code checks one customer may make per window (validate, payment start, order).
const CHECKS_PER_WINDOW: u32 = 30;
const CHECK_WINDOW_SECS: u64 = 600;

const MSG_INVALID: &str = "This code is not valid.";

/// Category names a coupon can be locked to (same as product categories in CAMOS).
pub const CATEGORIES: &[&str] = &["odp", "gameserver", "dedicated", "vps", "storage"];

fn limiter() -> &'static RateLimiter {
    static L: OnceLock<RateLimiter> = OnceLock::new();
    L.get_or_init(|| RateLimiter::new(CHECKS_PER_WINDOW, CHECK_WINDOW_SECS))
}

/// Counts one code check for this customer; refuses when there were too many.
pub fn check_rate(customer_id: Uuid) -> Result<(), ApiError> {
    if limiter().check(&format!("coupon:{customer_id}")) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "Too many code attempts. Please wait a few minutes and try again.".into(),
        ))
    }
}

/// Trims and upper-cases a code; refuses anything a coupon can not be.
pub fn normalize_code(raw: &str) -> Result<String, ApiError> {
    let code = raw.trim().to_ascii_uppercase();
    if code.is_empty()
        || code.len() > 64
        || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ApiError::BadRequest(MSG_INVALID.into()));
    }
    Ok(code)
}

/// What is being ordered.
pub struct OrderTarget<'a> {
    pub product_id: Uuid,
    pub category: &'a str,
    /// Net amount of the first invoice before the discount (recurring + setup fee).
    pub subtotal_net: Decimal,
}

#[derive(Debug, Clone)]
pub struct Evaluated {
    pub coupon: Coupon,
    pub discount_net: Decimal,
}

fn category_matches(coupon_categories: &[String], product_category: &str) -> bool {
    let cat = product_category.trim().to_ascii_lowercase();
    coupon_categories.iter().any(|c| {
        let c = c.trim().to_ascii_lowercase();
        c == cat
            // Storage products use either name.
            || ((c == "storage" || c == "sftp") && (cat.contains("storage") || cat.contains("sftp")))
    })
}

/// Checks everything that does not need the database: status, dates, product and category
/// locks, minimum order. Returns the discount.
pub fn check_static(
    coupon: &Coupon,
    target: &OrderTarget<'_>,
    now: DateTime<Utc>,
) -> Result<Decimal, ApiError> {
    if coupon.status != CouponStatus::Active
        || coupon.starts_at.is_some_and(|s| s > now)
        || coupon.expires_at.is_some_and(|e| e <= now)
    {
        return Err(ApiError::BadRequest(MSG_INVALID.into()));
    }
    if !coupon.product_ids.is_empty() && !coupon.product_ids.contains(&target.product_id) {
        return Err(ApiError::BadRequest("This code can't be used for this product.".into()));
    }
    if !coupon.categories.is_empty() && !category_matches(&coupon.categories, target.category) {
        return Err(ApiError::BadRequest("This code can't be used for this product.".into()));
    }
    if let Some(min) = coupon.min_order_net {
        if target.subtotal_net < min {
            return Err(ApiError::BadRequest(format!(
                "This code needs an order of at least €{} (before tax).",
                min.round_dp(2)
            )));
        }
    }
    let discount = discount_for(&coupon.discount_type, coupon.discount_value, target.subtotal_net);
    if discount <= Decimal::ZERO {
        return Err(ApiError::BadRequest("This code gives no discount on this order.".into()));
    }
    Ok(discount)
}

#[derive(sqlx::FromRow)]
struct UsageCounts {
    applied: i64,
    reserved: i64,
    mine: i64,
    my_reserved: i64,
}

async fn usage(conn: &mut PgConnection, coupon_id: Uuid, customer_id: Uuid) -> Result<UsageCounts, ApiError> {
    // Count every unreleased reservation (`status = 'reserved'`), even past `expires_at`,
    // until its Stripe PaymentIntent is confirmed cancelled and marked `status = 'released'`.
    // Otherwise a customer could pay a PI, wait for `expires_at`, and obtain additional
    // discounted PIs bypassing `usage_limit`, `per_customer_limit`, and `first_order_only`.
    Ok(sqlx::query_as(
        r#"SELECT
             COUNT(*) FILTER (WHERE kind = 'order' AND status = 'applied') AS applied,
             COUNT(*) FILTER (WHERE kind = 'order' AND status = 'reserved') AS reserved,
             COUNT(*) FILTER (WHERE customer_id = $2 AND kind = 'order'
                              AND status IN ('applied', 'reserved')) AS mine,
             COUNT(*) FILTER (WHERE customer_id = $2 AND kind = 'order'
                              AND status = 'reserved') AS my_reserved
           FROM coupon_redemptions WHERE coupon_id = $1"#,
    )
    .bind(coupon_id)
    .bind(customer_id)
    .fetch_one(&mut *conn)
    .await?)
}

/// Checks a code for an order and returns the discount. With `lock`, the coupon row stays
/// locked until the caller's transaction ends, so limits can not be overrun concurrently.
pub async fn evaluate(
    conn: &mut PgConnection,
    raw_code: &str,
    customer_id: Uuid,
    target: &OrderTarget<'_>,
    lock: bool,
) -> Result<Evaluated, ApiError> {
    let code = normalize_code(raw_code)?;
    // Two codes for the first order lock two coupons, so the customer is what they have in common.
    // An order locks the customer first, too.
    if lock {
        sqlx::query("SELECT 1 FROM customers WHERE id = $1 FOR UPDATE").bind(customer_id).execute(&mut *conn).await?;
    }
    let sql = if lock {
        "SELECT * FROM coupons WHERE upper(code) = $1 FOR UPDATE"
    } else {
        "SELECT * FROM coupons WHERE upper(code) = $1"
    };
    let coupon: Coupon = sqlx::query_as(sql)
        .bind(&code)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| ApiError::BadRequest(MSG_INVALID.into()))?;

    let discount_net = check_static(&coupon, target, Utc::now())?;

    let counts = usage(conn, coupon.id, customer_id).await?;
    if let Some(limit) = coupon.usage_limit {
        let used = counts.applied.max(i64::from(coupon.usage_count));
        if used + counts.reserved >= i64::from(limit) {
            return Err(ApiError::BadRequest(MSG_INVALID.into()));
        }
    }
    if let Some(per) = coupon.per_customer_limit {
        if counts.mine >= i64::from(per) {
            return Err(ApiError::BadRequest("You have already used this code.".into()));
        }
    }
    if counts.my_reserved >= MAX_RESERVATIONS_PER_CUSTOMER {
        return Err(ApiError::BadRequest(
            "This code is already held for your open payments. Finish or wait a while before trying again.".into(),
        ));
    }
    if coupon.first_order_only {
        // A first order is one: no service yet, and no payment in progress with any
        // first-order code (or several payments could each claim to be the first).
        let not_first: bool = sqlx::query_scalar(
            r#"SELECT EXISTS (SELECT 1 FROM services WHERE customer_id = $1)
                   OR EXISTS (SELECT 1 FROM coupon_redemptions r JOIN coupons c ON c.id = r.coupon_id
                               WHERE r.customer_id = $1 AND c.first_order_only AND r.kind = 'order'
                                 AND r.status IN ('applied', 'reserved'))"#,
        )
        .bind(customer_id)
        .fetch_one(&mut *conn)
        .await?;
        if not_first {
            return Err(ApiError::BadRequest("This code is only for your first order.".into()));
        }
    }
    Ok(Evaluated { coupon, discount_net })
}

/// Holds one use of the code for a payment that is being started.
pub async fn reserve(
    conn: &mut PgConnection,
    ev: &Evaluated,
    customer_id: Uuid,
    product_id: Uuid,
    payment_intent_id: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        r#"INSERT INTO coupon_redemptions
             (coupon_id, customer_id, product_id, payment_intent_id, code, kind, status, discount_net, expires_at)
           VALUES ($1, $2, $3, $4, $5, 'order', 'reserved', $6, now() + make_interval(mins => $7::int))"#,
    )
    .bind(ev.coupon.id)
    .bind(customer_id)
    .bind(product_id)
    .bind(payment_intent_id)
    .bind(&ev.coupon.code)
    .bind(ev.discount_net)
    .bind(RESERVATION_MINUTES as i32)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A reservation made for a payment, locked for the order's transaction.
#[derive(Debug, Clone)]
pub struct Reservation {
    pub redemption_id: Uuid,
    pub coupon: Coupon,
    pub discount_net: Decimal,
}

/// Finds the reservation made for this payment, if any. A reservation that belongs to
/// another customer or product is refused. A paid reservation is honoured even after it
/// expired: the customer paid the discounted amount we offered.
pub async fn find_reservation(
    conn: &mut PgConnection,
    payment_intent_id: &str,
    customer_id: Uuid,
    product_id: Uuid,
    lock: bool,
) -> Result<Option<Reservation>, ApiError> {
    let sql = if lock {
        "SELECT id, coupon_id, customer_id, product_id, status, discount_net FROM coupon_redemptions
          WHERE payment_intent_id = $1 FOR UPDATE"
    } else {
        "SELECT id, coupon_id, customer_id, product_id, status, discount_net FROM coupon_redemptions
          WHERE payment_intent_id = $1"
    };
    let row: Option<(Uuid, Uuid, Uuid, Option<Uuid>, String, Decimal)> = sqlx::query_as(sql)
        .bind(payment_intent_id)
        .fetch_optional(&mut *conn)
        .await?;
    let Some((id, coupon_id, cust, prod, status, discount_net)) = row else {
        return Ok(None);
    };
    if cust != customer_id || prod != Some(product_id) {
        return Err(ApiError::BadRequest("Payment intent does not match this order".into()));
    }
    if status != "reserved" {
        return Err(ApiError::BadRequest("This payment intent has already been used".into()));
    }
    let coupon: Coupon = sqlx::query_as("SELECT * FROM coupons WHERE id = $1")
        .bind(coupon_id)
        .fetch_one(&mut *conn)
        .await?;
    Ok(Some(Reservation { redemption_id: id, coupon, discount_net }))
}

async fn bump_usage(conn: &mut PgConnection, coupon_id: Uuid) -> Result<(), ApiError> {
    sqlx::query(
        r#"UPDATE coupons
              SET usage_count = usage_count + 1,
                  status = CASE WHEN usage_limit IS NOT NULL AND usage_count + 1 >= usage_limit
                                THEN 'exhausted'::coupon_status ELSE status END,
                  updated_at = now()
            WHERE id = $1"#,
    )
    .bind(coupon_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Turns a reservation into a completed use.
pub async fn mark_applied(
    conn: &mut PgConnection,
    res: &Reservation,
    service_id: Uuid,
    invoice_id: Option<Uuid>,
    discount_net: Decimal,
) -> Result<(), ApiError> {
    sqlx::query(
        r#"UPDATE coupon_redemptions
              SET status = 'applied', service_id = $2, invoice_id = $3, discount_net = $4, applied_at = now()
            WHERE id = $1 AND status = 'reserved'"#,
    )
    .bind(res.redemption_id)
    .bind(service_id)
    .bind(invoice_id)
    .bind(discount_net)
    .execute(&mut *conn)
    .await?;
    bump_usage(conn, res.coupon.id).await
}

/// Records a use for an order that needed no payment.
pub async fn insert_applied(
    conn: &mut PgConnection,
    ev: &Evaluated,
    customer_id: Uuid,
    product_id: Uuid,
    service_id: Uuid,
) -> Result<(), ApiError> {
    sqlx::query(
        r#"INSERT INTO coupon_redemptions
             (coupon_id, customer_id, product_id, service_id, code, kind, status, discount_net, applied_at)
           VALUES ($1, $2, $3, $4, $5, 'order', 'applied', $6, now())"#,
    )
    .bind(ev.coupon.id)
    .bind(customer_id)
    .bind(product_id)
    .bind(service_id)
    .bind(&ev.coupon.code)
    .bind(ev.discount_net)
    .execute(&mut *conn)
    .await?;
    bump_usage(conn, ev.coupon.id).await
}

/// Copies the coupon onto the service so renewals keep the discount the customer ordered
/// with. Nothing is stored for `once` coupons.
pub async fn attach_to_service(
    conn: &mut PgConnection,
    coupon: &Coupon,
    service_id: Uuid,
) -> Result<(), ApiError> {
    let remaining: Option<i32> = match coupon.duration.as_str() {
        "forever" => None,
        "repeating" => Some(coupon.duration_cycles.unwrap_or(1).saturating_sub(1).max(0)),
        _ => return Ok(()),
    };
    if remaining == Some(0) {
        return Ok(());
    }
    sqlx::query(
        r#"UPDATE services
              SET coupon_id = $2, coupon_code = $3, coupon_discount_type = $4,
                  coupon_discount_value = $5, coupon_cycles_remaining = $6
            WHERE id = $1"#,
    )
    .bind(service_id)
    .bind(coupon.id)
    .bind(&coupon.code)
    .bind(&coupon.discount_type)
    .bind(coupon.discount_value)
    .bind(remaining)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Text for the discount line on an invoice.
pub fn invoice_line(code: &str, kind: &CouponDiscountType, value: Decimal) -> String {
    match kind {
        CouponDiscountType::Percentage => format!("Discount ({code}, {}%)", value.normalize()),
        CouponDiscountType::Fixed => format!("Discount ({code})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coupon() -> Coupon {
        Coupon {
            id: Uuid::nil(),
            code: "SPRING".into(),
            discount_type: CouponDiscountType::Percentage,
            discount_value: Decimal::from(20),
            usage_limit: None,
            usage_count: 0,
            expires_at: None,
            status: CouponStatus::Active,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            description: None,
            starts_at: None,
            product_ids: vec![],
            categories: vec![],
            per_customer_limit: None,
            first_order_only: false,
            min_order_net: None,
            duration: "once".into(),
            duration_cycles: None,
        }
    }

    fn target(cat: &str, net: i64) -> OrderTarget<'static> {
        let cat: &'static str = Box::leak(cat.to_string().into_boxed_str());
        OrderTarget { product_id: Uuid::from_u128(7), category: cat, subtotal_net: Decimal::from(net) }
    }

    #[test]
    fn codes_are_normalized_and_checked() {
        assert_eq!(normalize_code("  spring-26 ").unwrap(), "SPRING-26");
        assert!(normalize_code("").is_err());
        assert!(normalize_code("a b").is_err());
        assert!(normalize_code("x'; drop").is_err());
        assert!(normalize_code(&"A".repeat(65)).is_err());
    }

    #[test]
    fn status_and_dates_are_enforced() {
        let now = Utc::now();
        let mut c = coupon();
        assert_eq!(check_static(&c, &target("vps", 10), now).unwrap(), Decimal::from(2));
        c.status = CouponStatus::Disabled;
        assert!(check_static(&c, &target("vps", 10), now).is_err());
        let mut c = coupon();
        c.starts_at = Some(now + chrono::Duration::hours(1));
        assert!(check_static(&c, &target("vps", 10), now).is_err());
        let mut c = coupon();
        c.expires_at = Some(now - chrono::Duration::seconds(1));
        assert!(check_static(&c, &target("vps", 10), now).is_err());
    }

    #[test]
    fn product_category_and_minimum_locks() {
        let now = Utc::now();
        let mut c = coupon();
        c.product_ids = vec![Uuid::from_u128(8)];
        assert!(check_static(&c, &target("vps", 10), now).is_err());
        c.product_ids = vec![Uuid::from_u128(7)];
        assert!(check_static(&c, &target("vps", 10), now).is_ok());

        let mut c = coupon();
        c.categories = vec!["gameserver".into()];
        assert!(check_static(&c, &target("vps", 10), now).is_err());
        assert!(check_static(&c, &target("GameServer", 10), now).is_ok());
        c.categories = vec!["storage".into()];
        assert!(check_static(&c, &target("sftp", 10), now).is_ok());

        let mut c = coupon();
        c.min_order_net = Some(Decimal::from(20));
        assert!(check_static(&c, &target("vps", 10), now).is_err());
        assert!(check_static(&c, &target("vps", 20), now).is_ok());
    }

    #[test]
    fn free_orders_get_no_discount() {
        assert!(check_static(&coupon(), &target("vps", 0), Utc::now()).is_err());
    }
}
