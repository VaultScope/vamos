//! Discount arithmetic shared by checkout (API) and renewals (jobs).

use crate::models::CouponDiscountType;
use rust_decimal::Decimal;

/// The discount (net, 2 decimals) a coupon gives on `base_net`. Never negative and never
/// more than `base_net`, so a discounted amount can not drop below zero.
pub fn discount_for(kind: &CouponDiscountType, value: Decimal, base_net: Decimal) -> Decimal {
    let base = base_net.max(Decimal::ZERO).round_dp(2);
    if value <= Decimal::ZERO {
        return Decimal::ZERO;
    }
    let raw = match kind {
        CouponDiscountType::Percentage => base * value.min(Decimal::from(100)) / Decimal::from(100),
        CouponDiscountType::Fixed => value,
    };
    raw.round_dp(2).min(base).max(Decimal::ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().unwrap()
    }

    #[test]
    fn percentage_rounds_to_cents() {
        assert_eq!(discount_for(&CouponDiscountType::Percentage, d("10"), d("12.99")), d("1.30"));
        assert_eq!(discount_for(&CouponDiscountType::Percentage, d("100"), d("12.99")), d("12.99"));
        assert_eq!(discount_for(&CouponDiscountType::Percentage, d("150"), d("10")), d("10"));
    }

    #[test]
    fn fixed_never_exceeds_the_amount() {
        assert_eq!(discount_for(&CouponDiscountType::Fixed, d("5"), d("12.99")), d("5"));
        assert_eq!(discount_for(&CouponDiscountType::Fixed, d("50"), d("12.99")), d("12.99"));
    }

    #[test]
    fn zero_or_negative_inputs_give_no_discount() {
        assert_eq!(discount_for(&CouponDiscountType::Fixed, d("-5"), d("10")), Decimal::ZERO);
        assert_eq!(discount_for(&CouponDiscountType::Percentage, d("10"), d("-10")), Decimal::ZERO);
    }
}
