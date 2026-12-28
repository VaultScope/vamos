//! The name and address an invoice was issued to. They stay with it: an invoice doesn't change when
//! the customer moves.

use sqlx::PgExecutor;
use uuid::Uuid;

const KEEP: &str = "UPDATE invoices i
SET billing_snapshot = jsonb_build_object(
    'name', btrim(c.name), 'company', btrim(c.company), 'address_line1', btrim(c.address), 'postal_code', btrim(c.postal_code),
    'city', btrim(c.city), 'country', btrim(c.country), 'vat_id', btrim(c.vat_id),
    'snapshot_complete', '' <> ALL (ARRAY[btrim(c.name), btrim(c.address), btrim(c.postal_code), btrim(c.city), btrim(c.country)]),
    'missing_fields', to_jsonb(array_remove(ARRAY[
        CASE WHEN btrim(c.name) = '' THEN 'name' END, CASE WHEN btrim(c.address) = '' THEN 'address_line1' END,
        CASE WHEN btrim(c.postal_code) = '' THEN 'postal_code' END, CASE WHEN btrim(c.city) = '' THEN 'city' END,
        CASE WHEN btrim(c.country) = '' THEN 'country' END], NULL)),
    'snapshot_source', $3::text, 'captured_at', now())
FROM customers c
WHERE c.id = i.customer_id AND i.billing_snapshot IS NULL AND i.status <> 'draft'
  AND ($1::uuid IS NULL OR i.id = $1) AND ($2::uuid IS NULL OR i.customer_id = $2)";

/// To be called whenever an invoice is issued: made as anything but a draft, or sent.
pub async fn keep_address(db: impl PgExecutor<'_>, invoice: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(KEEP).bind(invoice).bind(None::<Uuid>).bind("issued").execute(db).await?;
    Ok(())
}

/// Before a customer's account goes: their invoices have to be kept, with the address.
pub async fn keep_addresses_of(db: impl PgExecutor<'_>, customer: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(KEEP).bind(None::<Uuid>).bind(customer).bind("account_deleted").execute(db).await?;
    Ok(())
}
