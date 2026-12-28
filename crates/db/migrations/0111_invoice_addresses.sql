-- Invoices issued since 0035 have no address of their own yet. From now on every invoice keeps the
-- one it was issued with (vaultscope_db::billing).
UPDATE invoices i
SET billing_snapshot = jsonb_build_object(
    'name', btrim(c.name), 'company', btrim(c.company), 'address_line1', btrim(c.address), 'postal_code', btrim(c.postal_code),
    'city', btrim(c.city), 'country', btrim(c.country), 'vat_id', btrim(c.vat_id),
    'snapshot_complete', '' <> ALL (ARRAY[btrim(c.name), btrim(c.address), btrim(c.postal_code), btrim(c.city), btrim(c.country)]),
    'missing_fields', to_jsonb(array_remove(ARRAY[
        CASE WHEN btrim(c.name) = '' THEN 'name' END, CASE WHEN btrim(c.address) = '' THEN 'address_line1' END,
        CASE WHEN btrim(c.postal_code) = '' THEN 'postal_code' END, CASE WHEN btrim(c.city) = '' THEN 'city' END,
        CASE WHEN btrim(c.country) = '' THEN 'country' END], NULL)),
    'snapshot_source', 'backfill_0111', 'captured_at', now())
FROM customers c
WHERE c.id = i.customer_id AND i.billing_snapshot IS NULL AND i.status <> 'draft';
