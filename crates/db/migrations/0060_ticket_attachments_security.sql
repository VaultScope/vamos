CREATE TABLE IF NOT EXISTS ticket_attachments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    filename VARCHAR(128) NOT NULL UNIQUE,
    ticket_id UUID NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    uploaded_by UUID NOT NULL,
    uploaded_by_type actor_type NOT NULL,
    is_internal BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ticket_attachments_ticket_id
    ON ticket_attachments (ticket_id);

-- Backfill ownership records for existing local ticket attachments safely
INSERT INTO ticket_attachments (id, filename, ticket_id, uploaded_by, uploaded_by_type, is_internal, created_at)
SELECT
    gen_random_uuid(),
    substring((att->>'url') FROM '([^/]+)$') AS filename,
    tm.ticket_id,
    tm.author_id,
    tm.author_type,
    tm.internal,
    tm.created_at
FROM ticket_messages tm
CROSS JOIN LATERAL jsonb_array_elements(
    CASE
        WHEN jsonb_typeof(tm.attachments) = 'array' THEN tm.attachments
        ELSE '[]'::jsonb
    END
) AS att
WHERE (att->>'url') ~ '^(/api)?/uploads/tickets/[A-Za-z0-9._-]+$'
ORDER BY tm.internal ASC, tm.created_at ASC
ON CONFLICT (filename) DO NOTHING;
