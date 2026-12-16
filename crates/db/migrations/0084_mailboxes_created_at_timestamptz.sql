-- Migration 0084: mailboxes.created_at was the only TIMESTAMP column without a time zone. The API
-- decodes it as DateTime<Utc>, so every query that read a mailbox row failed ("database error"),
-- including the CAMOS email template page. Existing values were written by now() in the server's
-- time zone (UTC in the containers), so they are read as UTC.
ALTER TABLE mailboxes
    ALTER COLUMN created_at TYPE TIMESTAMPTZ USING created_at AT TIME ZONE 'UTC';
