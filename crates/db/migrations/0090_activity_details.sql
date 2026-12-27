-- The activity page of the dashboard: who did something, and finding it among many entries.

ALTER TABLE activity_log
    -- Set when an API key of the customer did it.
    ADD COLUMN api_key_id UUID REFERENCES customer_api_keys(id) ON DELETE SET NULL,
    -- Set when our support did it, signed in for the customer.
    ADD COLUMN by_support BOOLEAN NOT NULL DEFAULT false;

CREATE INDEX idx_activity_log_api_key ON activity_log (api_key_id) WHERE api_key_id IS NOT NULL;
-- One customer's entries, newest first.
CREATE INDEX idx_activity_log_actor ON activity_log (actor_id, created_at DESC);
-- By hash, because a target is free text and a long one doesn't fit into an ordinary index.
CREATE INDEX idx_activity_log_target ON activity_log USING hash (target);
