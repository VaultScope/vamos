-- Someone else may help with an app or a game server. They are invited by email address, accept with
-- their own VaultScope account, and then work in the OCD panel with the rights they were given.
CREATE TABLE ocd_guests (
    id UUID PRIMARY KEY,
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    -- Who was invited, in lower case. Only an account with this confirmed address can accept.
    email TEXT NOT NULL,
    -- `console`, `files`, `backups`, `schedules`, `databases`, `settings`
    rights TEXT[] NOT NULL,
    -- Who accepted, and their user in the panel.
    customer_id UUID REFERENCES customers(id) ON DELETE CASCADE,
    panel_user TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    accepted_at TIMESTAMPTZ,
    UNIQUE (service_id, email)
);
CREATE INDEX idx_ocd_guests_email ON ocd_guests (email);
CREATE INDEX idx_ocd_guests_customer ON ocd_guests (customer_id) WHERE customer_id IS NOT NULL;
