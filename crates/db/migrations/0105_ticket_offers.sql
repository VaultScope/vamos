-- What support asks a customer to agree to in a ticket: work at a price, or just a go-ahead.
CREATE TABLE ticket_offers (
    id UUID PRIMARY KEY,
    ticket_id UUID NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    -- The message that explains it.
    message_id UUID NOT NULL UNIQUE REFERENCES ticket_messages(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    -- Once, never monthly. All 0 if it costs nothing. As the customer saw it, whatever the tax rate is later.
    net NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK (net >= 0),
    tax_rate NUMERIC(5,2) NOT NULL DEFAULT 0,
    tax NUMERIC(12,2) NOT NULL DEFAULT 0,
    total NUMERIC(12,2) NOT NULL DEFAULT 0,
    valid_until TIMESTAMPTZ NOT NULL,
    state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'accepted', 'declined', 'withdrawn')),
    decided_at TIMESTAMPTZ,
    invoice_id UUID REFERENCES invoices(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_ticket_offers_ticket ON ticket_offers(ticket_id);
