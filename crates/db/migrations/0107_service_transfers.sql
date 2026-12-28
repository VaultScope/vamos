-- A service that its owner wants to hand over to another account. Whoever has the code can take it over.
CREATE TABLE service_transfers (
    service_id UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    -- Who made the code. It counts for nothing once the service belongs to somebody else.
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    -- SHA-256 of the code.
    code_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);
