-- The way to a dedicated server that doesn't answer over the network any more: the login of its
-- remote console (IPMI, iDRAC, KVM). The data center hands it out with the server, staff enters it
-- in CAMOS, and the customer sees it in the dashboard.
CREATE TABLE IF NOT EXISTS service_remote_access (
    service_id UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    -- `enc:v1:…`, like every other secret.
    encrypted_password TEXT,
    note TEXT,
    updated_by UUID REFERENCES staff(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
