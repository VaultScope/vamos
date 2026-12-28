-- Firewalls that customers write once and put onto any number of their servers.
CREATE TABLE customer_firewalls (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Empty once the account is closed. The one at Hetzner is deleted then, and after that this row.
    customer_id UUID REFERENCES customers(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    -- What is let in: [{protocol, ports, sources, note}]
    rules JSONB NOT NULL DEFAULT '[]',
    -- The same in the Hetzner cloud. Only while a cloud server has it: Hetzner allows 50 in all.
    cloud_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_customer_firewalls_customer ON customer_firewalls(customer_id);

-- A server has one at most.
CREATE TABLE service_firewalls (
    service_id UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    firewall_id UUID NOT NULL REFERENCES customer_firewalls(id)
);
CREATE INDEX idx_service_firewalls_firewall ON service_firewalls(firewall_id);
