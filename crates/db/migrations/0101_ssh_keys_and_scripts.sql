-- SSH keys and start scripts a customer keeps, to choose from for servers and storage.
CREATE TABLE customer_ssh_keys (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    -- One line as in `~/.ssh/authorized_keys`: only ever the public half.
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (customer_id, fingerprint)
);
CREATE TABLE customer_scripts (
    id UUID PRIMARY KEY,
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    -- Cloud-init or a shell script, encrypted: it may hold passwords.
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_customer_scripts_customer ON customer_scripts (customer_id);
