-- Servers that back themselves up to an SFTP storage of the same customer.
CREATE TABLE server_backups (
    service_id UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    storage_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    -- Where in the storage. Stays when the server is renamed.
    folder TEXT NOT NULL,
    -- What the backup is encrypted with, sealed. Without it nobody can read the backup.
    encrypted_password TEXT NOT NULL,
    -- SHA-256 of the number in the setup command, until it was used.
    setup_hash TEXT UNIQUE,
    setup_expires_at TIMESTAMPTZ,
    -- SHA-256 of the number the server reports with.
    report_hash TEXT NOT NULL UNIQUE,
    -- The server's key that opens the storage.
    public_key TEXT,
    connected_at TIMESTAMPTZ,
    last_ok_at TIMESTAMPTZ,
    last_failed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
