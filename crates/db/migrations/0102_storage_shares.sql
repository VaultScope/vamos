-- Public links to files and folders in a customer's SFTP storage.
CREATE TABLE storage_shares (
    id UUID PRIMARY KEY,
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    -- Stands in the link. Whoever knows it can read the file.
    token TEXT NOT NULL UNIQUE,
    -- The number of the share on the file server.
    remote_id TEXT NOT NULL,
    path TEXT NOT NULL,
    folder BOOLEAN NOT NULL DEFAULT false,
    -- NULL = until it is deleted.
    expires_at TIMESTAMPTZ,
    opened INTEGER NOT NULL DEFAULT 0,
    last_opened_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_storage_shares_service ON storage_shares (service_id);
