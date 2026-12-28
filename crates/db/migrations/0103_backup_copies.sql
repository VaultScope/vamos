-- Where an app or game server copies its new backups to: an SFTP storage of the same customer.
CREATE TABLE backup_targets (
    service_id UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    storage_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    -- How many automatic copies stay. Older ones are deleted.
    keep INTEGER NOT NULL CHECK (keep BETWEEN 1 AND 365),
    -- Backups finished before this are not copied by themselves.
    since TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE backup_copies (
    service_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    -- The panel's number of the backup, which may be gone there already.
    backup_id UUID NOT NULL,
    storage_id UUID NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    automatic BOOLEAN NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running', 'done', 'failed')),
    -- 'full' or 'failed'
    problem TEXT,
    attempts INTEGER NOT NULL DEFAULT 1,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    PRIMARY KEY (service_id, backup_id)
);
CREATE INDEX idx_backup_copies_storage ON backup_copies (storage_id);
