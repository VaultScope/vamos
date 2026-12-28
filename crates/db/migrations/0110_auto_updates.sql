-- Updates an app or game server makes of itself, and how far the one under way has come.
CREATE TABLE service_auto_updates (
    service_id UUID PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT true,
    -- When it may start: ISO weekdays (1 is Monday), the first hour, and for how many hours.
    days SMALLINT[] NOT NULL CHECK (cardinality(days) BETWEEN 1 AND 7),
    from_hour SMALLINT NOT NULL CHECK (from_hour BETWEEN 0 AND 23),
    hours SMALLINT NOT NULL CHECK (hours BETWEEN 1 AND 12),
    time_zone TEXT NOT NULL,
    -- Also from 1.x to 2.x.
    major BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The window in which was last looked for an update.
    looked_at TIMESTAMPTZ,

    -- What it does right now. Empty while there is nothing to do.
    step TEXT CHECK (step IN ('backup', 'install', 'check', 'undo')),
    step_at TIMESTAMPTZ,
    ends_at TIMESTAMPTZ,
    busy_until TIMESTAMPTZ,
    backup_id UUID,
    from_version TEXT,
    to_version TEXT,
    old_image TEXT,
    old_app_version TEXT,
    -- Whether it answered over HTTP before the update.
    answered BOOLEAN NOT NULL DEFAULT false,

    -- How the last one ended.
    result TEXT CHECK (result IN ('updated', 'undone', 'failed')),
    problem TEXT,
    finished_at TIMESTAMPTZ,
    -- Didn't work here and isn't tried again.
    skip_version TEXT
);
CREATE INDEX idx_service_auto_updates_step ON service_auto_updates (step) WHERE step IS NOT NULL;
