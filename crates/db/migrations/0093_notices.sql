-- What CAMOS tells customers in their dashboard: maintenance, incidents, news.
-- (`notifications` is the inbox of the staff.)
CREATE TABLE notices (
    id         UUID PRIMARY KEY,
    title_en   TEXT NOT NULL,
    title_de   TEXT NOT NULL,
    text_en    TEXT NOT NULL DEFAULT '',
    text_de    TEXT NOT NULL DEFAULT '',
    -- A path of the website ('/dashboard/billing') or an https address.
    link       TEXT,
    link_en    TEXT,
    link_de    TEXT,
    icon       TEXT NOT NULL,
    color      TEXT NOT NULL,
    -- Who sees it: customers with a service that fits all three. An empty list leaves that open.
    categories TEXT[] NOT NULL DEFAULT '{}',
    places     TEXT[] NOT NULL DEFAULT '{}',
    -- Nodes of the Pelican panel.
    nodes      BIGINT[] NOT NULL DEFAULT '{}',
    starts_at  TIMESTAMPTZ NOT NULL,
    -- Until someone ends it, if empty.
    ends_at    TIMESTAMPTZ,
    created_by UUID REFERENCES staff(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at IS NULL OR ends_at >= starts_at)
);
CREATE INDEX idx_notices_starts ON notices (starts_at DESC);

-- "Never show this again."
CREATE TABLE notice_dismissals (
    customer_id UUID NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    notice_id   UUID NOT NULL REFERENCES notices(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (customer_id, notice_id)
);
CREATE INDEX idx_notice_dismissals_notice ON notice_dismissals (notice_id);
