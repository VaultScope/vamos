-- The community forum. Until now the website kept every discussion in the browser of whoever
-- wrote it, so nothing has to be moved over.

CREATE TABLE forum_threads (
    id UUID PRIMARY KEY,
    -- Part of the public address: /resources/forum/<category>/<slug>
    slug TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    -- NULL once the account is closed: the discussion stays, without a name.
    customer_id UUID REFERENCES customers(id) ON DELETE SET NULL,
    locked BOOLEAN NOT NULL DEFAULT false,
    solution_post_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    -- NULL when the author removed it.
    deleted_by UUID REFERENCES staff(id) ON DELETE SET NULL,
    deleted_reason TEXT,
    CONSTRAINT forum_threads_title_length CHECK (char_length(title) BETWEEN 1 AND 200)
);

CREATE TABLE forum_posts (
    id UUID PRIMARY KEY,
    thread_id UUID NOT NULL REFERENCES forum_threads(id) ON DELETE CASCADE,
    customer_id UUID REFERENCES customers(id) ON DELETE SET NULL,
    body TEXT NOT NULL,
    -- The post that opened the discussion.
    opening BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    edited_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    deleted_by UUID REFERENCES staff(id) ON DELETE SET NULL,
    deleted_reason TEXT,
    CONSTRAINT forum_posts_body_length CHECK (char_length(body) <= 10000)
);

ALTER TABLE forum_threads
    ADD CONSTRAINT forum_threads_solution_fk
    FOREIGN KEY (solution_post_id) REFERENCES forum_posts(id) ON DELETE SET NULL;

CREATE INDEX idx_forum_threads_category ON forum_threads (category, last_activity_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX idx_forum_threads_activity ON forum_threads (last_activity_at DESC);
CREATE INDEX idx_forum_threads_customer ON forum_threads (customer_id, created_at DESC);
CREATE INDEX idx_forum_threads_deleted ON forum_threads (deleted_at) WHERE deleted_at IS NOT NULL;
CREATE UNIQUE INDEX idx_forum_posts_opening ON forum_posts (thread_id) WHERE opening;
CREATE INDEX idx_forum_posts_thread ON forum_posts (thread_id, created_at, id);
CREATE INDEX idx_forum_posts_customer ON forum_posts (customer_id, created_at DESC);
CREATE INDEX idx_forum_posts_deleted ON forum_posts (deleted_at) WHERE deleted_at IS NOT NULL;
