-- Remembers that a blog post was announced via the `blog.published` webhook, so
-- unpublishing and publishing again (or editing a live post) never announces twice.
ALTER TABLE blog_posts ADD COLUMN IF NOT EXISTS webhook_announced_at TIMESTAMPTZ;

-- Posts that are already live count as announced: only posts published from now on go out.
UPDATE blog_posts
SET webhook_announced_at = COALESCE(published_at, now())
WHERE status = 'published' AND webhook_announced_at IS NULL;
