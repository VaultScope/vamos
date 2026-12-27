-- Which version is inside each published build of a container image. An app loads its image at
-- every start, so its start time says which build, and so which version, it runs.
CREATE TABLE ocd_image_builds (
    image TEXT NOT NULL,
    digest TEXT NOT NULL,
    version TEXT,
    built_at TIMESTAMPTZ NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (image, digest)
);
