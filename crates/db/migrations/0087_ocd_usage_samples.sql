-- CPU, memory, disk and network use of OCD apps and game servers, measured every five minutes
-- for the graphs in the dashboard. Rows older than seven days are deleted by the sampler
-- (crates/api/src/routes/storefront/ocd_usage.rs).
--
-- Network columns are the counters of the container: they start at zero again after a restart.
CREATE TABLE IF NOT EXISTS ocd_usage_samples (
    service_id       UUID        NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    sampled_at       TIMESTAMPTZ NOT NULL,
    cpu_percent      REAL        NOT NULL,
    memory_bytes     BIGINT      NOT NULL,
    disk_bytes       BIGINT      NOT NULL,
    network_rx_bytes BIGINT      NOT NULL,
    network_tx_bytes BIGINT      NOT NULL,
    PRIMARY KEY (service_id, sampled_at)
);

-- For deleting old rows: they are written in time order, so a BRIN index is enough.
CREATE INDEX IF NOT EXISTS idx_ocd_usage_samples_sampled_at
    ON ocd_usage_samples USING brin (sampled_at);
