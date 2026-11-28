CREATE TABLE IF NOT EXISTS visit_history (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_hash CHAR(64) NOT NULL,
    url TEXT NOT NULL,
    host VARCHAR(253) NOT NULL,
    visited_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS visit_history_device_time_idx
    ON visit_history (device_hash, visited_at DESC);
