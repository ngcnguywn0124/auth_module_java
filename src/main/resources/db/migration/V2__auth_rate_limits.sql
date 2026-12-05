CREATE TABLE auth_rate_limits (
    bucket              VARCHAR(40) NOT NULL,
    identity_hash       CHAR(64) NOT NULL,
    window_started_at   TIMESTAMPTZ NOT NULL,
    attempts            INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, identity_hash),
    CONSTRAINT chk_auth_rate_limits_attempts CHECK (attempts >= 0)
);

CREATE INDEX idx_auth_rate_limits_window ON auth_rate_limits (window_started_at);
