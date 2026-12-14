-- Persistent rate-limit state used by RateLimitServiceImpl.
-- IF NOT EXISTS also accommodates databases where this support table was
-- provisioned before the migration was restored to version control.
CREATE TABLE IF NOT EXISTS auth_rate_limits (
    bucket            VARCHAR(40) NOT NULL,
    identity_hash     CHAR(64) NOT NULL,
    window_started_at TIMESTAMPTZ NOT NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, identity_hash),
    CONSTRAINT chk_auth_rate_limits_attempts CHECK (attempts >= 0)
);

CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_window
    ON auth_rate_limits (window_started_at);
