-- =============================================================================
-- AUTHENTICATION + RBAC (PostgreSQL 15+)
-- Flyway runs this in one transaction: no BEGIN/COMMIT here.
-- Never edit this file after it has been applied to a shared environment.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

CREATE FUNCTION set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$;

-- 1. USERS --------------------------------------------------------------------
CREATE TABLE users (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email                 CITEXT NOT NULL,
    password_hash         VARCHAR(255),              -- NULL for social-only accounts
    full_name             VARCHAR(150) NOT NULL,
    phone_number          VARCHAR(16),               -- E.164
    avatar_url            TEXT,
    status                VARCHAR(30) NOT NULL DEFAULT 'PENDING_VERIFICATION',
    email_verified_at     TIMESTAMPTZ,
    phone_verified_at     TIMESTAMPTZ,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until          TIMESTAMPTZ,               -- temporary brute-force lock
    terms_accepted_at     TIMESTAMPTZ,
    terms_version         VARCHAR(50),
    last_login_at         TIMESTAMPTZ,
    last_seen_at          TIMESTAMPTZ,
    password_changed_at   TIMESTAMPTZ,
    deleted_at            TIMESTAMPTZ,               -- soft delete
    version               BIGINT NOT NULL DEFAULT 0, -- JPA @Version
    created_by            UUID,
    updated_by            UUID,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_users_email CHECK (length(email) <= 254 AND email ~ '^[^@\s]+@[^@\s]+$'),
    CONSTRAINT chk_users_phone CHECK (phone_number ~ '^\+[1-9][0-9]{6,14}$'),
    CONSTRAINT chk_users_status CHECK (status IN
        ('PENDING_VERIFICATION', 'ACTIVE', 'INACTIVE', 'LOCKED', 'BANNED', 'DELETED')),
    CONSTRAINT chk_users_deleted CHECK ((status = 'DELETED') = (deleted_at IS NOT NULL)),
    CONSTRAINT chk_users_failed_login_attempts CHECK (failed_login_attempts >= 0),
    CONSTRAINT chk_users_terms_pair CHECK ((terms_accepted_at IS NULL) = (terms_version IS NULL))
);

-- A soft-deleted account does not block re-registration.
CREATE UNIQUE INDEX uq_users_email_alive ON users (email) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX uq_users_phone_verified ON users (phone_number)
    WHERE phone_verified_at IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX idx_users_status_created ON users (status, created_at DESC);
CREATE INDEX idx_users_created_at ON users (created_at DESC);

-- 2. RBAC ---------------------------------------------------------------------
CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(80) NOT NULL,
    name        VARCHAR(100) NOT NULL,
    description VARCHAR(255),
    level       INTEGER NOT NULL DEFAULT 0,
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    version     BIGINT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_roles_code UNIQUE (code),
    CONSTRAINT chk_roles_code_format CHECK (code ~ '^ROLE_[A-Z0-9_]+$'),
    CONSTRAINT chk_roles_level CHECK (level BETWEEN 0 AND 100)
);

CREATE TABLE permissions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(120) NOT NULL,
    resource    VARCHAR(80) NOT NULL,
    action      VARCHAR(80) NOT NULL,
    description VARCHAR(255),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_permissions_code UNIQUE (code),
    CONSTRAINT uq_permissions_resource_action UNIQUE (resource, action),
    CONSTRAINT chk_permissions_code_format CHECK (code = resource || ':' || action
        AND code ~ '^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$')
);

CREATE TABLE user_roles (
    user_id     UUID NOT NULL,
    role_id     UUID NOT NULL,
    assigned_by UUID,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE RESTRICT,
    CONSTRAINT fk_user_roles_assigned_by FOREIGN KEY (assigned_by) REFERENCES users (id) ON DELETE SET NULL
);
CREATE INDEX idx_user_roles_role_id ON user_roles (role_id);
CREATE INDEX idx_user_roles_assigned_by ON user_roles (assigned_by) WHERE assigned_by IS NOT NULL;

CREATE TABLE role_permissions (
    role_id       UUID NOT NULL,
    permission_id UUID NOT NULL,
    assigned_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_role_permissions_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    CONSTRAINT fk_role_permissions_permission FOREIGN KEY (permission_id) REFERENCES permissions (id) ON DELETE CASCADE
);
CREATE INDEX idx_role_permissions_permission_id ON role_permissions (permission_id);

-- 3. SESSIONS (one row per login on a device; it is also the token family) -----
CREATE TABLE auth_sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL,
    session_name        VARCHAR(150),
    device_id           VARCHAR(255),
    device_type         VARCHAR(30),
    ip_address          INET,
    user_agent          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at        TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    revoke_reason       VARCHAR(100),
    CONSTRAINT fk_auth_sessions_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT chk_auth_sessions_expiry CHECK (absolute_expires_at > created_at),
    CONSTRAINT chk_auth_sessions_device_type CHECK (device_type IN ('WEB', 'IOS', 'ANDROID', 'DESKTOP', 'OTHER')),
    CONSTRAINT chk_auth_sessions_revocation_pair CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX idx_auth_sessions_user ON auth_sessions (user_id, last_used_at DESC);
CREATE INDEX idx_auth_sessions_expiry ON auth_sessions (absolute_expires_at);

-- 4. REFRESH TOKENS (store SHA-256 only; keep rotated rows for reuse detection)
CREATE TABLE refresh_tokens (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id     UUID NOT NULL,
    token_hash     VARCHAR(64) NOT NULL,
    issued_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ,
    replaced_by_id UUID,
    CONSTRAINT uq_refresh_tokens_hash UNIQUE (token_hash),
    CONSTRAINT uq_refresh_tokens_id_session UNIQUE (id, session_id),
    CONSTRAINT uq_refresh_tokens_replaced_by UNIQUE (replaced_by_id),
    CONSTRAINT fk_refresh_tokens_session FOREIGN KEY (session_id) REFERENCES auth_sessions (id) ON DELETE CASCADE,
    -- the replacement must belong to the same session
    CONSTRAINT fk_refresh_tokens_replaced_by FOREIGN KEY (replaced_by_id, session_id)
        REFERENCES refresh_tokens (id, session_id) ON DELETE SET NULL (replaced_by_id),
    CONSTRAINT chk_refresh_tokens_hash CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_refresh_tokens_expiry CHECK (expires_at > issued_at),
    CONSTRAINT chk_refresh_tokens_replacement CHECK (replaced_by_id IS NULL
        OR (consumed_at IS NOT NULL AND replaced_by_id <> id))
);
CREATE INDEX idx_refresh_tokens_session ON refresh_tokens (session_id);
CREATE INDEX idx_refresh_tokens_expiry ON refresh_tokens (expires_at);
CREATE UNIQUE INDEX uq_refresh_tokens_one_active ON refresh_tokens (session_id)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- 5. ONE-TIME VERIFICATIONS ---------------------------------------------------
-- token_hash: LINK = SHA-256 of a 256-bit random token;
--             OTP  = HMAC-SHA-256 with a server-side secret (short codes are guessable).
CREATE TABLE user_verifications (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL,
    purpose      VARCHAR(30) NOT NULL,
    method       VARCHAR(20) NOT NULL,
    destination  VARCHAR(254) NOT NULL,   -- email/phone the secret was sent to
    token_hash   VARCHAR(64) NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,             -- superseded by a newer request
    CONSTRAINT fk_user_verifications_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT chk_user_verifications_purpose CHECK (purpose IN
        ('EMAIL_VERIFY', 'PHONE_VERIFY', 'PASSWORD_RESET', 'EMAIL_CHANGE')),
    CONSTRAINT chk_user_verifications_method CHECK (method IN ('OTP', 'LINK')),
    CONSTRAINT chk_user_verifications_attempts CHECK (attempts >= 0 AND max_attempts > 0 AND attempts <= max_attempts),
    CONSTRAINT chk_user_verifications_expiry CHECK (expires_at > created_at),
    CONSTRAINT chk_user_verifications_hash CHECK (token_hash ~ '^[0-9a-f]{64}$')
);
-- Only LINK secrets are globally unique; two users may receive the same OTP.
CREATE UNIQUE INDEX uq_user_verifications_link_hash ON user_verifications (token_hash) WHERE method = 'LINK';
CREATE UNIQUE INDEX uq_user_verifications_one_open ON user_verifications (user_id, purpose)
    WHERE used_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_user_verifications_user_purpose ON user_verifications (user_id, purpose, created_at DESC);
CREATE INDEX idx_user_verifications_expiry ON user_verifications (expires_at);

-- 6. SOCIAL IDENTITIES --------------------------------------------------------
CREATE TABLE user_identities (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL,
    provider       VARCHAR(30) NOT NULL,
    provider_sub   VARCHAR(255) NOT NULL,
    provider_email CITEXT,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_user_identities_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT uq_user_identities_provider_subject UNIQUE (provider, provider_sub),
    CONSTRAINT uq_user_identities_user_provider UNIQUE (user_id, provider),
    CONSTRAINT chk_user_identities_provider CHECK (provider IN ('GOOGLE', 'APPLE'))
);

-- 7. MFA ----------------------------------------------------------------------
CREATE TABLE user_mfa_factors (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            UUID NOT NULL,
    factor_type        VARCHAR(20) NOT NULL DEFAULT 'TOTP',
    secret_encrypted   TEXT NOT NULL,        -- encrypted by the application (KMS)
    encryption_key_id  VARCHAR(100) NOT NULL, -- allows key rotation
    label              VARCHAR(100),
    is_primary         BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at        TIMESTAMPTZ,
    last_used_at       TIMESTAMPTZ,
    last_used_timestep BIGINT,               -- blocks TOTP replay
    created_at         TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_user_mfa_factors_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT chk_user_mfa_factors_type CHECK (factor_type IN ('TOTP')),
    CONSTRAINT chk_user_mfa_factors_primary CHECK (NOT is_primary OR verified_at IS NOT NULL)
);
CREATE INDEX idx_user_mfa_factors_user ON user_mfa_factors (user_id);
CREATE UNIQUE INDEX uq_user_mfa_primary_per_user ON user_mfa_factors (user_id) WHERE is_primary;

CREATE TABLE user_mfa_recovery_codes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    factor_id  UUID NOT NULL,
    code_hash  VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    used_at    TIMESTAMPTZ,
    CONSTRAINT fk_user_mfa_recovery_codes_factor FOREIGN KEY (factor_id) REFERENCES user_mfa_factors (id) ON DELETE CASCADE,
    CONSTRAINT uq_user_mfa_recovery_codes_factor_hash UNIQUE (factor_id, code_hash),
    CONSTRAINT chk_user_mfa_recovery_codes_hash CHECK (code_hash ~ '^[0-9a-f]{64}$')
);

-- 8. AUDIT LOGS (append-only; no FK so history survives user removal) ---------
CREATE TABLE audit_logs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id    UUID,
    actor_email CITEXT,
    action      VARCHAR(120) NOT NULL,
    target_type VARCHAR(100),
    target_id   VARCHAR(255),
    description TEXT,
    metadata    JSONB NOT NULL DEFAULT '{}'::JSONB,
    ip_address  INET,
    user_agent  TEXT,
    request_id  VARCHAR(100),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT chk_audit_logs_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX idx_audit_logs_actor_created ON audit_logs (actor_id, created_at DESC);
CREATE INDEX idx_audit_logs_action_created ON audit_logs (action, created_at DESC);
CREATE INDEX idx_audit_logs_target ON audit_logs (target_type, target_id, created_at DESC);
CREATE INDEX idx_audit_logs_created ON audit_logs (created_at DESC);

CREATE FUNCTION reject_audit_log_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only';
END;
$$;
CREATE TRIGGER trg_audit_logs_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_log_change();

-- updated_at triggers ---------------------------------------------------------
CREATE TRIGGER trg_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_roles_updated_at BEFORE UPDATE ON roles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_permissions_updated_at BEFORE UPDATE ON permissions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_user_identities_updated_at BEFORE UPDATE ON user_identities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE TRIGGER trg_user_mfa_factors_updated_at BEFORE UPDATE ON user_mfa_factors
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();