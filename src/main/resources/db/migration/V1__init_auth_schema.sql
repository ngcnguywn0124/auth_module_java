-- =============================================================================
-- AUTHENTICATION + RBAC
-- =============================================================================

BEGIN;

-- Extensions ------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

-- Common updated_at trigger ---------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := CURRENT_TIMESTAMP;
RETURN NEW;
END;
$$;

-- =============================================================================
-- 1. USERS
-- =============================================================================

CREATE TABLE IF NOT EXISTS users (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- citext makes uniqueness and comparisons case-insensitive.
    email               CITEXT NOT NULL,
    password_hash       VARCHAR(255),

    full_name           VARCHAR(150) NOT NULL,
    phone_number        VARCHAR(30),
    avatar_url          TEXT,

    status              VARCHAR(30) NOT NULL DEFAULT 'PENDING_VERIFICATION',
    email_verified_at   TIMESTAMPTZ,
    phone_verified_at   TIMESTAMPTZ,

    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until        TIMESTAMPTZ,

    terms_accepted_at   TIMESTAMPTZ,
    terms_version       VARCHAR(50),

    last_login_at       TIMESTAMPTZ,
    last_seen_at        TIMESTAMPTZ,

    password_changed_at TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT chk_users_status
    CHECK (status IN (
           'PENDING_VERIFICATION',
           'ACTIVE',
           'INACTIVE',
           'LOCKED',
           'BANNED',
           'DELETED'
                     )),
    CONSTRAINT chk_users_failed_login_attempts
    CHECK (failed_login_attempts >= 0),
    CONSTRAINT chk_users_terms_pair
    CHECK (
(terms_accepted_at IS NULL AND terms_version IS NULL)
    OR
(terms_accepted_at IS NOT NULL AND terms_version IS NOT NULL)
    )
    );

DROP TRIGGER IF EXISTS trg_users_updated_at ON users;
CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX IF NOT EXISTS idx_users_status
    ON users (status);

CREATE INDEX IF NOT EXISTS idx_users_locked_until
    ON users (locked_until)
    WHERE locked_until IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_users_created_at
    ON users (created_at DESC);

-- =============================================================================
-- 2. RBAC: ROLES, PERMISSIONS AND ASSIGNMENTS
-- =============================================================================

CREATE TABLE IF NOT EXISTS roles (
                                     id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(80) NOT NULL,
    name        VARCHAR(100) NOT NULL,
    description VARCHAR(255),
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_roles_code UNIQUE (code),
    CONSTRAINT chk_roles_code_format
    CHECK (code ~ '^[A-Z][A-Z0-9_]*$')
    );

DROP TRIGGER IF EXISTS trg_roles_updated_at ON roles;
CREATE TRIGGER trg_roles_updated_at
    BEFORE UPDATE ON roles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS permissions (
                                           id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(120) NOT NULL,
    resource    VARCHAR(80) NOT NULL,
    action      VARCHAR(80) NOT NULL,
    description VARCHAR(255),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT uq_permissions_code UNIQUE (code),
    CONSTRAINT uq_permissions_resource_action UNIQUE (resource, action),
    CONSTRAINT chk_permissions_code_format
    CHECK (code ~ '^[a-z][a-z0-9_.:-]*$')
    );

DROP TRIGGER IF EXISTS trg_permissions_updated_at ON permissions;
CREATE TRIGGER trg_permissions_updated_at
    BEFORE UPDATE ON permissions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS user_roles (
                                          user_id     UUID NOT NULL,
                                          role_id     UUID NOT NULL,
                                          assigned_by UUID,
                                          assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

                                          PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role
    FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE RESTRICT,
    CONSTRAINT fk_user_roles_assigned_by
    FOREIGN KEY (assigned_by) REFERENCES users (id) ON DELETE SET NULL
    );

CREATE TABLE IF NOT EXISTS role_permissions (
                                                role_id       UUID NOT NULL,
                                                permission_id UUID NOT NULL,
                                                assigned_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

                                                PRIMARY KEY (role_id, permission_id),
    CONSTRAINT fk_role_permissions_role
    FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE,
    CONSTRAINT fk_role_permissions_permission
    FOREIGN KEY (permission_id) REFERENCES permissions (id) ON DELETE CASCADE
    );

-- PKs already index the leading columns user_id and role_id respectively.
-- Add reverse-direction indexes for joins and lookup by role/permission.
CREATE INDEX IF NOT EXISTS idx_user_roles_role_id
    ON user_roles (role_id);

CREATE INDEX IF NOT EXISTS idx_role_permissions_permission_id
    ON role_permissions (permission_id);

CREATE INDEX IF NOT EXISTS idx_permissions_resource
    ON permissions (resource);

-- =============================================================================
-- 3. AUTH SESSIONS
-- One row represents one authenticated device/browser session.
-- =============================================================================

CREATE TABLE IF NOT EXISTS auth_sessions (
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

    CONSTRAINT fk_auth_sessions_user
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT chk_auth_sessions_expiry
    CHECK (absolute_expires_at > created_at),
    CONSTRAINT chk_auth_sessions_device_type
    CHECK (
              device_type IS NULL
              OR device_type IN ('WEB', 'IOS', 'ANDROID', 'DESKTOP', 'OTHER')
    ),
    CONSTRAINT chk_auth_sessions_revocation_pair
    CHECK (
(revoked_at IS NULL AND revoke_reason IS NULL)
    OR revoked_at IS NOT NULL
    )
    );

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_active
    ON auth_sessions (user_id, last_used_at DESC)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry
    ON auth_sessions (absolute_expires_at);

-- =============================================================================
-- 4. REFRESH TOKENS
-- Keep every rotated token row to support reuse detection and token-family
-- revocation. Never store the raw refresh token.
-- =============================================================================

CREATE TABLE IF NOT EXISTS refresh_tokens (
                                              id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id          UUID NOT NULL,

    token_hash          CHAR(64) NOT NULL,
    family_id           UUID NOT NULL,

    issued_at           TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at          TIMESTAMPTZ NOT NULL,
    consumed_at         TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,

    replaced_by_id      UUID,

    CONSTRAINT uq_refresh_tokens_hash UNIQUE (token_hash),
    CONSTRAINT fk_refresh_tokens_session
    FOREIGN KEY (session_id) REFERENCES auth_sessions (id) ON DELETE CASCADE,
    CONSTRAINT fk_refresh_tokens_replaced_by
    FOREIGN KEY (replaced_by_id) REFERENCES refresh_tokens (id) ON DELETE SET NULL,
    CONSTRAINT chk_refresh_tokens_hash
    CHECK (token_hash ~ '^[0-9a-fA-F]{64}$'),
    CONSTRAINT chk_refresh_tokens_expiry
    CHECK (expires_at > issued_at),
    CONSTRAINT chk_refresh_tokens_replacement
    CHECK (replaced_by_id IS NULL OR consumed_at IS NOT NULL)
    );

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session
    ON refresh_tokens (session_id);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family
    ON refresh_tokens (family_id);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expiry
    ON refresh_tokens (expires_at);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_active_session
    ON refresh_tokens (session_id, expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- =============================================================================
-- 5. EMAIL VERIFICATION / PASSWORD RESET / PHONE VERIFICATION
-- Store only a digest of the one-time secret. Generate a cryptographically
-- random secret in the application and hash it before persistence.
-- =============================================================================

CREATE TABLE IF NOT EXISTS user_verifications (
                                                  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL,

    purpose             VARCHAR(30) NOT NULL,
    method              VARCHAR(20) NOT NULL,
    token_hash          CHAR(64) NOT NULL,

    attempts            SMALLINT NOT NULL DEFAULT 0,
    max_attempts        SMALLINT NOT NULL DEFAULT 5,

    created_at          TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ,

    CONSTRAINT uq_user_verifications_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_user_verifications_user
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT chk_user_verifications_purpose
    CHECK (purpose IN ('EMAIL_VERIFY', 'PHONE_VERIFY', 'PASSWORD_RESET')),
    CONSTRAINT chk_user_verifications_method
    CHECK (method IN ('OTP', 'LINK')),
    CONSTRAINT chk_user_verifications_attempts
    CHECK (
              attempts >= 0
              AND max_attempts > 0
              AND attempts <= max_attempts
          ),
    CONSTRAINT chk_user_verifications_expiry
    CHECK (expires_at > created_at),
    CONSTRAINT chk_user_verifications_hash
    CHECK (token_hash ~ '^[0-9a-fA-F]{64}$')
    );

CREATE INDEX IF NOT EXISTS idx_user_verifications_user_purpose
    ON user_verifications (user_id, purpose, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_user_verifications_expiry
    ON user_verifications (expires_at);

-- =============================================================================
-- 6. EXTERNAL / SOCIAL IDENTITIES
-- A user may link multiple providers. Provider subject is the stable provider
-- user ID (e.g. OIDC sub), not the email address.
-- =============================================================================

CREATE TABLE IF NOT EXISTS user_identities (
                                               id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL,

    provider        VARCHAR(30) NOT NULL,
    provider_sub    VARCHAR(255) NOT NULL,
    provider_email  CITEXT,
    email_verified  BOOLEAN NOT NULL DEFAULT FALSE,

    created_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_user_identities_user
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT uq_user_identities_provider_subject
    UNIQUE (provider, provider_sub),
    CONSTRAINT chk_user_identities_provider
    CHECK (provider IN ('GOOGLE', 'APPLE'))
    );

DROP TRIGGER IF EXISTS trg_user_identities_updated_at ON user_identities;
CREATE TRIGGER trg_user_identities_updated_at
    BEFORE UPDATE ON user_identities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX IF NOT EXISTS idx_user_identities_user
    ON user_identities (user_id);

-- =============================================================================
-- 7. MFA / TOTP FACTORS
-- Encrypt secret_encrypted in the application using a KMS-managed key.
-- Do not store a plaintext TOTP secret.
-- =============================================================================

CREATE TABLE IF NOT EXISTS user_mfa_factors (
                                                id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL,

    factor_type         VARCHAR(20) NOT NULL DEFAULT 'TOTP',
    secret_encrypted    TEXT,
    label               VARCHAR(100),
    is_primary          BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at         TIMESTAMPTZ,
    last_used_at        TIMESTAMPTZ,

    created_at          TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_user_mfa_factors_user
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT chk_user_mfa_factors_type
    CHECK (factor_type IN ('TOTP')),
    CONSTRAINT chk_user_mfa_factors_secret
    CHECK (secret_encrypted IS NOT NULL)
    );

DROP TRIGGER IF EXISTS trg_user_mfa_factors_updated_at ON user_mfa_factors;
CREATE TRIGGER trg_user_mfa_factors_updated_at
    BEFORE UPDATE ON user_mfa_factors
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX IF NOT EXISTS idx_user_mfa_factors_user
    ON user_mfa_factors (user_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_user_mfa_primary_per_user
    ON user_mfa_factors (user_id)
    WHERE is_primary = TRUE;

-- =============================================================================
-- 8. RECOVERY CODES
-- Store only a digest of each one-time recovery code.
-- =============================================================================

CREATE TABLE IF NOT EXISTS user_mfa_recovery_codes (
                                                       id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    factor_id   UUID NOT NULL,
    code_hash   CHAR(64) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    used_at     TIMESTAMPTZ,

    CONSTRAINT fk_user_mfa_recovery_codes_factor
    FOREIGN KEY (factor_id) REFERENCES user_mfa_factors (id) ON DELETE CASCADE,
    CONSTRAINT uq_user_mfa_recovery_codes_hash UNIQUE (code_hash),
    CONSTRAINT chk_user_mfa_recovery_codes_hash
    CHECK (code_hash ~ '^[0-9a-fA-F]{64}$')
    );

CREATE INDEX IF NOT EXISTS idx_user_mfa_recovery_codes_factor
    ON user_mfa_recovery_codes (factor_id);

-- =============================================================================
-- 9. AUDIT LOGS
-- Append-only by application policy. Do not store passwords, raw tokens,
-- OTPs, authorization headers, or other secrets in metadata.
-- =============================================================================

CREATE TABLE IF NOT EXISTS audit_logs (
                                          id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id        UUID,
    actor_email     CITEXT,

    action          VARCHAR(120) NOT NULL,
    target_type     VARCHAR(100),
    target_id       VARCHAR(255),
    description     TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::JSONB,

    ip_address      INET,
    user_agent      TEXT,
    request_id      VARCHAR(100),

    created_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_audit_logs_actor
    FOREIGN KEY (actor_id) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT chk_audit_logs_metadata_object
    CHECK (jsonb_typeof(metadata) = 'object')
    );

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created
    ON audit_logs (actor_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created
    ON audit_logs (action, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_target
    ON audit_logs (target_type, target_id);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
    ON audit_logs (created_at DESC);

-- =============================================================================
-- 10. SEED: CORE ROLES
-- Keep this list small and relevant to the application. Add business-specific
-- roles only when the corresponding domain is introduced.
-- =============================================================================

INSERT INTO roles (code, name, description, is_system)
VALUES
    ('ROLE_SUPER_ADMIN',     'Super Administrator', 'Full platform authority; highly restricted and fully audited', TRUE),
    ('ROLE_ADMIN',           'Administrator',       'Manages users, roles, permissions and platform operations', TRUE),
    ('ROLE_SYSTEM_OPERATOR', 'System Operator',     'Monitors infrastructure, system health and technical operations', TRUE),
    ('ROLE_AUDITOR',         'Auditor',              'Read-only access to audit trails and permitted reports', TRUE),

    ('ROLE_MANAGER',         'Manager',              'Oversees operational workflows, teams and business reports', TRUE),
    ('ROLE_MODERATOR',       'Moderator',            'Reviews reports and moderates user-generated content', TRUE),
    ('ROLE_CONTENT_EDITOR',  'Content Editor',       'Creates, edits and publishes platform content', TRUE),
    ('ROLE_SUPPORT_AGENT',   'Support Agent',        'Provides customer support with limited account access', TRUE),

    ('ROLE_PREMIUM_USER',    'Premium User',         'Standard user with access to premium product features', TRUE),
    ('ROLE_USER',            'User',                 'Standard authenticated user', TRUE),
    ('ROLE_GUEST',           'Guest',                'Unauthenticated or limited-access visitor role', TRUE)
    ON CONFLICT (code) DO UPDATE
                              SET name = EXCLUDED.name,
                              description = EXCLUDED.description,
                              is_system = TRUE;

-- =============================================================================
-- 11. SEED: CORE PERMISSIONS
-- Authorization to a particular record (ownership/tenant/resource scope) must
-- still be checked in the service layer; a permission code alone is not enough.
-- =============================================================================

INSERT INTO permissions (code, resource, action, description)
VALUES
    ('user:create',       'user',       'create',   'Create user accounts'),
    ('user:read',         'user',       'read',     'Read user profiles and user lists'),
    ('user:update',       'user',       'update',   'Update user profiles and account status'),
    ('user:delete',       'user',       'delete',   'Deactivate or delete user accounts'),

    ('role:read',         'role',       'read',     'Read roles and role assignments'),
    ('role:create',       'role',       'create',   'Create custom roles'),
    ('role:update',       'role',       'update',   'Update custom roles and permission mappings'),
    ('role:delete',       'role',       'delete',   'Delete eligible custom roles'),
    ('role:assign',       'role',       'assign',   'Assign or revoke roles'),
    ('permission:read',   'permission', 'read',     'Read available permissions'),

    ('session:read',      'session',    'read',     'Read permitted user sessions'),
    ('session:revoke',    'session',    'revoke',   'Revoke permitted user sessions'),
    ('security:manage',   'security',   'manage',   'Manage security settings and MFA policies'),

    ('audit_log:read',    'audit_log',  'read',     'Read audit logs'),
    ('report:read',       'report',     'read',     'Read platform reports'),
    ('system:monitor',    'system',     'monitor',  'Read system health and operational metrics'),
    ('system:config',     'system',     'config',   'Manage permitted system configuration'),

    ('profile:read',      'profile',    'read',     'Read own profile'),
    ('profile:update',    'profile',    'update',   'Update own profile'),
    ('content:read',      'content',    'read',     'Read permitted content'),
    ('content:create',    'content',    'create',   'Create content'),
    ('content:update',    'content',    'update',   'Update content'),
    ('content:delete',    'content',    'delete',   'Delete content'),
    ('content:publish',   'content',    'publish',  'Publish content'),
    ('ticket:read',       'ticket',     'read',     'Read support tickets'),
    ('ticket:update',     'ticket',     'update',   'Update support tickets')
    ON CONFLICT (code) DO UPDATE
                              SET resource = EXCLUDED.resource,
                              action = EXCLUDED.action,
                              description = EXCLUDED.description;

-- ROLE_SUPER_ADMIN: all seeded permissions. Use only for tightly controlled
-- break-glass administration; protect assignments with strong operational controls.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         CROSS JOIN permissions p
WHERE r.code = 'ROLE_SUPER_ADMIN'
    ON CONFLICT DO NOTHING;

-- ROLE_ADMIN: day-to-day platform administration. Keep infrastructure-level
-- configuration and super-admin-only actions out of this role.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN (
                                          'user:create', 'user:read', 'user:update', 'user:delete',
                                          'role:read', 'role:create', 'role:update', 'role:delete',
                                          'role:assign', 'permission:read',
                                          'session:read', 'session:revoke',
                                          'security:manage',
                                          'audit_log:read', 'report:read'
    )
WHERE r.code = 'ROLE_ADMIN'
    ON CONFLICT DO NOTHING;

-- ROLE_SYSTEM_OPERATOR: operational monitoring; no business-user administration.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN ('system:monitor')
WHERE r.code = 'ROLE_SYSTEM_OPERATOR'
    ON CONFLICT DO NOTHING;

-- ROLE_AUDITOR: read-only audit and reporting.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN ('audit_log:read', 'report:read')
WHERE r.code = 'ROLE_AUDITOR'
    ON CONFLICT DO NOTHING;

-- ROLE_MANAGER: business operations, reports and content workflow.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN (
                                          'user:read', 'report:read',
                                          'content:read', 'content:create', 'content:update',
                                          'ticket:read', 'ticket:update'
    )
WHERE r.code = 'ROLE_MANAGER'
    ON CONFLICT DO NOTHING;

-- ROLE_MODERATOR: review and moderate content. The permission is deliberately
-- separate from content:update so moderation can be granted independently.
INSERT INTO permissions (code, resource, action, description)
VALUES (
           'content:moderate', 'content', 'moderate',
           'Moderate, hide, flag or reject user-generated content'
       )
    ON CONFLICT (code) DO UPDATE
                              SET resource = EXCLUDED.resource,
                              action = EXCLUDED.action,
                              description = EXCLUDED.description;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN ('content:read', 'content:moderate')
WHERE r.code = 'ROLE_MODERATOR'
    ON CONFLICT DO NOTHING;

-- ROLE_CONTENT_EDITOR: create and maintain editorial content.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN (
                                          'content:read', 'content:create', 'content:update', 'content:publish'
    )
WHERE r.code = 'ROLE_CONTENT_EDITOR'
    ON CONFLICT DO NOTHING;

-- ROLE_SUPPORT_AGENT: limited customer support access.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN ('user:read', 'ticket:read', 'ticket:update')
WHERE r.code = 'ROLE_SUPPORT_AGENT'
    ON CONFLICT DO NOTHING;

-- ROLE_PREMIUM_USER and ROLE_USER share baseline self-service permissions.
-- Premium entitlements should be modeled separately (subscription/entitlement
-- domain), rather than granting broad administrative permissions through RBAC.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
         JOIN permissions p ON p.code IN ('profile:read', 'profile:update', 'content:read')
WHERE r.code IN ('ROLE_PREMIUM_USER', 'ROLE_USER')
    ON CONFLICT DO NOTHING;

-- ROLE_GUEST is a public/anonymous policy role. Normally it is not assigned to
-- a persisted user row; public endpoint access is handled by the application.

COMMIT;

