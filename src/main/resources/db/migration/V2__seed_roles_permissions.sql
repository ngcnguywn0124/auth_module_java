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

-- Separate from content:update so moderation can be granted independently.
INSERT INTO permissions (code, resource, action, description)
VALUES (
           'content:moderate', 'content', 'moderate',
           'Moderate, hide, flag or reject user-generated content'
       )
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

-- ROLE_MODERATOR: review and moderate content.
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


-- Role hierarchy: the service layer must only let an actor manage roles whose
-- level is strictly lower than the actor's own highest level.
UPDATE roles SET level = CASE code
    WHEN 'ROLE_SUPER_ADMIN'     THEN 100
    WHEN 'ROLE_ADMIN'           THEN 80
    WHEN 'ROLE_SYSTEM_OPERATOR' THEN 60
    WHEN 'ROLE_AUDITOR'         THEN 60
    WHEN 'ROLE_MANAGER'         THEN 50
    WHEN 'ROLE_MODERATOR'       THEN 40
    WHEN 'ROLE_CONTENT_EDITOR'  THEN 40
    WHEN 'ROLE_SUPPORT_AGENT'   THEN 30
    WHEN 'ROLE_PREMIUM_USER'    THEN 10
    WHEN 'ROLE_USER'            THEN 10
    ELSE 0
END
WHERE is_system;