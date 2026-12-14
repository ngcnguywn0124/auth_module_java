# RBAC guide

## Seeded roles

Flyway seeds exactly the eleven required role codes. `ROLE_GUEST` is not assigned to persisted users. Registration assigns `ROLE_USER`; premium entitlements remain separate from role assignment.

## API permissions

- `GET /api/v1/roles`: requires `role:read`.
- `GET /api/v1/roles/{roleId}`: requires `role:read`.
- `POST /api/v1/roles`: requires `role:create`; creates a custom role with catalog permission codes.
- `PATCH /api/v1/roles/{roleId}`: requires `role:update`; edits custom roles only.
- `DELETE /api/v1/roles/{roleId}`: requires `role:delete`; deletes unassigned custom roles only.
- `GET /api/v1/permissions`: requires `permission:read`.
- `GET /api/v1/users/{userId}/roles`: requires `role:read`.
- `POST /api/v1/users/{userId}/roles`: requires `role:assign` and body `{"roleId":"..."}`.
- `DELETE /api/v1/users/{userId}/roles/{roleId}`: requires `role:assign`.

The service layer repeats permission enforcement. A user cannot change their own role assignments. Only `ROLE_SUPER_ADMIN` may assign or revoke `ROLE_ADMIN` and `ROLE_SUPER_ADMIN`; the last super-admin assignment cannot be removed. Every effective assignment change is audited.

The first Super Admin is provisioned through the controlled operator SQL procedure in [deployment guidance](DEPLOYMENT.md#first-super-admin-bootstrap), after the account is active and email-verified. The seed intentionally creates no privileged user.

Non-super-admin actors may grant a custom role only permissions they already hold. They cannot edit a custom role assigned to an administrator. System catalog roles cannot be edited or deleted through these endpoints. These controls reduce privilege escalation but do not replace business-object ownership checks in domain services.

Object-level ownership and tenant checks must be added in business services; RBAC permission checks do not replace them. The initial super-admin identity requires a controlled, audited deployment bootstrap.
