# Deployment notes

## Required production settings

Activate the `prod` Spring profile. `application-prod.properties` deliberately requires explicit database, JWT issuer/audience/key, CORS, and SMTP values. OpenAPI stays disabled in production. Use the `local` profile for local Swagger UI.

Deploy the OTP request contract with the web/mobile clients: email verification now submits `{ email, code }`, and password reset submits `{ email, code, newPassword }`. Links or reset tokens issued by an earlier version are not accepted after this cutover; ask affected users to request a fresh code.

- Terminate public traffic at HTTPS. Set `AUTH_COOKIE_SECURE=true` and use same-site frontend/API origins where practical.
- Configure `app.cors.allowed-origins` to exact trusted origins. Do not use wildcard origins with credentials.
- Set `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD` from a secret manager. Use a least-privilege application role; grant extension creation only to a migration role where required.
- Supply the RS256 private key through a KMS/secret manager or protected external key file. Never bake it into an image or commit it. Supply the matching public PEM, stable `JWT_KEY_ID`, issuer and audience.
- Supply a separate stable random `RATE_LIMIT_HMAC_KEY` (at least 32 characters) to all application instances. Keep it stable across JWT signing-key rotation.
- Supply a separate random `VERIFICATION_HMAC_KEY` (at least 32 characters); do not reuse the rate-limit pepper. OTP verification and password-reset codes are HMAC-SHA-256 digested with this key.
- Keep the verification HMAC key identical across application instances. If rotating it, wait for all outstanding OTPs to expire before switching every instance.
- Set `MAIL_ENABLED=true` and configure authenticated TLS mail delivery. The current bounded async sender is not a durable outbox: monitor delivery and provide an operational resend path.
- Keep `AUTH_COOKIE_SECURE=true` in production. The `prod` profile sets secure cookies and disables Swagger; the `local` profile is only for development.
- Review rate-limit properties against expected NAT/client traffic and capacity. Rate limiting is PostgreSQL-backed and all application instances must use the same HMAC pepper so identifiers agree.

## Database migrations

`V1__init_auth_schema.sql` is only for a new, empty auth database. Do not run it against an existing business database without comparing every table, extension, constraint, and seed row. `baseline-on-migrate=false` is intentional. Use Flyway from the application startup or a controlled deployment job after review. Never edit applied migrations; add a new forward-only version.

## First Super Admin bootstrap

The role catalog intentionally does not create a privileged user or default password. For a first deployment, create the account through the one-time startup bootstrap. After the database migrations are applied, set these variables in the protected deployment environment for one rollout:

```text
INITIAL_SUPER_ADMIN_ENABLED=true
INITIAL_SUPER_ADMIN_EMAIL=the-operator-approved-account@example.com
INITIAL_SUPER_ADMIN_PASSWORD=<unique secret meeting the password policy>
INITIAL_SUPER_ADMIN_FULL_NAME=<operator-approved display name>
```

The application creates an ACTIVE account, hashes its password with Argon2id, assigns `ROLE_SUPER_ADMIN`, and writes an audit event in one database transaction. Bootstrap serializes on the seeded system role so multiple application instances cannot create separate first admins. Re-running with the same already-bootstrapped account is a no-op; a different existing Super Admin causes startup to fail. Remove the bootstrap variables from the deployment environment and secret store immediately after successful creation. Deliver the password to the approved account through the operator's secure credential channel. Never put a reusable default password in source control or a migration.

For an existing verified account, the controlled `psql` procedure below remains available as an operator-only alternative. Do not expose bootstrap as a public or ordinary admin API.

Example for `psql` (replace the two values with the verified account email and the operator's accountable email):

```sql
BEGIN;
SET LOCAL app.bootstrap_email = 'owner@example.com';
SET LOCAL app.bootstrap_operator = 'operator@example.com';

DO $$
DECLARE
    target_user_id UUID;
    super_admin_role_id UUID;
BEGIN
    SELECT id INTO STRICT target_user_id
    FROM users
    WHERE email = current_setting('app.bootstrap_email')::CITEXT
      AND status = 'ACTIVE'
      AND email_verified_at IS NOT NULL
      AND deleted_at IS NULL
    FOR UPDATE;

    SELECT id INTO STRICT super_admin_role_id
    FROM roles
    WHERE code = 'ROLE_SUPER_ADMIN' AND is_system = TRUE;

    IF EXISTS (SELECT 1 FROM user_roles WHERE role_id = super_admin_role_id) THEN
        RAISE EXCEPTION 'A Super Admin is already assigned';
    END IF;

    INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at)
    VALUES (target_user_id, super_admin_role_id, NULL, CURRENT_TIMESTAMP);

    INSERT INTO audit_logs (actor_email, action, target_type, target_id, description, metadata)
    VALUES (
        current_setting('app.bootstrap_operator')::CITEXT,
        'RBAC_SUPER_ADMIN_BOOTSTRAPPED', 'USER', target_user_id::TEXT,
        'Initial Super Admin assigned through controlled deployment bootstrap',
        jsonb_build_object('roleCode', 'ROLE_SUPER_ADMIN', 'method', 'operator_sql')
    );
END $$;

COMMIT;
```

The transaction fails if the user is missing, inactive, unverified, soft-deleted, the role is absent, or a Super Admin already exists. Verify the inserted role and audit row before enabling ordinary role-management operations. Store the execution record in the deployment change log; do not store credentials or tokens there.

## Reverse proxy and cookies

- Forward HTTPS to the application and prevent direct untrusted access to the application port.
- Preserve the external `Host` and scheme correctly. Do not accept arbitrary forwarded headers from clients; configure the proxy/network so only trusted proxy headers reach the app.
- Web refresh cookies use `HttpOnly`, `Secure` (configurable for local HTTP), `SameSite=Lax`, and path `/api/v1/auth`. The readable CSRF cookie must match the `X-CSRF-Token` header on refresh/logout.
- Keep Web access JWTs in memory. Mobile clients use the `/mobile/*` routes and platform secure storage.
- Configure reverse-proxy request/body limits to match application limits. Do not expose Swagger publicly unless operationally intended.

## Key rotation

1. Generate a new RSA key pair in protected key storage and choose a new `JWT_KEY_ID`.
2. Deploy the new private/public pair as active and the old public key as `JWT_PREVIOUS_PUBLIC_KEY_PEM` with `JWT_PREVIOUS_KEY_ID`.
3. Confirm the JWKS endpoint publishes both keys and that verifiers accept tokens signed by both `kid` values.
4. After the maximum access-token lifetime plus clock skew, remove the old public key. Never distribute the old private key to new instances.

## Operations

- `/actuator/health` exposes only overall status. No other actuator endpoints are exposed.
- Back up PostgreSQL and test restore procedures. Keep audit-log retention aligned with legal and incident-response requirements; the module currently retains audit rows indefinitely.
- The scheduled retention job deletes expired verification data after 30 days and old expired/revoked sessions after 90 days. Session deletion cascades to refresh-token history.
- Do not deploy until PostgreSQL integration tests cover migrations, JPA validation, refresh concurrency/reuse, rate limits, lockout, RBAC and password reset.
- Run and verify the one-time environment bootstrap before handing the application to operators. Migrations intentionally create the role catalog only; they never create an account or password.
