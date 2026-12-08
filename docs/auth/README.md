# Authentication module

## Package layout

See [the package structure guide](PROJECT_STRUCTURE.md) for the full package tree and conventions for adding a feature.

The implementation is organized by feature under `modules`: `auth` owns registration, credentials, token issuance and authentication adapters; `session` owns server sessions and refresh-token rotation; `rbac` owns roles and permissions; `user` owns account persistence; and `audit` owns security audit records. `config` contains Spring wiring, while `common` holds shared errors, response types and small cross-feature utilities. Controllers are kept in each feature's `controller` package; persistence models and repositories stay with their owning feature. Service contracts stay in each feature's `service` package, with Spring implementations in `service/impl`; for example, `modules/auth/service/AuthService.java` is implemented by `modules/auth/service/impl/AuthServiceImpl.java` and injected into the controller by interface. The same pattern is used for token, auth, RBAC and session services. Infrastructure adapters with their own contracts live under `security/impl` or `notification/impl`.

## Implemented in this iteration

- Java 21, Spring Boot 4.2, PostgreSQL, Flyway and Hibernate validation.
- Password hashing uses Spring Security Argon2id with Bouncy Castle.
- Login checks whether a stored Argon2 hash needs upgrading and rehashes it after successful authentication.
- Registration creates a `PENDING_VERIFICATION` user with the seeded `ROLE_USER` role. A random 256-bit verification secret is emailed, while only its SHA-256 digest is stored.
- Email verification is single use, expires after 15 minutes, and activates the account.
- Login issues a short-lived RS256 access JWT. Claims include `sub`, `iss`, `aud`, `iat`, `exp`, `jti`, `kid`, and authority codes. Verification checks signature, issuer, audience, algorithm and key ID.
- `/.well-known/jwks.json` publishes the active public key and an optional previous public key for rotation overlap.
- Login creates a server-side session and a 256-bit opaque refresh token; only its SHA-256 digest is stored. Rotation locks the session/token rows, links token replacements, detects reuse, revokes the family/session, and writes an audit event.
- Web login/refresh uses an HttpOnly refresh cookie with a double-submit CSRF token. Mobile login/refresh returns credentials in JSON for native secure storage.
- Access JWTs include a session ID and are rejected after session revocation, account disablement, idle timeout, or absolute expiry.
- JWT requests reload the account and authorities from PostgreSQL, so status and permission changes take effect on subsequent requests.
- Forgot-password responses are enumeration-resistant; reset tokens are one-time, digest-only and expire after 30 minutes. Reset revokes every session. Password change requires re-authentication, retains the current session, revokes other sessions and writes an audit event.
- PostgreSQL-backed rate limits cover registration, verification, login, reset and password change. Identity keys are HMACed before persistence; old buckets are removed after 48 hours.
- Invalid credentials update a database-backed failed-login counter under a user-row lock; repeated failures temporarily lock the account and create an audit event. Locks clear after their configured duration.
- Role/permission reads and user-role assignment APIs are permission-gated. Self role changes are blocked; assigning or revoking `ROLE_ADMIN`/`ROLE_SUPER_ADMIN` requires `ROLE_SUPER_ADMIN`; the last super-admin assignment cannot be removed.

## Current API

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/api/v1/auth/register` | Public | Register; returns a generic accepted message |
| POST | `/api/v1/auth/verify-email` | Public | Consume a one-time email verification token |
| POST | `/api/v1/auth/resend-verification` | Public | Resend a pending verification link; response does not disclose account state |
| POST | `/api/v1/auth/forgot-password` | Public | Request a reset email; response does not disclose account existence |
| POST | `/api/v1/auth/reset-password` | Public | Consume one-time reset token and revoke all sessions |
| POST | `/api/v1/auth/change-password` | Bearer token + current password | Change password, retain current session and revoke others |
| POST | `/api/v1/auth/login` | Public | Web login; sets refresh/CSRF cookies and returns the access token |
| POST | `/api/v1/auth/mobile/login` | Public | Native login; returns access and refresh credentials in JSON |
| POST | `/api/v1/auth/refresh` | Public + CSRF | Web refresh with HttpOnly cookie and `X-CSRF-Token` |
| POST | `/api/v1/auth/mobile/refresh` | Public | Native refresh using JSON refresh token |
| POST | `/api/v1/auth/logout` | Public + CSRF | Revoke Web session and clear cookies |
| POST | `/api/v1/auth/mobile/logout` | Public | Revoke native session using its refresh token |
| GET | `/api/v1/auth/me` | Bearer token | Return the current user's basic profile |
| GET | `/api/v1/auth/sessions` | Bearer token | List own sessions |
| DELETE | `/api/v1/auth/sessions/{sessionId}` | Bearer token | Revoke one of own sessions |
| DELETE | `/api/v1/auth/sessions` | Bearer token | Revoke all own sessions |
| GET | `/api/v1/roles` | `role:read` | List roles and their permissions |
| POST | `/api/v1/roles` | `role:create` | Create a custom role and assign permissions |
| PATCH | `/api/v1/roles/{roleId}` | `role:update` | Update a custom role and its permissions |
| DELETE | `/api/v1/roles/{roleId}` | `role:delete` | Delete an unassigned custom role |
| GET | `/api/v1/permissions` | `permission:read` | List permission catalog |
| GET | `/api/v1/users/{userId}/roles` | `role:read` | List a user's roles |
| POST | `/api/v1/users/{userId}/roles` | `role:assign` | Assign an allowed role |
| DELETE | `/api/v1/users/{userId}/roles/{roleId}` | `role:assign` | Revoke an allowed role |
| GET | `/.well-known/jwks.json` | Public | Publish configured public signing keys |

## Local setup

1. Install JDK 21 and PostgreSQL 15 or later. Create a database named `demo_auth_module`.
2. Start a local SMTP sink such as Mailpit on port 1025.
3. Generate a development key pair outside the repository:

   ```sh
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out jwt-private.pem
   openssl pkey -in jwt-private.pem -pubout -out jwt-public.pem
   ```

   Inject the PEM contents as `JWT_PRIVATE_KEY_PEM` and `JWT_PUBLIC_KEY_PEM`. Generate a separate stable limiter pepper with `openssl rand -hex 32` and set `RATE_LIMIT_HMAC_KEY`. Keep both secrets outside source control. Production keys belong in a managed secret store or KMS.
4. Copy `.env.example` values into the IDE run configuration. Set `MAIL_ENABLED=true` and point `MAIL_HOST`/`MAIL_PORT` to Mailpit.
5. Run `./mvnw spring-boot:run` (Windows: `mvnw.cmd spring-boot:run`). Flyway applies the V1 clean-baseline schema to an empty database. Do not point it at an existing database without schema and data review.
6. Swagger UI is at `/swagger-ui.html`.
7. The public health status is at `/actuator/health`; details remain hidden.

`V1__init_auth_schema.sql` is a clean baseline, not an in-place upgrade. `V2__auth_rate_limits.sql` adds only the rate-limit table/indexes. `baseline-on-migrate` is disabled deliberately; inspect existing databases before applying either migration. Expired verification rows are purged after 30 days and revoked/expired sessions after 90 days; session deletion cascades to refresh tokens. Audit logs are retained and require an explicit retention policy.

## Request examples

Register:

```sh
curl -X POST http://localhost:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"person@example.test","password":"a-long-unique-passphrase","fullName":"Example Person"}'
```

Verify with the token from the email link:

```sh
curl -X POST http://localhost:8080/api/v1/auth/verify-email \
  -H 'Content-Type: application/json' -d '{"token":"TOKEN_FROM_EMAIL"}'
```

Web login sets the HttpOnly refresh cookie and returns an access token and CSRF token. Keep the access token in memory and include credentials on refresh/logout requests:

```sh
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"person@example.test","password":"a-long-unique-passphrase"}'

curl http://localhost:8080/api/v1/auth/me \
  -H 'Authorization: Bearer ACCESS_TOKEN'

curl -X POST http://localhost:8080/api/v1/auth/refresh \
  -b cookies.txt -c cookies.txt -H 'X-CSRF-Token: CSRF_TOKEN'
```

Mobile clients use `/api/v1/auth/mobile/login` and store the refresh token with iOS Keychain or Android Keystore-backed secure storage. Send it to `/api/v1/auth/mobile/refresh`; do not use ordinary preferences.

Password reset:

```sh
curl -X POST http://localhost:8080/api/v1/auth/forgot-password \
  -H 'Content-Type: application/json' -d '{"email":"person@example.test"}'

curl -X POST http://localhost:8080/api/v1/auth/reset-password \
  -H 'Content-Type: application/json' \
  -d '{"token":"TOKEN_FROM_EMAIL","newPassword":"a-new-long-unique-passphrase"}'
```

## Outstanding production work

This implementation is not production complete. Object ownership checks, a controlled first `ROLE_SUPER_ADMIN` bootstrap, authentication metrics/correlation IDs, a reliable transactional mail outbox, and PostgreSQL integration tests remain. The repository includes an `.http` request collection; refresh concurrency, lockout behavior, RBAC rules and migrations still need PostgreSQL integration coverage.

The Spring Security CSRF filter remains disabled for this stateless chain; Web refresh/logout perform explicit double-submit validation. Keep any cookie-authenticated mutation behind this validation or migrate to Spring Security CSRF support. `ROLE_USER` and the role catalog are seeded by Flyway. `.env.example` sets `AUTH_COOKIE_SECURE=false` for local HTTP only; use true behind HTTPS in production.

Additional guidance: [deployment](DEPLOYMENT.md), [IDE setup](IDE_SETUP.md), [security operations](SECURITY.md), [RBAC](RBAC_GUIDE.md), and [HTTP examples](auth-api.http).
