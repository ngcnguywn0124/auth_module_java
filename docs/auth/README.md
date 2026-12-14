# Authentication module

## Package layout

See [the package structure guide](PROJECT_STRUCTURE.md) for the full package tree and conventions for adding a feature.

The implementation is organized by feature under `modules`: `auth` owns registration, credentials, token issuance and authentication adapters; `session` owns server sessions and refresh-token rotation; `rbac` owns roles and permissions; `user` owns account persistence; and `audit` owns security audit records. `config` contains Spring wiring, while `common` holds shared errors, response types and small cross-feature utilities. Controllers are kept in each feature's `controller` package; persistence models and repositories stay with their owning feature. Service contracts stay in each feature's `service` package, with Spring implementations in `service/impl`; for example, `modules/auth/service/AuthService.java` is implemented by `modules/auth/service/impl/AuthServiceImpl.java` and injected into the controller by interface. The same pattern is used for token, auth, RBAC and session services. Infrastructure adapters with their own contracts live under `security/impl` or `notification/impl`.

## Implemented in this iteration

- Java 21, Spring Boot 4.2, PostgreSQL, Flyway and Hibernate validation.
- Password hashing uses Spring Security Argon2id with Bouncy Castle.
- New and changed passwords must be 12–128 characters and include uppercase and lowercase letters, a number, and a special character.
- Set `VERIFICATION_HMAC_KEY` to a random secret of at least 32 characters, generated separately from the rate-limit pepper (for example, `openssl rand -hex 32`).
- Login checks whether a stored Argon2 hash needs upgrading and rehashes it after successful authentication.
- Registration creates a `PENDING_VERIFICATION` user with the seeded `ROLE_USER` role. A six-digit verification code is emailed; only its HMAC-SHA-256 digest is stored.
- Email verification codes are single use, expire after five minutes by default, and activate the account after successful verification. Failed guesses are counted up to the configured attempt limit.
- Login issues a short-lived RS256 access JWT. Claims include `sub`, `iss`, `aud`, `iat`, `exp`, `jti`, `kid`, and authority codes. Verification checks signature, issuer, audience, algorithm and key ID.
- `/.well-known/jwks.json` publishes the active public key and an optional previous public key for rotation overlap.
- Login creates a server-side session and a 256-bit opaque refresh token; only its SHA-256 digest is stored. A session is the token family, as defined by the schema. Rotation locks the session/token rows, links token replacements, detects reuse, revokes that session/family, and writes an audit event.
- Web login/refresh uses an HttpOnly refresh cookie with a double-submit CSRF token. Mobile login/refresh returns credentials in JSON for native secure storage.
- Access JWTs include a session ID and are rejected after session revocation, account disablement, idle timeout, or absolute expiry.
- JWT requests reload the account and authorities from PostgreSQL, so status and permission changes take effect on subsequent requests.
- Forgot-password responses are enumeration-resistant; reset codes are one-time, HMAC-digest-only and use the configured OTP expiration and attempt limits. Reset revokes every session. Password change requires re-authentication, retains the current session, revokes other sessions and writes an audit event.
- PostgreSQL-backed rate limits cover registration, verification, login, reset and password change. Identity keys are HMACed before persistence; old buckets are removed after 48 hours.
- Invalid credentials update a database-backed failed-login counter under a user-row lock; repeated failures temporarily lock the account and create an audit event. Locks clear after their configured duration.
- Role/permission reads and user-role assignment APIs are permission-gated. Self role changes are blocked; assigning or revoking `ROLE_ADMIN`/`ROLE_SUPER_ADMIN` requires `ROLE_SUPER_ADMIN`; the last super-admin assignment cannot be removed.

## Current API

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/api/v1/auth/register` | Public | Register; returns a generic accepted message |
| POST | `/api/v1/auth/verify-email` | Public | Verify email using an address and six-digit code |
| POST | `/api/v1/auth/resend-verification` | Public | Resend a pending verification code; response does not disclose account state |
| POST | `/api/v1/auth/forgot-password` | Public | Request a reset code by email; response does not disclose account existence |
| POST | `/api/v1/auth/reset-password` | Public | Confirm email and six-digit reset code, then revoke all sessions |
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
| GET | `/api/v1/roles/{roleId}` | `role:read` | Read one role and its permissions |
| POST | `/api/v1/roles` | `role:create` | Create a custom role and assign permissions; returns 201 |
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

`V1__init_auth_schema.sql` is a clean baseline, not an in-place upgrade. `V2__seed_roles_permissions.sql` seeds the role and permission catalog; `V3__auth_rate_limits.sql` creates persistent rate-limit state if it is not already present. `baseline-on-migrate` is disabled deliberately; inspect existing databases before applying pending migrations. Expired verification rows are purged after 30 days and revoked/expired sessions after 90 days; session deletion cascades to refresh tokens. Audit logs are retained and require an explicit retention policy.

## Request examples

Register:

```sh
curl -X POST http://localhost:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"person@example.test","password":"A-long-unique-passphrase1!","fullName":"Example Person"}'
```

Verify with the code from the email:

```sh
curl -X POST http://localhost:8080/api/v1/auth/verify-email \
  -H 'Content-Type: application/json' -d '{"email":"person@example.test","code":"123456"}'
```

Web login sets the HttpOnly refresh cookie and returns an access token and CSRF token. Keep the access token in memory and include credentials on refresh/logout requests:

```sh
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"person@example.test","password":"A-long-unique-passphrase1!"}'

curl http://localhost:8080/api/v1/auth/me \
  -H 'Authorization: Bearer ACCESS_TOKEN'

curl -X POST http://localhost:8080/api/v1/auth/refresh \
  -b cookies.txt -c cookies.txt -H 'X-CSRF-Token: CSRF_TOKEN'
```

Mobile clients use `/api/v1/auth/mobile/login` and store the refresh token with iOS Keychain or Android Keystore-backed secure storage. Send it to `/api/v1/auth/mobile/refresh`; do not use ordinary preferences.

Logout the Web session with its CSRF token; native clients send their current refresh token to the mobile logout endpoint:

```sh
curl -X POST http://localhost:8080/api/v1/auth/logout \
  -b cookies.txt -c cookies.txt -H 'X-CSRF-Token: CSRF_TOKEN'

curl -X POST http://localhost:8080/api/v1/auth/mobile/logout \
  -H 'Content-Type: application/json' -d '{"refreshToken":"MOBILE_REFRESH_TOKEN"}'
```

List or revoke the signed-in user's sessions with the access token:

```sh
curl http://localhost:8080/api/v1/auth/sessions -H 'Authorization: Bearer ACCESS_TOKEN'
curl -X DELETE http://localhost:8080/api/v1/auth/sessions/SESSION_UUID \
  -H 'Authorization: Bearer ACCESS_TOKEN'
curl -X DELETE http://localhost:8080/api/v1/auth/sessions \
  -H 'Authorization: Bearer ACCESS_TOKEN'
```

Role APIs require the relevant permission in the authenticated principal. For example, create a role with `role:create`, then inspect it with `role:read`:

```sh
curl -X POST http://localhost:8080/api/v1/roles \
  -H 'Authorization: Bearer SUPER_ADMIN_ACCESS_TOKEN' -H 'Content-Type: application/json' \
  -d '{"code":"ROLE_CONTENT_REVIEWER","name":"Content Reviewer","description":"Reviews submitted content","permissionCodes":["content:read","content:moderate"]}'

curl http://localhost:8080/api/v1/roles/ROLE_UUID \
  -H 'Authorization: Bearer SUPER_ADMIN_ACCESS_TOKEN'
```

Password reset:

```sh
curl -X POST http://localhost:8080/api/v1/auth/forgot-password \
  -H 'Content-Type: application/json' -d '{"email":"person@example.test"}'

curl -X POST http://localhost:8080/api/v1/auth/reset-password \
  -H 'Content-Type: application/json' \
  -d '{"email":"person@example.test","code":"123456","newPassword":"A-new-unique-passphrase2!"}'
```

## Outstanding production work

This implementation is not production complete. Object ownership checks belong in host business modules; first `ROLE_SUPER_ADMIN` creation is available through the explicit one-time environment bootstrap and still requires controlled operator execution. Authentication metrics export, a reliable transactional mail outbox, and PostgreSQL integration tests remain. Request trace IDs and audit context are implemented. The repository includes an `.http` request collection; refresh concurrency, lockout behavior, RBAC rules and migrations still need PostgreSQL integration coverage. Activate the `local` Spring profile for Swagger; production disables it by default and requires the `prod` profile.

The Spring Security CSRF filter remains disabled for this stateless chain; Web refresh/logout perform explicit double-submit validation. Keep any cookie-authenticated mutation behind this validation or migrate to Spring Security CSRF support. `ROLE_USER` and the role catalog are seeded by Flyway. `.env.example` sets `AUTH_COOKIE_SECURE=false` for local HTTP only; use true behind HTTPS in production.

Additional guidance: [deployment](DEPLOYMENT.md), [IDE setup](IDE_SETUP.md), [security operations](SECURITY.md), [RBAC](RBAC_GUIDE.md), and [HTTP examples](auth-api.http).
