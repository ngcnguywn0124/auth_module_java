# Auth module: production readiness review

## Current state

The repository is a Java 21 / Spring Boot 4.2 Maven application with PostgreSQL, Hibernate schema validation, Flyway, Spring Security, and a PostgreSQL baseline schema. The reference SQL file is present, and `V1__init_auth_schema.sql` contains the same broad schema and the required eleven role codes. The implementation now includes user/role/permission mappings, registration/verification/login, RS256/JWKS, DB sessions, refresh rotation/reuse handling, own-session APIs, separate Web/Mobile refresh contracts, audit events, and focused JWT/Argon2 tests. Several production controls remain outstanding.

There are local uncommitted edits in several configuration and security classes. They were present before this review and are retained.

## Changes in this review

- Removed a MySQL-only query parameter from the PostgreSQL JDBC URL.
- Disabled SQL statement logging by default.
- Disabled automatic Flyway baselining. Existing databases must be inspected and explicitly baselined as a controlled deployment step.
- Set intended access and refresh-token configuration defaults to ten minutes and seven days.
- Removed a hardcoded Gmail account and made local mail transport configurable, disabled by default.
- Bounded Tomcat's max-swallow size rather than allowing an unlimited value.
- Added minimal user/role/permission and verification mappings, an Argon2id encoder, pending registration, one-time email verification, login, current-user and JWKS endpoints.
- Replaced the in-progress HS256 token implementation with RS256 including issuer/audience validation, `kid`, `jti`, and optional previous public-key overlap.
- Added JWT and Argon2-focused tests and setup/API notes in `docs/auth/README.md`.
- Added persistent session/refresh-token mappings, row-locking refresh rotation, reuse-triggered family/session revocation, session-bound access tokens, Web cookie/CSRF and Mobile body flows, own-session management, and audit entries for session revocation/reuse.
- Added resend verification, password reset/change with re-authentication and appropriate session revocation, configurable PostgreSQL-backed HMAC-keyed rate limits, failed-login counters/temporary lockout, and scheduled auth-data retention. Added permission-gated RBAC reads, custom role CRUD/permission mapping, user-role assignment, SUPER_ADMIN safeguards, and audit events. Email work runs on a bounded async executor with no token arguments in async error logs.

## Blocking gaps before production

1. **Auth API lifecycle is incomplete.** A reliable transactional mail outbox is absent.
2. **RBAC administration is incomplete.** Catalog and custom-role APIs are present, but controlled initial SUPER_ADMIN bootstrap and object-level ownership checks are absent.
3. **Session controls need integration proof.** Refresh row locking/reuse behavior and retention SQL have not been exercised against PostgreSQL.
4. **Operations remain incomplete.** Structured correlation metrics, Postman collection and PostgreSQL integration/security tests are absent. An `.http` request collection plus deployment/IDE guides are included.
5. **Migration requires review before use against populated data.** V1 is a clean-baseline schema with PostgreSQL extensions and seed data. Do not apply it blindly to an existing database.
6. **JWT key overlap is operator-managed.** Configure the previous public key during overlap and remove it after the old access-token lifetime. Private keys must be supplied through protected external configuration.

## Verification

`mvnw -DskipTests compile` succeeds. The focused command `mvnw -Dtest=JwtServiceTest,PasswordEncoderTest,LoginAttemptPolicyTest test` succeeds: five unit tests cover JWT signature/claims and key rotation, Argon2 hash/match, and account lock/unlock policy. The full test suite still fails at Spring context startup because the configured local PostgreSQL instance rejects the `postgres` password. Docker is installed but its daemon is unavailable, so PostgreSQL integration verification could not run. `git diff --check` reports no whitespace errors (Git only reports the repository's LF-to-CRLF conversion notices).

## Recommended implementation order

1. Add PostgreSQL integration tests for migrations, mapping validation, token rotation/reuse and concurrent refresh.
2. Implement transactional mail delivery.
3. Establish a controlled initial SUPER_ADMIN bootstrap and add object-level ownership checks.
4. Add authentication metrics/correlation IDs and a durable transactional mail outbox.

No production-readiness claim should be made until these gaps are addressed and verified.
