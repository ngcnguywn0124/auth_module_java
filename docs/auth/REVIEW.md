# Auth module: implementation and production readiness review

## Current state

This is a reusable authentication and RBAC module for general web and native mobile applications. It is not designed as a banking, payment-processing, or regulated financial platform. It uses Java 21, Spring Boot 4.2, PostgreSQL, Flyway, Spring Security, Argon2id, and RS256 JWTs.

The module contains registration and email verification, login lockout, password reset/change, JWT/JWKS, database-backed sessions and opaque rotating refresh tokens, Web cookie and Mobile bearer flows, database-backed rate limiting, session management, role/permission administration, and security audit records. The eleven baseline role codes are seeded by Flyway.

## Work in the latest implementation pass

- Aligned audit-log identity mapping and repository ID type with the schema's BIGINT identity column.
- Removed a refresh-token family column that was not part of the schema. A session is the token family, matching the schema's stated design.
- Changed rotation order to consume and flush the old token before inserting the replacement, preserving the one-active-token-per-session index. The operation remains transactional and links the consumed token to its replacement.
- Mapped verification revocation state and made replacement requests revoke prior verification/reset records without incorrectly marking them consumed.
- Added row-level user locking to email verification so resend and verification serialize on the user record.
- Added user soft-delete/version and role version/level mappings; user lookups now ignore soft-deleted accounts.
- Added persistence mappings for the existing identity and MFA schema tables. Social sign-in and MFA workflows remain separate optional features.
- Added role detail read API and made role creation return HTTP 201. Custom role permission changes now update the mapped collection consistently.
- Added a forward-only V3 migration for persistent rate-limit storage, without modifying existing migration versions.
- Updated auth setup, API, security, RBAC, IDE and review documentation to match the current API and migration sequence.
- Fixed `user_verifications.destination` entity/constructor mapping and populated it for registration, resend, and password reset without changing the applied schema.
- Replaced framework `ResponseStatusException` for rate limiting with `AppException(ErrorCode.RATE_LIMIT_EXCEEDED)`, preserving the API error envelope and HTTP 429.
- Added a safe request trace filter with response propagation and MDC cleanup; audit records now capture request ID, source IP, and bounded user-agent context, plus login and email-verification events.
- Added local and production Spring profiles. OpenAPI is disabled by default and enabled only in the local profile; production profile requires explicit database, JWT, CORS, and mail configuration.
- Added regression tests for verification destination, rate-limit error mapping, and safe trace ID propagation.
- Replaced registration verification and password-reset links with six-digit OTPs using the existing `OTP` schema method, keyed HMAC-SHA-256 digests, configured expiry/attempt limits, row locks, and single-use consumption. No migration was needed.
- Added a shared password validator for registration, password reset, and password change: 12–128 characters, uppercase, lowercase, number, and special character.
- Added backend User-Agent parsing and changed session responses to expose a compact localized session name instead of the raw User-Agent. Added parser dependency `uap-java` 1.6.1.
- Added opt-in, environment-controlled initial Super Admin creation. It validates the same password policy, hashes with Argon2id, locks the seeded system role, creates the account and role assignment transactionally, writes an audit event, and is idempotent for the same account.

## Verification

- `mvnw.cmd -o -DskipTests compile`: passed using the repository-local Maven cache.
- `mvnw.cmd -o -Dtest=JwtServiceTest,PasswordEncoderTest,LoginAttemptPolicyTest,RefreshWorkflowTest test`: passed, 6 tests total.
- `mvnw.cmd -o -Dtest=UserVerificationTest,GlobalExceptionHandlerTest,TraceIdFilterTest,RefreshWorkflowTest,JwtServiceTest,JwtPropertiesValidationTest,PasswordEncoderTest,LoginAttemptPolicyTest test`: passed, 14 tests total.
- `mvnw.cmd -o -Dtest=StrongPasswordValidatorTest,VerificationCodeServiceTest,UserAgentDisplayNameServiceTest,UserVerificationTest,GlobalExceptionHandlerTest,TraceIdFilterTest,RefreshWorkflowTest,JwtServiceTest,JwtPropertiesValidationTest,PasswordEncoderTest,LoginAttemptPolicyTest test`: passed, 19 tests total.
- Focused test run including `InitialSuperAdminBootstrapServiceImplTest`: passed, 21 tests total.
- Full `mvnw.cmd -o test`: 13 tests passed; `DemoAuthModuleApplicationTests.contextLoads` could not initialize Flyway because PostgreSQL rejected the configured `postgres` password (SQLSTATE 28P01). This is an environment/credential blocker, not a passing database validation.
- PostgreSQL read-only inspection could not authenticate: the server required SCRAM credentials, while no database password was configured in the process environment. No migration or write query was run against that database.
- The full Spring Boot context and PostgreSQL integration suite were not run. The focused refresh test checks that the old token is consumed before the replacement insert, but it does not replace an integration test against the actual PostgreSQL partial unique index and row locks.

## Remaining production work

1. Verify V1/V2/V3 history and Hibernate schema validation using the configured PostgreSQL credentials. Do not edit applied migrations; V3 is additive and safe when the rate-limit table already exists.
2. Add PostgreSQL integration tests for Flyway, entity mapping, concurrent refresh/reuse, rate-limit upsert, session revocation, and role assignment concurrency.
3. Execute and verify the documented one-time environment bootstrap or operator SQL procedure for the first `ROLE_SUPER_ADMIN`; the schema intentionally does not create a privileged account.
4. Add ownership checks in business modules that consume this reusable auth module. This module has no domain objects on which to enforce application-specific ownership or tenant boundaries.
5. Implement a durable transactional email outbox before deployments that require reliable delivery across process restarts. Current email sending still uses a bounded asynchronous executor and can lose a queued notification on shutdown or saturation.
6. Export authentication counters through the host application's metrics backend. Request correlation and audit context are now implemented, but metrics are not yet exposed to an operational backend.

The current unit-test and compile evidence does not establish production readiness. Deployment should follow the integration and operational checks above, sized for ordinary commercial applications and without adding financial-sector infrastructure that the product does not need.
