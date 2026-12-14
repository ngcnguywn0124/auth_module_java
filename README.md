# Demo Auth Module

Spring Boot 4.2 / Java 21 authentication and RBAC module using PostgreSQL and Flyway.

Current implementation includes Argon2id password hashing, email verification, login/lockout, RS256 access JWTs with JWKS, server-side sessions, rotating opaque refresh tokens, password reset/change, database-backed rate limits, Web cookie/CSRF and Mobile bearer flows, RBAC reads/assignment, and audit events.

Start with [the auth setup and API guide](docs/auth/README.md). Review [security boundaries](docs/auth/SECURITY.md), [deployment guidance](docs/auth/DEPLOYMENT.md), [IDE setup](docs/auth/IDE_SETUP.md), and [remaining production gaps](docs/auth/REVIEW.md) before deploying.

Create a PostgreSQL database and configure environment variables from `.env.example`. Generate a development RSA key pair outside the repository. Run `mvnw.cmd spring-boot:run`; Flyway applies pending migrations. Compile with `mvnw.cmd -DskipTests compile`; focused tests with `mvnw.cmd "-Dtest=JwtServiceTest,JwtPropertiesValidationTest,PasswordEncoderTest,LoginAttemptPolicyTest,RefreshWorkflowTest" test`; the full suite also requires valid PostgreSQL credentials.

This repository is not yet production-ready. PostgreSQL integration/concurrency tests, a durable mail outbox, controlled initial `ROLE_SUPER_ADMIN` provisioning, host-application ownership checks, and authentication metrics still need to be completed. Custom-role create/read/update/delete APIs are implemented with permission and system-role safeguards. The module targets general web and mobile applications and does not add financial-sector infrastructure.
