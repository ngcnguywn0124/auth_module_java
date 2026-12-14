# Demo Auth Module

Spring Boot 4.2 / Java 21 authentication and RBAC module using PostgreSQL and Flyway.

Current implementation includes Argon2id password hashing, password complexity validation, email OTP verification and password reset, login/lockout, RS256 access JWTs with JWKS, server-side sessions, rotating opaque refresh tokens, database-backed rate limits, Web cookie/CSRF and Mobile bearer flows, RBAC reads/assignment, and audit events. Session names are parsed from User-Agent and returned in a compact localized form.

Start with [the auth setup and API guide](docs/auth/README.md). Review [security boundaries](docs/auth/SECURITY.md), [deployment guidance](docs/auth/DEPLOYMENT.md), [IDE setup](docs/auth/IDE_SETUP.md), and [remaining production gaps](docs/auth/REVIEW.md) before deploying.

Create a PostgreSQL database and configure environment variables from `.env.example`. Generate development RSA keys outside the repository, plus independent `RATE_LIMIT_HMAC_KEY` and `VERIFICATION_HMAC_KEY` values with `openssl rand -hex 32`. Set `SPRING_PROFILES_ACTIVE=local` in the run environment; Flyway applies pending migrations. Compile with `mvnw.cmd -DskipTests compile`; focused tests are documented in [IDE setup](docs/auth/IDE_SETUP.md). The full suite also requires valid PostgreSQL credentials.

This repository is not yet production-ready. PostgreSQL integration/concurrency tests, a durable mail outbox, host-application ownership checks, and authentication metrics still need to be completed. Initial `ROLE_SUPER_ADMIN` creation is available through the one-time environment bootstrap. Custom-role create/read/update/delete APIs are implemented with permission and system-role safeguards. The module targets general web and mobile applications and does not add financial-sector infrastructure.
