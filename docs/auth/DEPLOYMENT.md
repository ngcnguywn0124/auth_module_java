# Deployment notes

## Required production settings

- Terminate public traffic at HTTPS. Set `AUTH_COOKIE_SECURE=true` and use same-site frontend/API origins where practical.
- Configure `app.cors.allowed-origins` to exact trusted origins. Do not use wildcard origins with credentials.
- Set `DB_URL`, `DB_USERNAME`, and `DB_PASSWORD` from a secret manager. Use a least-privilege application role; grant extension creation only to a migration role where required.
- Supply the RS256 private key through a KMS/secret manager or protected external key file. Never bake it into an image or commit it. Supply the matching public PEM, stable `JWT_KEY_ID`, issuer and audience.
- Supply a separate stable random `RATE_LIMIT_HMAC_KEY` (at least 32 characters) to all application instances. Keep it stable across JWT signing-key rotation.
- Set `MAIL_ENABLED=true` and configure authenticated TLS mail delivery. The current bounded async sender is not a durable outbox: monitor delivery and provide an operational resend path.
- Review rate-limit properties against expected NAT/client traffic and capacity. Rate limiting is PostgreSQL-backed and all application instances must use the same HMAC pepper so identifiers agree.

## Database migrations

`V1__init_auth_schema.sql` is only for a new, empty auth database. Do not run it against an existing business database without comparing every table, extension, constraint, and seed row. `baseline-on-migrate=false` is intentional. Use Flyway from the application startup or a controlled deployment job after review. Never edit applied migrations; add a new forward-only version.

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
- Establish a controlled first `ROLE_SUPER_ADMIN` bootstrap operation before enabling role-assignment APIs. No automatic super-admin account is created by these migrations.
