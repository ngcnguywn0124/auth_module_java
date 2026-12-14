# Security operations and known boundaries

- Access tokens are RS256 and validated for signature, algorithm, issuer, audience, expiry, `kid`, subject UUID, `jti`, and session ID. The active private key is required at startup; previous public verification keys are optional for overlap.
- Refresh tokens are 256-bit random opaque values. Only SHA-256 digests are stored. Database row locking serializes rotation per session. The schema defines one session as one token family; reuse revokes that session and writes an audit record.
- Password hashes use Argon2id. New passwords require 12–128 characters, uppercase and lowercase letters, a number, and a special character. Password verification/reset codes are six digits, HMAC-SHA-256 digested, single use, and limited by the configured OTP expiry and attempt count; reset revokes all sessions. Password change re-authenticates and revokes all sessions except the current one.
- Login failure counters and rate-limit buckets are persisted. Rate-limit identity values are HMACed with a dedicated `RATE_LIMIT_HMAC_KEY`; every node must use the same stable pepper. Keep it separate from signing keys and preserve it during JWT key rotation.
- Web refresh/logout validate a double-submit CSRF token. Do not add cookie-authenticated state changes without the same protection.
- Roles and permissions are read from the database for each bearer request. Assignment checks prevent self-change and restrict admin/super-admin role mutations to a super-admin. No first super-admin is seeded; deployment must establish one through an audited operator procedure.
- Auth email is sent asynchronously using a bounded in-memory queue. A process crash or queue saturation can lose a message; use a durable outbox before relying on this for high-availability production.
- PostgreSQL integration, concurrency, mapping and migration tests are not yet in the suite. Current unit tests do not prove database locking or JSONB/INET mappings.
