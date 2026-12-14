# Client and module integration

## Web client

Keep the access token in memory. Login sets the refresh cookie and returns the CSRF token:

```javascript
const login = await fetch("https://api.example.com/api/v1/auth/login", {
  method: "POST",
  credentials: "include",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ email, password })
});
const session = await login.json();
let accessToken = session.data.accessToken;
let csrfToken = session.data.csrfToken;
```

Send `Authorization: Bearer <accessToken>` to protected APIs. On a 401, refresh once with credentials and the CSRF header, replace the in-memory access token and retry the original request once. Do not refresh in response to a 403, and mark the retried request so it cannot enter a refresh loop. If refresh fails, clear in-memory state and route the user to login.

```javascript
const refreshed = await fetch("https://api.example.com/api/v1/auth/refresh", {
  method: "POST",
  credentials: "include",
  headers: { "X-CSRF-Token": csrfToken }
});
```

Logout is also credentialed and CSRF-protected. Frontend route guards improve navigation but do not replace backend permission checks.

## Native mobile client

Use `/api/v1/auth/mobile/login` and `/api/v1/auth/mobile/refresh`. Store `refreshToken` in iOS Keychain / Android Keystore-backed storage (for Flutter, a maintained secure-storage plugin). Keep the access token in memory where possible. Never put refresh tokens in ordinary preferences, logs, analytics, or crash reports. Send the refresh token in JSON to the mobile refresh endpoint and replace it after each successful rotation. Treat refresh reuse errors as a forced sign-out and require a new login.

Registration and password reset use the six-digit code delivered by email. Submit `{ email, code }` to `/api/v1/auth/verify-email`; submit `{ email, code, newPassword }` to `/api/v1/auth/reset-password`. Session names are parsed on the backend from the User-Agent and are returned in a compact form such as `Chrome trên Windows`; the raw User-Agent is not returned by the sessions API.

## New Spring business service

Use permission codes from the current principal, then check ownership and business scope in the service method:

```java
@PreAuthorize("hasAuthority('ticket:read')")
public TicketView getTicket(UUID ticketId, CustomUserPrincipal principal) {
    Ticket ticket = tickets.findById(ticketId).orElseThrow(NotFoundException::new);
    ownership.requireCanRead(principal.getId(), ticket.getOwnerId());
    return mapper.toView(ticket);
}
```

Do not trust role/permission fields supplied by a client. Return DTOs rather than JPA entities. Use transactions around authorization-sensitive reads and writes to avoid checking ownership against stale state.

## HTTP status handling

- `401`: token missing/invalid/expired or authentication failed; refresh once where appropriate.
- `403`: authenticated but lacks permission, ownership, or valid CSRF proof; do not retry with refresh.
- `202` for registration, resend verification, and forgot password uses generic text to avoid account enumeration.
