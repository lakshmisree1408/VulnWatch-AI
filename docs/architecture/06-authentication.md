# Authentication and authorization flow

```mermaid
sequenceDiagram
  participant B as Browser
  participant F as FastAPI
  participant P as PostgreSQL
  B->>F: GET /api/auth/session
  F->>P: Lookup token digest or create short-lived anonymous session
  F-->>B: HttpOnly cookie and in-memory CSRF token
  B->>F: Register or login JSON with cookie and CSRF header
  F->>F: Origin/CSRF, size and attempt-rate checks
  F->>P: Lookup normalized username
  F->>F: Argon2id hash/verify, including dummy unknown-user verification
  F->>P: Revoke old session and store new token digest plus CSRF and expiry
  F-->>B: Rotated cookie and sanitized current user
  B->>F: Private API request with cookie
  F->>P: Validate live session and active user
  F->>F: CSRF for mutations and owner/admin authorization
  F-->>B: Owner-scoped result or sanitized error
  B->>F: Logout or revoke-all with cookie and CSRF
  F->>P: Persist revocation
  F-->>B: Expire cookie
```

No JWT/localStorage credentials or automatic first-user admin exists. Production forces Secure host-prefixed cookies and HTTPS frontend origins. Shared official vulnerability GET data stays public and private/costly routes require authentication. Global source scheduling changes require explicit administrator promotion, while inventory/report ownership remains enforced for administrators too.
