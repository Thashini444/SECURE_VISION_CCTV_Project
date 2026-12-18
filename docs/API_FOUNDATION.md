# Local Controller API — Foundation (development, not production)

Status: **foundation only.** Authentication is a test provider. Production authentication readiness is **not** claimed. See the limitations below.

## What it is
A read-only HTTP API served from `securevision.api`, built on the standard library (`http.server`). It exposes camera and health state to an authenticated local operator. It has no write routes and no configuration endpoints.

## Endpoints (all GET)
| Path | Scope required | Returns |
|---|---|---|
| `/api/v1/cameras` | `cameras:read` | List of cameras (whitelisted fields) |
| `/api/v1/cameras/{camera_id}` | `cameras:read` | One camera |
| `/api/v1/cameras/{camera_id}/health` | `health:read` | Health state, failure class, timestamps |
| `/api/v1/events` | `events:read` | Latest 50 security events |

Every other path returns 404 once the caller is authenticated. Unauthenticated callers receive 401 for every path, so route names are not revealed. Methods other than GET return 405 with `Allow: GET`.

## Response fields
Responses are built from explicit whitelists. A new internal field is never served by accident.
- Cameras: `camera_id`, `display_name`, `endpoint` (`ip:port`), `manufacturer`, `model`, `enabled`, `health`, `failure_class`, timestamps.
- **Never served:** `credential_ref`, `stream_path`, and any password, token or raw exception text.
- Events: identifiers, UTC timestamp, category, severity, source, classification, verification, lifecycle, correlation ID and sanitised evidence.

## Request rules (all enforced, all tested)
| Rule | Response |
|---|---|
| Host header must match the bound loopback address exactly (`127.0.0.1:port`, `localhost:port`, `[::1]:port`) | 400 `invalid_host` |
| Any `Origin` header, or `Sec-Fetch-Site` other than `none` | 403 `browser_request_refused` |
| Request body, `Content-Length` other than 0, or `Transfer-Encoding` | 400 `body_not_accepted` |
| Query string or fragment (tokens cannot travel in URLs) | 400 `query_not_supported` |
| Percent-encoding, backslash, `//` or `..` in the path | 400 `invalid_path` |
| Missing, malformed or unknown Bearer token | 401 `unauthorized` with `WWW-Authenticate: Bearer` |
| Authenticated, but the route's scope is missing | 403 `forbidden` |
| Unknown route (authenticated) | 404 `not_found` |
| Internal error | 500 `internal_error` (no detail) |
| Server saturated | 503 (immediate, not queued) |

Responses carry `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, a restrictive `Content-Security-Policy`, `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY`. **No CORS headers are ever emitted.**

## Transport and limits
- Binds to a literal loopback address only. `0.0.0.0`, `::`, LAN and public addresses, hostnames and privileged ports are refused at construction.
- Port 0 is accepted for tests only. Otherwise 1024–65535.
- Per-connection socket timeout (default 5 s, range 0.5–30 s). A stalled client is disconnected.
- Concurrency bounded (default 8). Excess connections receive an immediate 503.
- Request line and header sizes are bounded by `http.server` (64 KiB line limit, 100 headers).

## Authentication model
- `AuthProvider` is an interface. The default, `UnconfiguredAuthProvider`, denies every request. The server cannot serve data without a provider.
- `TestTokenAuthProvider` is **test only**. It stores SHA-256 digests, compares them with `hmac.compare_digest`, and checks every entry without early exit.
- A provider that raises an exception denies the request.
- Scopes are deny-by-default: each route names one scope, and the principal must hold it.

## Limitations (must be read before any use beyond development)
1. **No TLS.** Safe only on loopback, and only for the local operator. Any local process can connect (C-02 in SECURITY_REVIEW_PHASE02.md).
2. **No production identity.** There is no token issuance, rotation, revocation, expiry or operator identity. Do not describe the API as production-authenticated.
3. **No rate limiting or lockout** on failed authentication (C-07).
4. `http.server` is not hardened for hostile traffic (C-08). It must not be exposed beyond loopback.
5. Read-only by design. Write operations, acknowledgement of events and operator confirmation of incidents are **not** exposed through the API. Confirmation is available only as a Python function (`events.confirm_incident`) for a future, authenticated operator workflow.
6. **Phase 02B (branch `claude/phase-02b-runtime`):** `python -m securevision run` starts the API on the configured loopback address with database tokens (`auth.py`): hashed storage, expiry, revocation, per-token failure limiting and audit events. Limitations 1 to 5 still apply; this is **not** production authentication.

## Production requirements before the API may be used beyond development
- A production identity mechanism with owner approval and a verification plan.
- TLS, or a local IPC transport with per-user ACLs (Windows).
- Rate limiting, lockout and audit of authentication failures.
- Secure token storage (DPAPI-protected) and rotation procedures.
- Verification on the Windows controller (TEST-WIN-005 in the checklist).
