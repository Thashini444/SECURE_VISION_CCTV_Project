# Local login page and read-only dashboard (Phase 03)

Status: implemented on branch `claude/phase-03-local-ui`; not committed, not merged.

## What it is

A small web page served by the SecureVision runtime on `127.0.0.1:8444`. You sign in by pasting an existing API token. The dashboard then shows runtime status, cameras, camera health and recent security events. It is read-only. Every administrative action (token creation or revocation, camera registration, key handling) remains in the CLI.

It is **disabled by default**. Enable it in the config:

```toml
[ui]
enabled = true
listen_port = 8444            # must differ from [server] listen_port
session_idle_minutes = 15
session_absolute_hours = 8
max_sessions = 8
```

There is no `listen_host` setting. The UI always binds to loopback, and the runtime refuses to start otherwise.

## Honesty banner (shown on both pages)

- Local only: loopback, this computer.
- No TLS. Any local process can reach the port.
- Camera checks are TCP reachability only by default; the optional RTSP probe can also look for one structurally valid video frame (never decoded, stored or shown). Everything is tested only against a fake camera, so no camera is verified operational on real hardware.
- No camera has been verified as operational.

## Sign-in model

- The credential is the existing random API token (`svt_<id>_<secret>`), checked by `TokenService`. There are no usernames or passwords.
- The token is sent once in a POST body and is not stored. The login input is cleared immediately. The token is never put in a URL, cookie, localStorage, sessionStorage, log or response.
- The server answers with an opaque random 256-bit session id in the cookie `sv_session` (`HttpOnly; SameSite=Strict; Path=/; Max-Age=28800`). Only the SHA-256 of the id is held server-side.
- All login failures return the same `401 {"error":"sign_in_failed"}`. Failures go through the token's existing per-token rate limit and cooldown.
- Sessions live in memory. Restarting the runtime logs everyone out.
- Idle limit 15 minutes, absolute limit 8 hours (never extended). Idle time is extended only by explicit user activity (`X-SV-Activity: 1`), not by the dashboard's background refresh.
- On every protected request the underlying token is looked up again. Revoking or expiring it, or removing its scope, ends the session at once.
- Logout needs the per-session CSRF token and is idempotent.

## Routes

| Method | Path | Notes |
|---|---|---|
| GET | `/`, `/login`, `/dashboard` | Dashboard redirects to `/login` without a session |
| GET | `/static/style.css`, `/static/login.js`, `/static/app.js` | Fixed whitelist loaded into memory at startup |
| POST | `/ui/login`, `/ui/logout` | JSON body at most 4096 bytes; Origin, Content-Type and CSRF checked |
| GET | `/ui/session` | Session state and CSRF token |
| GET | `/ui/data/status`, `/ui/data/cameras`, `/ui/data/events`, `/ui/data/cameras/{id}/health` | Reuse the API routes in-process, so field whitelists and scopes are identical |

The existing API on port 8443 is unchanged and still refuses every browser request.

## Browser-facing hardening

- Host must be `127.0.0.1:<port>` or `localhost:<port>`. POST also needs a matching Origin, `Sec-Fetch-Site: same-origin` and `Content-Type: application/json`.
- Paths with a query string, fragment, `%`, backslash, `//` or `..` are refused. No file is read from disk per request.
- CSP: `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`. Also `Cache-Control: no-store`, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP, CORP, Permissions-Policy.
- Untrusted data is rendered with `textContent` only. The static test suite fails on `innerHTML`, `eval`, `localStorage`, `sessionStorage`, external URLs and inline scripts or styles.
- Bounded concurrency (8 slots, excess gets 503), request timeout 5 s, session cap with least-recently-active eviction.

## Known limits

- No TLS. Traffic to loopback is unencrypted; a local process can read it or connect to the port.
- A same-user process can still read the DPAPI key and the database.
- A token pasted into the page is visible to anything that can read the browser's memory or the clipboard.
- Session ids are not bound to a browser or process.
- Camera health is TCP reachability, `rtsp_capable` (SDP advertises video), or with `rtsp_verify_media` `online` after one structurally valid frame. The camera table has a Stream check column. Frames are not decoded, so nothing here proves the picture is meaningful, and nothing has been verified on real hardware.
- Not production authentication.

## Manual browser verification (2026-12-18, Windows 11, performed by the operator)

Run against a throwaway config and data directory (loopback only, plain HTTP, no physical camera, no external network, no production token or database). The assistant had no browser; these results were reported by the operator.

| Check | Result |
|---|---|
| Login through the local UI | PASS |
| Read-only dashboard | PASS |
| Logout and expired-session redirect to `/login` | PASS |
| Invalid token gives the generic sign-in error | PASS |
| `document.cookie` does not expose `sv_session` | PASS |
| `HttpOnly` flag on `sv_session` | PASS |
| `SameSite=Strict` | PASS |
| `Path=/` | Confirmed |
| `Secure` flag | False, as expected over plain HTTP |
| Local Storage and Session Storage | Inspected by the operator; the observed contents were **not reported to the assistant**, so this is not recorded as PASS. Pending confirmation that both were empty |
| CSP and security headers in the browser | **PENDING** (not verified manually) |
| Console free of CSP violations | **PENDING** |
| Token revocation with a live session | **PENDING** (covered by unit tests only) |
| UI-disabled behavior in a browser | **PENDING** (covered by unit tests only) |
| Real 15-minute idle and 8-hour absolute expiry | **Not waited for.** Unit tests only (injected clock) |

### Security-handling incident (same session)

A screenshot taken during the check accidentally exposed the temporary `sv_session` cookie value. Handling: the temporary token was revoked, the runtime was stopped, and the temporary test configuration and data directory were removed. No production token or production database was involved. The exposed session id is dead (sessions are in memory and the runtime was stopped, and the token is revoked) and must never be reused. No secret values, token ids or screenshots are recorded in the repository. Lesson: do not capture the cookies pane or the clipboard in screenshots; blur or crop the Value column.

### Procedure (for repeating the check)

To check by hand: enable `[ui]`, run `python -m securevision run`, create a token with the CLI, open `http://127.0.0.1:8444/login`, and confirm in developer tools: cookie flags, no CSP violations in the console, no token in storage or the URL, logout clears the session, and a revoked token logs out on the next refresh.
