# Offline RTSP adapter and fake camera (Phase 04)

Status: implemented on branch `feature/offline-rtsp-adapter`; not committed, not merged.
**Verified only against a fake camera on 127.0.0.1. Never run against real hardware.**

## What it is

Status wording: the best an RTSP probe can report is `rtsp_capable`, never `operational`.

`src/securevision/rtsp.py` adds `RtspTransport`, a second implementation of the existing `Transport` interface
(`connection.py`). The connection manager, destination allowlist, retry policy, health monitor and database are
unchanged. It is **off by default**.

```toml
[cameras]
transport = "tcp"               # default: TCP reachability only (unchanged behaviour)
# transport = "rtsp"            # also probe RTSP OPTIONS and DESCRIBE
rtsp_allow_basic_auth = false   # only valid with transport = "rtsp"
```

No password, username or URL with credentials can be placed in the config (unknown keys are rejected).
Credentials still come only from the credential provider (DPAPI in production).

## What the probe does

1. TCP connect (the existing stage 1, with the existing bounded retries and backoff).
2. `OPTIONS rtsp://ip:port/path`. A 200 must offer `DESCRIBE`. A 401 is tolerated (some cameras demand auth).
3. `DESCRIBE` **without credentials**.
   - `200`: the camera needs no credentials. None are sent.
   - `401` with a Basic challenge and `rtsp_allow_basic_auth = true`: one more `DESCRIBE` with an `Authorization` header.
   - `401` with Digest or anything else, or Basic not allowed: stage result UNSUPPORTED, so the camera is reported
     `tcp_reachable_only`. **No credential is sent.**
   - `401/403` after credentials were sent: `auth_failed`. Final. Never retried, no backoff.
   - `404/454`: stream unavailable. Other statuses: error.
4. The SDP body must be `application/sdp`, start with `v=0` and contain an `m=video` section.

| Probe result | Connection status |
|---|---|
| SDP with a video track | `rtsp_capable` (**not** operational) |
| SDP without video, or 404 | `stream_unavailable` / `error` |
| Digest challenge, or Basic not enabled | `tcp_reachable_only` |
| Credentials rejected | `auth_failed` |
| Peer silent past the deadline | `timeout` |
| Non-RTSP, wrong CSeq, oversized or dropped | `error` |
| Port closed | `unreachable` (retried up to `max_attempts`) |

### `rtsp_capable` is not `operational`

`rtsp_capable` means only that the camera answered RTSP, accepted (or did not need) the credentials, and
**advertises** a video track in its SDP. The probe sends **no SETUP, PLAY or TEARDOWN**, so no session exists on the
camera, no RTP/RTCP flows, and no frame is received or decoded. It does not prove video works.

`operational` stays reserved for a future implementation that performs SETUP/PLAY and receives frames. No code path in
this phase can produce it from the RTSP transport (a test enforces that `verify_stream` never returns the verified
stage). Decision D-046 (revised).

In the system:

| Layer | Value |
|---|---|
| Transport stage | `rtsp_capable` |
| Connection status and session state | `rtsp_capable` (terminal and not active, so the camera is probed again on the next poll) |
| Camera health | `degraded`, failure class `unverified`. Never `online` |
| Event detail | "rtsp capable (video sdp advertised); media not verified" |
| `cameras.operational` count in the status API | Unchanged: counts `online` cameras only, so it stays 0 |
| `transport` in the status API | `rtsp_options_describe` (or `tcp_reachability_only` by default) |

### Session handling

One TCP connection carries OPTIONS then DESCRIBE (and the authenticated DESCRIBE), with an incrementing `CSeq` that
the response must echo. The socket is closed when the probe finishes. The handle given to the manager holds only the
parsed result, no socket and no credential. `close()` is idempotent.

## Hardening

- One monotonic deadline covers connect, send and every read.
- Response head capped at 8192 bytes and 64 header lines; body capped at 16384 bytes; strict `RTSP/1.0`, CRLF only,
  ASCII only, no folded headers, one matching `CSeq`, strict `Content-Length`.
- Credentials never appear in the URL, logs, exceptions or config. Only fixed reason codes and exception class names
  are logged. Server text is never logged. A credential that cannot be sent safely (colon in the user name, control
  characters) is refused.
- Destination rules are untouched: the manager still refuses loopback, public, link-local and non-allowlisted
  addresses, and re-checks before every stage.
- No Digest. No DNS: only IP literals from the registry are used.

## Fake camera (tests only)

`tests/fake_rtsp_camera.py`, never installed with the package. It refuses any host except `127.0.0.1`, binds to an
ephemeral port, and uses fake credentials defined only in that file. It records whether an `Authorization` header was
present and valid, never its value.

Scenarios: `reachable`, `auth_success`, `auth_failure`, `timeout`, `malformed` (the six required), plus an
unavailable camera (a closed loopback port), `digest_only`, `wrong_cseq`, `oversized_head`, `drop`, `not_found`,
`no_video`, `no_describe`, `server_error`.

Because the manager correctly refuses loopback destinations, the manager integration tests register the camera at a
private address and use a test-only wrapper that redirects the connection to the fake camera.

## Basic authentication: not production-ready

Basic is **disabled by default** and opt-in (`rtsp_allow_basic_auth = true`, only with `transport = "rtsp"`). When
enabled and the camera challenges for Basic, the password is sent **Base64-encoded, not encrypted, over plain RTSP**
(no TLS), so anyone who can observe that traffic can read it. It is not production-ready. Use it, if at all, only on an
isolated private camera VLAN with throwaway credentials. **Digest authentication is not implemented and is not
approved**; a Digest challenge sends nothing and reports `tcp_reachable_only`.

## Known limits

- Never tested against a real camera. Real cameras differ (Digest-only firmware, closing the connection after a 401,
  `Content-Base`, redirects, non-ASCII headers). A camera that closes the connection after the 401 is reported `error`.
- Digest is the common default on real cameras. Without it most real cameras will report `tcp_reachable_only`.
  Implementing Digest needs your explicit approval.
- Basic sends the password Base64-encoded in clear. Use only on an isolated private camera VLAN.
- Plain RTSP: no TLS (RTSPS) support.
- An existing Phase 02 gap, not changed here: the health monitor never disconnects an operational session, so a
  future operational camera would not be re-probed until its session ends. `rtsp_capable` sessions are not active, so
  they are re-probed every poll.
- The dashboard and login banners now state that camera checks are TCP reachability by default, that the optional RTSP
  probe receives no video, and that no camera is verified operational.
- On Windows a refused connection to a closed loopback port takes about 2 seconds, so tests that expect
  `unreachable` use a 5 second connect timeout.
