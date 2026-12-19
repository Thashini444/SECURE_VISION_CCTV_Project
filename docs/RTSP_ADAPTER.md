# Offline RTSP adapter, media verification and fake camera (Phases 04 and 05)

Status: Phase 04 (OPTIONS/DESCRIBE) is merged. Phase 05 (SETUP/PLAY/TEARDOWN and video-frame verification) is on
branch `feature/offline-rtsp-media-verification`, not committed, not merged.
**Verified only against a fake camera on 127.0.0.1. Never run against real hardware.**

## What it is

`src/securevision/rtsp.py` provides `RtspTransport`, a second implementation of the existing `Transport` interface
(`connection.py`). The connection manager, destination allowlist, retry policy, health monitor and database are the
same ones used by the TCP-only transport. Everything here is **off by default**.

```toml
[cameras]
transport = "tcp"               # default: TCP reachability only
# transport = "rtsp"            # also probe RTSP OPTIONS and DESCRIBE (best result: rtsp_capable)
rtsp_allow_basic_auth = false   # only valid with transport = "rtsp"
rtsp_verify_media = false       # only valid with transport = "rtsp": SETUP/PLAY/TEARDOWN and one valid frame
```

No password, username, URL with credentials, recording path or frame storage setting can be placed in the config
(unknown keys are rejected). Credentials still come only from the credential provider (DPAPI in production).

## Result ladder

| Level | What was proven | Status | Health |
|---|---|---|---|
| TCP connect | The port accepts a connection | `tcp_reachable_only` | `degraded` / `unverified` |
| OPTIONS + DESCRIBE | RTSP answered; credentials accepted or not needed; SDP advertises video | `rtsp_capable` | `degraded` / `unverified` |
| SETUP + PLAY + one valid frame | The camera streamed a complete, structurally valid H.264 frame | **`operational`** | **`online`** |

`operational` is reached only after one valid frame is received. SDP-only results stay `rtsp_capable`, including when
media verification is off, the codec is not H.264, SETUP is unsupported (461/406), or SETUP asks for credentials that
were never sent. The status API's `operational` count equals the number of `online` cameras.

## What the probe does

1. TCP connect (the existing stage 1, with the existing bounded retries and backoff).
2. `OPTIONS rtsp://ip:port/path`. A 200 must offer `DESCRIBE`. A 401 is tolerated (some cameras demand auth).
3. `DESCRIBE` **without credentials**.
   - `200`: no credentials needed, none sent.
   - `401` with a Basic challenge and `rtsp_allow_basic_auth = true`: one more `DESCRIBE` with an `Authorization` header.
   - `401` with Digest or anything else, or Basic not allowed: UNSUPPORTED, so `tcp_reachable_only`. **Nothing is sent.**
   - `401/403` after credentials were sent: `auth_failed`. Final. Never retried, no backoff.
   - `404/454`: stream unavailable. Other statuses: error.
4. The SDP must be `application/sdp`, start with `v=0` and contain an `m=video` section.
5. Only with `rtsp_verify_media = true` and an H.264 track (`a=rtpmap:<pt> H264/90000`):
   1. `SETUP <track url>` with `Transport: RTP/AVP/TCP;unicast;interleaved=0-1`. RTP therefore travels inside the same
      TCP connection. **No UDP socket is opened.** The reply must be 200 with a valid `Session` and an echo of the same
      interleaved transport.
   2. `PLAY <base url>` with the session and `Range: npt=0.000-`.
   3. Read interleaved RTP (channel 0) until one valid frame arrives. RTCP (channel 1) is ignored.
   4. `TEARDOWN` (best effort, 0.5 s) and close. `TEARDOWN` is also sent when the check fails after a session exists,
      and when the handle is closed by cancellation or shutdown.

### What "a valid video frame" means

A **complete H.264 access unit** (RFC 6184: single NAL, STAP-A or FU-A) that contains a coded slice (NAL type 1 or 5),
ended by the RTP marker bit, with:

- the payload type from the SDP, one SSRC, one timestamp for the whole frame;
- contiguous sequence numbers (wrapping at 65535);
- well-formed NAL headers (forbidden bit 0, supported types only), FU-A start and end in order, STAP-A sizes that
  exactly fit, no marker inside an open fragment;
- an RTP header that parses (version 2, CSRC, one extension, padding checked) and a frame under 2 MiB.

An access unit with only SPS/PPS/SEI is not a frame and the search continues. **The check is structural. The standard
library has no video decoder, so pixels are never decoded, stored or shown, and frame bytes are discarded as they are
read.** It proves the camera is streaming well-formed H.264 packets, not that the picture is meaningful.

Limits per check: 2000 RTP packets examined, 1 MiB of media skipped while waiting for a control reply, one monotonic
deadline for everything (the connection manager's `connect_timeout_seconds` budget for the stream stage).

### Outcomes of the media stage

| Event | Transport stage | Connection status |
|---|---|---|
| Valid frame | `ok` | `operational` |
| SDP only (see above) | `rtsp_capable` | `rtsp_capable` |
| Credentials refused on SETUP/PLAY | `auth_failed` | `auth_failed` (final, never retried) |
| No frame before the deadline | `timeout` | `stream_unavailable` |
| Malformed RTP/NAL, sequence gap, wrong payload type, disconnect, bad replies | `error` | `stream_unavailable` |
| SETUP/PLAY 404/454 | `stream_unavailable` | `stream_unavailable` |

None of the media failures is retried inside an attempt. Only the TCP connect stage retries, bounded by `max_attempts`.

### Session handling and reconnect

One TCP connection carries every request, with an incrementing `CSeq` the reply must echo. The probe handle owns the
socket only between authentication and the end of the media check, and drops the Basic credential when it ends.
The transport sets `probe_only = True`: after a verified frame the manager keeps no live connection, marks the session
reusable, and the **next poll probes the camera again**. A camera that later disconnects, drops its stream or goes
away is therefore noticed on the next poll. (Before this phase an operational session was never re-probed.)

## Health and the dashboard

| Probe result | Health | Failure class |
|---|---|---|
| `operational` | `online` | none (`last_stream_verified_utc` recorded) |
| `rtsp_capable`, `tcp_reachable_only` | `degraded` | `unverified` |
| `stream_unavailable` | `degraded` | `stream` |
| `auth_failed` | `degraded` | `authentication` (a "suspected, not confirmed" tampering event if the camera had been verified before) |
| `unreachable`, `timeout`, `error` | `degraded`, then `offline` at the threshold | `connectivity` |

The dashboard's camera table has a **Stream check** column ("valid frame received", "not verified (no frame)",
"stream problem"), the system panel counts **Operational (valid frame received)**, and the banners say frames are never
decoded, stored or shown and that nothing has been verified on real hardware.

## Hardening

- Strict `RTSP/1.0` parser: CRLF only, ASCII only, no folded headers, one matching `CSeq`, strict `Content-Length`;
  head 8192 bytes, 64 headers, body 16384 bytes.
- An absolute `a=control` URL must be on the **same host:port** as the registered camera, and relative controls may not
  contain `..`, `?`, `#`, `@`, `://` or control characters. The camera cannot steer the probe to another host.
- Destination rules are untouched: the manager still refuses loopback, public, link-local and non-allowlisted
  addresses and re-checks before every stage. Only IP literals from the registry are used (no DNS).
- Credentials never appear in the URL, logs, exceptions or config. Only fixed reason codes and exception class names
  are logged, never server text. The handle's `repr` shows no credential. A credential that cannot be sent safely
  (colon in the user name, control characters) is refused.
- Not implemented on purpose: Digest, UDP, RTCP processing, recording, frame storage, RTSPS, redirects.

## Basic authentication: not production-ready

Basic is **disabled by default** and opt-in (`rtsp_allow_basic_auth = true`, only with `transport = "rtsp"`). When
enabled and the camera challenges for Basic, the password is sent **Base64-encoded, not encrypted, over plain RTSP**
(no TLS), so anyone who can observe that traffic can read it. With media verification it is sent on DESCRIBE, SETUP,
PLAY and TEARDOWN. It is not production-ready. Use it, if at all, only on an isolated private camera VLAN with throwaway
credentials. **Digest authentication is not implemented and is not approved**; a Digest challenge sends nothing and
reports `tcp_reachable_only`.

## Fake camera (tests only)

`tests/fake_rtsp_camera.py`, never installed with the package. It refuses any host except `127.0.0.1`, binds to an
ephemeral port, and uses fake credentials defined only in that file. It records whether an `Authorization` header was
present and valid, never its value.

Phase 04 scenarios: `reachable`, `auth_success`, `auth_failure`, `timeout`, `malformed`, `digest_only`, `wrong_cseq`,
`oversized_head`, `drop`, `not_found`, `no_video`, `no_describe`, `server_error`, plus an unavailable camera (closed
port).

Phase 05 scenarios: `reachable` and `auth_success` now also answer SETUP/PLAY/TEARDOWN and stream valid RTP (an RTCP
report, then SPS/PPS in a STAP-A, an IDR slice over FU-A fragments, then P slices). Faults: `media_no_frames` (timeout),
`media_bad_rtp`, `media_bad_nal`, `media_seq_gap`, `media_wrong_pt`, `media_fu_no_start` (malformed RTP),
`media_disconnect` (drops mid-frame), `setup_unsupported` (461), `setup_auth_required`, `auth_setup_rejected` (401 on
SETUP) and `sdp_unsupported_codec` (H.265). The scenario can be changed while the server runs, which the disconnect and
reconnect tests use. The "frames" are filler bytes in valid RTP/NAL framing, **not decodable video**.

The manager correctly refuses loopback destinations, so the manager tests register the camera at a private address and
use a test-only wrapper that redirects the connection to the fake camera.

## Known limits

- Never tested against a real camera. Real cameras differ: Digest-only firmware (most of them), connections closed after a
  401, `Content-Base`, redirects, UDP-only or H.265-only streams, long keyframe intervals, non-ASCII headers. A camera
  that closes the connection after a 401 is reported `error`. A stream whose first keyframe takes longer than
  `connect_timeout_seconds` is reported `stream_unavailable`.
- Frames are validated structurally, not decoded. A camera sending well-formed packets with garbage pixels would pass.
- Plain RTSP only: no TLS (RTSPS), no SRTP.
- The check asks the camera to start streaming for a moment (SETUP/PLAY). Do not enable `rtsp_verify_media` on a camera
  where that matters until it has been reviewed on the real network.
- On Windows a refused connection to a closed loopback port takes about 2 seconds, so tests that expect `unreachable`
  use a 5 second connect timeout.
