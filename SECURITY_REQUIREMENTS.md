# SECURITY_REQUIREMENTS

Status key: **Met** (implemented and tested), **Partial**, **Planned**.

| ID | Requirement | Status | Verification |
|---|---|---|---|
| SR-01 | No public exposure of CCTV or controller services | Partial (config rejects wildcard and public binds) | TEST-CFG-004, TEST-CFG-005. Router/firewall verification is manual and blocked (no router access). |
| SR-02 | Controller UI binds to loopback by default | Met | TEST-CFG-002 (default value) |
| SR-03 | LAN bind only with explicit opt-in and private address | Met | TEST-CFG-006, TEST-CFG-007 |
| SR-04 | No cloud storage of footage | Met (config-enforced) | TEST-CFG-008 |
| SR-05 | Outbound internet restricted to allowlisted HTTPS hosts | Partial (allowlist validated; sender not built) | TEST-CFG-010, TEST-CFG-011. Sender planned Phase 04. |
| SR-06 | No hardcoded or stored secrets; camera passwords held by DPAPI provider, referenced by name only | Partial: literal-secret guard and reference-only registry are tested. DPAPI provider **unverified on Windows** (TEST-WIN-002). | TEST-CFG-009, TEST-CFG-012, `test_cameras.py` persistence, `test_credentials.py` |
| SR-18 | Camera destinations restricted to approved private networks; checked before any contact | Met in software (config, registry, connection layer). **Network isolation is not met**: needs VLAN and firewall (OS/site). | `test_cameras.py` destination tests; `test_connection.py` re-check and zero-contact tests |
| SR-19 | Authentication failures never retried; retries bounded with backoff | Met | `test_connection.py` (auth no-retry, bounded attempts, backoff schedule) |
| SR-20 | Fail closed when a credential cannot be retrieved securely | Met (no transport call when credential unavailable) | `test_connection.py` credential test, `test_credentials.py` |
| SR-21 | Passwords never in config, logs, audit records, repr or command-line arguments | Met in software for repr, exceptions, logs and results. Command-line: no CLI accepts a password. | `test_credentials.py`, `test_connection.py` log test |
| SR-07 | Credentials and RTSP URL passwords never logged | Met (redaction filter on all handlers) | TEST-LOG-001, TEST-RED-001..003 |
| SR-08 | Logs are local only | Met (only file and console handlers) | TEST-LOG-001 |
| SR-09 | Recordings and logs restricted to owner | Met on POSIX; **Windows ACLs Planned** | TEST-PATH-003 (POSIX only). Windows: Phase 06 installer. |
| SR-10 | Path traversal and symlink escape blocked | Met | TEST-PATH-001, TEST-PATH-002 |
| SR-11 | Unknown configuration keys rejected (fail closed) | Met | TEST-CFG-003 |
| SR-12 | Continuous local operation without internet | Planned (Phase 03) | — |
| SR-13 | Protect evidence integrity (hashing, chain of custody) | Planned (Phase 05) | — |
| SR-14 | Authenticated, origin-checked controller API | **Partial (Phase 02B, branch `claude/phase-02b-runtime`)**: database-backed tokens (hash only, expiry, revocation, per-token rate limit and cooldown, audit events) behind the loopback API. **Not met for production**: no TLS or local IPC, any local process can reach the port, no identity provider. | `test_auth.py`, `test_api.py` |
| SR-15 | Camera data treated as untrusted input | Partial: registry validates all camera-supplied metadata and fields. Protocol response parsing not built. | `test_cameras.py` |
| SR-16 | Encryption at rest for recordings | Planned (Phase 03). Recommended interim: BitLocker on the recordings volume (operator action). | — |
| SR-17 | Dependency and supply-chain control (pinned, reviewed) | Planned. Phase 01 has zero dependencies. | — |

## Rules for all contributors (human or AI)
- Never commit `config/securevision.toml`, `.env*`, keys, certificates, recordings, evidence or logs (see `.gitignore`).
- Never print or log credentials, tokens or full RTSP URLs.
- Do not scan, probe or test any device or network not owned by the project and explicitly approved for testing.
- Do not modify router, firewall or switch settings. Do not disable security controls.
- Any new dependency needs a DECISION_LOG.md entry with its purpose and licence.
| SR-22 | Event integrity: security events are append-only and form a verifiable hash chain; an optional HMAC key is protected by DPAPI; a broken chain, missing key or mode change stops the runtime | **Met in software (Phase 02B)** for edits, deletes, reordering and truncation by a party without the key. **Limits**: a same-user process can unprotect the key; whole-file loss or rollback is not detected; no off-host anchor. DPAPI round trip verified once on Windows 11 (TEST-WIN-002). | `test_eventdb.py`, `test_keystore.py`, `test_runtime.py` |
| SR-23 | API tokens: random, shown once, only hashes stored, never logged; per-token failure limiting, never IP lockout | Met in software | `test_auth.py`, `test_commands.py` |
| SR-24 | All SQL is parameterised; corrupt, foreign, newer or tampered-schema databases are refused | Met (static AST check plus tests) | `test_db.py` |
| SR-25 | The runtime serves loopback only, uses TCP reachability only, and refuses to start with notifications enabled | Met in software | `test_runtime.py` |
| SR-26 | Events are never silently deleted; legacy JSONL import is dry-run capable and idempotent | Met. Unbounded growth is a known limit (no retention design yet) | `test_eventdb.py` |
| SR-27 | The local UI is disabled by default, loopback-only, on a port different from the API; no host setting exists | Met in software | `test_ui_runtime.py`, `test_config` |
| SR-28 | UI sessions are opaque random ids in HttpOnly SameSite=Strict cookies, in memory, with idle and absolute limits; no raw token in browser storage, URLs, responses or logs | Met in software. Manual check PASS for `HttpOnly`, `SameSite=Strict`, `Path=/`; `Secure` is false over plain HTTP by design; storage contents confirmation pending | `test_sessions.py`, `test_ui.py`, `test_ui_static.py`, manual |
| SR-29 | UI POSTs require allowed Origin, same-origin Fetch Metadata, JSON content type and CSRF token (logout); Host is validated; login failures are indistinguishable | Met in software | `test_ui.py` |
| SR-30 | Revoking, expiring or descoping a token ends its UI sessions on the next request | Met in software | `test_ui.py`, `test_ui_runtime.py` |
| SR-31 | UI pages use a strict CSP and render untrusted data with `textContent` only; no inline script, `innerHTML`, `eval`, web storage or external URL | Met (static scan plus tests). Browser: `document.cookie` hid `sv_session` (PASS); CSP and headers in a browser still **pending** | `test_ui_static.py` |
| SR-32 | UI has no TLS; any local process can reach the port. Not production authentication | **Open** (same limit as SR-14) | documented in `docs/UI_DASHBOARD.md` |
| SR-33 | The RTSP probe sends no credentials unless the camera challenges for Basic and `rtsp_allow_basic_auth` is true; a Digest challenge or Basic disabled sends nothing | Met in software (fake camera) | `test_rtsp.py` |
| SR-34 | Authentication failures are never retried; TCP retries stay bounded by `max_attempts` | Met in software | `test_rtsp.py` |
| SR-35 | RTSP responses are parsed strictly with size, header-count, CSeq and deadline limits; passwords never appear in config, URLs, logs, exceptions or test output | Met in software | `test_rtsp.py`, `test_rtsp_config.py` |
| SR-36 | Basic sends the password Base64-encoded in clear over plain RTSP, is off by default and not production-ready; Digest is not implemented; nothing verified on real hardware | **Open** (documented limit; isolated VLAN only) | `docs/RTSP_ADAPTER.md` |
| SR-37 | With media verification off (the default) the RTSP transport can never produce `operational` or `online`: an SDP with video is `rtsp_capable` and health `degraded`/`unverified`; the UI banners say no camera is verified operational on real hardware. With it on, see SR-38 | Met in software | `test_rtsp.py`, `test_rtsp_status.py`, `test_ui_static.py` |
| SR-38 | A camera is `operational` and `online` only after one structurally valid video frame was received over SETUP/PLAY; SDP-only, TCP-only, unsupported-codec and SETUP-refused results stay `rtsp_capable` or `tcp_reachable_only` (health `degraded`/`unverified`) | Met in software (fake camera only) | `test_rtsp_media.py` |
| SR-39 | Malformed RTP/NAL, sequence gaps, wrong payload type, timeouts and disconnects fail the check; examined packets, skipped media, frame size and time are capped; frames are never stored or decoded | Met in software | `test_rtsp_media.py` |
| SR-40 | Credentials are never retried after rejection (DESCRIBE or SETUP), never logged, never printed by the probe handle, and dropped when the probe ends; a control URL cannot point at another host | Met in software | `test_rtsp_media.py`, `test_rtsp.py` |
| SR-41 | Operational status has never been verified on real hardware; frames are not decoded; plain RTSP with no TLS; Digest unimplemented | **Open** (documented limits) | `docs/RTSP_ADAPTER.md` |
