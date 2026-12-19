# AI_HANDOVER

Read this first. It is the entry point for any AI or human continuing the work.

## Where things are
- Project root: `c:\Users\User\Documents\SecureVision` (Windows 11 controller). Earlier notes referred to `/home/claude/SecureVision`, the original Linux workspace.
- Source: `src/securevision/`; tests: `tests/`; config example: `config/securevision.example.toml`
- Control documents: `PROJECT_STATUS.md`, `ARCHITECTURE.md`, `SECURITY_REQUIREMENTS.md`, `DEVELOPMENT_ROADMAP.md`, `TEST_REGISTER.md`, `DECISION_LOG.md`, `AI_HANDOVER.md`, `README.md`
- Phase 01 security review: `docs/SECURITY_REVIEW_PHASE01.md`
- Phase 02 security review: `docs/SECURITY_REVIEW_PHASE02.md` (read before changing cameras, credentials, connection, health, events or API)
- API foundation: `docs/API_FOUNDATION.md`
- Windows and hardware checklist: `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md` (all items pending)
- Test evidence: `docs/TEST_EVIDENCE_PHASE02.txt`
- Git: branch `main`, remote `origin` = `https://github.com/Thashini444/SECURE_VISION_CCTV_Project.git`. **Current baseline: commit `bc4c022`** (`Track credential provider module`), on top of `42f95ba` (Phase 02 baseline import). Run `git status` before changing anything.
- `src/securevision/credentials.py` is tracked through a narrow `.gitignore` exception (`!src/securevision/credentials.py`); the broader `credentials*` pattern still ignores other credential files. Verified in a fresh clone.

## How to run
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -t .          # 218 tests, all pass
PYTHONPATH=src python3 -m securevision doctor --config config/securevision.example.toml
```
Also verified on `/usr/bin/python3.11` (Linux). On Windows (PowerShell), **run and passed** with Python 3.14.7: `$env:PYTHONPATH="$PWD\src"; python -m unittest discover -s tests -t .` gives 218 tests, OK, 4 skipped (POSIX-only); `python -m securevision doctor --config config\securevision.example.toml` passes 7/7. `doctor` creates `data/recordings` and `data/logs`, which are runtime-generated and ignored by Git.

## Current state
- Phase 01: complete, with security review and fixes.
- Phase 02 (offline): registry, credentials (DPAPI, unverified), staged connection manager, health monitor, security event foundation, loopback read-only API with a **test-only** auth provider. **218/218 tests pass** on Linux 3.13 and 3.11, and on Windows 11 with Python 3.14.7 (4 POSIX-only tests skipped).
- **Not implemented:** real RTSP/ONVIF client (only TCP reachability is shipped); wiring of API, monitor and events into the CLI or configuration; persistence of health; production authentication (the API uses a test-only provider); TLS.
- **Verified on Windows 11:** the offline suite and doctor only.
- **Not verified:** DPAPI itself; NTFS junctions, ACLs and firewall scope; Python 3.11 on Windows; real CCTV hardware (untested); router, firewall and VLAN.
- **Not authorised:** connecting to physical cameras, scanning, router or firewall changes, enabling internet connectivity, external services, notifications.

## Phase 05 (branch `feature/offline-rtsp-media-verification`, uncommitted until the owner reviews the diff)
`rtsp.py` now also does SETUP/PLAY/TEARDOWN (RTP interleaved on TCP, no UDP) behind `[cameras] rtsp_verify_media` (default off): `RtpPacket`/`parse_rtp`, `H264FrameVerifier` (structural frame check, nothing decoded or kept), `parse_video_track`, `resolve_control` (same host only). `Stage.OK` from `verify_stream` is returned in exactly one place, after `verifier.feed()` succeeds; a test enforces that. `operational`/`online` need a valid frame; SDP-only is `rtsp_capable`. `RtspTransport.probe_only` lets the manager re-probe a verified camera (`_Session.reusable`). `AUTH_FAILED` from SETUP/PLAY is final. Fake camera in `tests/fake_rtsp_camera.py` (127.0.0.1 only, fake credentials, filler-byte frames). Do not add Digest, UDP, recording, frame storage or a decoder without owner approval, and do not relax `validate_ip_destination`. See `docs/RTSP_ADAPTER.md`.

## Phase 04 (merged, PR #3)
`RtspTransport` OPTIONS/DESCRIBE probe, opt-in Basic auth, `rtsp_capable` status (D-044 to D-047).

## Phase 03 (merged, PR #2)
Local UI: `sessions.py` (in-memory `SessionStore`), `ui.py` (`UiApp`, `UiServer`, separate loopback listener reusing `ApiApp.route()`), `ui_static/` (HTML, CSS, plain JS), `[ui]` config, `ui_config` doctor check, `status:read` scope. Decisions D-039 to D-043; details in `docs/UI_DASHBOARD.md`. Do not loosen the token API's browser refusal. Never use `innerHTML` or web storage in `ui_static`. On Windows, drain small unread POST bodies before closing or the client sees a reset.
Manual browser verification is partly done (results and pending items in `docs/UI_DASHBOARD.md` and `TEST_REGISTER.md`). Do not mark CSP/header, storage, live-revocation or UI-disabled browser checks as passed until the operator reports them. A temporary session value was once exposed in a screenshot and handled (revoked, stopped, removed); never record cookie, token or token-id values.

## Phase 02B (branch `claude/phase-02b-runtime`, uncommitted until the owner reviews the diff)
Owner decisions (DECISION_LOG D-034 to D-038): hash chain with optional DPAPI HMAC key; registry stays JSON; per-token rate limiting only (no IP lockout); TCP reachability only.
- `db.py` SQLite layer (parameterised SQL only, fail closed, append-only triggers). `keystore.py` DPAPI key. `eventdb.py` chained event store, `LifecycleLog`, JSONL import. `healthdb.py` health persistence. `auth.py` `TokenService` (an `AuthProvider`). `runtime.py` composition, startup unwind, single instance. `commands.py` CLI handlers.
- CLI: `init`, `run`, `status`, `stop`, `token create|list|revoke`, `events verify`, `events import-jsonl [--dry-run]`. First run: `init` (creates the DB and, in hmac mode, the DPAPI key; `run` never creates a key). Tokens are shown once.
- The old `EventStore` (JSONL) is unchanged and still used by older tests. The runtime uses `SqliteEventStore`.
- The Windows flake in `test_api.ServerLimitTests.test_saturated_server_answers_503_without_queueing` (also present on `main`) was fixed in the test only (the client no longer sends a request before reading the 503); production API behaviour is unchanged. See `TEST_REGISTER.md`.
- Limits to keep stating: no TLS or IPC; same-user processes can read the key and reach the port; whole-file rollback is undetected; events only grow; cooldown state is in memory; no RTSP/ONVIF; no camera ever contacted.

## Key modules (Phase 02)
- `cameras.py`: `build_camera` is the single validation path. `CameraRegistry` is lock-protected. IPv4 allowlist must be /16–/30; IPv6 must be inside `fc00::/7`; IPv4-mapped addresses are normalised.
- `credentials.py`: `CredentialProvider`; `MockCredentialProvider` (tests only, injected); `DpapiCredentialProvider` (Windows, **unverified**); `build_provider` accepts only `dpapi`.
- `connection.py`: `CameraConnectionManager`. Stages are TCP, then RTSP authentication, then stream verification. Only stream verification yields OPERATIONAL. Authentication is never retried. The manager does not write registry health.
- `health.py`: `CameraHealthMonitor` is the **sole writer** of health. It classifies failures; it never classifies a connection failure alone as a confirmed attack. `HealthMonitorService` runs polling on a background thread with a stop event.
- `events.py`: `SecurityEvent` with observation, suspected threat and confirmed incident classes. Confirmation is only possible from a suspected threat with a named operator. `EventStore` is bounded and rotating, and is **not tamper-evident**.
- `api.py` and `datasource.py`: read-only loopback API; responses use field whitelists; credential references and stream paths are never served.

## Rules to keep
1. Preserve existing work. Do not overwrite; extend.
2. No hardcoded secrets. Camera passwords only via the credential provider. Config holds names, never values. Never write passwords into config, logs, audit records or command-line arguments.
3. No public exposure, no router changes, no security-control changes without explicit approval.
4. No cloud storage of footage (config-enforced).
5. Never fabricate test results. Record only what was actually run in `TEST_REGISTER.md`. Mark unverified code as unverified. Never claim Windows verification or production authentication readiness.
6. Do not contact devices or networks that are not owned and explicitly approved for testing.
7. Any new dependency: add a DECISION_LOG entry first. Standard library only so far.
8. Commit only when the user asks.
9. Configuration checks are not network isolation. Do not describe them as such.
10. Failure classes must not be presented as confirmed incidents. A connection failure is at most a suspected threat, and only where a previously verified camera fails authentication.

## Open items
- `docs/SECURITY_REVIEW_PHASE02.md` section C (C-01 to C-16).
- `docs/SECURITY_REVIEW_PHASE01.md` items 6, 8, 9, 10, 11. Item 10 (resolved-IP checks for outbound hosts) must close before the Phase 04 sender is written. Item 14 is resolved.

## Next action for the next session
1. Obtain the owner's decision on the classification of Phase 02 and the gaps in `PROJECT_STATUS.md`. The baseline (`bc4c022`) is committed and verified; do not treat it as production-ready.
2. For physical-camera testing: written approval, camera model and IP on an isolated VLAN, default credentials changed by the owner, and Windows 11 controller access. Then run the checklist.
3. Before the API is used beyond development: TLS or local IPC and a production identity design (SR-14). Rate limiting per token exists on the Phase 02B branch.
4. Phase 02B review: show the diff and test report to the owner; merge only on approval.

## Changed files in Phase 02 (cumulative)
New: `src/securevision/cameras.py`, `credentials.py`, `connection.py`, `health.py`, `events.py`, `api.py`, `datasource.py`; tests `test_cameras.py`, `test_credentials.py`, `test_connection.py`, `test_health.py`, `test_events.py`, `test_api.py`, `test_phase01_security_regressions.py`, `test_phase02_security_review.py`; docs `SECURITY_REVIEW_PHASE01.md`, `SECURITY_REVIEW_PHASE02.md`, `API_FOUNDATION.md`, `HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md`, `TEST_EVIDENCE_PHASE02.txt`.

Modified Phase 01 files (additive, tested): `config.py` (`[cameras]` section, mock removed, timeouts, bounds), `redaction.py`, `config/securevision.example.toml`, `PROJECT_STATUS.md`, `TEST_REGISTER.md`, `DECISION_LOG.md`, `SECURITY_REQUIREMENTS.md`, `DEVELOPMENT_ROADMAP.md`, `ARCHITECTURE.md`, `AI_HANDOVER.md`, `README.md`, `docs/WINDOWS_SETUP.md`, `docs/SECURITY_REVIEW_PHASE01.md`.

Phase 01 files unchanged: `__init__.py`, `__main__.py`, `paths.py`, `logging_setup.py`, `doctor.py`, `tests/test_config.py`, `tests/test_redaction_paths_logging.py`, `tests/test_doctor.py`, `pyproject.toml`, `.gitignore`.
