# PROJECT_STATUS

Last updated: 2026-12-18 (Phase 02 — Secure Camera Connectivity, offline development; baseline verified on Windows 11)

## Current baseline
- Commit **`bc4c022`** (`Track credential provider module`) on `main`, pushed to origin. Parent: `42f95ba` (Phase 02 baseline import).
- `src/securevision/credentials.py` was previously excluded by the `credentials*` pattern in `.gitignore`. A narrow exception (`!src/securevision/credentials.py`) now tracks it. Other credential-named files stay ignored.
- Verified in a **fresh clone** of the GitHub repository: the file exists, `securevision.credentials` imports, the full suite passes (218 tests, OK, 4 skipped), and a secret scan found only dummy test values and documentation comments.

## Phase 04 Offline RTSP adapter and fake camera (branch `feature/offline-rtsp-adapter`, **uncommitted, awaiting review**)
`RtspTransport` (OPTIONS and DESCRIBE read-only probe, opt-in Basic auth, no Digest, no SETUP/PLAY, no media) behind the existing `Transport` interface, off by default (`[cameras] transport`). Best result is `rtsp_capable` (SDP advertises video): health `degraded`/`unverified`, never `online`, and `operational` is reserved for a future SETUP/PLAY/frame-receive phase. Basic sends the password in clear over plain RTSP and is not production-ready. Tested only against a fake camera on 127.0.0.1. 513 tests on Python 3.13.15 and 3.14.7, `OK (skipped=7)`; doctor 13/13. Dashboard and login banners updated. See `docs/RTSP_ADAPTER.md`, D-044 to D-047.

## Phase 03 Local login page and read-only dashboard (branch `claude/phase-03-local-ui`, **uncommitted, awaiting review**)
Optional loopback UI on port 8444, disabled by default (`[ui] enabled`). Sign-in with an existing API token, in-memory sessions (15 min idle, 8 h absolute), read-only dashboard, strict CSP. See `docs/UI_DASHBOARD.md` and D-039 to D-043. 449 tests on Python 3.13.15 and 3.14.7, `OK (skipped=7)`; doctor 12/12. Manual Windows browser check done on 2026-12-18: login, dashboard, logout, generic error, and cookie flags (`HttpOnly`, `SameSite=Strict`, `Path=/`) PASS. Still pending: CSP and security headers in the browser, storage contents confirmation, live revocation and UI-disabled in a browser. Real 15-minute and 8-hour expiry are unit-test only. One security-handling incident (screenshot exposed a temporary session value; token revoked, runtime stopped, test data removed; see `docs/UI_DASHBOARD.md`). No TLS; not production authentication.

## Phase 02B Integrated Runtime (branch `claude/phase-02b-runtime`, **uncommitted, awaiting review**)
Built on the `430ee15` baseline. `main` is unchanged.
- SQLite persistence (events, health, token metadata, lifecycle records) with migrations, append-only triggers and fail-closed opening (`db.py`).
- Event hash chain with optional HMAC key protected by DPAPI; `events verify`; idempotent, dry-run capable JSONL import (`eventdb.py`, `keystore.py`).
- Health persistence with restore (history restored, state reported UNKNOWN until a real poll) (`healthdb.py`, `health.py`).
- Token authentication with expiry, revocation, per-token rate limiting and audit events (`auth.py`).
- Integrated runtime with safe startup, unwinding and shutdown, single-instance state file and stop request (`runtime.py`).
- CLI: `init`, `run`, `status`, `stop`, `token create|list|revoke`, `events verify`, `events import-jsonl` (`commands.py`, `__main__.py`). `doctor` gained database, chain, loopback and runtime-state checks.
- **Unchanged and still true:** TCP reachability only (no RTSP, ONVIF, Basic or Digest); no physical camera contacted; no TLS; not production authentication; camera registry still JSON.
- **TEST-WIN-002 passed** (DPAPI round trip with synthetic values on this Windows 11 controller). ACLs, service accounts and junction behaviour remain unverified.

## Overall state
- Phase 01 (Project Foundation): **complete**, reviewed and hardened (`docs/SECURITY_REVIEW_PHASE01.md`).
- Phase 02 (Secure Camera Connectivity): **offline development substantially implemented; not classified as "PHASE 02 OFFLINE IMPLEMENTATION COMPLETE"** because the remaining items below are not implemented. That classification needs the owner's decision. No physical camera, external network, router, firewall or external service was touched.
- Production readiness: **not ready**. No CCTV hardware. No production authentication. No separate independent security review.
- Windows 11: the offline test suite and `doctor` have been **run on the local controller** (Python 3.14.7). The DPAPI round trip passed once with synthetic values (TEST-WIN-002); NTFS junction behaviour, ACLs, service accounts and firewall scope remain unverified. See `TEST_REGISTER.md`.

## Implemented (offline)
| Area | Status | Evidence |
|---|---|---|
| Phase 01 security review and fixes | Done. Item 14 (mock in config) resolved by removing `mock` from the schema | `docs/SECURITY_REVIEW_PHASE01.md`, `test_phase01_security_regressions.py` |
| Production mock boundary | Done. `mock` is refused by config and factory; mock is injected in tests only | `test_phase02_security_review.py` |
| Camera registry, destination allowlist, validation, bounded file size | Done | `cameras.py`, `test_cameras.py`, `test_phase02_security_review.py` |
| Credential abstraction; DPAPI provider | Implemented. **DPAPI unverified on Windows** | `credentials.py`, `test_credentials.py` |
| Connection manager: explicit states, staged verification, cancellation, timeouts, duplicate prevention, shutdown | Done with injected transports | `connection.py`, `test_connection.py` |
| Health monitoring: states, failure classes, thresholds, recovery, cooldowns, duplicate suppression, safe start/stop | Done; in-memory only | `health.py`, `test_health.py` |
| Security event foundation: IDs, classification, verification, lifecycle, bounded rotating store | Done; not tamper-evident | `events.py`, `test_events.py` |
| Local read-only API (loopback, authentication before data, deny-by-default scopes, Host and Origin checks, limits) | Done as foundation; **test auth provider only** | `api.py`, `datasource.py`, `test_api.py`, `docs/API_FOUNDATION.md` |
| Security review of Phase 02 | Done; defects fixed and tested; remaining limitations listed | `docs/SECURITY_REVIEW_PHASE02.md` |
| Verification checklist for Windows and hardware | Written; **every item PENDING** | `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md` |

## Test status
- **Phase 02B branch (2026-12-18, Windows 11):** 359 tests. Python 3.13.15 and 3.14.7: `OK (skipped=7)`, three full runs each. Skips: 4 POSIX-only plus 3 off-Windows DPAPI tests. A pre-existing Windows flake in `test_api.ServerLimitTests.test_saturated_server_answers_503_without_queueing` (`WinError 10053`, also on untouched `main`) was fixed in the test only; see `TEST_REGISTER.md`.
- **Windows 11, Python 3.14.7 (2026-12-18):** `Ran 218 tests`, `OK (skipped=4)`. The 4 skips are POSIX-only tests (symlink and directory-mode checks). Doctor on the example config: **7/7 checks passed**, exit 0. Run from the working copy and again from a fresh clone of `bc4c022`.
- **Linux workspace:** 218 of 218 pass on Python 3.13.18 and Python 3.11.18 with no skips (`docs/TEST_EVIDENCE_PHASE02.txt`). Python 3.11 (the declared minimum) has not been run on Windows.
- Windows-only behaviour that the suite does not exercise (DPAPI round trip, junctions, ACLs) is not covered by these results.
- Details in `TEST_REGISTER.md`.

## Not implemented (must stay visible)
1. **Real RTSP and ONVIF support is unimplemented.** The shipped transport is a TCP reachability probe only. Stages for RTSP authentication and stream verification exist in the state model and are tested with injected transports, but no real camera protocol client exists. Nothing can reach OPERATIONAL on real hardware yet.
2. **Wiring** (resolved on the Phase 02B branch, not yet merged): `run` starts the API, monitor and event store from configuration.
3. **Persistence** (resolved on the Phase 02B branch, not yet merged): SQLite health and hash-chained events. Events are tamper-evident only against a party without the HMAC key (see SR-22 limits). No retention design yet; the store only grows.
4. **Production authentication is unimplemented.** Phase 02B adds database tokens with expiry, revocation and per-token rate limiting, but there is no TLS or local IPC, no identity provider, and any local process can reach the loopback port (SR-14 remains open). The test-only provider is still used by the Phase 02 API tests.
5. Windows Credential Manager (a second provider). DPAPI is the chosen production provider.
6. Recording, retention, detection, notification sender, evidence handling (Phases 03–05).
7. Installer and Windows ACL hardening (Phase 06).

## Blockers and gaps
1. **No CCTV hardware.** Connectivity has only been exercised with fake transports and a closed loopback port. Physical-camera work needs written approval, a named camera on an isolated VLAN, and default credentials changed by the owner.
2. **Windows verification is partial.** The suite and doctor pass on Windows 11, but **DPAPI, ACLs, junctions and Windows path handling are still unverified**. See `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md`.
3. **Router, firewall and VLAN enforcement are not verified.** Software allowlists are a second layer only. Site responsibility.
4. **Open security items**: see `docs/SECURITY_REVIEW_PHASE02.md` section C (C-01 to C-16) and `docs/SECURITY_REVIEW_PHASE01.md` items 6, 8, 9, 10, 11.
5. **Git:** baseline committed and pushed (`bc4c022`). Further commits only on request.
6. **Runtime-generated directories.** `data/recordings` and `data/logs` are created locally by `doctor`. They are ignored by Git (`data/` in `.gitignore`) and are not part of the repository.

## Decision needed from the owner
(a) Whether the offline scope in the continuation specification is satisfied with the staged model and the unimplemented RTSP client deferred to a later step, which would allow the classification "PHASE 02 OFFLINE IMPLEMENTATION COMPLETE"; or (b) which of the gaps above must be closed first.
(c) Written approval for physical-camera testing, including camera IP, lab VLAN and Windows controller access.

## Next checkpoint
Awaiting the decisions above. Nothing further is authorised beyond offline work. No login, RTSP, database or dashboard work has been started.
