# PROJECT_STATUS

Last updated: 2026-12-18 (Phase 02 — Secure Camera Connectivity, offline development, continuation pass)

## Overall state
- Phase 01 (Project Foundation): **complete**, reviewed and hardened (`docs/SECURITY_REVIEW_PHASE01.md`).
- Phase 02 (Secure Camera Connectivity): **offline development substantially implemented; not classified as "PHASE 02 OFFLINE IMPLEMENTATION COMPLETE"** because the remaining items below are not implemented. That classification needs the owner's decision. No physical camera, external network, router, firewall or external service was touched.
- Production readiness: **not ready**. No CCTV hardware. Windows 11 **not tested**. No production authentication. No separate independent security review.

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
- **218 of 218 unit tests pass** on Python 3.13.18 and Python 3.11.18 (workspace interpreters). Exit code 0. No skips in the runs recorded in `docs/TEST_EVIDENCE_PHASE02.txt`.
- Tests were run on Linux only. Windows-specific tests are not yet run on Windows.
- Details in `TEST_REGISTER.md`.

## Not implemented (must stay visible)
1. **RTSP and ONVIF protocol handling.** The shipped transport is a TCP reachability probe only. Stages for RTSP authentication and stream verification exist in the state model and are tested with injected transports, but no real camera protocol client exists. Nothing can reach OPERATIONAL on real hardware yet.
2. **Wiring.** The API, health monitor and event store are not started from configuration or a CLI command.
3. **Health and events are not persisted** across restarts. Events are written to a local JSON Lines store that is not tamper-evident.
4. **Production authentication**, token lifecycle, TLS, rate limiting (SR-14 remains open).
5. Windows Credential Manager (a second provider). DPAPI is the chosen production provider.
6. Recording, retention, detection, notification sender, evidence handling (Phases 03–05).
7. Installer and Windows ACL hardening (Phase 06).

## Blockers and gaps
1. **No CCTV hardware.** Connectivity has only been exercised with fake transports and a closed loopback port. Physical-camera work needs written approval, a named camera on an isolated VLAN, and default credentials changed by the owner.
2. **No Windows 11 controller.** DPAPI, ACLs, junctions and Windows path handling are **unverified**. See `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md`.
3. **Router, firewall and VLAN enforcement are not verified.** Software allowlists are a second layer only. Site responsibility.
4. **Open security items**: see `docs/SECURITY_REVIEW_PHASE02.md` section C (C-01 to C-16) and `docs/SECURITY_REVIEW_PHASE01.md` items 6, 8, 9, 10, 11.
5. **Git commit not made.** Commits only on request.

## Decision needed from the owner
(a) Whether the offline scope in the continuation specification is satisfied with the staged model and the unimplemented RTSP client deferred to a later step, which would allow the classification "PHASE 02 OFFLINE IMPLEMENTATION COMPLETE"; or (b) which of the gaps above must be closed first.
(c) Written approval for physical-camera testing, including camera IP, lab VLAN and Windows controller access.

## Next checkpoint
Awaiting the decisions above. Nothing further is authorised beyond offline work.
