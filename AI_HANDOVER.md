# AI_HANDOVER

Read this first. It is the entry point for any AI or human continuing the work.

## Where things are
- Project root: `/home/claude/SecureVision`
- Source: `src/securevision/`; tests: `tests/`; config example: `config/securevision.example.toml`
- Control documents: `PROJECT_STATUS.md`, `ARCHITECTURE.md`, `SECURITY_REQUIREMENTS.md`, `DEVELOPMENT_ROADMAP.md`, `TEST_REGISTER.md`, `DECISION_LOG.md`, `AI_HANDOVER.md`, `README.md`
- Phase 01 security review: `docs/SECURITY_REVIEW_PHASE01.md`
- Phase 02 security review: `docs/SECURITY_REVIEW_PHASE02.md` (read before changing cameras, credentials, connection, health, events or API)
- API foundation: `docs/API_FOUNDATION.md`
- Windows and hardware checklist: `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md` (all items pending)
- Test evidence: `docs/TEST_EVIDENCE_PHASE02.txt`
- Git: repository on branch `main`, **no commits yet**. Run `git status` before changing anything.

## How to run
```bash
cd /home/claude/SecureVision
PYTHONPATH=src python3 -m unittest discover -s tests -t .          # 218 tests, all pass
PYTHONPATH=src python3 -m securevision doctor --config config/securevision.example.toml
```
Also verified on `/usr/bin/python3.11`. On Windows (PowerShell, **not yet run**): `$env:PYTHONPATH="src"; python -m unittest discover -s tests -t .`

## Current state
- Phase 01: complete, with security review and fixes.
- Phase 02 (offline): registry, credentials (DPAPI, unverified), staged connection manager, health monitor, security event foundation, loopback read-only API with a **test-only** auth provider. **218/218 tests pass** on 3.13 and 3.11.
- **Not implemented:** real RTSP/ONVIF client (only TCP reachability is shipped); wiring of API, monitor and events into the CLI or configuration; persistence of health; production authentication; TLS.
- **Not verified:** DPAPI and all Windows behaviour; real cameras; router, firewall and VLAN; any hardware.
- **Not authorised:** connecting to physical cameras, scanning, router or firewall changes, enabling internet connectivity, external services, notifications.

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
1. Obtain the owner's decision on the classification of Phase 02 and the gaps in `PROJECT_STATUS.md`.
2. For physical-camera testing: written approval, camera model and IP on an isolated VLAN, default credentials changed by the owner, and Windows 11 controller access. Then run the checklist.
3. Before the API is used beyond development: production identity design, TLS or local IPC, rate limiting (SR-14).

## Changed files in Phase 02 (cumulative)
New: `src/securevision/cameras.py`, `credentials.py`, `connection.py`, `health.py`, `events.py`, `api.py`, `datasource.py`; tests `test_cameras.py`, `test_credentials.py`, `test_connection.py`, `test_health.py`, `test_events.py`, `test_api.py`, `test_phase01_security_regressions.py`, `test_phase02_security_review.py`; docs `SECURITY_REVIEW_PHASE01.md`, `SECURITY_REVIEW_PHASE02.md`, `API_FOUNDATION.md`, `HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md`, `TEST_EVIDENCE_PHASE02.txt`.

Modified Phase 01 files (additive, tested): `config.py` (`[cameras]` section, mock removed, timeouts, bounds), `redaction.py`, `config/securevision.example.toml`, `PROJECT_STATUS.md`, `TEST_REGISTER.md`, `DECISION_LOG.md`, `SECURITY_REQUIREMENTS.md`, `DEVELOPMENT_ROADMAP.md`, `ARCHITECTURE.md`, `AI_HANDOVER.md`, `README.md`, `docs/WINDOWS_SETUP.md`, `docs/SECURITY_REVIEW_PHASE01.md`.

Phase 01 files unchanged: `__init__.py`, `__main__.py`, `paths.py`, `logging_setup.py`, `doctor.py`, `tests/test_config.py`, `tests/test_redaction_paths_logging.py`, `tests/test_doctor.py`, `pyproject.toml`, `.gitignore`.
