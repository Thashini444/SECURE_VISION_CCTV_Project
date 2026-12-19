# DEVELOPMENT_ROADMAP

Each phase ends with a checkpoint: tests recorded in TEST_REGISTER.md, a PROJECT_STATUS.md update and an approval gate for anything touching real hardware or networks.

## Phase 01 — Project Foundation — **Complete (workspace only)**
- Project structure, secure configuration, redacted logging, path safety, doctor command, control documents, security review.
- Exit criteria: unit tests pass; doctor passes on example config; insecure config fails. **Met.**
- Blockers carried forward: no hardware, no Windows 11 controller.

## Phase 02 — Secure Camera Connectivity — **Offline development substantially complete; hardware acceptance pending**
Delivered offline (218 tests):
- Camera registry (no secrets), destination allowlist, credential references.
- Credential provider interface; DPAPI provider (unverified on Windows); mock injected in tests only.
- Staged connection manager: TCP reachability → RTSP authentication → stream verification. Only verified streams are OPERATIONAL.
- Health monitoring with explicit states, thresholds, recovery detection and tamper-suspicion boundaries.
- Security event foundation with observation, suspected-threat and confirmed-incident classes.
- Loopback-only, read-only API foundation with a test-only authentication provider.
- Phase 02 security review and verification checklist.

Not delivered (carried forward):
- Real RTSP and ONVIF client. Phases 04-05 add an offline RTSP probe (OPTIONS/DESCRIBE, then opt-in SETUP/PLAY and one structurally valid H.264 frame before `operational`), tested only against a fake camera. Digest authentication, UDP/RTCP, frame decoding, ONVIF, TLS and real-hardware verification remain undone.
- Wiring of monitor, events and API into the CLI or configuration. Health persistence.
- Production authentication, TLS, rate limiting (SR-14).

Hardware and Windows acceptance: **PENDING**, per `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md`.

Entry gate for hardware work: written owner approval naming the camera(s), IP, isolated VLAN, owner-changed default credentials, and Windows controller access.

## Phase 03 — Local Recording and Retention
- Segmented local recording, retention enforcement, disk-space guard, behaviour when internet is down.
- Encryption-at-rest decision (see DECISION_LOG.md).
- Depends on Phase 02 hardware acceptance for live streams.

## Phase 04 — Notifications (restricted outbound)
- HTTPS-only sender restricted to allowlisted hosts, queued offline, retry with backoff, no footage attached by default.
- Must close security review item 10 (resolved-IP and redirect checks) first.

## Phase 05 — Event Detection and Evidence
- Local motion or event detection; evidence export with SHA-256 manifest and chain-of-custody log.
- Event store integrity controls beyond rotation (Phase 02 review C-04) are decided here.

## Phase 06 — Windows 11 Hardening and Installation
- Windows service, NTFS ACL configuration, firewall rules that block inbound by default, installer, update procedure.
- Production API transport (TLS or local IPC) and production identity are decided here.
- Entry gate: access to a Windows 11 controller.

## Phase 07 — Validation and Handover
- End-to-end tests on approved hardware, independent security review, operator documentation.
