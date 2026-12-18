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
| SR-14 | Authenticated, origin-checked controller API | Planned (Phase 02 API task, not yet built). Note: loopback binding alone does not authenticate local users. | — |
| SR-15 | Camera data treated as untrusted input | Partial: registry validates all camera-supplied metadata and fields. Protocol response parsing not built. | `test_cameras.py` |
| SR-16 | Encryption at rest for recordings | Planned (Phase 03). Recommended interim: BitLocker on the recordings volume (operator action). | — |
| SR-17 | Dependency and supply-chain control (pinned, reviewed) | Planned. Phase 01 has zero dependencies. | — |

## Rules for all contributors (human or AI)
- Never commit `config/securevision.toml`, `.env*`, keys, certificates, recordings, evidence or logs (see `.gitignore`).
- Never print or log credentials, tokens or full RTSP URLs.
- Do not scan, probe or test any device or network not owned by the project and explicitly approved for testing.
- Do not modify router, firewall or switch settings. Do not disable security controls.
- Any new dependency needs a DECISION_LOG.md entry with its purpose and licence.
