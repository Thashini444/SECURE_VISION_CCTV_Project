# Phase 01 Security Review (performed at start of Phase 02, 2026-12-18)

Scope: the Phase 01 foundation (config, redaction, paths, logging, doctor). Method: targeted probes against the real code, then fixes with regression tests. Findings are tagged by enforcement layer:

- **[CFG]** enforced by configuration validation in this software. It limits what the software *accepts and does*. It does not stop other software, other users, or the network.
- **[OS]** must be enforced by the operating system, switch, router or firewall. This software cannot enforce it.

## Findings and status

| # | Area | Finding | Layer | Status |
|---|---|---|---|---|
| 1 | Config bypass | Unspecified IPv6 written in full (`0:0:0:0:0:0:0:0`) was accepted when `allow_lan_bind = true`. The check compared strings, not addresses. | CFG | **Fixed**: check by `is_unspecified`. Test: `test_unspecified_ipv6_written_in_full_is_rejected_even_with_lan_flag`. |
| 2 | Config bypass / SSRF | Notification hosts accepted IP literals such as `10.0.0.5`, which could direct outbound traffic to a LAN device. | CFG | **Fixed**: hostnames only. Test: `test_notification_ip_literal_rejected`. |
| 3 | Redaction | Passwords containing `/` or `@` in RTSP URLs were partly leaked (`rtsp://admin:pa/ss@host` left `pa/ss` visible). | CFG (logging) | **Fixed**: greedy match up to the last `@`. Test: `test_password_containing_slash_fully_masked`. |
| 4 | Redaction | JSON-style `"password": "value"` was not masked. | CFG (logging) | **Fixed**. Test: `test_json_style_secret_masked`. |
| 5 | Redaction | Exception tracebacks bypassed the redaction filter (the filter only rendered `record.msg`). | CFG (logging) | **Fixed**: tracebacks are formatted and redacted. Test: `test_traceback_text_is_redacted`. |
| 6 | Redaction | Redaction is pattern-based. A secret in an unrecognised format (for example a bare token with no key name) will not be masked. | CFG | **Open, accepted risk.** Mitigation is code discipline: never place secrets in log messages. |
| 7 | Path safety | Traversal and symlink escape are blocked by `resolve_within`. | CFG | Tested on POSIX only. |
| 8 | Windows paths | On Windows, NTFS **junctions** and mount points are not covered by the symlink test, and their resolution behaviour has not been verified. Case-insensitive comparison is expected but not verified. | CFG / OS | **Open, unverified on Windows.** |
| 9 | Localhost assumption | Binding to `127.0.0.1` stops remote hosts, but **any process or user on the controller can connect to it.** No authentication exists yet. | OS | **Partly addressed in Phase 02.** A loopback API with authentication, Host and Origin checks now exists as a foundation, with a test-only provider. Same-user access is **still open** (Phase 02 review C-02). SR-14 remains open for production. |
| 10 | Outbound allowlist | The allowlist checks the *name* in configuration. It does **not** check the IP a name resolves to. A hostname that resolves to a LAN address, DNS rebinding, or an HTTP redirect could still reach the LAN. | CFG (partial) / OS | **Open.** The Phase 04 sender must resolve, reject private/loopback results, pin the address, and refuse redirects. Egress must be restricted by the host firewall (OS). |
| 11 | Outbound allowlist | An allowed host can still receive data the operator did not intend. The allowlist limits *where*, not *what*. | CFG | **Open.** Payload policy belongs to Phase 04. |
| 12 | Dependencies | Phase 01 has zero third-party dependencies. | — | Met. |
| 13 | Python version | Requirement is 3.11+ (`tomllib`). Verified on the workspace's **Python 3.11 and 3.13** interpreters (79/79 tests). Windows Python is **not verified**. | — | Met in workspace; Windows open. |
| 14 | Mock provider | The config accepts `credential_provider = "mock"`, but the factory `build_provider` refuses it. The mismatch is intentional fail-closed behaviour, but the config should not advertise a value that cannot be used in production. | CFG | **Fixed in Phase 02.** `mock` removed from the config schema (`CREDENTIAL_PROVIDERS = ("dpapi",)`); the mock is injected only by tests. Tests: `ProductionMockBoundaryTests`, `test_phase02_security_review.py`. See D-022. |
| 15 | Enforcement overview | The **CCTV network isolation** (VLAN, no internet route, switch ACLs) and the **host firewall** are the real controls. The software's destination allowlist is a second, independent layer that limits what this software contacts. It is not network isolation. | OS | **Not implemented by this project.** Site/operator responsibility. |

## What configuration validation does NOT provide
- It does not isolate the camera network.
- It does not stop other software on the laptop from connecting to cameras.
- It does not protect the disk. BitLocker or equivalent is an OS control (SR-16).
- It does not verify that the router has no port forwarding. That needs the site owner.

## Decision
Phase 02 may proceed with offline development. No physical camera or external network is to be contacted until the open items above are either closed or explicitly accepted by the owner.
