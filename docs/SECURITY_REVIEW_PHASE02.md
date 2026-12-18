# Phase 02 Security Review (offline)

Date: 2026-12-18. Scope: the Phase 02 code (`cameras`, `credentials`, `connection`, `health`, `events`, `api`, `datasource`) and the Phase 01 code it touches.

Method: targeted probes and tests against the real code. Where a defect was confirmed before the fix, the probe or failing test is recorded. Findings are tagged by enforcement layer:
- **[CFG]** enforced by this software's validation. It limits what the software accepts and does.
- **[OS]** must be enforced by the operating system, switch, router or firewall. This software cannot enforce it.
- **[PROC]** depends on the process or user model of the controller.

Configuration validation is not network isolation. It does not stop other software on the laptop, other local users, or a compromised camera network.

## A. Confirmed defects, fixed

| ID | Area | Defect | Evidence before fix | Fix | Regression test |
|---|---|---|---|---|---|
| F-01 | Credential refs (Windows) | `CON`, `NUL`, `COM1`, `LPT1` and similar were accepted. Windows resolves `CON.bin` to a console device, so a credential path could address a device. | Probe: `validate_credential_ref("CON")` accepted | Reserved device names rejected with or without extension; trailing dot rejected | `WindowsDeviceNameTests` |
| F-02 | Allowlist breadth | `10.0.0.0/8` (16.7M addresses) accepted as a camera network. | Probe: `parse_config` accepted `10.0.0.0/8` | IPv4 limited to /16–/30; IPv6 to /48–/120 | `AllowlistBreadthTests` |
| F-03 | IPv6 scope | Python classifies documentation ranges such as `2001:db8::/48` as private. They were accepted as a LAN allowlist. | Failing test `test_public_ipv6_network_rejected` before fix | Allowlist limited to unique-local `fc00::/7`; destinations outside it refused | `AllowlistBreadthTests`, `IpDestinationTests` |
| F-04 | IPv4-mapped IPv6 | `::ffff:a.b.c.d` was judged as IPv6, so a valid IPv4 camera under an IPv4 allowlist was refused, and a public IPv4 could hide inside an IPv6 allowlist entry. | Probe: `::ffff:192.168.10.21` refused under `192.168.10.0/24` | Normalise to the embedded IPv4 before every check; store the normalised address | `IpDestinationTests` |
| F-05 | Resource exhaustion | Camera count and registry file size were unbounded. | Probe: `MAX_CAMERAS` absent before fix | 256 cameras; 1 MiB file limit enforced before parsing; load refuses oversized files | `RegistryResourceTests` |
| F-06 | Registry race | Registry mutation was not serialised. | Code review (no lock) | RLock around all reads and writes | `test_concurrent_adds_are_consistent` (hardening, not shown to fail before fix) |
| F-07 | Stale destination | The destination was checked once, at the start of an attempt. A change mid-attempt was ignored. | Design review of Phase 02 draft | Checked before every stage; a changed endpoint or removed camera aborts | `test_destination_changed_mid_attempt_aborts`, `test_camera_removed_mid_attempt_aborts` |
| F-08 | Health vs removed camera | A camera removed during a poll still produced a health result. | Failing test `test_camera_removed_during_poll_is_skipped` before fix | Membership re-checked after each attempt; removed cameras produce no result | `PollingTests` |
| F-09 | Verify race | A disconnect during stream verification could still report the camera OPERATIONAL, with its handle already closed. | Design review and test `test_disconnect_during_verification_wins` | Final transition taken under the lock and re-checked | `CancellationAndShutdownTests` |
| F-10 | Handle leak | A handle obtained after cancellation or shutdown stayed open. | Design review | Handles stored under the lock; a closed or cancelled session closes the handle on store | `test_disconnect_during_authentication_closes_handle_on_store` |
| F-11 | Duplicate attempts | Concurrent requests for one camera could start parallel attempts. | Design review | One active session per camera; duplicates refused without contact | `DuplicateAndConcurrencyTests` (12 threads → 1 attempt) |
| F-12 | Mock in production config | `credential_provider = "mock"` was accepted by the schema (open item 14 from Phase 01). | Phase 01 review | `mock` removed from the schema; the factory refuses it; the mock is test-injected only | `ProductionMockBoundaryTests` |
| F-13 | Credential equality | `Credential` equality included the password, so comparison could depend on secret material. | Code review | Password excluded from comparison | `test_credential_equality_does_not_involve_password` |
| F-14 | Exception chaining (hardening) | DPAPI failures chained the underlying decoder exception. A decoder message can echo bytes. | Code review | `from None` on the secret path; static test checks the source | `SecretChainingTests` |
| F-15 | Transport exceptions | A transport exception could carry a URL with a password into results and logs. | Test `test_transport_exception_does_not_leak_its_message` | Exceptions reduced to class names before logging; results carry status only | `CredentialSafetyTests` |
| F-16 | Phase 01 redaction gaps | Fixed in Phase 01 review (slash and `@` in passwords, JSON-style secrets, tracebacks). Phase 02 added a `credential` key name. | See `SECURITY_REVIEW_PHASE01.md` | — | `test_phase01_security_regressions.py` |

Probe results for F-01, F-02 and F-04 were captured before the fix. F-03 and F-08 were confirmed by failing tests before the fix. The remainder are design-review findings, each with a test that fails if the fix is reverted.

Test-harness issues found during the run were corrected in the tests, not in the product: `http.client` always adds a Host header, so the missing-Host test uses a raw socket; and a static-guard token matched a docstring, which was reworded.

## B. Review questions, answered

| Question | Answer | Layer |
|---|---|---|
| IPv4 and IPv6 destination validation | Normalised; loopback, unspecified, multicast and link-local refused; allowlist must be inside the approved private range | CFG |
| IPv4-mapped IPv6 handling | Normalised to IPv4 before any check (F-04) | CFG |
| Loopback, link-local and multicast restrictions | Refused for both families; tested | CFG |
| Unauthorised registry modification | Re-validated on every load and every attempt. Same-user file edits are **not** prevented by software (see C-03) | CFG + OS |
| Overly broad camera allowlists | Bounded (F-02, F-03) | CFG |
| Credential reference path traversal | Separators, `..`, leading dots, trailing dots and reserved names refused; the store path is also contained with `resolve_within` | CFG |
| Windows path and junction risks | Reserved device names refused (F-01). **Junction and symlink behaviour on Windows is unverified** (C-05) | CFG / OS |
| Secret leakage through exceptions | Transport, provider and API exceptions reduced to class names; API 500s carry a fixed code; tested with secrets in the exception text | CFG |
| Resource exhaustion | Camera cap, file cap, event storage bounds, API concurrency limit (503), per-connection timeout, bounded evidence size, bounded retries and budget | CFG |
| Race conditions | Registry lock; manager lock and single-session rule; monitor lock; final-transition checks (F-06, F-09, F-11) | CFG |
| Authentication bypass | Authentication before routing; strict Bearer parsing; query-string tokens refused; constant-time digest comparison; deny by default; provider errors deny | CFG |
| Unsafe default configurations | Default auth provider denies everything; API cannot start without a provider; no API start from configuration; mock not selectable; cloud disabled; allowlist empty | CFG |

## C. Remaining limitations (not fixable offline, or accepted)

| ID | Limitation | Layer | Owner / next step |
|---|---|---|---|
| C-01 | The API has **no TLS**. It is safe only because it binds to loopback. | OS / PROC | Production needs TLS or a local IPC transport; decide in Phase 06 |
| C-02 | Any process or user on the controller can connect to the loopback API. Authentication is a token only. | OS / PROC | Windows per-user ACLs or a service identity; Phase 06 |
| C-03 | Registry integrity is not cryptographically protected. A same-user process can edit the file. Software re-validates content but cannot detect a well-formed malicious change. | OS | ACLs on the data directory (Phase 06); integrity MAC needs a key store (later) |
| C-04 | The event store is **not tamper-evident**. Anyone with write access can edit or delete records. | OS | Hash-chaining or off-host copies are a later control. Documented in `events.py` |
| C-05 | Windows behaviour is **unverified**: DPAPI, NTFS ACLs, junctions, symlink containment, file permissions, service behaviour. | — | TEST-WIN-002 to TEST-WIN-004 (see checklist) |
| C-06 | No production token issuance, rotation, revocation or identity provider. Only the test provider exists. | PROC | Phase 02 follow-up with owner approval of an identity design |
| C-07 | No rate limiting or lockout on repeated failed API authentication. | PROC | Required before any non-loopback exposure |
| C-08 | `http.server` is not hardened for hostile internet traffic. | OS / PROC | Loopback-only use keeps it local; it must not be exposed |
| C-09 | Python strings cannot be reliably zeroed. Passwords may persist in memory until garbage collection. | PROC | Accepted; minimise object lifetime |
| C-10 | Health and failure classification depend on transport signals. Connectivity monitoring cannot detect physical tampering (covering a lens, cutting a cable, opening an enclosure). | — | Physical tamper detection needs hardware sensors; not implemented |
| C-11 | Outbound notification hostnames are validated by name only. Resolved-address checks (DNS rebinding, redirects) are not yet implemented. | CFG / OS | Phase 04 sender must resolve, refuse private results and refuse redirects |
| C-12 | Camera network isolation (VLAN, no internet route, switch ACLs) and host firewall rules are not implemented or verified by this software. | OS | Site and operator responsibility; see checklist |
| C-13 | No automatic port forwarding exists in the code. A static guard checks for common mechanisms; it does not prove absence, and router settings are not verified. | OS | Router verification is a site check |
| C-14 | The API returns camera IP addresses to authenticated operators. The stream path and credential reference are withheld. | Accepted decision | Revisit if the API is ever exposed |
| C-15 | The camera protocol is not implemented. The only live transport is TCP reachability, which is not wired to any command. | — | Phase 02 follow-up after hardware approval |
| C-16 | Event ordering uses UTC timestamps. Clock changes on the controller can make ordering unreliable. | OS | NTP and clock-change alerting (later) |

## D. Static guards and their limits

`tests/test_phase02_security_review.py` checks that the source does not contain common port-mapping, outbound HTTP, cloud SDK or permissive-CORS identifiers, and that no wildcard bind literal appears. These are regression guards against accidental inclusion. They are not proof of absence, and they do not inspect dependencies or the operating system.
