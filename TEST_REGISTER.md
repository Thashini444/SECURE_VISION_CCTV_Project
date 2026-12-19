# TEST_REGISTER

Environment for the Phase 01 and Phase 02 results below: Linux workspace, Python 3.13.18, Node 22.23.5 (not used in Phase 01). Those runs were not on Windows 11 (see "Windows 11 baseline verification" below). No CCTV hardware or network was touched.

## Phase 01 results (run 2026-12-18)

| ID | Test | Result | Evidence |
|---|---|---|---|
| TEST-CFG-001 | Example config loads with secure defaults | PASS | `test_example_config_loads_with_secure_defaults` |
| TEST-CFG-002 | Empty config defaults to loopback and 30-day retention | PASS | `test_empty_mapping_uses_defaults` |
| TEST-CFG-004 | Wildcard bind (`0.0.0.0`, `::`, empty) rejected | PASS | `test_wildcard_bind_rejected` |
| TEST-CFG-005 | Public IP rejected even with LAN flag | PASS | `test_public_ip_rejected_even_with_lan_flag` |
| TEST-CFG-006 | Private LAN IP rejected without explicit flag | PASS | `test_lan_ip_requires_explicit_flag` |
| TEST-CFG-007 | Private LAN IP accepted with explicit flag | PASS | `test_lan_ip_requires_explicit_flag` |
| TEST-CFG-003 | Unknown keys and sections rejected | PASS | `test_unknown_keys_and_sections_rejected` |
| TEST-CFG-008 | `cloud_storage_enabled = true` rejected | PASS | `test_cloud_storage_cannot_be_enabled` |
| TEST-CFG-009 | Literal secret-looking keys rejected | PASS | `test_literal_secrets_rejected` |
| TEST-CFG-012 | `*_env` reference passes secret guard; schema rejects it while no secret slots exist | PASS | `test_secret_env_reference_allowed_by_secret_check` |
| TEST-CFG-013 | Env-style name validation | PASS | `test_secret_env_reference_must_be_env_style` |
| TEST-CFG-014 | Retention bounds 1–365 and type checks | PASS | `test_retention_bounds` |
| TEST-CFG-010 | Notifications require allowlist when enabled | PASS | `test_notifications_require_allowlist_when_enabled` |
| TEST-CFG-011 | Notification host validation (no wildcards, schemes, ports, paths) | PASS | `test_notification_hosts_validated` |
| TEST-CFG-015 | Missing and malformed TOML handled | PASS | `test_missing_and_malformed_files` |
| TEST-RED-001 | URL credentials masked | PASS | `test_url_credentials_masked` |
| TEST-RED-002 | key=value secrets masked; non-secret fields preserved | PASS | `test_key_value_secrets_masked` |
| TEST-RED-003 | Authorization header masked; plain text untouched | PASS | `test_authorization_header_masked`, `test_plain_text_untouched` |
| TEST-LOG-001 | File log redacted; only local handlers attached | PASS | `test_file_log_is_redacted_and_local` |
| TEST-PATH-001 | `..` and absolute path escape rejected | PASS | `test_traversal_rejected` |
| TEST-PATH-002 | Symlink escape rejected | PASS | `test_symlink_escape_rejected` (skipped on Windows) |
| TEST-PATH-003 | Private directory is mode 0700 (POSIX) | PASS | `test_private_dir_permissions_posix` (skipped on Windows) |
| TEST-DOC-001 | Doctor passes on example config (7/7) | PASS | `python -m securevision doctor --config config/securevision.example.toml` → exit 0 |
| TEST-DOC-002 | Doctor fails on wildcard-bind config | PASS (failure correctly reported) | Exit 1, `[FAIL] config_valid` |
| TEST-DOC-003 | Doctor test suite | PASS | `test_doctor.py` (2 tests) |
| TEST-BUILD-001 | Full unit suite | **24 of 24 PASS** | `python -m unittest discover -s tests -t .` → OK |

## Not yet run (blocked)
| ID | Test | Blocker |
|---|---|---|
| TEST-WIN-001 | Full suite and doctor on Windows 11 | No Windows 11 controller |
| TEST-NET-001 | Verify router/firewall blocks inbound to controller | No router access; not authorised |
| TEST-CAM-001 | Camera discovery / RTSP probe | No approved camera or lab VLAN |
| TEST-DEP-001 | Dependency audit | No third-party dependencies in Phase 01 |

## Defects found and fixed during Phase 01
- `tests/` not importable as a package → added `tests/__init__.py`.
- Test expected `*_env` keys to be accepted by the schema, but the strict schema (correctly) has no secret slots yet → corrected the test to assert the actual intended behaviour (secret guard accepts `*_env`; schema rejects unknown keys). No validator weakening.

## Phase 02 results (run 2026-12-18, offline only)

Environment: Linux workspace, Python 3.13.18 and Python 3.11 (`/usr/bin/python3.11`). No camera, router, firewall or external network was contacted.

### Full suite
| ID | Test | Result |
|---|---|---|
| TEST-BUILD-002 | Full suite, Python 3.13 | **79 of 79 PASS** |
| TEST-BUILD-003 | Full suite, Python 3.11 (declared floor) | **79 of 79 PASS** |
| TEST-SYN-001 | AST parse with `feature_version=(3,11)` for all source and tests | PASS |
| TEST-DOC-004 | Doctor on example config after `[cameras]` added | PASS (7/7) |

### Phase 01 security regressions (`test_phase01_security_regressions.py`, 15 tests)
| ID | Finding | Result |
|---|---|---|
| TEST-SEC-001 | Full-form unspecified IPv6 rejected even with LAN flag (finding 1) | PASS. Probed before fix: **accepted**. |
| TEST-SEC-002 | IP literal rejected as notification host (finding 2) | PASS. Probed before fix: **accepted**. |
| TEST-SEC-003 | Password with `/` and `@` fully masked in URL (finding 3) | PASS. Probed before fix: partial leak. |
| TEST-SEC-004 | JSON-style secret masked (finding 4) | PASS. Probed before fix: **not masked**. |
| TEST-SEC-005 | Traceback content redacted (finding 5) | PASS |
| TEST-SEC-006 | `[cameras]` rejects public, loopback, zero-prefix and overly small networks | PASS |
| TEST-SEC-007 | Unknown `credential_provider` rejected; timing bounds enforced | PASS |

### Camera registry (`test_cameras.py`, 19 tests)
Destination policy (approved, outside-network, public/loopback/special, malformed), duplicate IDs, invalid IDs, embedded credentials and URLs in paths/names/refs, port and health validation, update and immutability of `camera_id`/`created_at`, health timestamps, atomic persistence, **tampered registry file with unapproved IP rejected on load**, corrupt and wrong-schema files, duplicate records in file. **All PASS.**

### Credential providers (`test_credentials.py`, 9 tests)
Mock provider returns the right credential; unknown and malformed refs fail closed; password absent from `repr`, `str`, f-strings and exceptions; credential immutable; DPAPI refuses to run off Windows; `build_provider` refuses `mock`, unknown and empty names. **All PASS.**

### Connection manager (`test_connection.py`, 12 tests)
Success on first attempt; bounded retries with exponential backoff (sleep schedule `[0.5, 1.0]` for 3 attempts); success on later attempt; timeout status; **authentication failure never retried**; disabled camera never contacted; missing credential fails closed with **zero transport calls**; **destination re-checked at connection time** (policy narrowed after registration → zero transport calls); unknown camera; password absent from results and logs; backoff schedule capped; loopback TCP probe. **All PASS.**

### Not yet run (blocked)
| ID | Test | Blocker |
|---|---|---|
| TEST-WIN-002 | DPAPI store/get round-trip on Windows 11 | No Windows 11 controller. **DPAPI code is unverified.** |
| TEST-WIN-003 | Full suite and doctor on Windows 11 | No Windows 11 controller |
| TEST-WIN-004 | Windows path behaviour: junctions, case-insensitive containment | No Windows 11 controller |
| TEST-CAM-002 | RTSP/TCP reachability against an approved lab camera | Physical-camera approval not given |
| TEST-NET-002 | Verify VLAN isolation and host firewall rules | Site access and approval not given |
| TEST-API-001 | Controller API authentication and origin checks | API not built (Phase 02 later task) |

### Defects found and fixed during Phase 02 work
- `credential_provider` matched the secret-key guard (substring `credential`), so a valid setting would have been rejected. Fixed with an explicit non-secret key list. Found by code review before tests.
- Network-size check in `_validate_allowed_networks` had an operator-precedence error. Rewritten explicitly.
- JSON redaction replacement emitted a stray backslash. Found by probing output. Fixed.
- Test helper `make_manager` had a convoluted registration path. Simplified before running.

## Phase 02 (offline) — results recorded 2026-12-18

Command: `PYTHONPATH=src python3 -m unittest discover -s tests -t . -v`

| Interpreter | Result | Exit |
|---|---|---|
| Python 3.13.18 (Linux workspace) | Ran 218 tests — OK | 0 |
| Python 3.11.18 (`/usr/bin/python3.11`, Linux workspace) | Ran 218 tests — OK | 0 |
| Doctor on example config (3.13) | 7/7 checks passed | 0 |

Full output: `docs/TEST_EVIDENCE_PHASE02.txt`. Counts above are taken from the unittest summary line, not from grepping verbose output.

Test modules and their scope (offline; no hardware or network contact):
- `test_cameras.py`, `test_credentials.py`, `test_connection.py`, `test_health.py`, `test_events.py`, `test_api.py`, `test_phase01_security_regressions.py`, `test_phase02_security_review.py`, plus the Phase 01 suites.
- API tests use a loopback server on an ephemeral port. The only socket contact beyond that is a TCP probe to a closed loopback port.

## Windows 11 baseline verification (run 2026-12-18, offline only)

Environment: local Windows 11 controller, **Python 3.14.7**. No camera, router, firewall or external network was contacted. Baseline commit: `bc4c022`.

| ID | Test | Result |
|---|---|---|
| TEST-WIN-001 | Full suite on Windows 11 | **PASS**: `Ran 218 tests`, `OK (skipped=4)`. Skips are POSIX-only tests. |
| TEST-WIN-003 | Doctor on Windows 11 with the example config | **PASS**: 7/7 checks, exit 0 |
| TEST-GIT-001 | Fresh clone of GitHub `main` at `bc4c022`: `src/securevision/credentials.py` present, `import securevision.credentials` works, suite passes (218, OK, skipped=4) | **PASS** |
| TEST-GIT-002 | Secret scan of the fresh clone and staged diff | **PASS**: only dummy values in tests and documentation comments in `redaction.py`; no `.env`, key, certificate or `securevision.toml` tracked |

Notes: Python 3.11 has not been run on Windows. The suite does not exercise DPAPI. `doctor` creates `data/recordings` and `data/logs` at run time; they are Git-ignored.

Blocked / pending (no result recorded — NOT verified):
| ID | Item | Status |
|---|---|---|
| TEST-WIN-001 | Windows 11 offline suite | **DONE** — see the Windows 11 baseline verification above |
| TEST-WIN-002 | DPAPI round trip and tamper behaviour on Windows | **DONE 2026-12-18** (Phase 02B section below). Not covered: ACLs, service account, other users |
| TEST-WIN-003 | Doctor and suite on Windows Python | **DONE** — see above (Python 3.14.7) |
| TEST-WIN-004 | Junction, symlink and case handling on NTFS | PENDING |
| TEST-WIN-005 | API loopback binding and firewall scope on Windows | PENDING |
| TEST-HW-001 to TEST-HW-015 | Physical camera checks CAM-01 to CAM-15 | PENDING — no approval, no hardware |

See `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md` for the procedures and pass conditions.

## Phase 02B results (branch `claude/phase-02b-runtime`, run 2026-12-18, Windows 11, offline)

### TEST-WIN-002: DPAPI round trip (synthetic values only; scratch directory, deleted afterwards)
Python 3.14.7 on Windows 11, current user. All PASS: store then get round trip; plaintext and username absent from the encrypted blob; password absent from `repr` and `str`; raw 32-byte round trip; a flipped byte fails closed; a truncated blob fails closed; a missing reference fails closed. No real credential, camera, token or production data was used. This does **not** verify NTFS ACLs, service-account use, or behaviour under another user.

### Suite
| Interpreter | Result |
|---|---|
| Python 3.13.15 (Windows) | Ran 359 tests, **OK (skipped=7)** |
| Python 3.14.7 (Windows) | Ran 359 tests, **FAILED (errors=1, skipped=7)** before the flake fix: the single error was `test_api.ServerLimitTests.test_saturated_server_answers_503_without_queueing` (`ConnectionAbortedError: WinError 10053`). After the fix: see "Flake fix" below |
| Python 3.11 | AST parse with `feature_version=(3,11)` of all source and tests: PASS. The suite was **not run** on 3.11 here |

Pre-existing flake: the same test failed intermittently on the unmodified `main` code (`430ee15`, extracted with `git archive` to a scratch directory): 3 of 4 full runs failed with 1-2 errors, and 3 of 6 runs of its test class failed. The earlier "218 passed on Windows" result was therefore a lucky run.

### Flake fix (test only; production unchanged)
Cause, reproduced in isolation (40 trials): the saturated server answers 503 immediately and closes without reading the request. When the client had already sent a request, Windows reset the connection on close and discarded the 503 before the client could read it: 25 of 40 trials ended in `ConnectionAbortedError`, 15 received the 503. When the client reads first, 40 of 40 received `HTTP/1.0 503`. The fix removes the client's early `sendall` in the test; the assertion that a saturated server returns HTTP 503 is unchanged, and the test is not skipped or weakened. After the fix: the focused test passed 60 of 60 runs on Python 3.14.7 and 60 of 60 on Python 3.13.15, and the full suite (359 tests) gave `OK (skipped=7)` in 3 of 3 runs on each interpreter.

Production note (not changed): a real client that sends its request before reading may, on Windows, see a connection reset instead of the 503 when the server is saturated. Either way the connection is refused and nothing is queued. A lingering close (drain before close) would avoid it but would block the accept thread, so it was deliberately not added.

Skips (7): 4 POSIX-only (symlink, directory mode) plus 3 off-Windows tests (DPAPI refusal, DPAPI provider unavailable, hmac init off Windows).

### New tests (141)
| File | Scope |
|---|---|
| `test_db.py` | create/open, missing, corrupt, truncated, foreign, newer schema, missing table or trigger, read-only, append-only triggers, rollback, injection text inert, no parameter leakage, **AST scan: no dynamic SQL in the source tree** |
| `test_keystore.py` | DPAPI key create and load, refuse overwrite, tamper, wrong length, no plaintext leak; real DPAPI round trip and tamper on Windows |
| `test_eventdb.py` | chain verify in `hmac` and `chain` modes; edit, middle delete, tail truncation, reorder and invalid-record detection; forged-and-recomputed chain fails the MAC; mode change refused; missing or wrong key refused; confirmation appends; JSONL import dry-run, idempotent, rotated files, malformed lines reported, sources untouched; lifecycle log |
| `test_healthdb.py` | persist on observe; restore keeps counters but reports UNKNOWN; failure count and `was_verified` survive restart; storage failure does not stop monitoring; malformed row fails closed |
| `test_auth.py` | create, hash-only storage (raw bytes of the database searched), expiry, revocation, scopes, no token in logs, repr, lifecycle or events; per-token window, cooldown (even the right secret is refused), no per-attacker state for unknown tokens, bounded audit, DB failure denies, API integration (200, 403, 401) |
| `test_runtime.py` | start, serve and stop; loopback only; hmac with injected key; refusals (missing, corrupt or mismatched database, missing key, broken chain, non-loopback, notifications, corrupt registry, port in use) with nothing left behind; single instance; stale and corrupt state file; stop request; restart persistence |
| `test_commands.py` | init idempotent; fail closed without database; token create shown once and absent from storage and logs; list and revoke; no secret flags accepted; verify and tamper; import dry-run then real then repeat; `run` then `status` then `stop` end to end; real-DPAPI `init` creating a key, then refusal when the key is removed (Windows) |
| `test_phase02b_config_doctor.py` | config defaults and bounds, secret guard still active, doctor additions are read-only and detect corrupt databases, missing keys, LAN binds |

Existing 218 tests: unchanged (no test file modified). `health.py` gained an optional `state_store` argument that defaults to off.

### Doctor
`python -m securevision doctor --config config\securevision.example.toml`: 10/10 checks passed (3 new: `api_loopback_only`, `database`, `runtime_state`; `event_chain` appears once a database exists).

### Still not verified
NTFS ACLs on the database and key files; service-account operation; a second Windows user reading the key; Python 3.11 on Windows; anything involving a real camera or the network beyond loopback.

### Phase 03 local UI (branch `claude/phase-03-local-ui`, 2026-12-18, Windows 11)
New: `test_sessions.py` (12), `test_ui.py` (45), `test_ui_static.py` (14), `test_ui_runtime.py` (19). Full suite: 449 tests, Python 3.14.7 and 3.13.15 both `OK (skipped=7)`. `test_ui` repeated 12+ times without failure. Two `test_ui` tests that send deliberately malformed framing accept a 400/413 or a connection reset (Windows RST behaviour) and assert no session was created. Doctor 12/12 (new `ui_config`). Not verified: a real browser (cookie flags, CSP console, idle/absolute expiry by clock), DPAPI was not re-run for this phase.

### Phase 03 manual browser verification (2026-12-18, Windows 11, operator-performed)
Throwaway config and data directory; loopback, plain HTTP; no physical camera or external network; no production token or database.
- **PASS:** login, read-only dashboard, logout with expired-session redirect, generic error for an invalid token, `document.cookie` not exposing `sv_session`, `HttpOnly`, `SameSite=Strict`. `Path=/` confirmed. `Secure=false` is expected over plain HTTP.
- **Not reported / pending:** Local and Session Storage contents (inspected, result not reported to the assistant, so not recorded as PASS); CSP and security headers in the browser; console CSP violations; revocation with a live session; UI-disabled behavior in a browser. The last two are covered by unit tests only.
- **Unit-test only:** real 15-minute idle and 8-hour absolute expiry were not waited for.
- **Incident:** a screenshot exposed the temporary `sv_session` value. The temporary token was revoked, the runtime stopped, and the temporary config and data directory removed. The session must not be reused. See `docs/UI_DASHBOARD.md`. No values are recorded.

### Phase 04 offline RTSP adapter (branch `feature/offline-rtsp-adapter`, 2026-12-18, Windows 11)
New: `test_rtsp.py` (parser, six fake-camera scenarios plus hostile variants, manager integration, static guards), `test_rtsp_config.py` (config, doctor, runtime wiring, status) and `test_rtsp_status.py` (`rtsp_capable` naming and health mapping); `test_ui_static.py` gained one banner test. After the owner's revision (`rtsp_capable`, not operational; banners updated) the full suite was re-run: **513 tests**, Python 3.14.7 and 3.13.15 both `OK (skipped=7)`. Doctor 13/13 (new `camera_transport`). Fake camera bound to 127.0.0.1 only; no physical camera or external network used. Not verified: any real camera, Digest, media (SETUP/PLAY). One test initially failed only in the full suite because `logging_setup` sets `propagate = False`; fixed in the test by capturing on the `securevision` logger. On Windows a refused loopback connect takes about 2 s, so tests expecting `unreachable` use a 5 s timeout.

### Phase 05 offline RTSP SETUP/PLAY and frame verification (branch `feature/offline-rtsp-media-verification`, 2026-12-19, Windows 11)
New `test_rtsp_media.py` (41: RTP parser, H.264 frame verifier with 20 rejection cases, SDP/control/session parsing, transport scenarios, manager integration including disconnect and reconnect and re-probe, health monitor driven by the real manager). Extended: `fake_rtsp_camera.py` (RTP generation and 11 media scenarios), `test_rtsp_config.py`, `test_ui_static.py` (banner and Stream check wording). Two of my Phase 04 guards were updated because the behaviour they forbade is now intended (SETUP/PLAY exist; banner text); every other existing test is unchanged. Full suite: **561 tests**, Python 3.14.7 and 3.13.15 both `OK (skipped=7)`. Doctor 13/13, also checked with an RTSP plus media config. New media tests repeated 3 times without failure. No physical camera or external network used. Not verified: any real camera, Digest, UDP, decoded video. A health-monitor test first failed because event cooldown suppresses a repeated category; the test now advances the monitor clock.
