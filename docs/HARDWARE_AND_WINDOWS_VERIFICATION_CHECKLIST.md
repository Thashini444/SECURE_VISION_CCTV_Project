# Windows and Physical CCTV Hardware Verification Checklist

**Status of every item: PENDING.** None of these checks has been performed. Offline tests passing does not satisfy any item below.

Rules for this checklist:
- Run it only on equipment the site owner controls and has authorised in writing.
- Use only the approved lab camera(s), on the isolated CCTV VLAN, unless a step says otherwise.
- Record the actual observed output in `TEST_REGISTER.md` with the date, operator, and software commit or archive checksum. Do not record a PASS that was not observed.
- If a step fails, stop, record the failure, and do not continue to later steps that depend on it.

Acceptance requires every item marked **Required**. Items marked **Recommended** should be completed or explicitly waived in writing by the owner.

---

## Part 1 — Windows 11 controller

| ID | Item | Pass condition | Required |
|---|---|---|---|
| WIN-01 | Windows 11 build recorded (`winver`) and fully patched | Build number and patch date recorded | Required |
| WIN-02 | Python 3.11 or newer installed; version recorded | `python --version` reports 3.11+ | Required |
| WIN-03 | Offline unit suite on Windows (TEST-WIN-003) | `python -m unittest discover -s tests -t .` → `OK`, no failures. Symlink and POSIX-permission tests show as skipped, and that is expected | Required |
| WIN-04 | Doctor on Windows (TEST-WIN-003) | `python -m securevision doctor --config config\securevision.example.toml` → 7/7 PASS | Required |
| WIN-05 | Controller service account is non-administrator | `whoami /groups` shows no Administrators group for the service account | Required |
| WIN-06 | BitLocker enabled on the volume holding `data\` | `manage-bde -status` shows Protection On for that volume | Required |
| WIN-07 | Data directory ACL restricted to the service account and the administrator | `icacls data` lists only those principals and no `Everyone` or `Users` entries | Required |
| WIN-08 | Inherited ACL permissions removed from data directory | `icacls` shows no inherited ACEs on `data\` | Required |
| WIN-09 | Windows Defender Firewall inbound blocked for the controller by default | Inbound rule set reviewed; no rule opens a port to `Any` | Required |
| WIN-10 | Firewall rule for the API port (if any) restricted to loopback or the operator subnet only | Rule scope verified with `Get-NetFirewallRule` and `Get-NetFirewallAddressFilter` | Required if LAN access is enabled |
| WIN-11 | Controller has **no** route to the internet from the CCTV VLAN interface | Verified from the controller's other interface only; record the test used | Required |
| WIN-12 | No inbound port forwarding on the router to the controller or cameras | Router NAT table reviewed by the site owner; screenshot or export recorded | Required |
| WIN-13 | Event store, registry and logs are not world-readable | `icacls` on `data\events`, `data\cameras.json`, `data\logs` | Required |

## Part 2 — DPAPI credential provider (TEST-WIN-002)

| ID | Item | Pass condition | Required |
|---|---|---|---|
| DPAPI-01 | Provision a test credential through `DpapiCredentialProvider.store` in a provisioning session run by the service account | Returns without error; blob file created under the credential store | Required |
| DPAPI-02 | Retrieve it with `get` in the same account | Returns a `Credential`; `repr` shows REDACTED; password value not printed | Required |
| DPAPI-03 | Blob is unreadable by another Windows account | Attempt as a second non-admin account fails to decrypt (`CredentialUnavailable`) | Required |
| DPAPI-04 | Blob copied to another machine cannot be decrypted | Copy the blob to a second Windows machine and attempt retrieval; expect failure | Recommended |
| DPAPI-05 | A tampered blob fails closed | Flip one byte in a copy; `get` raises `CredentialUnavailable`, no plaintext in the error | Required |
| DPAPI-06 | No credential material in logs | Search `data\logs` after DPAPI-01 to DPAPI-05 for the test password: no match | Required |
| DPAPI-07 | No UI prompt from background calls | Service-context call completes without a dialog (`CRYPTPROTECT_UI_FORBIDDEN`) | Required |
| DPAPI-08 | Test credential removed after verification | Blob deleted, confirmed absent, and recorded | Required |

## Part 3 — Path and filesystem behaviour (TEST-WIN-004)

| ID | Item | Pass condition | Required |
|---|---|---|---|
| PATH-01 | Reserved device names refused as credential references | `CON`, `NUL`, `COM1` raise `RegistryError` on Windows as on Linux | Required |
| PATH-02 | Junction inside the data directory pointing outside it is refused | `resolve_within` raises `PathSafetyError` for a path through the junction. If it does not, **stop and fix**, because this is a known unverified area | Required |
| PATH-03 | Symlink inside the data directory pointing outside it is refused | Same as PATH-02 using `mklink /D` (requires privilege; record the privilege used) | Required |
| PATH-04 | Case-insensitive containment | A path using different letter case for the same directory is still accepted inside and refused outside | Required |
| PATH-05 | Long path handling | A path over 260 characters is either handled or refused with a clear error, never silently truncated | Recommended |

## Part 4 — Physical camera lab (only with written approval)

Pre-conditions (all Required before any camera contact):
- Written approval from the site owner naming the camera(s), IP address(es) and the lab VLAN.
- Camera default credentials changed by the owner. Record the change, not the password.
- Camera firmware version recorded.
- Camera is on the isolated CCTV VLAN with no internet route (verified per WIN-11 from the camera side).
- A rollback plan: the camera can be disconnected from the VLAN without affecting other systems.

| ID | Item | Pass condition | Required |
|---|---|---|---|
| CAM-01 | Register the approved camera in the registry with the correct private IP | `add` succeeds; `add` with a non-approved IP is refused on the controller | Required |
| CAM-02 | Credential stored via DPAPI for the camera | `get` returns the credential; no password in config or registry file | Required |
| CAM-03 | TCP reachability on the approved port | Connection reaches `TCP_REACHABLE` and is recorded. No further data is sent in this step | Required |
| CAM-04 | RTSP authentication with the test credential | Camera accepts the credential. A wrong credential is refused and **not** retried more than the configured limit (auth is never retried by design) | Required |
| CAM-05 | Stream verification | A video stream is confirmed available. Record stream parameters (codec, resolution). Do not record frame data | Required |
| CAM-06 | Camera reported OPERATIONAL only after CAM-05 | Registry health = `online` only after stream verification. TCP alone must show `degraded/unverified` | Required |
| CAM-07 | Connectivity loss detection | With owner's agreement, disconnect the camera from the VLAN for a set time. Health goes DEGRADED, then OFFLINE after the configured threshold, and a connectivity event is recorded | Required |
| CAM-08 | Recovery detection | Reconnect the camera. Health returns to ONLINE and a recovery event is recorded | Required |
| CAM-09 | Authentication-failure classification | Change the credential on the camera (owner-approved) so the controller's stored credential is wrong. Expect DEGRADED with an authentication event. Expect a **suspected-tampering** event only if the camera was previously verified. Expect **no** confirmed incident | Required |
| CAM-10 | Duplicate-connection behaviour under real latency | Start two connect requests; only one attempt reaches the camera | Recommended |
| CAM-11 | Operation budget under real timeouts | A camera that does not answer ends within the configured `operation_timeout_seconds` | Required |
| CAM-12 | Cancellation and shutdown | Stopping the health service during an in-flight attempt ends it promptly and closes any open session | Required |
| CAM-13 | Events recorded with UTC timestamps | Inspect `data\events\events.jsonl`; timestamps end in `+00:00`; no password or stream path present | Required |
| CAM-14 | No camera traffic outside the approved IP and port | Packet capture on the controller NIC during CAM-03 to CAM-09 shows only the approved IP and port | Required |
| CAM-15 | Camera removed from the registry stops being contacted | After removal, no further traffic to that IP in a poll cycle | Required |

## Part 5 — Operator API (TEST-API-001)

| ID | Item | Pass condition | Required |
|---|---|---|---|
| API-01 | API binds to loopback only | `Get-NetTCPConnection -LocalPort <port>` shows `127.0.0.1` (or `::1`) only | Required |
| API-02 | Unauthenticated request refused | 401 with no data | Required |
| API-03 | Wrong token refused | 401 | Required |
| API-04 | Authorised token limited to granted scopes | A token without `health:read` receives 403 on the health route | Required |
| API-05 | Browser cross-origin request refused | A page on another origin cannot read the API (no `Access-Control-Allow-Origin`; request refused) | Required |
| API-06 | Response contains no credential reference or stream path | Search all responses for the credential reference and `/Streaming` | Required |
| API-07 | Write methods refused | POST, PUT, DELETE return 405 | Required |
| API-08 | Stalled connection closed | Partial request is disconnected within the configured timeout | Required |
| API-09 | Test token is **not** used on the controller | Confirm the test provider is not referenced by the controller start-up path | Required |

## Part 6 — Sign-off

| Role | Name | Date | Signature / reference | Outcome |
|---|---|---|---|---|
| Site owner (approval to test hardware) |  |  |  | ☐ Approved ☐ Declined |
| Test operator |  |  |  |  |
| Reviewer (independent of operator) |  |  |  |  |

Overall acceptance for Phase 02 hardware verification: ☐ Accepted ☐ Accepted with waivers (list) ☐ Not accepted

Waivers (each must name the item ID, the reason, and the owner's written agreement):
- 
