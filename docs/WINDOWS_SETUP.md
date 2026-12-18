# Windows 11 Controller Setup (partially verified)

Status: **Partially verified.** The Phase 01 checks below were run on the local Windows 11 controller on 2026-12-18 (Python 3.14.7, commit `bc4c022`) and passed. The rest of this guide describes the intended Phase 06 procedure and is **untested**.

## Prerequisites
1. Windows 11, fully patched, with BitLocker enabled on the volume that holds `data/recordings/` (recommended interim control for SR-16).
2. Python 3.11 or newer installed from python.org (add to PATH). Verify: `python --version`.
3. Git (optional, for version control).
4. A dedicated, non-administrator service account for the controller, plus a separate administrator account for maintenance.

## Phase 01 checks (run on Windows)
```powershell
cd <repository root>
$env:PYTHONPATH="$PWD\src"
python -m unittest discover -s tests -t .
python -m securevision doctor --config config\securevision.example.toml
```
Verified result (2026-12-18, Python 3.14.7): `Ran 218 tests`, `OK (skipped=4)`; the 4 skips are POSIX-only tests. Doctor: 7/7 checks passed. Recorded in TEST_REGISTER.md as TEST-WIN-001 and TEST-WIN-003.

`doctor` creates `data\recordings` and `data\logs` at run time. These directories are generated locally and ignored by Git.

## Network rules (to be applied by the operator, not by this software)
- Place cameras on an isolated CCTV VLAN with no internet route.
- Windows Defender Firewall: block inbound on the controller by default; allow only the operator LAN subnet to the controller UI port if LAN access is enabled.
- Do not port-forward anything on the router to the controller or cameras.
- Operator changes to router or switch configuration are outside this project's scope and must be performed and recorded by the site owner.

## Secrets
- Store camera and API credentials in Windows Credential Manager (planned, Phase 02) or in environment variables scoped to the service account. Never in `config\securevision.toml`.

## Status of this guide (Phase 02, 2026-12-18)
- **Only the Phase 01 checks above have been run on Windows.** Every other step is untested, including firewall, ACL, service and installer steps.
- Real CCTV hardware is untested. Real RTSP/ONVIF support and production authentication are not implemented.
- DPAPI: a round trip with synthetic values passed on this controller (TEST-WIN-002, 2026-12-18). ACLs, service accounts and other-user behaviour are **unverified**. Do not store real camera credentials until you have decided on ACLs for the data directory.
- Use `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md` for the acceptance procedure. Record actual outputs only.

## Phase 02B runtime (branch `claude/phase-02b-runtime`; offline, loopback only)
```powershell
cd <repository root>
$env:PYTHONPATH="$PWD\src"
copy config\securevision.example.toml config\securevision.toml   # then edit locally; never commit
python -m securevision init        # creates data\securevision.db and the DPAPI-protected data\event_hmac_key.dpapi
python -m securevision token create operator-console   # prints the token ONCE; store it in a password manager
python -m securevision run         # loopback API; Ctrl+C or `stop` from another console
python -m securevision status
python -m securevision events verify
python -m securevision stop
```
- Do not copy, delete or replace `event_hmac_key.dpapi`: the event chain depends on it, and `run` refuses to start without it.
- Restrict `data\` to your account with NTFS permissions yourself; the software does not set Windows ACLs yet.
- Cameras are checked by TCP reachability only. No RTSP, ONVIF or credentials are sent, so no camera shows as operational.

## Phase 03 local UI (branch `claude/phase-03-local-ui`; loopback only, off by default)
1. In your config add `[ui]` with `enabled = true` (default port 8444; it must differ from the API port).
2. `python -m securevision init`, then `python -m securevision run`.
3. `python -m securevision token create <name>` and copy the token (shown once).
4. Open `http://127.0.0.1:8444/login` and paste the token. Sessions end after 15 idle minutes or 8 hours, and on runtime restart.
There is no TLS. See `docs/UI_DASHBOARD.md` for limits and the manual browser check, which has not yet been performed.
