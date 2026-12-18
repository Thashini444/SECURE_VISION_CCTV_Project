# Windows 11 Controller Setup (planned — not yet verified)

Status: **Untested.** The steps below describe the intended Phase 06 procedure and the Phase 01 prerequisites. Nothing here has been run on a Windows 11 machine.

## Prerequisites
1. Windows 11, fully patched, with BitLocker enabled on the volume that holds `data/recordings/` (recommended interim control for SR-16).
2. Python 3.11 or newer installed from python.org (add to PATH). Verify: `python --version`.
3. Git (optional, for version control).
4. A dedicated, non-administrator service account for the controller, plus a separate administrator account for maintenance.

## Phase 01 checks (run on Windows once a controller is available)
```powershell
cd C:\SecureVision
$env:PYTHONPATH="src"
python -m unittest discover -s tests -t .
python -m securevision doctor --config config\securevision.example.toml
```
Expected: all tests pass and the doctor reports all checks as PASS. Record the actual output in TEST_REGISTER.md as TEST-WIN-001.

## Network rules (to be applied by the operator, not by this software)
- Place cameras on an isolated CCTV VLAN with no internet route.
- Windows Defender Firewall: block inbound on the controller by default; allow only the operator LAN subnet to the controller UI port if LAN access is enabled.
- Do not port-forward anything on the router to the controller or cameras.
- Operator changes to router or switch configuration are outside this project's scope and must be performed and recorded by the site owner.

## Secrets
- Store camera and API credentials in Windows Credential Manager (planned, Phase 02) or in environment variables scoped to the service account. Never in `config\securevision.toml`.

## Status of this guide (Phase 02, 2026-12-18)
- **Nothing in this guide has been run on Windows.** Treat every step as untested.
- DPAPI credential storage is implemented but unverified (TEST-WIN-002). Do not store real camera credentials until that test passes and is recorded.
- Use `docs/HARDWARE_AND_WINDOWS_VERIFICATION_CHECKLIST.md` for the acceptance procedure. Record actual outputs only.
