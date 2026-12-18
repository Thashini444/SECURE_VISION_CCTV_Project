# ARCHITECTURE

## Principles
- Local-first: all processing, recording, detection and storage run on the controller laptop.
- No public exposure: no inbound port is opened to the internet. The controller UI listens on loopback by default.
- No cloud storage of footage. Enforced by config validation (`cloud_storage_enabled` must be false).
- Restricted outbound internet: only HTTPS to an explicit hostname allowlist, and only for notifications (Phase 04+). Disabled by default.
- Continuous local monitoring: recording and detection must not depend on internet availability.
- Least privilege and secure defaults; defence in depth.

## Target deployment (planned)
```
  IP cameras (isolated CCTV VLAN, no internet route)
        |  RTSP / ONVIF over private LAN only
  Windows 11 controller laptop  (SecureVision service, local storage on encrypted volume)
        |  loopback UI (127.0.0.1)  or  private LAN UI (only if explicitly enabled)
  Operator workstation on the same private LAN
        |
  Outbound HTTPS allowlist (notifications only, optional)  --> external notification host
```

## Module layout (Phase 01)
| Module | Responsibility |
|---|---|
| `securevision.config` | Load TOML, reject unknown keys, enforce bind/cloud/secret rules |
| `securevision.redaction` | Mask credentials in any text that reaches logs |
| `securevision.logging_setup` | Local rotating redacted logs; no remote handlers |
| `securevision.paths` | Containment checks, private directory creation |
| `securevision.doctor` | Read-only environment and configuration checks |
| `securevision.__main__` | CLI entry point (`doctor`) |

## Planned modules (later phases)
- `camera` — RTSP/ONVIF client with per-camera credentials from env/credential store.
- `recorder` — segmented local recording with retention enforcement.
- `detection` — motion/event detection, local only.
- `evidence` — hashing, integrity manifest, chain-of-custody log.
- `api` — loopback-bound controller API with authentication and CSRF/origin checks.
- `notify` — outbound HTTPS client restricted to allowlisted hosts; queued while offline.

## Data locations
- `data/recordings/` — footage (encrypted volume recommended; permissions 0700 on POSIX).
- `data/logs/` — redacted application logs.
- Configuration: `config/securevision.toml` (git-ignored). Secrets: environment variables or OS credential store only.

## Trust boundaries
1. Camera network ↔ controller: untrusted devices. Treat all camera responses as untrusted input.
2. Operator LAN ↔ controller: authenticated access only (Phase 02+).
3. Controller ↔ internet: outbound-only, allowlisted, TLS-verified.
