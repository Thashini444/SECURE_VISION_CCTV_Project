# SecureVision

Local-first, secure CCTV security controller. Runs on a Windows 11 controller laptop connected to IP cameras on a private network.

**Status:** Phase 01 (Project Foundation) complete in development. Not production-ready. See `PROJECT_STATUS.md`.

## Principles
- No public exposure of CCTV or controller services.
- No cloud storage of footage.
- Local recording and monitoring continue without internet.
- Outbound internet restricted to notifications and an allowlist.
- No secrets in code or config files.

## Quick start (development)
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -t .
cp config/securevision.example.toml config/securevision.toml   # then edit locally; never commit
PYTHONPATH=src python3 -m securevision doctor
```

## Documentation
Start with `AI_HANDOVER.md`. Then `ARCHITECTURE.md`, `SECURITY_REQUIREMENTS.md`, `DEVELOPMENT_ROADMAP.md`, `TEST_REGISTER.md`, `DECISION_LOG.md`. Windows setup: `docs/WINDOWS_SETUP.md`. Local UI: `docs/UI_DASHBOARD.md`. RTSP probe: `docs/RTSP_ADAPTER.md`.
