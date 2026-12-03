# EM-SENTINEL API Reference

## Endpoints Summary
- `GET /api/health` — System health and offline status.
- `POST /api/auth/login` — Operator authentication (Bearer token issuance).
- `GET /api/dashboard` — Central engines and telemetry overview.
- `GET /api/divisions` — All 40 divisions and 200 capabilities registry.
- `POST /api/infrastructure/servers` — Register and assess server security (Div 13).
- `POST /api/infrastructure/cloud/import` — Import offline cloud CSV/JSON assets (Div 14).
- `POST /api/infrastructure/containers` — Static container manifest analysis (Div 15).
- `POST /api/iot/devices` — IoT device inventory and risk assessment (Div 16).
- `POST /api/hardware/observations` — Hardware security observation (Div 37).
- `POST /api/research/electromagnetic` — Defensive EM research dataset validation (Div 38).
- `POST /api/reliability/health` — System diagnostics and reliability forecast (Div 39).
- `GET /api/infrastructure/reports/export.json` & `.csv` — Export infrastructure reports.
