# EM-SENTINEL Privacy Documentation

## Data Minimization & Privacy
- EM-SENTINEL stores all evidence, findings, and operator telemetry locally in an encrypted or file-backed SQLite database (`node:sqlite`).
- No telemetry, analytics, or user assessment records are transmitted to external servers or cloud services.
- Evidence files and configuration snapshots are retained in accordance with operator-configured data retention policies.
