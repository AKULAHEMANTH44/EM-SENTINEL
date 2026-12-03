# EM-SENTINEL

**Universal Digital Intelligence & Cybersecurity Ecosystem**

EM-SENTINEL is a modular, evidence-based cybersecurity engineering platform built to help users understand, assess, monitor, investigate, and improve the security of digital environments they own or are explicitly authorised to assess.

> Core Philosophy: **Our own algorithms. Our own intelligence. Our own machine-learning research. One unified cybersecurity ecosystem.**

---

## Architecture

EM-SENTINEL uses a modular full-stack TypeScript architecture with zero runtime dependence on external AI APIs:

- **Frontend (`src/App.tsx`, `src/client/`)**: React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons, and jsPDF for client-side PDF report generation.
- **Backend (`server.ts`, `src/server/`)**: Node.js + Express API with Zod schema validation, scrypt password hashing, in-memory Bearer token sessions, and Vite dev middleware on port 3000.
- **Database (`src/server/db/database.ts`)**: Local SQLite (`node:sqlite` with WAL mode and `schema_migrations`), structured for future PostgreSQL migration.
- **Seven Central Intelligence Engines (`src/server/engines/`)**:
  1. **Digital Reality Engine** — Authorised asset inventory and relationship mapping.
  2. **Local AI Engine** — Deterministic rules, Shannon entropy, statistical Z-score outliers, and honest baseline evaluations.
  3. **Evidence Intelligence Engine** — UTC timestamping, SHA-256 artifact integrity verification, and JSON/CSV export.
  4. **Reasoning Engine** — Correlates multi-signal observations into confirmed observations vs candidate causes with explicit limitations.
  5. **Risk Intelligence Engine** — Documented deterministic scoring (`BaseImpact × ConfidenceMultiplier × CriticalityMultiplier × ExposureFactor`).
  6. **Defensive Action Engine** — Approval-gated remediation queue and post-fix verification.
  7. **Permission and Trust Engine** — Explicit consent scopes, strict SSRF IP/DNS blocking, rate limiting, and immutable audit logs.

---

## Requirements

- Node.js `>= 22.14` (built-in `node:sqlite` support)
- npm `>= 10`

## Installation & Local Development

```bash
npm install
npm run dev
```

The server starts on `http://localhost:3000`.

### Production Build & Start

```bash
npm run build
NODE_ENV=production npm start
```

### Configuration (`.env.example`)

- `EM_SENTINEL_DB_PATH` — Local SQLite file path (default: `data/em_sentinel.db`).
- `EM_SENTINEL_ADMIN_PASSCODE` — Optional server-side admin passcode override. If left unset, claim the initial administrator account directly through the UI (`Claim Admin Access`).

### Testing & Typechecking

```bash
npm test
npm run lint
```

---

## Implemented Features (Initial Release)

- **16-View Navigation & Dashboard**: Real SQLite telemetry, seven engine status indicators, division progress, and empty/loading/error states.
- **All 40 Intelligence Division Pages**: Complete overview, 5 capabilities per division (200 total), status, inputs, outputs, linked evidence, and limitations.
- **Website, DNS, TLS & Performance Assessment (Divisions 01, 02, 05, 06, 07, 08, 32)**:
  - Explicit consent scope verification before execution.
  - Strict SSRF protection blocking private, loopback, link-local (`169.254.169.254`), and unsafe redirect hops.
  - Live HTTP status, redirect trace, TTFB/total latency, security headers, `Set-Cookie` flags, `robots.txt`/`security.txt`, native DNS records (A/AAAA/MX/NS/TXT/CAA/DMARC), and live TLS socket certificate inspection.
- **Static Configuration & Supply Chain Analysers (Divisions 11, 13, 14, 15, 20, 24, 25)**:
  - Firewall rules (UFW/iptables), `sshd_config`, `nginx.conf`, `Dockerfile`, `docker-compose.yml`, IAM Policy JSON, `AndroidManifest.xml`, `package.json`, and `requirements.txt` matched against the local offline advisory catalog.
- **Threat & Non-Executing File Triage (Divisions 26, 27, 31)**:
  - Deterministic IOC extraction, homoglyph/Shannon entropy domain check, PII/secret pattern redaction, and bounded static file triage (SHA-256, magic-byte mismatch, byte entropy).
- **Shared Error Intelligence (Division 39)**: Multi-domain error classification, confidence-scored hypotheses, and approval-gated corrective actions.
- **Evidence Centre, Audit History & Reporting (Divisions 33, 34, 40)**: SHA-256 verification and PDF, JSON, and CSV exports.
- **AI Research Lab (Division 35)**: Dataset provenance/licensing registry, local CPU hardware telemetry, and statistical baseline evaluator.

## Planned Features & Known Limitations

- **Local Companion Agents Required**: Browser/server sandboxes cannot inspect remote Windows/macOS/iOS/Android endpoint state, 802.11 Wi-Fi radios, local LAN ARP tables, TPM/UEFI variables, or SDR hardware telemetry. These capabilities are explicitly marked `REQUIRES_AGENT` or `UNAVAILABLE`.
- **Offline ML Training Phase**: Deep-learning / gradient-boosted model training (PyTorch/ONNX) is separated into a future phase; the current release executes transparent deterministic and statistical algorithms only.
- **Active Exploitation / Headless Crawling**: Not enabled by default; active checks require explicit `authorised_active` scope and future Phase 4 modules.
