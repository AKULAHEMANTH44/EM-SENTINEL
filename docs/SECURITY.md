# EM-SENTINEL Security Documentation

## Security Controls
- **Password Hashing**: Node.js built-in `crypto.scrypt` with random salt and parameterized rounds.
- **Session Tokens**: Cryptographically secure random tokens hashed (`sha256`) before persistence.
- **RBAC**: Four operator roles (`admin`, `analyst`, `auditor`, `viewer`) with granular permission checks.
- **SSRF Protection**: Strict IP/DNS filtering blocking private, loopback (`127.0.0.1`), link-local (`169.254.169.254`), and unsafe redirects.
- **Formula Sanitization**: CSV export formula injection protection by prepending single quotes to dangerous leading characters (`=`, `+`, `-`, `@`).
- **Secret Redaction**: PII, API keys, and credentials automatically redacted in exports and logs.
