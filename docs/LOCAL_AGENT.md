# EM-SENTINEL Local Agent Documentation

## Universal Local Agent Architecture
- The Local Companion Agent runs as an optional local daemon (supporting Windows, Linux, and macOS) bound strictly to loopback (`127.0.0.1`).
- Uses secure pairing tokens, SHA-256 token hashing, rate limiting, and explicit operator authorization.
- Provides deep system telemetry (CPU, memory, kernel sysctl, installed software inventory, local firewall status) without executing arbitrary remote commands or exposing unauthenticated ports to the public internet.
