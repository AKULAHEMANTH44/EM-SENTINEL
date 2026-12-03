# EM-SENTINEL Database Documentation

## SQLite Architecture (`node:sqlite`)
- Uses Node.js 22 built-in `node:sqlite` module in WAL mode.
- Managed via ordered, versioned migrations (`schema_migrations` from `v1` to `v9`).
- Foreign key constraints, transaction safety, and indexing optimized for high-performance offline queries.
