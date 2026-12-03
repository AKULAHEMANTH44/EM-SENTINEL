# EM-SENTINEL Deployment Documentation

## Production Deployment Checklist
1. Ensure Node.js `>= 22.14` is installed.
2. Install dependencies: `npm install`.
3. Build production assets: `npm run build`.
4. Start production server: `NODE_ENV=production npm start`.
5. Verify health endpoint: `curl http://localhost:3000/api/health`.
6. Ensure database file path (`EM_SENTINEL_DB_PATH`) is located on persistent volume with backup scheduling.
