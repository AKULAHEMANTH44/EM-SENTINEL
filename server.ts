import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createServer as createViteServer } from 'vite';
import { getDatabase } from './src/server/db/database.js';
import { createApiApp } from './src/server/app.js';

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

async function startServer() {
  const db = getDatabase();
  const rootApp = express();

  const apiApp = createApiApp(db);
  rootApp.use(apiApp);

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    rootApp.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      rootApp.use(express.static(distDir));
      rootApp.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  rootApp.listen(PORT, '0.0.0.0', () => {
    console.log(`EM-SENTINEL listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start EM-SENTINEL server:', err);
  process.exit(1);
});
