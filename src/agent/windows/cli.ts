import os from 'node:os';
import { WindowsLocalAgentServer } from './server.js';

async function main() {
  const port = Number(process.env.EM_SENTINEL_AGENT_PORT || 47120);
  const origins = (process.env.EM_SENTINEL_ALLOWED_ORIGINS || 'http://127.0.0.1:3000,http://localhost:3000')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const agent = new WindowsLocalAgentServer({
    host: '127.0.0.1',
    port: Number.isFinite(port) ? port : 47120,
    pairingSecret: process.env.EM_SENTINEL_AGENT_PAIRING_SECRET,
    allowedOrigins: origins,
  });

  const info = await agent.start();
  console.log('============================================================');
  console.log('EM-SENTINEL Windows Local Companion Agent (Read-Only)');
  console.log(`Host OS         : ${os.platform()} ${os.release()} (${os.arch()})`);
  console.log(`Loopback URL    : ${info.url}`);
  console.log(`Allowed Origins : ${origins.join(', ')}`);
  if (agent.plainPairingSecretForCli) {
    console.log(`Pairing Secret  : ${agent.plainPairingSecretForCli}`);
  } else {
    console.log('Pairing Secret  : [Loaded from EM_SENTINEL_AGENT_PAIRING_SECRET]');
  }
  console.log('Security Mode   : Read-only fixed operations, no arbitrary exec.');
  console.log('============================================================');

  const stop = async () => {
    console.log('\nShutting down EM-SENTINEL Windows Local Agent safely...');
    await agent.shutdown();
    process.exit(0);
  };

  process.on('SIGINT', () => void stop());
  process.on('SIGTERM', () => void stop());
}

main().catch((err) => {
  console.error('Failed to start EM-SENTINEL Windows Local Agent:', err);
  process.exit(1);
});
