import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { DeviceOperationId } from '../../shared/types.js';
import { WindowsPowerShellProbeDriver } from './probes.js';
import {
  WINDOWS_OPERATION_CATALOG,
  type WindowsAgentAuditEntry,
  type WindowsSystemProbeDriver,
  isValidDeviceOperationId,
} from './types.js';

export interface WindowsAgentServerOptions {
  host?: string;
  port?: number;
  pairingSecret?: string;
  allowedOrigins?: string[];
  sessionTtlMs?: number;
  maxRequestsPerMinute?: number;
  operationTimeoutMs?: number;
  driver?: WindowsSystemProbeDriver;
}

interface ActiveSessionState {
  pairingId: string;
  tokenHash: string;
  deviceLabel: string;
  approvedOperations: Set<DeviceOperationId>;
  expiresAt: number;
  pairedBy: string;
}

const DEFAULT_ALLOWED_ORIGINS = [
  'http://127.0.0.1:3000',
  'http://localhost:3000',
];

const FORBIDDEN_EXEC_KEYS = new Set([
  'command',
  'cmd',
  'script',
  'powershell',
  'shell',
  'exec',
  'executablePath',
  'args',
]);

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function safeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class WindowsLocalAgentServer {
  readonly bindHost: string;
  readonly requestedPort: number;
  private readonly pairingSecretHash: string;
  private readonly allowedOrigins: Set<string>;
  private readonly sessionTtlMs: number;
  private readonly maxRequestsPerMinute: number;
  private readonly operationTimeoutMs: number;
  private readonly driver: WindowsSystemProbeDriver;

  private server: http.Server | null = null;
  private actualPort: number | null = null;
  private pairingConsumed = false;
  private session: ActiveSessionState | null = null;
  private readonly requestTimestamps: number[] = [];
  private readonly auditLog: WindowsAgentAuditEntry[] = [];
  private shuttingDown = false;

  readonly plainPairingSecretForCli?: string;

  constructor(options: WindowsAgentServerOptions = {}) {
    const requestedHost = (options.host ?? '127.0.0.1').trim();
    if (requestedHost !== '127.0.0.1') {
      throw new Error(
        `Security policy violation: Windows Local Agent must bind exclusively to 127.0.0.1 (attempted "${requestedHost}").`,
      );
    }
    this.bindHost = '127.0.0.1';
    this.requestedPort = options.port ?? 47120;

    const rawSecret = options.pairingSecret ?? crypto.randomBytes(24).toString('hex');
    if (!options.pairingSecret) {
      this.plainPairingSecretForCli = rawSecret;
    }
    this.pairingSecretHash = sha256Hex(rawSecret);

    this.allowedOrigins = new Set(
      (options.allowedOrigins && options.allowedOrigins.length > 0
        ? options.allowedOrigins
        : DEFAULT_ALLOWED_ORIGINS
      ).map((o) => o.trim().replace(/\/+$/, '').toLowerCase()),
    );
    this.sessionTtlMs = Math.min(Math.max(options.sessionTtlMs ?? 60 * 60_000, 60_000), 24 * 60 * 60_000);
    this.maxRequestsPerMinute = Math.min(Math.max(options.maxRequestsPerMinute ?? 30, 5), 120);
    this.operationTimeoutMs = Math.min(Math.max(options.operationTimeoutMs ?? 6000, 500), 15_000);
    this.driver = options.driver ?? new WindowsPowerShellProbeDriver();
  }

  async start(): Promise<{ url: string; port: number; bindHost: string }> {
    if (this.server) {
      return {
        url: `http://${this.bindHost}:${this.actualPort}`,
        port: this.actualPort!,
        bindHost: this.bindHost,
      };
    }

    this.server = http.createServer((req, res) => {
      void this.handleRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      const srv = this.server!;
      srv.once('error', reject);
      srv.listen(this.requestedPort, this.bindHost, () => {
        const addr = srv.address();
        if (addr && typeof addr === 'object') {
          this.actualPort = addr.port;
        }
        srv.removeListener('error', reject);
        resolve();
      });
    });

    return {
      url: `http://${this.bindHost}:${this.actualPort}`,
      port: this.actualPort!,
      bindHost: this.bindHost,
    };
  }

  async shutdown(): Promise<void> {
    this.shuttingDown = true;
    this.session = null;
    if (!this.server) return;
    const srv = this.server;
    await new Promise<void>((resolve) => {
      srv.close(() => {
        this.server = null;
        this.actualPort = null;
        resolve();
      });
      srv.closeAllConnections?.();
    });
  }

  getAuditEvents(): WindowsAgentAuditEntry[] {
    return [...this.auditLog];
  }

  isPaired(): boolean {
    return this.session !== null && this.session.expiresAt > Date.now();
  }

  private recordAudit(entry: Omit<WindowsAgentAuditEntry, 'id' | 'timestamp'>): void {
    this.auditLog.unshift({
      id: `WAG-AUD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      timestamp: new Date().toISOString(),
      ...entry,
    });
    if (this.auditLog.length > 250) {
      this.auditLog.length = 250;
    }
  }

  private checkRateLimit(): boolean {
    const now = Date.now();
    while (this.requestTimestamps.length > 0 && now - this.requestTimestamps[0] >= 60_000) {
      this.requestTimestamps.shift();
    }
    if (this.requestTimestamps.length >= this.maxRequestsPerMinute) {
      return false;
    }
    this.requestTimestamps.push(now);
    return true;
  }

  private validateOriginHeader(req: IncomingMessage): { ok: boolean; origin: string | null; reason?: string } {
    const rawOrigin = req.headers.origin;
    if (!rawOrigin) {
      return { ok: true, origin: null };
    }
    const normalized = rawOrigin.trim().replace(/\/+$/, '').toLowerCase();
    if (!this.allowedOrigins.has(normalized)) {
      return {
        ok: false,
        origin: rawOrigin,
        reason: `Origin "${rawOrigin}" is not in the Windows Local Agent allowlist.`,
      };
    }
    return { ok: true, origin: rawOrigin };
  }

  private authenticateRequest(req: IncomingMessage): { ok: boolean; reason?: string } {
    if (!this.session) {
      return { ok: false, reason: 'Agent is not paired or session has been disconnected.' };
    }
    if (this.session.expiresAt <= Date.now()) {
      this.session = null;
      return { ok: false, reason: 'Agent session token has expired; re-pair required.' };
    }
    const auth = req.headers.authorization;
    if (!auth || !auth.startsWith('Bearer ')) {
      return { ok: false, reason: 'Missing Bearer authentication token.' };
    }
    const rawToken = auth.slice(7).trim();
    if (!rawToken) {
      return { ok: false, reason: 'Empty Bearer authentication token.' };
    }
    const candidateHash = sha256Hex(rawToken);
    if (!safeEqualHex(candidateHash, this.session.tokenHash)) {
      return { ok: false, reason: 'Invalid agent authentication token.' };
    }
    return { ok: true };
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (this.shuttingDown) {
      sendJson(res, 503, { error: 'Agent shutting down.' });
      return;
    }

    const originCheck = this.validateOriginHeader(req);
    if (!originCheck.ok) {
      this.recordAudit({
        operationId: 'agent.origin_check',
        actor: 'unknown',
        origin: originCheck.origin,
        outcome: 'denied',
        durationMs: 0,
        reason: originCheck.reason,
      });
      sendJson(res, 403, { error: originCheck.reason });
      return;
    }

    if (originCheck.origin) {
      res.setHeader('Access-Control-Allow-Origin', originCheck.origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (!this.checkRateLimit()) {
      this.recordAudit({
        operationId: 'agent.rate_limit',
        actor: this.session?.pairedBy || 'unknown',
        origin: originCheck.origin,
        outcome: 'denied',
        durationMs: 0,
        reason: 'Rate limit exceeded',
      });
      sendJson(res, 429, { error: 'Windows Local Agent rate limit exceeded.' });
      return;
    }

    const url = new URL(req.url || '/', `http://${this.bindHost}:${this.actualPort ?? this.requestedPort}`);

    // Explicit pairing endpoint
    if (req.method === 'POST' && url.pathname === '/agent/v1/pair') {
      await this.handlePair(req, res, originCheck.origin);
      return;
    }

    // All remaining endpoints require active Bearer session token authentication
    const authCheck = this.authenticateRequest(req);
    if (!authCheck.ok) {
      this.recordAudit({
        operationId: `http.${req.method}.${url.pathname}`,
        actor: 'unauthenticated',
        origin: originCheck.origin,
        outcome: 'denied',
        durationMs: 0,
        reason: authCheck.reason,
      });
      sendJson(res, 401, { error: authCheck.reason });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/agent/v1/health') {
      sendJson(res, 200, {
        status: 'CONNECTED',
        platform: 'windows',
        bindHost: this.bindHost,
        port: this.actualPort,
        windowsHostRuntime: this.driver.isWindowsHost,
        readOnly: true,
        pairingId: this.session!.pairingId,
        deviceLabel: this.session!.deviceLabel,
        approvedOperations: [...this.session!.approvedOperations],
        expiresAt: new Date(this.session!.expiresAt).toISOString(),
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/agent/v1/operations') {
      sendJson(res, 200, {
        operations: WINDOWS_OPERATION_CATALOG,
        approvedOperations: [...this.session!.approvedOperations],
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/agent/v1/audit') {
      sendJson(res, 200, { events: this.getAuditEvents() });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/agent/v1/disconnect') {
      const actor = this.session!.pairedBy;
      this.session = null;
      // Allow re-pairing with the configured secret after disconnect
      this.pairingConsumed = false;
      this.recordAudit({
        operationId: 'agent.disconnect',
        actor,
        origin: originCheck.origin,
        outcome: 'completed',
        durationMs: 0,
      });
      sendJson(res, 200, { ok: true, status: 'disconnected' });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/agent/v1/revoke') {
      const actor = this.session!.pairedBy;
      this.session = null;
      this.pairingConsumed = true;
      this.recordAudit({
        operationId: 'agent.revoke',
        actor,
        origin: originCheck.origin,
        outcome: 'completed',
        durationMs: 0,
      });
      sendJson(res, 200, { ok: true, status: 'revoked' });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/agent/v1/execute') {
      await this.handleExecute(req, res, originCheck.origin);
      return;
    }

    sendJson(res, 404, { error: 'Unknown agent endpoint.' });
  }

  private async handlePair(req: IncomingMessage, res: ServerResponse, origin: string | null): Promise<void> {
    const body = await readBoundedJsonBody(req, 16_384).catch(() => null);
    if (!body || typeof body !== 'object') {
      sendJson(res, 400, { error: 'Invalid pairing JSON payload.' });
      return;
    }

    const rec = body as Record<string, unknown>;
    const secret = typeof rec.pairingSecret === 'string' ? rec.pairingSecret.trim() : '';
    const deviceLabel = typeof rec.deviceLabel === 'string' && rec.deviceLabel.trim() ? rec.deviceLabel.trim() : 'Windows-Local-Endpoint';
    const pairedBy = typeof rec.actor === 'string' && rec.actor.trim() ? rec.actor.trim() : 'operator';
    const opsRaw = Array.isArray(rec.approvedOperations) ? rec.approvedOperations : [];
    const approvedOps = opsRaw.filter(isValidDeviceOperationId);

    if (this.pairingConsumed && !this.session) {
      this.recordAudit({
        operationId: 'agent.pair',
        actor: pairedBy,
        origin,
        outcome: 'denied',
        durationMs: 0,
        reason: 'Pairing revoked on this agent instance',
      });
      sendJson(res, 403, { error: 'Agent pairing has been revoked. Restart local agent to generate a new pairing secret.' });
      return;
    }

    if (!secret || !safeEqualHex(sha256Hex(secret), this.pairingSecretHash)) {
      this.recordAudit({
        operationId: 'agent.pair',
        actor: pairedBy,
        origin,
        outcome: 'denied',
        durationMs: 0,
        reason: 'Invalid pairing secret',
      });
      sendJson(res, 401, { error: 'Invalid pairing secret.' });
      return;
    }

    if (approvedOps.length === 0) {
      sendJson(res, 400, { error: 'At least one read-only approved operation must be declared during pairing.' });
      return;
    }

    const sessionToken = crypto.randomBytes(32).toString('hex');
    const pairingId = `WPAIR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const expiresAt = Date.now() + this.sessionTtlMs;

    this.session = {
      pairingId,
      tokenHash: sha256Hex(sessionToken),
      deviceLabel,
      approvedOperations: new Set(approvedOps),
      expiresAt,
      pairedBy,
    };

    this.recordAudit({
      operationId: 'agent.pair',
      actor: pairedBy,
      origin,
      outcome: 'completed',
      durationMs: 0,
      reason: `Paired with ${approvedOps.length} approved read-only operations`,
    });

    sendJson(res, 201, {
      pairingId,
      sessionToken,
      expiresAt: new Date(expiresAt).toISOString(),
      approvedOperations: approvedOps,
      readOnly: true,
      platform: 'windows',
      windowsHostRuntime: this.driver.isWindowsHost,
    });
  }

  private async handleExecute(req: IncomingMessage, res: ServerResponse, origin: string | null): Promise<void> {
    const start = Date.now();
    const body = await readBoundedJsonBody(req, 16_384).catch(() => null);
    if (!body || typeof body !== 'object') {
      sendJson(res, 400, { error: 'Invalid execution JSON payload.' });
      return;
    }

    const rec = body as Record<string, unknown>;

    // Explicit security guard: reject any attempt to supply arbitrary commands or scripts
    for (const key of Object.keys(rec)) {
      if (FORBIDDEN_EXEC_KEYS.has(key)) {
        this.recordAudit({
          operationId: 'agent.blocked_arbitrary_exec',
          actor: this.session!.pairedBy,
          origin,
          outcome: 'denied',
          durationMs: Date.now() - start,
          reason: `Rejected prohibited key "${key}"`,
        });
        sendJson(res, 403, { error: `Arbitrary execution parameters ("${key}") are strictly prohibited.` });
        return;
      }
    }

    const opId = rec.operationId;
    if (!isValidDeviceOperationId(opId)) {
      this.recordAudit({
        operationId: String(opId || 'unknown'),
        actor: this.session!.pairedBy,
        origin,
        outcome: 'denied',
        durationMs: Date.now() - start,
        reason: 'Operation not on fixed read-only catalog',
      });
      sendJson(res, 400, { error: 'Unsupported or unknown read-only operationId.' });
      return;
    }

    if (!this.session!.approvedOperations.has(opId)) {
      this.recordAudit({
        operationId: opId,
        actor: this.session!.pairedBy,
        origin,
        outcome: 'denied',
        durationMs: Date.now() - start,
        reason: 'Operation not approved in current pairing consent',
      });
      sendJson(res, 403, {
        error: `Operation "${opId}" was not approved by user consent for this pairing session.`,
      });
      return;
    }

    const params = rec.params && typeof rec.params === 'object' ? (rec.params as Record<string, unknown>) : {};
    const limit = typeof params.limit === 'number' && Number.isFinite(params.limit) ? params.limit : 75;

    try {
      const data = await this.executeWithTimeout(opId, limit);
      const durationMs = Date.now() - start;
      this.recordAudit({
        operationId: opId,
        actor: this.session!.pairedBy,
        origin,
        outcome: 'completed',
        durationMs,
      });
      sendJson(res, 200, {
        operationId: opId,
        readOnly: true,
        durationMs,
        data,
      });
    } catch (err) {
      const durationMs = Date.now() - start;
      const msg = err instanceof Error ? err.message : 'Operation failed.';
      const isTimeout = /timed out/i.test(msg);
      this.recordAudit({
        operationId: opId,
        actor: this.session!.pairedBy,
        origin,
        outcome: 'failed',
        durationMs,
        reason: msg,
      });
      sendJson(res, isTimeout ? 504 : 500, { error: msg });
    }
  }

  private async executeWithTimeout(opId: DeviceOperationId, limit: number): Promise<Record<string, unknown>> {
    const timeoutPromise = new Promise<never>((_, reject) => {
      setTimeout(() => {
        reject(new Error(`Windows Local Agent operation "${opId}" timed out after ${this.operationTimeoutMs}ms.`));
      }, this.operationTimeoutMs);
    });

    const opPromise = (async (): Promise<Record<string, unknown>> => {
      switch (opId) {
        case 'device.inventory.read':
          return (await this.driver.collectInventory(this.operationTimeoutMs)) as unknown as Record<string, unknown>;
        case 'device.processes.read':
          return (await this.driver.collectProcesses(limit, this.operationTimeoutMs)) as unknown as Record<string, unknown>;
        case 'device.software.read':
          return (await this.driver.collectSoftware(limit, this.operationTimeoutMs)) as unknown as Record<string, unknown>;
        case 'device.startup.read':
          return (await this.driver.collectStartup(this.operationTimeoutMs)) as unknown as Record<string, unknown>;
        case 'device.security_posture.read':
          return (await this.driver.collectSecurityPosture(this.operationTimeoutMs)) as unknown as Record<string, unknown>;
        case 'device.health.read':
          return (await this.driver.collectHealth(this.operationTimeoutMs)) as unknown as Record<string, unknown>;
      }
    })();

    return Promise.race([opPromise, timeoutPromise]);
  }
}

async function readBoundedJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error('Request payload exceeds maximum size.');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  return JSON.parse(text);
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}
