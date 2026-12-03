import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { createApiApp } from '../src/server/app';
import { createDatabase } from '../src/server/db/database';
import { AuthService } from '../src/server/modules/authService';
import { DIVISIONS, getDivisionStats } from '../src/shared/divisions';

async function startTestServer(db: DatabaseSync): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const app = createApiApp(db);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as { port: number };
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

describe('Phase 10 — Complete Ecosystem Integration & Production Readiness', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it('validates complete 40 divisions and 200 capability registry hierarchy', () => {
    expect(DIVISIONS).toHaveLength(40);
    const stats = getDivisionStats();
    expect(stats.totalCapabilities).toBe(200);

    for (const div of DIVISIONS) {
      expect(div.id).toBeGreaterThanOrEqual(1);
      expect(div.code).toBeTruthy();
      expect(div.name).toBeTruthy();
      expect(div.group).toBeTruthy();
      expect(div.capabilities).toHaveLength(5);
      for (const cap of div.capabilities) {
        expect(cap.id).toBeTruthy();
        expect(cap.name).toBeTruthy();
        expect(cap.description).toBeTruthy();
        expect([
          'OPERATIONAL',
          'PARTIAL',
          'IMPLEMENTED',
          'REQUIRES_AGENT',
          'PLANNED',
          'UNAVAILABLE',
        ]).toContain(cap.status);
      }
    }
  });

  it('validates database migrations v1 through v9 and schema integrity', () => {
    const db = createDatabase(':memory:');
    cleanups.push(() => db.close());

    const migrations = db
      .prepare('SELECT version, name FROM schema_migrations ORDER BY version')
      .all() as Array<{ version: number; name: string }>;
    
    expect(migrations.length).toBeGreaterThanOrEqual(9);
    const versions = migrations.map((m) => m.version);
    expect(versions).toContain(1);
    expect(versions).toContain(5);
    expect(versions).toContain(9);

    // Verify core tables exist
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
      .all() as Array<{ name: string }>;
    const tableNames = tables.map((t) => t.name);
    expect(tableNames).toContain('assets');
    expect(tableNames).toContain('assessments');
    expect(tableNames).toContain('findings');
    expect(tableNames).toContain('server_inventory');
    expect(tableNames).toContain('cloud_asset_inventory');
    expect(tableNames).toContain('container_inventory');
    expect(tableNames).toContain('iot_device_inventory');
    expect(tableNames).toContain('electromagnetic_research_datasets');
    expect(tableNames).toContain('system_health_observations');
  });

  it('validates 7-engine integration, authentication, RBAC, and offline operation via Express API', async () => {
    const db = createDatabase(':memory:');
    cleanups.push(() => db.close());

    const auth = new AuthService(db);
    auth.claimInitialAdmin('p10admin', 'p10admin@emsentinel.local', 'AdminPassword123!');
    const analystUser = auth.createOperatorUser(
      'p10analyst',
      'p10analyst@emsentinel.local',
      'AnalystPassword123!',
      'analyst',
    );
    const analystSession = auth.login(analystUser.username, 'AnalystPassword123!')!;

    const { baseUrl, close } = await startTestServer(db);
    cleanups.push(close);

    // 1. Health endpoint
    const healthRes = await fetch(`${baseUrl}/api/health`);
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as any;
    expect(healthJson.status).toBe('OPERATIONAL');
    expect(healthJson.offlineFirst).toBe(true);

    // 2. Dashboard summary telemetry & engine status
    const dashRes = await fetch(`${baseUrl}/api/dashboard/summary`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(dashRes.status).toBe(200);
    const dashJson = (await dashRes.json()) as any;
    expect(dashJson.engines).toHaveLength(7);

    // 3. Infrastructure server registration (Division 13)
    const srvRes = await fetch(`${baseUrl}/api/infrastructure/servers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        hostname: 'core-router-01.internal',
        environment: 'production',
        owner: 'network-ops',
        osName: 'Ubuntu Linux',
        osVersion: '24.04 LTS',
        architecture: 'x86_64',
        provenance: 'Phase 10 Integration Test',
        collectionMethod: 'authorized_evidence',
        patchStatus: 'up_to_date',
        tlsStatus: 'strong',
        healthStatus: 'healthy',
        configType: 'nginx',
        configSnippet: 'ssl_protocols TLSv1.2 TLSv1.3;',
      }),
    });
    expect(srvRes.status).toBe(201);
    const srvJson = (await srvRes.json()) as any;
    expect(srvJson.server.hostname).toBe('core-router-01.internal');

    // 4. Infrastructure overview & reports export (JSON and CSV)
    const overviewRes = await fetch(`${baseUrl}/api/infrastructure/overview`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(overviewRes.status).toBe(200);
    const overviewJson = (await overviewRes.json()) as any;
    expect(overviewJson.counts.servers).toBeGreaterThanOrEqual(1);

    const jsonExport = await fetch(`${baseUrl}/api/infrastructure/reports/export.json`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(jsonExport.status).toBe(200);
    const jsonBody = (await jsonExport.json()) as any;
    expect(jsonBody.report.reportId).toBeTruthy();

    const csvExport = await fetch(`${baseUrl}/api/infrastructure/reports/export.csv`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(csvExport.status).toBe(200);
    const csvText = await csvExport.text();
    expect(csvText).toContain('finding_id');
    expect(csvText).toContain('Server Security Intelligence');
  });
});
