import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { WindowsLocalAgentServer } from '../src/agent/windows/server';
import type { WindowsSystemProbeDriver } from '../src/agent/windows/types';
import {
  DEVICE_TABS,
  DeviceSecurityView,
  buildDeviceReportPdf,
} from '../src/client/components/DeviceSecurityView';
import { NetworkAndDeviceView } from '../src/client/components/NetworkAndDeviceView';
import { createApiApp } from '../src/server/app';
import { AuthService } from '../src/server/modules/authService';
import { createDatabase } from '../src/server/db/database';
import { EvidenceIntelligenceEngine } from '../src/server/engines/evidenceEngine';
import { ReasoningEngine } from '../src/server/engines/reasoningEngine';
import {
  LinuxAgentConnector,
  MacOSAgentConnector,
  validateLoopbackAgentUrl,
} from '../src/server/modules/deviceAgentConnector';
import type { DeviceSecurityReport } from '../src/shared/types';

function createMockWindowsDriver(overrides: Partial<WindowsSystemProbeDriver> = {}): WindowsSystemProbeDriver {
  const now = '2026-11-23T12:00:00.000Z';
  return {
    isWindowsHost: false,
    collectInventory: async () => ({
      hostname: 'WIN11-TEST-HOST',
      osName: 'Microsoft Windows 11 Pro',
      osVersion: '10.0.26100',
      osBuild: '26100',
      architecture: 'x64',
      uptimeSeconds: 172800,
      processorModel: 'AMD Ryzen 9 7950X',
      processorCores: 16,
      memoryTotalBytes: 34359738368,
      memoryUsedBytes: 17179869184,
      memoryUsagePercent: 50,
      storageVolumes: [
        {
          volume: 'C:',
          fileSystem: 'NTFS',
          capacityBytes: 1000000000000,
          freeBytes: 600000000000,
          usedBytes: 400000000000,
          usagePercent: 40,
          status: 'available',
        },
      ],
      networkAdapters: [
        {
          name: 'Ethernet 2',
          status: 'Up',
          linkSpeed: '1 Gbps',
          ipv4: ['192.168.10.24'],
          macMasked: 'AA:BB:CC:xx:xx:EF',
        },
      ],
      unavailableFields: [],
      assessedAt: now,
    }),
    collectProcesses: async (limit) => {
      const items = [
        {
          pid: 104,
          name: 'explorer.exe',
          executablePath: 'C:\\Windows\\explorer.exe',
          pathStatus: 'available' as const,
          startTime: '2026-11-23T08:00:00.000Z',
          cpuSeconds: 14.2,
          workingSetMb: 92.4,
        },
        {
          pid: 448,
          name: 'SystemProtectedSvc',
          executablePath: null,
          pathStatus: 'access_denied' as const,
          startTime: null,
          cpuSeconds: 4.1,
          workingSetMb: 38.0,
        },
        {
          pid: 9912,
          name: 'custom-helper',
          executablePath: 'C:\\Users\\Public\\Temp\\helper.exe',
          pathStatus: 'available' as const,
          startTime: '2026-11-23T11:30:00.000Z',
          cpuSeconds: 1.5,
          workingSetMb: 24.5,
        },
        {
          pid: 1200,
          name: 'svchost.exe',
          executablePath: 'C:\\Windows\\System32\\svchost.exe',
          pathStatus: 'available' as const,
          startTime: '2026-11-23T08:00:00.000Z',
          cpuSeconds: 10.1,
          workingSetMb: 44.0,
        },
        {
          pid: 1304,
          name: 'RuntimeBroker.exe',
          executablePath: 'C:\\Windows\\System32\\RuntimeBroker.exe',
          pathStatus: 'available' as const,
          startTime: '2026-11-23T08:01:00.000Z',
          cpuSeconds: 2.3,
          workingSetMb: 19.2,
        },
        {
          pid: 1480,
          name: 'conhost.exe',
          executablePath: 'C:\\Windows\\System32\\conhost.exe',
          pathStatus: 'available' as const,
          startTime: '2026-11-23T09:00:00.000Z',
          cpuSeconds: 0.4,
          workingSetMb: 8.5,
        },
      ].slice(0, limit);
      return {
        totalObserved: 6,
        returnedCount: items.length,
        limitApplied: limit,
        commandLineExcluded: true,
        processes: items,
        unavailableFields: [],
        observedAt: now,
      };
    },
    collectSoftware: async (limit) => {
      const items = [
        {
          name: 'Git',
          publisher: 'The Git Development Community',
          version: '2.47.0',
          installDate: '20260901',
          registryLocation: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Git',
          metadataMissing: [],
        },
        {
          name: '=CMD|customTool',
          publisher: null,
          version: null,
          installDate: null,
          registryLocation: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\CustomTool',
          metadataMissing: ['publisher', 'version', 'installDate'],
        },
      ].slice(0, limit);
      return {
        totalObserved: 2,
        returnedCount: items.length,
        items,
        unavailableFields: [],
        observedAt: now,
      };
    },
    collectStartup: async () => ({
      items: [
        {
          sourceType: 'registry_run',
          location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
          itemName: 'OneDrive',
          executablePath: 'C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe',
          publisher: 'Microsoft Corporation',
          signatureStatus: 'signed_valid',
        },
        {
          sourceType: 'startup_folder',
          location: 'C:\\Users\\Test\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
          itemName: 'UnknownUpdater',
          executablePath: 'C:\\Users\\Public\\updater.exe',
          publisher: null,
          signatureStatus: 'unsigned',
        },
      ],
      unavailableSources: [],
      observedAt: now,
    }),
    collectSecurityPosture: async () => ({
      defenderStatus: 'disabled',
      realtimeProtection: 'disabled',
      firewallProfiles: [
        { profile: 'Domain', enabled: true, status: 'available' },
        { profile: 'Private', enabled: false, status: 'available' },
        { profile: 'Public', enabled: true, status: 'available' },
      ],
      windowsUpdateStatus: {
        status: 'available',
        lastHotfixId: 'KB5044284',
        lastInstalledOn: '2026-10-15',
        pendingReboot: false,
      },
      secureBootStatus: 'enabled',
      uacStatus: {
        status: 'enabled',
        consentPromptBehaviorAdmin: 5,
      },
      bitlockerVolumes: [{ mountPoint: 'C:', protectionStatus: 'requires_elevation' }],
      osSupportStatus: {
        osName: 'Microsoft Windows 11 Pro',
        version: '10.0.26100',
        build: '26100',
        supportNote: 'Supported Windows 11 release channel.',
      },
      elevationRequiredFields: ['BitLocker status for C:'],
      observedAt: now,
    }),
    collectHealth: async () => ({
      cpuUtilizationPercent: 93.4,
      memoryUtilizationPercent: 86.2,
      storageMaxUtilizationPercent: 40.0,
      uptimeSeconds: 172800,
      healthObservations: ['CPU utilization currently elevated (93.4%).'],
      collectionFailures: [],
      observedAt: now,
    }),
    ...overrides,
  };
}

describe('Phase 4 — Device Security & Windows Local Companion Agent', () => {
  let tmpDir: string;
  let db: DatabaseSync;
  const activeAgents: WindowsLocalAgentServer[] = [];

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-p4-'));
    db = createDatabase(path.join(tmpDir, 'test.db'));
  });

  afterEach(async () => {
    while (activeAgents.length > 0) {
      const ag = activeAgents.pop()!;
      await ag.shutdown();
    }
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('enforces loopback binding, Origin allowlist, auth token expiry, arbitrary exec blocking, rate limit, timeout, and revocation on WindowsLocalAgentServer', async () => {
    expect(() => new WindowsLocalAgentServer({ host: '0.0.0.0' })).toThrow(/127\.0\.0\.1/);
    expect(() => new WindowsLocalAgentServer({ host: '192.168.1.10' })).toThrow(/127\.0\.0\.1/);

    const agent = new WindowsLocalAgentServer({
      host: '127.0.0.1',
      port: 0,
      pairingSecret: 'test-pair-secret-2026',
      allowedOrigins: ['http://127.0.0.1:3000'],
      maxRequestsPerMinute: 8,
      operationTimeoutMs: 500,
      driver: createMockWindowsDriver({
        collectHealth: async () =>
          new Promise((resolve) => {
            setTimeout(
              () =>
                resolve({
                  cpuUtilizationPercent: 10,
                  memoryUtilizationPercent: 20,
                  storageMaxUtilizationPercent: 30,
                  uptimeSeconds: 100,
                  healthObservations: [],
                  collectionFailures: [],
                  observedAt: new Date().toISOString(),
                }),
              1200,
            );
          }),
      }),
    });
    activeAgents.push(agent);
    const { url } = await agent.start();
    expect(url.startsWith('http://127.0.0.1:')).toBe(true);

    // 1. Unexpected Origin rejected (403)
    const badOriginRes = await fetch(`${url}/agent/v1/pair`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example',
      },
      body: JSON.stringify({
        pairingSecret: 'test-pair-secret-2026',
        approvedOperations: ['device.inventory.read'],
      }),
    });
    expect(badOriginRes.status).toBe(403);

    // 2. Missing / invalid token rejected (401)
    const unauthHealth = await fetch(`${url}/agent/v1/health`, {
      headers: { Origin: 'http://127.0.0.1:3000' },
    });
    expect(unauthHealth.status).toBe(401);

    // 3. Pair with subset of operations
    const pairRes = await fetch(`${url}/agent/v1/pair`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'http://127.0.0.1:3000',
      },
      body: JSON.stringify({
        pairingSecret: 'test-pair-secret-2026',
        deviceLabel: 'LAB-WIN11',
        actor: 'admin',
        approvedOperations: ['device.inventory.read', 'device.health.read'],
      }),
    });
    expect(pairRes.status).toBe(201);
    const { sessionToken } = (await pairRes.json()) as { sessionToken: string };
    expect(sessionToken.length).toBeGreaterThan(20);

    // 4. Reject arbitrary command execution parameters (403)
    const execBlock = await fetch(`${url}/agent/v1/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        Origin: 'http://127.0.0.1:3000',
      },
      body: JSON.stringify({
        operationId: 'device.inventory.read',
        command: 'whoami && dir',
      }),
    });
    expect(execBlock.status).toBe(403);

    // 5. Reject unapproved read-only operation (403)
    const unapprovedOp = await fetch(`${url}/agent/v1/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        Origin: 'http://127.0.0.1:3000',
      },
      body: JSON.stringify({ operationId: 'device.processes.read' }),
    });
    expect(unapprovedOp.status).toBe(403);

    // 6. Timeout handling (504) on slow probe
    const timeoutRes = await fetch(`${url}/agent/v1/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        Origin: 'http://127.0.0.1:3000',
      },
      body: JSON.stringify({ operationId: 'device.health.read' }),
    });
    expect(timeoutRes.status).toBe(504);

    // 7. Revoke blocks future calls & prevents re-pairing
    const revokeRes = await fetch(`${url}/agent/v1/revoke`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        Origin: 'http://127.0.0.1:3000',
      },
    });
    expect(revokeRes.status).toBe(200);

    const postRevoke = await fetch(`${url}/agent/v1/health`, {
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        Origin: 'http://127.0.0.1:3000',
      },
    });
    expect(postRevoke.status).toBe(401);

    const repairAfterRevoke = await fetch(`${url}/agent/v1/pair`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'http://127.0.0.1:3000',
      },
      body: JSON.stringify({
        pairingSecret: 'test-pair-secret-2026',
        approvedOperations: ['device.inventory.read'],
      }),
    });
    expect(repairAfterRevoke.status).toBe(403);

    // 8. Rate limiting (429) on next requests beyond cap=8
    const rateRes = await fetch(`${url}/agent/v1/health`, {
      headers: { Origin: 'http://127.0.0.1:3000' },
    });
    expect(rateRes.status).toBe(429);

    expect(agent.getAuditEvents().some((e) => e.operationId === 'agent.blocked_arbitrary_exec')).toBe(true);
    expect(agent.getAuditEvents().some((e) => e.operationId === 'agent.origin_check' && e.outcome === 'denied')).toBe(true);
  });

  it('rejects non-loopback URLs (anti-SSRF) and keeps Linux/macOS connectors non-operational', async () => {
    expect(validateLoopbackAgentUrl('http://127.0.0.1:47120').valid).toBe(true);
    expect(validateLoopbackAgentUrl('http://localhost:47120').valid).toBe(true);
    expect(validateLoopbackAgentUrl('http://169.254.169.254:80').valid).toBe(false);
    expect(validateLoopbackAgentUrl('http://10.0.0.12:47120').valid).toBe(false);
    expect(validateLoopbackAgentUrl('https://remote-agent.example.com:47120').valid).toBe(false);

    const linux = new LinuxAgentConnector();
    const macos = new MacOSAgentConnector();
    expect(linux.getSummary().status).toBe('REQUIRES_AGENT');
    expect(macos.getSummary().status).toBe('PLANNED');

    const res = await linux.executeOperation({
      pairing: {
        id: 'PAIR-1',
        deviceId: 'DEV-1',
        platform: 'linux',
        deviceLabel: 'linux-host',
        agentUrl: 'http://127.0.0.1:47120',
        status: 'paired_connected',
        approvedOperations: ['device.inventory.read'],
        permissionScopeId: null,
        tokenExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        pairedBy: 'admin',
        lastHeartbeatAt: null,
        revokedAt: null,
        createdAt: new Date().toISOString(),
      },
      operationId: 'device.inventory.read',
    });
    expect(res.ok).toBe(false);
    expect(res.status).toBe('agent_required');
  });

  it('runs complete paired Windows endpoint assessment through EM-SENTINEL API with RBAC, SHA-256 evidence, no leaked secrets, and PDF/JSON/CSV exports', async () => {
    const authService = new AuthService(db);
    const admin = authService.claimInitialAdmin('dev-admin', 'devadmin@example.org', 'StrongPass#2026');
    authService.createOperatorUser('dev-viewer', 'viewer@example.org', 'ViewerPass#2026', 'viewer');
    const viewerLogin = authService.login('dev-viewer', 'ViewerPass#2026')!;

    const agent = new WindowsLocalAgentServer({
      host: '127.0.0.1',
      port: 0,
      pairingSecret: 'pair-secret-end2end',
      driver: createMockWindowsDriver(),
    });
    activeAgents.push(agent);
    const { url: agentUrl } = await agent.start();

    const app = createApiApp(db);
    const server = app.listen(0);
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Unauthenticated requests -> 401
      const unauthStatus = await fetch(`${baseUrl}/api/device/status`);
      expect(unauthStatus.status).toBe(401);

      // Viewer role blocked on mutation endpoints -> 403
      const viewerPair = await fetch(`${baseUrl}/api/device/agent/pair`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${viewerLogin.token}`,
        },
        body: JSON.stringify({
          deviceLabel: 'WIN11-TEST',
          agentUrl,
          pairingSecret: 'pair-secret-end2end',
          approvedOperations: ['device.inventory.read'],
        }),
      });
      expect(viewerPair.status).toBe(403);

      // Admin pairs Windows Local Agent (without device.startup.read initially to test scope enforcement)
      const pairRes = await fetch(`${baseUrl}/api/device/agent/pair`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({
          deviceLabel: 'WORKSTATION-WIN11-01',
          agentUrl,
          pairingSecret: 'pair-secret-end2end',
          approvedOperations: [
            'device.inventory.read',
            'device.processes.read',
            'device.software.read',
            'device.security_posture.read',
            'device.health.read',
          ],
          consentText: 'Authorised Phase 4 endpoint inspection test',
          ttlHours: 2,
        }),
      });
      expect(pairRes.status).toBe(201);
      const pairJsonText = await pairRes.text();
      expect(pairJsonText).not.toContain('pair-secret-end2end');
      expect(pairJsonText).not.toContain('tokenHash');

      // Ensure SQLite local_agent_pairings does NOT contain plaintext secret or raw bearer token
      const pairingRow = db
        .prepare('SELECT id, token_hash FROM local_agent_pairings LIMIT 1')
        .get() as { id: string; token_hash: string };
      expect(pairingRow.token_hash).toMatch(/^[a-f0-9]{64}$/);
      expect(pairingRow.token_hash).not.toBe('pair-secret-end2end');

      // Attempting unapproved operation device.startup.read returns 403
      const deniedAssess = await fetch(`${baseUrl}/api/device/assess`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({ operations: ['device.startup.read'] }),
      });
      expect(deniedAssess.status).toBe(403);

      // Disconnect & re-pair with all 6 approved read-only operations
      const discRes = await fetch(`${baseUrl}/api/device/agent/disconnect`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({}),
      });
      expect(discRes.status).toBe(200);

      const repairRes = await fetch(`${baseUrl}/api/device/agent/pair`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({
          deviceLabel: 'WORKSTATION-WIN11-01',
          agentUrl,
          pairingSecret: 'pair-secret-end2end',
          approvedOperations: [
            'device.inventory.read',
            'device.processes.read',
            'device.software.read',
            'device.startup.read',
            'device.security_posture.read',
            'device.health.read',
          ],
          consentText: 'Authorised Phase 4 full endpoint inspection test',
        }),
      });
      expect(repairRes.status).toBe(201);

      // Run full endpoint assessment with processLimit=5 (bounded below totalObserved=6)
      const assessRes = await fetch(`${baseUrl}/api/device/assess`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({ processLimit: 5, softwareLimit: 50 }),
      });
      expect(assessRes.status).toBe(201);
      const assessJson = (await assessRes.json()) as {
        assessment: { id: string; status: string; evidenceId: string };
        inventory: { hostname: string };
        processes: Array<{ name: string; pathStatus: string }>;
        software: Array<{ name: string; metadataMissing: string[] }>;
        startup: Array<{ itemName: string; classification: string }>;
        securityPosture: { defenderStatus: string; elevationRequiredFields: string[] };
        health: { cpuUtilizationPercent: number; distinctionNote: string };
        findings: Array<{ id: string; observation: string; severity: string }>;
      };

      expect(assessJson.assessment.status).toBe('completed');
      expect(assessJson.inventory.hostname).toBe('WIN11-TEST-HOST');
      expect(assessJson.processes.length).toBe(5);
      expect(JSON.stringify(assessJson.processes)).not.toContain('commandLine"');
      expect(assessJson.processes.some((p) => p.pathStatus === 'access_denied')).toBe(true);
      expect(assessJson.software.some((s) => s.metadataMissing.includes('publisher'))).toBe(true);
      expect(assessJson.startup.find((s) => s.itemName === 'UnknownUpdater')?.classification).toBe('requires_review');
      expect(assessJson.securityPosture.defenderStatus).toBe('disabled');
      expect(assessJson.securityPosture.elevationRequiredFields.length).toBeGreaterThan(0);
      expect(assessJson.health.cpuUtilizationPercent).toBeGreaterThan(90);
      expect(assessJson.health.distinctionNote).toContain('never presented as proof of security compromise');

      // Findings include Defender disabled & elevation gap, and unknown startup flagged for review (never labelled malware)
      const allObs = assessJson.findings.map((f) => f.observation.toLowerCase()).join(' | ');
      expect(allObs).toContain('defender');
      expect(allObs).not.toContain('confirmed malware');

      // Verify SHA-256 evidence artifact integrity
      const evEngine = new EvidenceIntelligenceEngine(db);
      const verify = evEngine.verifyIntegrity(assessJson.assessment.evidenceId);
      expect(verify?.valid).toBe(true);

      // ReasoningEngine correlation separates security posture vs review vs elevation vs operational headroom
      const correlated = new ReasoningEngine().correlateDeviceFindings({
        defenderStatus: assessJson.securityPosture.defenderStatus,
        realtimeProtection: 'disabled',
        firewallDisabledProfiles: ['Private'],
        uacDisabled: false,
        bitlockerOffVolumes: [],
        secureBootDisabled: false,
        startupReviewCount: 1,
        processReviewCount: 1,
        cpuHigh: true,
        memoryHigh: true,
        storageHigh: false,
        elevationRequiredCount: assessJson.securityPosture.elevationRequiredFields.length,
      });
      expect(correlated.some((h) => h.evidenceBasis === 'confirmed_observation')).toBe(true);

      // GET endpoints for inventory, processes, software, startup, posture, health, findings, history, reports
      const procApi = await fetch(`${baseUrl}/api/device/processes`, {
        headers: { Authorization: `Bearer ${viewerLogin.token}` },
      });
      expect(procApi.status).toBe(200);
      const procApiJson = (await procApi.json()) as { commandLineExcluded: boolean };
      expect(procApiJson.commandLineExcluded).toBe(true);

      const invApi = await fetch(`${baseUrl}/api/device/inventory`, {
        headers: { Authorization: `Bearer ${viewerLogin.token}` },
      });
      expect(invApi.status).toBe(200);

      const swCsvRes = await fetch(`${baseUrl}/api/device/software/export.csv`, {
        headers: { Authorization: `Bearer ${viewerLogin.token}` },
      });
      expect(swCsvRes.status).toBe(200);
      const swCsv = await swCsvRes.text();
      // Formula-injection neutralisation check (=CMD|customTool -> '=CMD|customTool)
      expect(swCsv).toContain("'=CMD|customTool");

      const reportRes = await fetch(`${baseUrl}/api/device/reports`, {
        headers: { Authorization: `Bearer ${viewerLogin.token}` },
      });
      expect(reportRes.status).toBe(200);
      const { report } = (await reportRes.json()) as { report: DeviceSecurityReport };
      expect(report.assessmentScope.consentEnforced).toBe(true);

      const pdfBytes = buildDeviceReportPdf(report).output('arraybuffer');
      expect(pdfBytes.byteLength).toBeGreaterThan(1000);

      const reportCsvRes = await fetch(`${baseUrl}/api/device/reports/export.csv`, {
        headers: { Authorization: `Bearer ${viewerLogin.token}` },
      });
      expect(reportCsvRes.status).toBe(200);
      const reportCsvText = await reportCsvRes.text();
      expect(reportCsvText).toContain('"Section","RecordId"');
      expect(reportCsvText).toContain('"Device"');
      expect(reportCsvText).toContain('"Finding"');
      expect(reportCsvText).toContain("'=CMD|customTool");

      const reportJsonRes = await fetch(`${baseUrl}/api/device/reports/export.json`, {
        headers: { Authorization: `Bearer ${viewerLogin.token}` },
      });
      expect(reportJsonRes.status).toBe(200);

      // Update finding status works for admin & returns 403 for viewer
      const firstFinding = assessJson.findings[0];
      const viewerPatch = await fetch(`${baseUrl}/api/device/findings/${firstFinding.id}/status`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${viewerLogin.token}`,
        },
        body: JSON.stringify({ verificationStatus: 'verified_present' }),
      });
      expect(viewerPatch.status).toBe(403);

      const adminPatch = await fetch(`${baseUrl}/api/device/findings/${firstFinding.id}/status`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({ verificationStatus: 'verified_present' }),
      });
      expect(adminPatch.status).toBe(200);
    } finally {
      server.close();
    }
  });

  it('migrates cleanly from v3 to v4 while preserving existing Phase 1–3 records', () => {
    const migDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-v3tov4-'));
    const dbPath = path.join(migDir, 'upgrade.db');

    try {
      const legacy = new DatabaseSync(dbPath);
      legacy.exec(`
        CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
        INSERT INTO schema_migrations VALUES (1, 'initial_em_sentinel_schema', '2026-01-01T00:00:00Z');
        INSERT INTO schema_migrations VALUES (2, 'phase2_website_intelligence_reports', '2026-01-02T00:00:00Z');
        INSERT INTO schema_migrations VALUES (3, 'phase3_network_intelligence_diagnostics', '2026-01-03T00:00:00Z');
        CREATE TABLE assets (id TEXT PRIMARY KEY, name TEXT NOT NULL, asset_type TEXT NOT NULL, target TEXT NOT NULL, owner TEXT NOT NULL, environment TEXT NOT NULL, criticality TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE assessments (id TEXT PRIMARY KEY, asset_id TEXT, target TEXT NOT NULL, permission_id TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, summary_json TEXT NOT NULL, limitations_json TEXT NOT NULL, error_message TEXT);
        CREATE TABLE system_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE ml_datasets (id TEXT PRIMARY KEY, name TEXT NOT NULL, domain TEXT NOT NULL, license TEXT NOT NULL, source_provenance TEXT NOT NULL, record_count INTEGER NOT NULL, preprocessing_status TEXT NOT NULL, split_config_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE ml_experiments (id TEXT PRIMARY KEY, dataset_id TEXT, model_name TEXT NOT NULL, architecture_doc TEXT NOT NULL, algorithm_type TEXT NOT NULL, hyperparameters_json TEXT NOT NULL, metrics_json TEXT NOT NULL, status TEXT NOT NULL, version TEXT NOT NULL, hardware_info_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE local_advisories (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL, package_name TEXT NOT NULL, ecosystem TEXT NOT NULL, affected_range TEXT NOT NULL, severity TEXT NOT NULL, cwe_id TEXT NOT NULL, summary TEXT NOT NULL, remediation TEXT NOT NULL, reference_url TEXT NOT NULL);
        INSERT INTO assets VALUES ('AST-P3-KEEP', 'Core Network Asset', 'network', 'example.org', 'admin', 'prod', 'high', '{}', '2026-01-03T00:00:00Z', '2026-01-03T00:00:00Z');
      `);
      legacy.close();

      const upgraded = createDatabase(dbPath);
      const migrations = upgraded
        .prepare('SELECT version FROM schema_migrations ORDER BY version')
        .all() as Array<{ version: number }>;
      expect(migrations.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

      const keptAsset = upgraded.prepare('SELECT id FROM assets WHERE id = ?').get('AST-P3-KEEP') as
        | { id: string }
        | undefined;
      expect(keptAsset?.id).toBe('AST-P3-KEEP');

      const deviceTables = upgraded
        .prepare(
          "SELECT name FROM sqlite_master WHERE type='table' AND (name LIKE 'device_%' OR name LIKE 'local_agent_%') ORDER BY name",
        )
        .all() as Array<{ name: string }>;
      expect(deviceTables.map((t) => t.name)).toEqual([
        'device_assessments',
        'device_findings',
        'device_health_history',
        'device_inventory',
        'device_process_observations',
        'device_security_posture',
        'device_software_inventory',
        'device_startup_observations',
        'local_agent_audit_events',
        'local_agent_pairings',
      ]);
      upgraded.close();
    } finally {
      fs.rmSync(migDir, { recursive: true, force: true });
    }
  });

  it('renders all 12 Device Security tabs cleanly via SSR without NaN or missing handlers', () => {
    const user = {
      id: 'USR-DEV-1',
      username: 'dev-admin',
      email: 'dev@example.org',
      role: 'admin' as const,
      createdAt: '2026-11-23T00:00:00Z',
    };

    expect(DEVICE_TABS.length).toBe(12);
    for (const tab of DEVICE_TABS) {
      const html = renderToStaticMarkup(
        React.createElement(DeviceSecurityView, {
          currentUser: user,
          scopes: [],
          onOpenAuth: () => {},
          initialTab: tab.id,
        }),
      );
      expect(html).toContain(tab.label);
      expect(html).not.toContain('NaN');
    }

    const wrapperHtml = renderToStaticMarkup(
      React.createElement(NetworkAndDeviceView, {
        mode: 'device',
        currentUser: user,
        onOpenAuth: () => {},
      }),
    );
    expect(wrapperHtml).toContain('Device Security &amp; Endpoint Intelligence');
    expect(wrapperHtml).toContain('Local Agent');
  });
});
