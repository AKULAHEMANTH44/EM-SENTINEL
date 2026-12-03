import dns from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApiApp } from '../src/server/app.js';
import { createDatabase } from '../src/server/db/database.js';
import { EvidenceIntelligenceEngine } from '../src/server/engines/evidenceEngine.js';
import { PermissionAndTrustEngine } from '../src/server/engines/permissionEngine.js';
import { ReasoningEngine } from '../src/server/engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../src/server/engines/riskEngine.js';
import { AuthService } from '../src/server/modules/authService.js';
import { NetworkIntelligenceModule } from '../src/server/modules/networkIntelligence.js';
import {
  NETWORK_TABS,
  NetworkIntelligenceView,
  buildNetworkReportPdf,
} from '../src/client/components/NetworkIntelligenceView.js';
import { NetworkAndDeviceView } from '../src/client/components/NetworkAndDeviceView.js';

function createFakeSocket(outcome: 'connect' | 'refused' | 'timeout', connectDelayMs = 8) {
  const sock = new EventEmitter() as unknown as net.Socket & {
    setTimeout: (ms: number) => void;
    destroy: () => void;
  };
  let destroyed = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  sock.setTimeout = (_ms: number) => {
    // controlled manually in mock outcome
    return sock;
  };
  sock.destroy = () => {
    destroyed = true;
    if (timer) clearTimeout(timer);
    return sock;
  };

  timer = setTimeout(() => {
    if (destroyed) return;
    if (outcome === 'connect') {
      sock.emit('connect');
    } else if (outcome === 'refused') {
      const err = new Error('connect ECONNREFUSED') as NodeJS.ErrnoException;
      err.code = 'ECONNREFUSED';
      sock.emit('error', err);
    } else {
      sock.emit('timeout');
    }
  }, connectDelayMs);

  return sock;
}

describe('Phase 3 — Network Intelligence & Infrastructure Diagnostics', () => {
  let db: ReturnType<typeof createDatabase>;
  let permissions: PermissionAndTrustEngine;
  let networkModule: NetworkIntelligenceModule;

  beforeEach(() => {
    db = createDatabase(':memory:');
    permissions = new PermissionAndTrustEngine(db);
    networkModule = new NetworkIntelligenceModule(db, permissions);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('collects network interfaces accurately and distinguishes empty from populated inventories', () => {
    const populated = networkModule.collectAndPersistInterfaces('tester');
    expect(populated.status).toBe('available');
    expect(populated.interfaces.length).toBeGreaterThan(0);
    expect(populated.dnsConfig.status).toBe('available');
    expect(['available', 'unavailable', 'agent_required']).toContain(populated.gateway.status);

    // Check persistence in SQLite
    const count = (db.prepare('SELECT COUNT(*) as c FROM network_interfaces').get() as { c: number }).c;
    expect(count).toBe(populated.interfaces.length);

    // Verify empty interface handling (never fabricates fake NICs)
    vi.spyOn(os, 'networkInterfaces').mockReturnValue({});
    const emptyRes = networkModule.collectAndPersistInterfaces('tester');
    expect(emptyRes.status).toBe('empty');
    expect(emptyRes.interfaces.length).toBe(0);
    expect(emptyRes.explanation).toContain('no active interface bindings');
  });

  it('enforces independent status across all 15 Network Intelligence capabilities and 3 OS connectors', () => {
    const status = networkModule.getNetworkStatus();
    expect(status.capabilities.length).toBe(15);

    const pktLossCap = status.capabilities.find((c) => c.number === 9);
    expect(pktLossCap).toBeDefined();
    expect(pktLossCap!.status).toBe('REQUIRES_AGENT');
    expect(pktLossCap!.limitation).toContain('never fabricated as 0%');

    const fwCap = status.capabilities.find((c) => c.number === 12);
    expect(fwCap).toBeDefined();
    expect(fwCap!.status).toBe('PARTIAL');

    expect(status.agentConnectors.map((c) => c.platform).sort()).toEqual(['linux', 'macos', 'windows']);
    expect(status.agentConnectors.every((c) => c.readOnlyOnly && c.consentRequired)).toBe(true);
  });

  it('enforces explicit consent and blocks invalid or SSRF destinations on remote diagnostics', async () => {
    const scope = permissions.grantScope({
      targetPattern: '127.0.0.1',
      assessmentMode: 'passive',
      consentGrantedBy: 'admin',
      consentText: 'Authorised test',
      scopeNotes: 'SSRF verification',
    });

    const ssrfTargets = [
      '127.0.0.1',
      'http://localhost:3000',
      'http://169.254.169.254/latest/meta-data/',
      '10.0.0.1',
      'javascript:alert(1)',
    ];

    for (const target of ssrfTargets) {
      const s = permissions.grantScope({
        targetPattern: target,
        assessmentMode: 'passive',
        consentGrantedBy: 'admin',
        consentText: 'SSRF test',
        scopeNotes: 'Test',
      });
      await expect(
        networkModule.runConnectivityCheck({
          target,
          permissionId: s.id,
          mode: 'passive',
          actor: 'admin',
        }),
      ).rejects.toThrow();
    }

    // Out-of-scope rejection
    const exScope = permissions.grantScope({
      targetPattern: 'example.com',
      assessmentMode: 'passive',
      consentGrantedBy: 'admin',
      consentText: 'Authorised for example.com only',
      scopeNotes: 'Scope check',
    });
    await expect(
      networkModule.runConnectivityCheck({
        target: 'example.org',
        permissionId: exScope.id,
        mode: 'passive',
        actor: 'admin',
      }),
    ).rejects.toThrow(/does not match authorised scope/i);

    // Revoked scope rejection
    permissions.revokeScope(scope.id, 'admin');
    await expect(
      networkModule.runConnectivityCheck({
        target: '127.0.0.1',
        permissionId: scope.id,
        mode: 'passive',
        actor: 'admin',
      }),
    ).rejects.toThrow(/revoked/i);

    // Local agent connector denies requests without explicit consent
    const denied = await networkModule.agentRegistry.runReadOnlyDiagnostic({
      requestId: 'REQ-1',
      platform: 'linux',
      diagnosticType: 'interfaces',
      consentGranted: false,
      actor: 'admin',
      timeoutMs: 1000,
    });
    expect(denied.status).toBe('denied');
  });

  it('handles DNS lookup success and DNS failure honestly with persisted evidence and findings', async () => {
    const scopeOk = permissions.grantScope({
      targetPattern: 'example.com',
      assessmentMode: 'passive',
      consentGrantedBy: 'analyst',
      consentText: 'Authorised DNS check',
      scopeNotes: 'Phase 3 test',
    });

    vi.spyOn(dns, 'resolve4').mockResolvedValue(['93.184.216.34']);
    vi.spyOn(dns, 'resolve6').mockResolvedValue(['2606:2800:220:1:248:1893:25c8:1946']);
    vi.spyOn(dns, 'resolveMx').mockResolvedValue([{ exchange: 'mail.example.com', priority: 10 }]);
    vi.spyOn(dns, 'resolveNs').mockResolvedValue(['a.iana-servers.net', 'b.iana-servers.net']);
    vi.spyOn(dns, 'resolveTxt').mockImplementation(async (domain: string) => {
      if (domain.startsWith('_dmarc.')) return [['v=DMARC1; p=reject;']];
      return [['v=spf1 -all']];
    });
    vi.spyOn(dns, 'resolveCaa').mockRejectedValue(Object.assign(new Error('ENODATA'), { code: 'ENODATA' }));

    const okRes = await networkModule.runDnsDiagnostic({
      target: 'example.com',
      permissionId: scopeOk.id,
      mode: 'passive',
      actor: 'analyst',
    });
    expect(okRes.records.a).toEqual(['93.184.216.34']);
    expect(okRes.records.spfRecords).toEqual(['v=spf1 -all']);
    expect(okRes.evidenceId).toBeTruthy();

    // Verify SHA-256 evidence integrity
    const evEngine = new EvidenceIntelligenceEngine(db);
    const verified = evEngine.verifyIntegrity(okRes.evidenceId!);
    expect(verified?.valid).toBe(true);

    // Test DNS failure handling
    const scopeFail = permissions.grantScope({
      targetPattern: 'missing.example',
      assessmentMode: 'passive',
      consentGrantedBy: 'analyst',
      consentText: 'Authorised negative DNS check',
      scopeNotes: 'Phase 3 test',
    });
    vi.spyOn(dns, 'lookup').mockRejectedValue(Object.assign(new Error('getaddrinfo ENOTFOUND missing.example'), { code: 'ENOTFOUND' }));
    vi.spyOn(dns, 'resolve4').mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }));
    vi.spyOn(dns, 'resolve6').mockRejectedValue(Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }));

    const failConn = await networkModule.runConnectivityCheck({
      target: 'missing.example',
      permissionId: scopeFail.id,
      mode: 'passive',
      actor: 'analyst',
    });
    expect(failConn.available).toBe(false);
    expect(failConn.dnsStatus).toBe('failed');
    expect(failConn.errorCategory).toBe('DNS_FAILURE');
  });

  it('handles connection timeouts and connection refusals cleanly', async () => {
    const scope = permissions.grantScope({
      targetPattern: '93.184.216.34',
      assessmentMode: 'passive',
      consentGrantedBy: 'admin',
      consentText: 'Timeout/Refusal probe test',
      scopeNotes: 'Controlled socket test',
    });

    vi.spyOn(net, 'createConnection').mockImplementationOnce(
      () => createFakeSocket('timeout', 10) as unknown as net.Socket,
    );
    const timeoutRes = await networkModule.runConnectivityCheck({
      target: '93.184.216.34',
      port: 8443,
      permissionId: scope.id,
      mode: 'passive',
      actor: 'admin',
      timeoutMs: 1000,
    });
    expect(timeoutRes.available).toBe(false);
    expect(timeoutRes.timedOut).toBe(true);
    expect(timeoutRes.errorCategory).toBe('CONNECTION_TIMEOUT');

    vi.spyOn(net, 'createConnection').mockImplementationOnce(
      () => createFakeSocket('refused', 5) as unknown as net.Socket,
    );
    const refusedRes = await networkModule.runConnectivityCheck({
      target: '93.184.216.34',
      port: 8444,
      permissionId: scope.id,
      mode: 'passive',
      actor: 'admin',
      timeoutMs: 1000,
    });
    expect(refusedRes.available).toBe(false);
    expect(refusedRes.errorCategory).toBe('CONNECTION_REFUSED');
  });

  it('computes latency & jitter accurately and NEVER fakes ICMP packet loss as 0%', async () => {
    const scope = permissions.grantScope({
      targetPattern: '93.184.216.34',
      assessmentMode: 'passive',
      consentGrantedBy: 'admin',
      consentText: 'Latency probe test',
      scopeNotes: 'Phase 3 latency test',
    });

    // 3 successful probes + 1 failed probe
    let call = 0;
    vi.spyOn(net, 'createConnection').mockImplementation(() => {
      call++;
      if (call === 3) {
        return createFakeSocket('timeout', 5) as unknown as net.Socket;
      }
      return createFakeSocket('connect', call * 5) as unknown as net.Socket;
    });

    const meas = await networkModule.runLatencyMeasurement({
      target: '93.184.216.34',
      port: 443,
      probeCount: 4,
      permissionId: scope.id,
      mode: 'passive',
      actor: 'admin',
    });

    expect(meas.probeCount).toBe(4);
    expect(meas.successCount).toBe(3);
    expect(meas.tcpFailedProbeCount).toBe(1);
    expect(meas.tcpFailureRatePercent).toBe(25);
    expect(meas.minMs).not.toBeNull();
    expect(meas.maxMs).not.toBeNull();
    expect(meas.avgMs).not.toBeNull();
    expect(meas.jitterMs).not.toBeNull();
    // Critical honesty invariant: ICMP packet loss is unavailable & NULL, never 0%
    expect(meas.packetLossAvailable).toBe(false);
    expect(meas.icmpPacketLossPercent).toBeNull();
    expect(meas.packetLossNote).toContain('NOT reported as 0%');
  });

  it('handles firewall OS connector boundaries, static rule review, and Reasoning/Risk correlation', async () => {
    const liveFw = await networkModule.inspectFirewall({ actor: 'admin' });
    expect(liveFw.firewallStatus).toBe('agent_required');
    expect(liveFw.effectiveProtectionDisclaimer).toContain('does not verify effective');

    const staticFw = await networkModule.inspectFirewall({
      actor: 'admin',
      staticRulesText: `Status: active\nDefault: allow (incoming), allow (outgoing)\n6379/tcp ALLOW 0.0.0.0/0`,
    });
    expect(staticFw.source).toBe('static_rule_review');
    expect(staticFw.firewallStatus).toBe('enabled');
    expect(staticFw.inconsistencies.length).toBeGreaterThan(0);
    expect(staticFw.staticFindings.length).toBeGreaterThan(0);

    const reasoning = new ReasoningEngine();
    const hypotheses = reasoning.correlateNetworkFindings({
      dnsStatus: 'resolved',
      dnsErrorCount: 1,
      available: false,
      errorCategory: 'CONNECTION_TIMEOUT',
      avgLatencyMs: 280,
      jitterMs: 55,
      tcpFailureRatePercent: 25,
      packetLossAvailable: false,
      gatewayAvailable: false,
      firewallStatus: 'agent_required',
    });
    expect(hypotheses.length).toBeGreaterThanOrEqual(5);

    const risk = new RiskIntelligenceEngine();
    const score = risk.calculateRisk({
      baseImpact: 72,
      confidenceScore: 0.9,
      assetCriticality: 'high',
      exposureFactor: 1.0,
    });
    expect(score.riskScore).toBeGreaterThan(50);
  });

  it('migrates cleanly from v2 to v3 while preserving existing Phase 1 & Phase 2 records', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-p3-mig-'));
    const dbPath = path.join(tmpDir, 'upgrade.db');

    try {
      // Simulate existing Phase 1 + Phase 2 v2 DB
      const legacy = new DatabaseSync(dbPath);
      legacy.exec(`
        CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
        INSERT INTO schema_migrations VALUES (1, 'initial_em_sentinel_schema', '2026-01-01T00:00:00Z');
        INSERT INTO schema_migrations VALUES (2, 'phase2_website_intelligence_reports', '2026-01-02T00:00:00Z');
        CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL, last_login_at TEXT);
        CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE assets (id TEXT PRIMARY KEY, name TEXT NOT NULL, asset_type TEXT NOT NULL, target TEXT NOT NULL, owner TEXT NOT NULL, environment TEXT NOT NULL, criticality TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE permissions_scope (id TEXT PRIMARY KEY, asset_id TEXT, target_pattern TEXT NOT NULL, assessment_mode TEXT NOT NULL, consent_granted_by TEXT NOT NULL, consent_text TEXT NOT NULL, scope_notes TEXT NOT NULL, expires_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
        CREATE TABLE assessments (id TEXT PRIMARY KEY, asset_id TEXT, target TEXT NOT NULL, permission_id TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, summary_json TEXT NOT NULL, limitations_json TEXT NOT NULL, error_message TEXT);
        CREATE TABLE findings (id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, asset_id TEXT, affected_asset TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, title TEXT NOT NULL, technical_description TEXT NOT NULL, evidence_json TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL, confidence_score REAL NOT NULL, risk_score REAL NOT NULL, potential_impact TEXT NOT NULL, recommended_remediation TEXT NOT NULL, verification_status TEXT NOT NULL, limitations TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE evidence_items (id TEXT PRIMARY KEY, finding_id TEXT, assessment_id TEXT NOT NULL, artifact_type TEXT NOT NULL, source TEXT NOT NULL, captured_at TEXT NOT NULL, sha256_hash TEXT NOT NULL, payload_json TEXT NOT NULL, validation_status TEXT NOT NULL);
        CREATE TABLE error_diagnostics (id TEXT PRIMARY KEY, source_type TEXT NOT NULL, raw_message TEXT NOT NULL, status_code INTEGER, classification TEXT NOT NULL, possible_causes_json TEXT NOT NULL, supporting_evidence_json TEXT NOT NULL, confidence_level TEXT NOT NULL, confidence_score REAL NOT NULL, recommended_actions_json TEXT NOT NULL, approval_status TEXT NOT NULL, verification_status TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE defensive_actions (id TEXT PRIMARY KEY, finding_id TEXT, diagnostic_id TEXT, title TEXT NOT NULL, action_type TEXT NOT NULL, command_or_guidance TEXT NOT NULL, risk_level TEXT NOT NULL, approval_status TEXT NOT NULL, approved_by TEXT, approved_at TEXT, execution_result_json TEXT, created_at TEXT NOT NULL);
        CREATE TABLE audit_logs (id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, scope_id TEXT, outcome TEXT NOT NULL, details_json TEXT NOT NULL, timestamp TEXT NOT NULL);
        CREATE TABLE ml_datasets (id TEXT PRIMARY KEY, name TEXT NOT NULL, domain TEXT NOT NULL, license TEXT NOT NULL, source_provenance TEXT NOT NULL, record_count INTEGER NOT NULL, preprocessing_status TEXT NOT NULL, split_config_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE ml_experiments (id TEXT PRIMARY KEY, dataset_id TEXT, model_name TEXT NOT NULL, architecture_doc TEXT NOT NULL, algorithm_type TEXT NOT NULL, hyperparameters_json TEXT NOT NULL, metrics_json TEXT NOT NULL, status TEXT NOT NULL, version TEXT NOT NULL, hardware_info_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE system_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE local_advisories (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL, package_name TEXT NOT NULL, ecosystem TEXT NOT NULL, affected_range TEXT NOT NULL, severity TEXT NOT NULL, cwe_id TEXT NOT NULL, summary TEXT NOT NULL, remediation TEXT NOT NULL, reference_url TEXT NOT NULL);
        CREATE TABLE website_availability_history (id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, asset_id TEXT, target_url TEXT NOT NULL, hostname TEXT NOT NULL, http_reachable INTEGER NOT NULL, http_status INTEGER, https_reachable INTEGER NOT NULL, https_status INTEGER, https_enforced INTEGER NOT NULL, ttfb_ms INTEGER, total_duration_ms INTEGER NOT NULL, tls_connected INTEGER NOT NULL, checked_at TEXT NOT NULL);
        CREATE TABLE website_reports (id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL UNIQUE, asset_id TEXT, target_url TEXT NOT NULL, report_json TEXT NOT NULL, created_at TEXT NOT NULL);

        INSERT INTO assets VALUES ('AST-KEEP', 'Legacy Asset', 'website', 'https://legacy.example', 'admin', 'prod', 'high', '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
        INSERT INTO permissions_scope VALUES ('SCP-KEEP', 'AST-KEEP', 'https://legacy.example', 'passive', 'admin', 'Consented', 'Notes', '2027-01-01T00:00:00Z', 0, '2026-01-01T00:00:00Z');
        INSERT INTO assessments VALUES ('ASM-KEEP', 'AST-KEEP', 'https://legacy.example', 'SCP-KEEP', 1, 'Website Intelligence', 'passive', 'completed', '2026-01-01T00:00:00Z', '2026-01-01T00:00:05Z', 5000, '{}', '[]', NULL);
      `);
      legacy.close();

      const upgraded = createDatabase(dbPath);
      const migrations = upgraded.prepare('SELECT version FROM schema_migrations ORDER BY version').all() as Array<{ version: number }>;
      expect(migrations.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

      const keptAsset = upgraded.prepare('SELECT id FROM assets WHERE id = ?').get('AST-KEEP') as { id: string } | undefined;
      const keptAsm = upgraded.prepare('SELECT id FROM assessments WHERE id = ?').get('ASM-KEEP') as { id: string } | undefined;
      expect(keptAsset?.id).toBe('AST-KEEP');
      expect(keptAsm?.id).toBe('ASM-KEEP');

      const p3Tables = upgraded
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'network_%' ORDER BY name")
        .all() as Array<{ name: string }>;
      expect(p3Tables.map((t) => t.name)).toEqual([
        'network_availability_history',
        'network_diagnostics',
        'network_dns_records',
        'network_findings',
        'network_firewall_observations',
        'network_interfaces',
        'network_measurements',
      ]);
      upgraded.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('serves all Phase 3 /api/network/* routes with auth/RBAC, full diagnose, and PDF/JSON/CSV report exports', async () => {
    const authService = new AuthService(db);
    const admin = authService.claimInitialAdmin('net-admin', 'netadmin@example.org', 'StrongPass#2026');
    const viewer = authService.createOperatorUser('net-viewer', 'viewer@example.org', 'ViewerPass#2026', 'viewer');
    const viewerLogin = authService.login('net-viewer', 'ViewerPass#2026')!;

    const scope = permissions.grantScope({
      targetPattern: '93.184.216.34',
      assessmentMode: 'passive',
      consentGrantedBy: 'net-admin',
      consentText: 'Authorised Phase 3 API smoke test',
      scopeNotes: 'Automated test',
    });

    vi.spyOn(net, 'createConnection').mockImplementation(
      () => createFakeSocket('connect', 5) as unknown as net.Socket,
    );
    const realFetch = globalThis.fetch.bind(globalThis);
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (urlStr.startsWith('https://93.184.216.34')) {
        return new Response(null, { status: 200 });
      }
      return realFetch(input, init);
    });

    const app = createApiApp(db);
    const server = app.listen(0);
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Unauthenticated mutation -> 401
      const unauth = await fetch(`${baseUrl}/api/network/connectivity`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: '93.184.216.34', permissionId: scope.id }),
      });
      expect(unauth.status).toBe(401);

      // Viewer role mutation -> 403
      const forbidden = await fetch(`${baseUrl}/api/network/diagnose`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${viewerLogin.token}`,
        },
        body: JSON.stringify({ target: '93.184.216.34', permissionId: scope.id }),
      });
      expect(forbidden.status).toBe(403);
      expect(viewer.role).toBe('viewer');

      // GET /api/network/status & /api/network/interfaces
      const stRes = await fetch(`${baseUrl}/api/network/status`);
      expect(stRes.status).toBe(200);
      const stJson = (await stRes.json()) as { capabilities: unknown[]; agentConnectors: unknown[] };
      expect(stJson.capabilities.length).toBe(15);
      expect(stJson.agentConnectors.length).toBe(3);

      const ifRes = await fetch(`${baseUrl}/api/network/interfaces`);
      expect(ifRes.status).toBe(200);

      // POST /api/network/diagnose as admin
      const diagRes = await fetch(`${baseUrl}/api/network/diagnose`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({
          target: '93.184.216.34',
          port: 443,
          probeCount: 3,
          permissionId: scope.id,
          mode: 'passive',
        }),
      });
      expect(diagRes.status).toBe(201);
      const diagJson = (await diagRes.json()) as {
        diagnosticSessionId: string;
        connectivity: { available: boolean };
        latency: { packetLossAvailable: boolean; icmpPacketLossPercent: number | null };
      };
      expect(diagJson.connectivity.available).toBe(true);
      expect(diagJson.latency.packetLossAvailable).toBe(false);
      expect(diagJson.latency.icmpPacketLossPercent).toBeNull();

      // POST /api/network/firewall/review
      const fwPost = await fetch(`${baseUrl}/api/network/firewall/review`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${admin.token}`,
        },
        body: JSON.stringify({
          staticRulesText: 'Status: active\nDefault: allow (incoming)\n22/tcp ALLOW Anywhere',
        }),
      });
      expect(fwPost.status).toBe(201);

      // History, Findings, Reports + JSON/CSV exports
      const histRes = await fetch(`${baseUrl}/api/network/history`);
      expect(histRes.status).toBe(200);
      const histJson = (await histRes.json()) as { diagnostics: unknown[]; measurements: unknown[] };
      expect(histJson.diagnostics.length).toBeGreaterThanOrEqual(1);
      expect(histJson.measurements.length).toBeGreaterThanOrEqual(1);

      const repRes = await fetch(`${baseUrl}/api/network/reports`);
      expect(repRes.status).toBe(200);
      const repJson = (await repRes.json()) as {
        report: Parameters<typeof buildNetworkReportPdf>[0];
      };
      expect(repJson.report.packetLossStatus.icmpPacketLossAvailable).toBe(false);

      const pdfDoc = buildNetworkReportPdf(repJson.report);
      const pdfBytes = pdfDoc.output('arraybuffer');
      expect(pdfBytes.byteLength).toBeGreaterThan(1000);

      const jsonExport = await fetch(`${baseUrl}/api/network/reports/export.json`);
      expect(jsonExport.status).toBe(200);
      expect(jsonExport.headers.get('content-disposition')).toContain('em-sentinel-network-report.json');

      const csvExport = await fetch(`${baseUrl}/api/network/reports/export.csv`);
      expect(csvExport.status).toBe(200);
      expect(csvExport.headers.get('content-type')).toContain('text/csv');
      const csvText = await csvExport.text();
      expect(csvText).toContain('"Section","RecordId"');
      expect(csvText).toContain('ICMP packet loss: unavailable');
    } finally {
      server.close();
    }
  });

  it('renders all 9 Network Intelligence UI tabs and preserves NetworkAndDeviceView compatibility', () => {
    const user = {
      id: 'USR-1',
      username: 'net-admin',
      email: 'admin@example.org',
      role: 'admin' as const,
      createdAt: '2026-11-23T00:00:00Z',
    };

    expect(NETWORK_TABS.length).toBe(9);
    for (const tab of NETWORK_TABS) {
      const html = renderToStaticMarkup(
        React.createElement(NetworkIntelligenceView, {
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
        mode: 'network',
        currentUser: user,
        onOpenAuth: () => {},
      }),
    );
    expect(wrapperHtml).toContain('Firewall Intelligence');
    expect(wrapperHtml).toContain('Latency and Quality');
  });
});
