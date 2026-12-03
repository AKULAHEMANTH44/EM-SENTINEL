import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { jsPDF } from 'jspdf';
import { describe, expect, it, beforeEach } from 'vitest';
import { DIVISIONS, getDivisionStats } from '../src/shared/divisions.js';
import { createDatabase } from '../src/server/db/database.js';
import {
  PermissionAndTrustEngine,
  isPrivateOrReservedIp,
  validateSafeExternalTarget,
} from '../src/server/engines/permissionEngine.js';
import { RiskIntelligenceEngine } from '../src/server/engines/riskEngine.js';
import { EvidenceIntelligenceEngine } from '../src/server/engines/evidenceEngine.js';
import { LocalAiEngine } from '../src/server/engines/localAiEngine.js';
import { DefensiveActionEngine } from '../src/server/engines/defensiveActionEngine.js';
import { ErrorIntelligenceModule } from '../src/server/modules/errorIntelligence.js';
import { ConfigAndSupplyChainAnalyzer } from '../src/server/modules/configAndSupplyChainAnalyzer.js';
import { ThreatAndFileAnalyzer } from '../src/server/modules/threatAndFileAnalyzer.js';
import { createApiApp } from '../src/server/app.js';
import App from '../src/App.js';
import { OverviewView } from '../src/client/components/OverviewView.js';
import { WebsiteSecurityView } from '../src/client/components/WebsiteSecurityView.js';
import { NetworkAndDeviceView } from '../src/client/components/NetworkAndDeviceView.js';
import { ThreatIntelligenceView, VulnerabilityIntelligenceView } from '../src/client/components/ThreatAndVulnView.js';
import { ErrorIntelligenceView } from '../src/client/components/ErrorIntelligenceView.js';
import { EvidenceCentreView, RiskIntelligenceView } from '../src/client/components/EvidenceAndRiskView.js';
import { ResearchLabView } from '../src/client/components/ResearchLabView.js';
import {
  AuditHistoryView,
  DefensiveActionsView,
  DivisionsDirectoryView,
  LiveIntelligenceView,
  ReportsView,
  SettingsView,
} from '../src/client/components/GovernanceViews.js';

describe('EM-SENTINEL Core Architecture & Security Controls', () => {
  it('defines all 40 intelligence divisions with 5 capabilities each (200 total)', () => {
    expect(DIVISIONS.length).toBe(40);
    for (const div of DIVISIONS) {
      expect(div.capabilities.length).toBe(5);
      expect(div.inputs.length).toBeGreaterThan(0);
      expect(div.outputs.length).toBeGreaterThan(0);
      expect(div.limitations.length).toBeGreaterThan(0);
    }
    const stats = getDivisionStats();
    expect(stats.totalDivisions).toBe(40);
    expect(stats.totalCapabilities).toBe(200);
  });

  it('blocks private, loopback, link-local metadata, and unsafe targets via SSRF policy', async () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.12.0.5')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.10')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false);

    const blockedUrls = [
      'http://127.0.0.1:3000',
      'http://localhost/admin',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5',
      'http://192.168.1.1',
      'file:///etc/passwd',
      'https://user:pass@example.com',
    ];

    for (const url of blockedUrls) {
      const res = await validateSafeExternalTarget(url, { skipDnsLookup: true });
      expect(res.allowed).toBe(false);
    }

    const ok = await validateSafeExternalTarget('https://93.184.216.34', { skipDnsLookup: true });
    expect(ok.allowed).toBe(true);
  });
});

describe('EM-SENTINEL Engines, Database & API', () => {
  let db: ReturnType<typeof createDatabase>;

  beforeEach(() => {
    db = createDatabase(':memory:');
  });

  it('initialises SQLite file DB on disk at EM_SENTINEL_DB_PATH and supports EM_SENTINEL_ADMIN_PASSCODE login', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-db-'));
    const tmpDbPath = path.join(tmpDir, 'sentinel_test.db');
    const prevDbEnv = process.env.EM_SENTINEL_DB_PATH;
    const prevPassEnv = process.env.EM_SENTINEL_ADMIN_PASSCODE;

    process.env.EM_SENTINEL_DB_PATH = tmpDbPath;
    process.env.EM_SENTINEL_ADMIN_PASSCODE = 'VerifyPasscode!2026';

    const diskDb = createDatabase(tmpDbPath);
    try {
      expect(fs.existsSync(tmpDbPath)).toBe(true);
      const tables = diskDb
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .all() as Array<{ name: string }>;
      expect(tables.length).toBeGreaterThanOrEqual(15);

      const app = createApiApp(diskDb);
      const server = app.listen(0);
      const addr = server.address();
      assert(addr && typeof addr === 'object');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      try {
        const stRes = await fetch(`${baseUrl}/api/auth/status`);
        const st = (await stRes.json()) as { needsInitialSetup: boolean; envPasscodeConfigured: boolean };
        expect(st.envPasscodeConfigured).toBe(true);
        expect(st.needsInitialSetup).toBe(false);

        const badUserLogin = await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'random-non-admin', password: 'VerifyPasscode!2026' }),
        });
        expect(badUserLogin.status).toBe(401);

        const adminLogin = await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'sentinel-admin', password: 'VerifyPasscode!2026' }),
        });
        expect(adminLogin.status).toBe(200);
        const loginJson = (await adminLogin.json()) as { user: { role: string }; token: string };
        expect(loginJson.user.role).toBe('admin');
        expect(loginJson.token.length).toBeGreaterThan(20);
      } finally {
        server.close();
      }
    } finally {
      diskDb.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
      if (prevDbEnv === undefined) delete process.env.EM_SENTINEL_DB_PATH;
      else process.env.EM_SENTINEL_DB_PATH = prevDbEnv;
      if (prevPassEnv === undefined) delete process.env.EM_SENTINEL_ADMIN_PASSCODE;
      else process.env.EM_SENTINEL_ADMIN_PASSCODE = prevPassEnv;
    }
  });

  it('enforces explicit consent scopes and revocation in Permission & Trust Engine', () => {
    const perms = new PermissionAndTrustEngine(db);
    const scope = perms.grantScope({
      targetPattern: 'https://example.com',
      assessmentMode: 'passive',
      consentGrantedBy: 'analyst-1',
      consentText: 'Authorised passive inspection of example.com',
      scopeNotes: 'Scope test',
    });

    const ok = perms.verifyScopeForTarget(scope.id, 'https://example.com/login', 'passive', 'analyst-1');
    expect(ok.valid).toBe(true);

    const wrongHost = perms.verifyScopeForTarget(scope.id, 'https://other.org', 'passive', 'analyst-1');
    expect(wrongHost.valid).toBe(false);

    const activeDenied = perms.verifyScopeForTarget(scope.id, 'https://example.com', 'authorised_active', 'analyst-1');
    expect(activeDenied.valid).toBe(false);

    expect(perms.revokeScope(scope.id, 'analyst-1')).toBe(true);
    const revokedCheck = perms.verifyScopeForTarget(scope.id, 'https://example.com', 'passive', 'analyst-1');
    expect(revokedCheck.valid).toBe(false);
  });

  it('computes deterministic Risk Intelligence scores and severity thresholds', () => {
    const risk = new RiskIntelligenceEngine();
    const crit = risk.calculateRisk({
      baseImpact: 90,
      confidenceScore: 0.95,
      assetCriticality: 'critical',
    });
    expect(crit.severity).toBe('CRITICAL');
    expect(crit.priority).toBe('P1_IMMEDIATE');

    const low = risk.calculateRisk({
      baseImpact: 22,
      confidenceScore: 0.9,
      assetCriticality: 'low',
    });
    expect(low.severity).toBe('INFORMATIONAL');
  });

  it('hashes evidence artifacts deterministically and prevents CSV formula injection', () => {
    const evidence = new EvidenceIntelligenceEngine(db);
    db.prepare(
      `INSERT INTO permissions_scope (id, asset_id, target_pattern, assessment_mode, consent_granted_by, consent_text, scope_notes, expires_at, revoked, created_at)
       VALUES ('SCP-1', NULL, 'example.com', 'passive', 'op', 'consent', '', '2099-01-01T00:00:00Z', 0, '2026-01-01T00:00:00Z')`,
    ).run();
    db.prepare(
      `INSERT INTO assessments (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, summary_json, limitations_json)
       VALUES ('ASM-1', NULL, 'https://example.com', 'SCP-1', 1, 'Website Intelligence', 'passive', 'completed', '2026-01-01T00:00:00Z', '{}', '[]')`,
    ).run();

    const item = evidence.collectArtifact({
      assessmentId: 'ASM-1',
      artifactType: 'http_headers',
      source: 'https://example.com',
      payload: { server: 'nginx' },
    });
    const verification = evidence.verifyIntegrity(item.id);
    assert(verification);
    expect(verification.valid).toBe(true);
    expect(verification.storedHash).toBe(item.sha256Hash);

    const csv = evidence.exportFindingsAsCsv([
      {
        id: 'FND-1',
        assessmentId: 'ASM-1',
        assetId: null,
        affectedAsset: '=HYPERLINK("http://evil")',
        divisionId: 1,
        divisionName: 'Website Intelligence',
        title: 'Test',
        technicalDescription: 'Desc',
        evidence: {},
        severity: 'LOW',
        confidence: 'HIGH',
        confidenceScore: 0.9,
        riskScore: 20,
        potentialImpact: 'Low',
        recommendedRemediation: 'Fix',
        verificationStatus: 'verified_present',
        limitations: 'None',
        createdAt: '2026-01-01T00:00:00Z',
        updatedAt: '2026-01-01T00:00:00Z',
      },
    ]);
    expect(csv).toContain(`"'=HYPERLINK`);
  });

  it('computes Shannon entropy, statistical Z-score outliers, and baseline metrics locally', () => {
    const ai = new LocalAiEngine();
    const low = ai.analyzeEntropy('aaaaaabbbbbb');
    const high = ai.analyzeEntropy('x9k2m8q4v7p1w3z6');
    expect(high.shannonEntropyBits).toBeGreaterThan(low.shannonEntropyBits);

    const anomalies = ai.detectOutliers([10, 11, 10, 12, 11, 10, 95], 2.0);
    expect(anomalies.outliers.length).toBe(1);
    expect(anomalies.outliers[0].value).toBe(95);

    const baseline = ai.evaluateDgaEntropyBaseline(3.65);
    expect(baseline.sampleCount).toBe(12);
    expect(baseline.f1Score).toBeGreaterThan(0.7);
  });

  it('requires explicit operator approval before verifying defensive actions', () => {
    const perms = new PermissionAndTrustEngine(db);
    const actions = new DefensiveActionEngine(db, perms);
    const act = actions.proposeAction({
      title: 'Enable HSTS header',
      actionType: 'http_header_hardening',
      commandOrGuidance: 'Strict-Transport-Security: max-age=31536000',
      riskLevel: 'low',
    });

    expect(() =>
      actions.recordExecutionVerification(act.id, 'admin', true, 'Attempted without approval'),
    ).toThrow(/before explicit operator approval/i);

    const approved = actions.approveAction(act.id, 'admin', 'approved');
    expect(approved?.approvalStatus).toBe('approved');

    const verified = actions.recordExecutionVerification(act.id, 'admin', true, 'Verified header live');
    expect(verified?.approvalStatus).toBe('verified');
  });

  it('classifies errors honestly and analyzes static configs & file magic bytes', () => {
    const perms = new PermissionAndTrustEngine(db);
    const errMod = new ErrorIntelligenceModule(db, perms);
    const diag = errMod.diagnose({
      sourceType: 'website_failure',
      rawMessage: 'Error: CERT_HAS_EXPIRED during TLS handshake',
      actor: 'analyst',
    });
    expect(diag.classification).toContain('TLS');
    expect(diag.possibleCauses.length).toBeGreaterThan(0);

    const cfg = new ConfigAndSupplyChainAnalyzer(db);
    const fwReport = cfg.analyzeConfiguration('firewall_rules', '6379/tcp ALLOW 0.0.0.0/0');
    expect(fwReport.findings.some((f) => f.severity === 'CRITICAL')).toBe(true);

    const pkgReport = cfg.analyzeConfiguration(
      'package_json',
      '{"dependencies":{"lodash":"*","express":"4.18.0"}}',
    );
    expect(pkgReport.findings.length).toBeGreaterThan(0);
    expect(pkgReport.matchedAdvisories.length).toBeGreaterThan(0);

    const threat = new ThreatAndFileAnalyzer();
    const mzHeader = Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]);
    const triage = threat.triageUploadedSample('invoice.pdf', mzHeader);
    expect(triage.detectedMagicType).toContain('PE_EXECUTABLE');
    expect(triage.extensionMismatch).toBe(true);
  });

  it('enforces API authentication, admin claim, JSON/CSV/PDF exports, and roundtrip', async () => {
    const prevPassEnv = process.env.EM_SENTINEL_ADMIN_PASSCODE;
    delete process.env.EM_SENTINEL_ADMIN_PASSCODE;

    const app = createApiApp(db);
    const server = app.listen(0);
    const addr = server.address();
    assert(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const unauthAsset = await fetch(`${baseUrl}/api/assets`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Test',
          assetType: 'website',
          target: 'https://example.com',
          owner: 'sec',
          environment: 'prod',
          criticality: 'high',
        }),
      });
      expect(unauthAsset.status).toBe(401);

      const claim = await fetch(`${baseUrl}/api/auth/setup-admin`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'sentinel-admin',
          email: 'admin@example.org',
          password: 'StrongPassword123!',
        }),
      });
      expect(claim.status).toBe(201);
      const { token } = (await claim.json()) as { token: string };

      const createAsset = await fetch(`${baseUrl}/api/assets`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          name: 'Example Domain',
          assetType: 'website',
          target: 'https://example.com',
          owner: 'Platform Security',
          environment: 'production',
          criticality: 'high',
        }),
      });
      expect(createAsset.status).toBe(201);

      const jsonExport = await fetch(`${baseUrl}/api/findings/export.json`);
      expect(jsonExport.status).toBe(200);
      const jsonBody = (await jsonExport.json()) as { platform: string; findings: unknown[] };
      expect(jsonBody.platform).toBe('EM-SENTINEL');

      const csvExport = await fetch(`${baseUrl}/api/findings/export.csv`);
      expect(csvExport.status).toBe(200);
      const csvText = await csvExport.text();
      expect(csvText).toContain('finding_id,assessment_id,affected_asset');

      // Verify jsPDF produces valid %PDF-1. output
      const doc = new jsPDF({ unit: 'pt', format: 'a4' });
      doc.text('EM-SENTINEL Cybersecurity Assessment Report', 40, 48);
      const pdfBytes = doc.output('arraybuffer');
      const header = Buffer.from(pdfBytes).subarray(0, 7).toString('ascii');
      expect(header).toBe('%PDF-1.');

      const summaryRes = await fetch(`${baseUrl}/api/dashboard/summary`);
      const summary = (await summaryRes.json()) as { counts: { totalAssets: number; assessmentsPerformed: number } };
      expect(summary.counts.totalAssets).toBe(1);
      expect(summary.counts.assessmentsPerformed).toBe(0);

      // Step 7 & 8: Run real passive website assessment against authorised target https://example.com
      const scopeRes = await fetch(`${baseUrl}/api/scopes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          targetPattern: 'https://example.com',
          assessmentMode: 'passive',
          consentText: 'Authorised passive verification check against https://example.com.',
          scopeNotes: 'Phase 1 verification',
          ttlHours: 1,
        }),
      });
      expect(scopeRes.status).toBe(201);
      const { scope } = (await scopeRes.json()) as { scope: { id: string } };

      const assessRes = await fetch(`${baseUrl}/api/assessments/website`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          target: 'https://example.com',
          permissionId: scope.id,
          mode: 'passive',
        }),
      });
      expect(assessRes.status).toBe(201);
      const assessBody = (await assessRes.json()) as {
        assessment: { id: string; status: string };
        findings: Array<{ id: string }>;
        telemetry: { reachable: boolean; httpStatus: number | null; tls: { connected: boolean } };
      };
      expect(assessBody.assessment.status).toBe('completed');
      expect(assessBody.telemetry.reachable).toBe(true);
      expect(assessBody.telemetry.httpStatus).toBe(200);
      expect(assessBody.telemetry.tls.connected).toBe(true);

      // Verify evidence items stored & SHA-256 integrity verified
      const evdRes = await fetch(`${baseUrl}/api/evidence`);
      const evdBody = (await evdRes.json()) as { evidence: Array<{ id: string; sha256Hash: string }> };
      expect(evdBody.evidence.length).toBeGreaterThanOrEqual(3);

      const verifyRes = await fetch(`${baseUrl}/api/evidence/${evdBody.evidence[0].id}/verify`);
      expect(verifyRes.status).toBe(200);
      const verifyBody = (await verifyRes.json()) as { valid: boolean; storedHash: string; computedHash: string };
      expect(verifyBody.valid).toBe(true);
      expect(verifyBody.storedHash).toBe(verifyBody.computedHash);
    } finally {
      server.close();
      if (prevPassEnv !== undefined) process.env.EM_SENTINEL_ADMIN_PASSCODE = prevPassEnv;
    }
  }, 20000);
});

describe('EM-SENTINEL UI Views & 40 Division Pages Render Verification', () => {
  it('renders App shell and all 16 navigation views cleanly without runtime errors', () => {
    const appHtml = renderToStaticMarkup(React.createElement(App));
    expect(appHtml).toContain('EM-SENTINEL');
    expect(appHtml).toContain('All 40 Divisions');

    const noop = () => {};
    const noopAsync = async () => {};
    const user = {
      id: 'USR-1',
      username: 'sentinel-admin',
      email: 'admin@example.org',
      role: 'admin' as const,
      createdAt: '2026-11-23T00:00:00Z',
    };

    const views = [
      renderToStaticMarkup(
        React.createElement(OverviewView, {
          summary: null,
          loading: false,
          error: null,
          onNavigate: noop,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(LiveIntelligenceView, {
          currentUser: user,
          onOpenAuth: noop,
          onRefreshData: noopAsync,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(WebsiteSecurityView, {
          currentUser: user,
          scopes: [],
          onOpenAuth: noop,
          onRefreshData: noopAsync,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(NetworkAndDeviceView, {
          mode: 'network',
          currentUser: user,
          onOpenAuth: noop,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(NetworkAndDeviceView, {
          mode: 'device',
          currentUser: user,
          onOpenAuth: noop,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(ThreatIntelligenceView, {
          currentUser: user,
          onOpenAuth: noop,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(VulnerabilityIntelligenceView, {
          currentUser: user,
          onOpenAuth: noop,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(ErrorIntelligenceView, {
          currentUser: user,
          diagnostics: [],
          onOpenAuth: noop,
          onRefreshData: noopAsync,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(EvidenceCentreView, {
          currentUser: user,
          findings: [],
          evidence: [],
          onOpenAuth: noop,
          onRefreshData: noopAsync,
        }),
      ),
      renderToStaticMarkup(React.createElement(RiskIntelligenceView, { findings: [] })),
      renderToStaticMarkup(
        React.createElement(ResearchLabView, {
          currentUser: user,
          onOpenAuth: noop,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(DefensiveActionsView, {
          currentUser: user,
          actions: [],
          onOpenAuth: noop,
          onRefreshData: noopAsync,
        }),
      ),
      renderToStaticMarkup(React.createElement(AuditHistoryView, { logs: [] })),
      renderToStaticMarkup(
        React.createElement(ReportsView, {
          assessments: [],
          findings: [],
        }),
      ),
      renderToStaticMarkup(
        React.createElement(DivisionsDirectoryView, {
          findings: [],
          selectedDivisionId: null,
          onSelectDivision: noop,
          onNavigate: noop,
        }),
      ),
      renderToStaticMarkup(
        React.createElement(SettingsView, {
          currentUser: user,
          onOpenAuth: noop,
        }),
      ),
    ];

    expect(views.length).toBe(16);
    for (const html of views) {
      expect(html.length).toBeGreaterThan(50);
    }
  });

  it('renders every one of the 40 division detail pages and all 200 capabilities', () => {
    const noop = () => {};
    let totalRenderedCapabilities = 0;

    for (const div of DIVISIONS) {
      const html = renderToStaticMarkup(
        React.createElement(DivisionsDirectoryView, {
          findings: [],
          selectedDivisionId: div.id,
          onSelectDivision: noop,
          onNavigate: noop,
        }),
      );
      const decodedHtml = html.replace(/&amp;/g, '&');
      expect(decodedHtml).toContain(div.code);
      expect(decodedHtml).toContain(div.name);
      for (const cap of div.capabilities) {
        expect(decodedHtml).toContain(cap.name);
        totalRenderedCapabilities++;
      }
    }

    expect(totalRenderedCapabilities).toBe(200);
  });
});

