import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createApiApp } from '../src/server/app.js';
import { createDatabase } from '../src/server/db/database.js';
import { EvidenceIntelligenceEngine } from '../src/server/engines/evidenceEngine.js';
import {
  PermissionAndTrustEngine,
  validateSafeExternalTarget,
} from '../src/server/engines/permissionEngine.js';
import { ReasoningEngine } from '../src/server/engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../src/server/engines/riskEngine.js';
import {
  MAX_RESPONSE_BODY_BYTES,
  WebsiteAssessmentModule,
  analyzeSecurityHeaders,
  buildDnsSummary,
  explainTlsFailure,
  parseAndAnalyzeCookies,
} from '../src/server/modules/websiteAssessment.js';
import { buildWebsiteReportPdf } from '../src/client/components/GovernanceViews.js';

describe('Phase 2 — Website Intelligence & Web Security Engineering', () => {
  let db: ReturnType<typeof createDatabase>;

  beforeEach(() => {
    db = createDatabase(':memory:');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('validates URLs strictly and rejects invalid schemes, malformed URLs, credentials, and SSRF targets', async () => {
    const invalidTargets = [
      '',
      'not a valid url :::',
      'ftp://example.com',
      'javascript:alert(1)',
      'https://admin:secret@example.com',
      'http://127.0.0.1',
      'http://[::ffff:127.0.0.1]/admin',
      'http://169.254.169.254/latest/meta-data/',
      'http://localhost:8080',
      'https://printer.local',
      'https://metadata.google.internal',
    ];

    for (const target of invalidTargets) {
      const check = await validateSafeExternalTarget(target, { skipDnsLookup: true });
      expect(check.allowed).toBe(false);
    }

    const validPublic = await validateSafeExternalTarget('https://93.184.216.34/status', {
      skipDnsLookup: true,
    });
    expect(validPublic.allowed).toBe(true);
    expect(validPublic.hostname).toBe('93.184.216.34');
  });

  it('analyzes all 6 security headers honestly without classifying missing headers as confirmed exploits', () => {
    const missingAll = analyzeSecurityHeaders({}, true, 'https://example.org');
    expect(missingAll.length).toBe(6);
    for (const item of missingAll) {
      expect(item.status).toBe('missing');
      expect(item.severity).not.toBe('CRITICAL');
      expect(item.severity).not.toBe('HIGH');
      expect(item.expectedConfiguration.length).toBeGreaterThan(3);
      expect(item.remediationRecommendation.length).toBeGreaterThan(5);
      expect(item.findingDescription.toLowerCase()).not.toContain('confirmed exploitable');
    }

    const weak = analyzeSecurityHeaders(
      {
        'content-security-policy': "default-src * 'unsafe-inline' 'unsafe-eval'",
        'strict-transport-security': 'max-age=600',
        'x-content-type-options': 'invalid',
        'referrer-policy': 'unsafe-url',
        'permissions-policy': 'camera=*',
        'x-frame-options': 'ALLOWALL',
      },
      true,
      'https://example.org',
    );
    expect(weak.every((h) => h.status === 'present_weak')).toBe(true);

    const strong = analyzeSecurityHeaders(
      {
        'content-security-policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=(), microphone=(), geolocation=()',
        'x-frame-options': 'DENY',
      },
      true,
      'https://example.org',
    );
    expect(strong.every((h) => h.status === 'present_strong' && h.severity === 'INFORMATIONAL')).toBe(true);
  });

  it('analyzes Set-Cookie security attributes and flags missing HttpOnly/Secure/SameSite', () => {
    const cookies = parseAndAnalyzeCookies(
      [
        'session_id=abc123; Path=/',
        'cross_site=val; SameSite=None; HttpOnly',
        'hardened=xyz; Path=/; Secure; HttpOnly; SameSite=Strict',
      ],
      true,
    );

    expect(cookies.length).toBe(3);
    expect(cookies[0].issues).toEqual(
      expect.arrayContaining([
        expect.stringContaining('HttpOnly'),
        expect.stringContaining('Secure'),
        expect.stringContaining('SameSite'),
      ]),
    );
    expect(cookies[0].severity).toBe('MEDIUM');
    expect(cookies[1].issues).toEqual(
      expect.arrayContaining([expect.stringContaining('SameSite=None specified without required Secure')]),
    );
    expect(cookies[2].issues.length).toBe(0);
    expect(cookies[2].severity).toBe('INFORMATIONAL');
  });

  it('builds expanded DNS summaries capturing resolution failures and SPF/DMARC policy concerns', () => {
    const summary = buildDnsSummary({
      hostname: 'example.org',
      a: ['93.184.216.34'],
      aaaa: [],
      mx: [{ exchange: 'mail.example.org', priority: 10 }],
      ns: ['ns1.example.org'],
      txt: ['v=spf1 +all'],
      caa: [],
      dmarcTxt: ['v=DMARC1; p=none; rua=mailto:dmarc@example.org'],
      errors: { AAAA: '[ETIMEOUT] DNS query timed out' },
      lookupMs: 19,
    });

    expect(summary.spfPolicyQualifier).toBe('+all');
    expect(summary.dmarcPolicy).toBe('none');
    expect(summary.hasCaa).toBe(false);
    expect(summary.errors.AAAA).toContain('ETIMEOUT');
    expect(summary.interpretations.length).toBe(8);

    const spfInterp = summary.interpretations.find((i) => i.recordType === 'SPF');
    const dmarcInterp = summary.interpretations.find((i) => i.recordType === 'DMARC');
    const nsInterp = summary.interpretations.find((i) => i.recordType === 'NS');
    const aaaaInterp = summary.interpretations.find((i) => i.recordType === 'AAAA');
    expect(spfInterp?.concern).toContain('+all');
    expect(dmarcInterp?.concern).toContain('p=none');
    expect(nsInterp?.concern).toContain('single NS');
    expect(aaaaInterp?.status).toBe('error');
  });

  it('produces clear human-readable explanations for TLS failures and hostname mismatches', () => {
    const expired = explainTlsFailure(null, 'CERT_HAS_EXPIRED', null, -4);
    expect(expired).toContain('expired TLS certificate');

    const selfSigned = explainTlsFailure(null, 'DEPTH_ZERO_SELF_SIGNED_CERT', null, 90);
    expect(selfSigned).toContain('self-signed');

    const mismatch = explainTlsFailure(
      null,
      'ERR_TLS_CERT_ALTNAME_INVALID',
      "Hostname/IP does not match certificate's altnames",
      90,
    );
    expect(mismatch).toContain('Hostname mismatch');

    const refused = explainTlsFailure('connect ECONNREFUSED 93.184.216.34:443', null, null, null);
    expect(refused).toContain('refused on port 443');
  });

  it('blocks unsafe SSRF redirects, truncates oversized responses, tracks availability history, and generates 13-section PDF/JSON/CSV reports', async () => {
    const perms = new PermissionAndTrustEngine(db);
    const mod = new WebsiteAssessmentModule(db, perms);
    const scope = perms.grantScope({
      targetPattern: 'https://93.184.216.34',
      assessmentMode: 'passive',
      consentGrantedBy: 'analyst-test',
      consentText: 'Authorised Phase 2 regression verification test',
      scopeNotes: 'Mocked transport check',
    });

    // 1. Test SSRF blocking on redirect hop
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith('https://93.184.216.34')) {
        return new Response(null, {
          status: 302,
          headers: { location: 'http://169.254.169.254/latest/meta-data/' },
        });
      }
      return new Response('ok', { status: 200 });
    });

    const ssrfRedirectRes = await mod.runPassiveAssessment({
      target: 'https://93.184.216.34/redirect-test',
      permissionId: scope.id,
      mode: 'passive',
      actor: 'analyst-test',
      timeoutMs: 2000,
    });
    expect(ssrfRedirectRes.telemetry.reachable).toBe(false);
    expect(
      ssrfRedirectRes.findings.some((f) =>
        String(f.evidence.error || '').includes('Redirect destination blocked by SSRF policy'),
      ),
    ).toBe(true);

    vi.restoreAllMocks();

    // 2. Test HTTP->HTTPS redirect enforcement, bounded oversized response truncation, cookies, mixed content, SRI, and report exports
    const oversizedChunk = 'A'.repeat(MAX_RESPONSE_BODY_BYTES + 4096);
    const sampleHtml = `<!doctype html><html><body>
      <script src="https://cdn.example.net/app.js"></script>
      <img src="http://93.184.216.34/insecure.png" />
      ${oversizedChunk}
    </body></html>`;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith('http://93.184.216.34')) {
        return new Response(null, {
          status: 301,
          headers: { location: 'https://93.184.216.34/' },
        });
      }
      if (url.endsWith('/robots.txt')) {
        return new Response('User-agent: *\nDisallow:', { status: 200 });
      }
      if (url.endsWith('/.well-known/security.txt')) {
        return new Response('Contact: mailto:sec@example.org', { status: 200 });
      }
      if (url.endsWith('/security.txt')) {
        return new Response('Not Found', { status: 404 });
      }
      const stream = new ReadableStream({
        start(controller) {
          const buf = Buffer.from(sampleHtml, 'utf8');
          controller.enqueue(buf.subarray(0, 262144));
          controller.enqueue(buf.subarray(262144));
          controller.close();
        },
      });
      return new Response(stream, {
        status: 200,
        headers: {
          'content-type': 'text/html',
          server: 'nginx/1.24.0',
          'set-cookie': 'sid=12345; Path=/',
          'x-content-type-options': 'nosniff',
        },
      });
    });

    const fullRes = await mod.runPassiveAssessment({
      target: 'http://93.184.216.34/',
      permissionId: scope.id,
      mode: 'passive',
      actor: 'analyst-test',
      timeoutMs: 2000,
    });

    expect(fullRes.telemetry.reachable).toBe(true);
    expect(fullRes.telemetry.finalUrl).toBe('https://93.184.216.34/');
    expect(fullRes.telemetry.redirectChain.length).toBe(1);
    expect(fullRes.telemetry.httpsEnforced).toBe(true);
    expect(fullRes.telemetry.responseTruncated).toBe(true);
    expect(fullRes.telemetry.contentLengthBytes).toBe(MAX_RESPONSE_BODY_BYTES);
    expect(fullRes.telemetry.robotsTxtPresent).toBe(true);
    expect(fullRes.telemetry.securityTxtPresent).toBe(true);
    expect(fullRes.telemetry.securityHeaders.length).toBe(6);
    expect(fullRes.telemetry.cookies.length).toBe(1);
    expect(fullRes.telemetry.mixedContentLinks.length).toBe(1);
    expect(fullRes.telemetry.scriptsMissingSri).toBe(1);
    expect(fullRes.availabilityHistory.length).toBeGreaterThanOrEqual(2);

    // Check evidence integrity
    const evEngine = new EvidenceIntelligenceEngine(db);
    for (const ref of fullRes.report.evidenceReferences) {
      const verify = evEngine.verifyIntegrity(ref.evidenceId);
      expect(verify?.valid).toBe(true);
    }

    // Check Website Report structure & PDF export
    expect(fullRes.report.securityHeaders.length).toBe(6);
    expect(fullRes.report.assessmentLimitations.length).toBeGreaterThanOrEqual(3);
    const pdfDoc = buildWebsiteReportPdf(fullRes.report);
    const pdfPrefix = Buffer.from(pdfDoc.output('arraybuffer')).subarray(0, 7).toString('ascii');
    expect(pdfPrefix).toBe('%PDF-1.');

    // Restore real fetch before querying local Express server
    vi.restoreAllMocks();

    // Check API report JSON/CSV + availability history endpoints
    const app = createApiApp(db);
    const server = app.listen(0);
    const addr = server.address();
    assert(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const availRes = await fetch(`${baseUrl}/api/assessments/availability?hostname=93.184.216.34`);
      expect(availRes.status).toBe(200);
      const availJson = (await availRes.json()) as { history: unknown[] };
      expect(availJson.history.length).toBeGreaterThanOrEqual(2);

      const reportRes = await fetch(`${baseUrl}/api/reports/website/${fullRes.assessment.id}`);
      expect(reportRes.status).toBe(200);
      const reportJson = (await reportRes.json()) as { report: { reportId: string } };
      expect(reportJson.report.reportId).toBe(fullRes.report.reportId);

      const exportJsonRes = await fetch(`${baseUrl}/api/reports/website/${fullRes.assessment.id}/export.json`);
      expect(exportJsonRes.status).toBe(200);
      const exportJsonBody = (await exportJsonRes.json()) as { platform: string; report: { securityHeaders: unknown[] } };
      expect(exportJsonBody.platform).toBe('EM-SENTINEL');
      expect(exportJsonBody.report.securityHeaders.length).toBe(6);

      const exportCsvRes = await fetch(`${baseUrl}/api/reports/website/${fullRes.assessment.id}/export.csv`);
      expect(exportCsvRes.status).toBe(200);
      const csvText = await exportCsvRes.text();
      expect(csvText).toContain('security_header');
      expect(csvText).toContain('evidence_reference');
      expect(csvText).toContain('Content-Security-Policy');
    } finally {
      server.close();
    }
  }, 15000);

  it('correlates multi-signal findings accurately via ReasoningEngine & RiskEngine without inventing unproven facts', () => {
    const reasoning = new ReasoningEngine();
    const risk = new RiskIntelligenceEngine();

    const hypotheses = reasoning.correlateWebFindings({
      httpsAvailable: true,
      httpAvailable: true,
      redirectsToHttps: false,
      hasHsts: false,
      hasCsp: false,
      cspPermissive: false,
      tlsConnected: true,
      tlsDaysRemaining: 5,
      tlsAuthorized: false,
      tlsHostnameVerified: false,
      hasCaa: false,
      hasSpf: false,
      hasDmarc: false,
      dnsErrorCount: 1,
      mixedContentCount: 2,
      scriptsMissingSri: 3,
      insecureCookiesCount: 1,
    });

    expect(hypotheses.some((h) => h.evidenceBasis === 'confirmed_observation')).toBe(true);
    expect(hypotheses.some((h) => h.evidenceBasis === 'possible_cause')).toBe(true);
    expect(hypotheses.some((h) => h.statement.includes('checkServerIdentity') || h.supportingFacts.some((f) => f.includes('checkServerIdentity')))).toBe(true);

    const calc = risk.calculateRisk({
      baseImpact: 50,
      confidenceScore: 0.95,
      assetCriticality: 'high',
    });
    expect(calc.severity).toBe('MEDIUM');
  });

  it('preserves pre-existing v1 records when applying Phase 2 migration v2 on an existing SQLite database', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-v1tov2-'));
    const dbPath = path.join(tmpDir, 'upgrade.db');
    try {
      const legacy = new DatabaseSync(dbPath);
      legacy.exec(`
        CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
        INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'initial_em_sentinel_schema', '2026-01-01T00:00:00Z');
        CREATE TABLE assets (id TEXT PRIMARY KEY, name TEXT NOT NULL, asset_type TEXT NOT NULL, target TEXT NOT NULL, owner TEXT NOT NULL, environment TEXT NOT NULL, criticality TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        INSERT INTO assets VALUES ('AST-KEEP-1', 'Existing Asset', 'website', 'https://example.org', 'owner', 'prod', 'high', '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
        CREATE TABLE system_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE ml_datasets (id TEXT PRIMARY KEY, name TEXT NOT NULL, domain TEXT NOT NULL, license TEXT NOT NULL, source_provenance TEXT NOT NULL, record_count INTEGER NOT NULL, preprocessing_status TEXT NOT NULL, split_config_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE ml_experiments (id TEXT PRIMARY KEY, dataset_id TEXT, model_name TEXT NOT NULL, architecture_doc TEXT NOT NULL, algorithm_type TEXT NOT NULL, hyperparameters_json TEXT NOT NULL, metrics_json TEXT NOT NULL, status TEXT NOT NULL, version TEXT NOT NULL, hardware_info_json TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE local_advisories (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL, package_name TEXT NOT NULL, ecosystem TEXT NOT NULL, affected_range TEXT NOT NULL, severity TEXT NOT NULL, cwe_id TEXT NOT NULL, summary TEXT NOT NULL, remediation TEXT NOT NULL, reference_url TEXT NOT NULL);
        CREATE TABLE assessments (id TEXT PRIMARY KEY, asset_id TEXT, target TEXT NOT NULL, permission_id TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, summary_json TEXT NOT NULL, limitations_json TEXT NOT NULL, error_message TEXT);
      `);
      legacy.close();

      const upgraded = createDatabase(dbPath);
      try {
        const asset = upgraded.prepare("SELECT id, name FROM assets WHERE id = 'AST-KEEP-1'").get() as
          | { id: string; name: string }
          | undefined;
        expect(asset?.name).toBe('Existing Asset');

        const migrations = upgraded
          .prepare('SELECT version FROM schema_migrations ORDER BY version')
          .all() as Array<{ version: number }>;
        expect(migrations.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);
      } finally {
        upgraded.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces API authentication, RBAC roles, and explicit consent scope on website assessment endpoints', async () => {
    const prevPassEnv = process.env.EM_SENTINEL_ADMIN_PASSCODE;
    delete process.env.EM_SENTINEL_ADMIN_PASSCODE;

    const app = createApiApp(db);
    const server = app.listen(0);
    const addr = server.address();
    assert(addr && typeof addr === 'object');
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Unauthenticated request rejected (401)
      const unauth = await fetch(`${baseUrl}/api/assessments/website`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: 'https://example.com', permissionId: 'SCP-NONE', mode: 'passive' }),
      });
      expect(unauth.status).toBe(401);

      // Setup admin, create viewer account, login as viewer -> 403 on assessment
      const adminClaim = await fetch(`${baseUrl}/api/auth/setup-admin`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'sentinel-admin',
          email: 'admin@example.org',
          password: 'AdminPassword123!',
        }),
      });
      expect(adminClaim.status).toBe(201);
      const { token: adminToken } = (await adminClaim.json()) as { token: string };

      const createViewer = await fetch(`${baseUrl}/api/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({
          username: 'readonly-viewer',
          email: 'viewer@example.org',
          password: 'ViewerPassword123!',
          role: 'viewer',
        }),
      });
      expect(createViewer.status).toBe(201);

      const viewerLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'readonly-viewer', password: 'ViewerPassword123!' }),
      });
      const { token: viewerToken } = (await viewerLogin.json()) as { token: string };

      const viewerBlocked = await fetch(`${baseUrl}/api/assessments/website`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${viewerToken}` },
        body: JSON.stringify({ target: 'https://example.com', permissionId: 'SCP-NONE', mode: 'passive' }),
      });
      expect(viewerBlocked.status).toBe(403);

      // Grant scope for example.com, attempt assessment against other-domain.org -> 400 scope denial
      const scopeRes = await fetch(`${baseUrl}/api/scopes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({
          targetPattern: 'https://example.com',
          assessmentMode: 'passive',
          consentText: 'Authorised only for example.com',
          scopeNotes: 'Scope boundary test',
        }),
      });
      const { scope } = (await scopeRes.json()) as { scope: { id: string } };

      const wrongTarget = await fetch(`${baseUrl}/api/assessments/website`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ target: 'https://other-domain.org', permissionId: scope.id, mode: 'passive' }),
      });
      expect(wrongTarget.status).toBe(400);
      const wrongJson = (await wrongTarget.json()) as { error: string };
      expect(wrongJson.error).toContain('does not match authorised scope');
    } finally {
      server.close();
      if (prevPassEnv !== undefined) process.env.EM_SENTINEL_ADMIN_PASSCODE = prevPassEnv;
    }
  });
});
