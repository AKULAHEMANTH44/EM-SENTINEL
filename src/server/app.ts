import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { DIVISIONS, getDivisionStats } from '../shared/divisions.js';
import type {
  AssessmentRecord,
  DashboardSummary,
  DeviceOperationId,
  EngineDescriptor,
  FindingRecord,
  MlDatasetRecord,
  MlExperimentRecord,
  SeverityLevel,
  UserRole,
  VerificationStatus,
} from '../shared/types.js';
import { isValidDeviceOperationId } from '../agent/windows/types.js';
import { DefensiveActionEngine } from './engines/defensiveActionEngine.js';
import { DigitalRealityEngine } from './engines/digitalRealityEngine.js';
import { EvidenceIntelligenceEngine } from './engines/evidenceEngine.js';
import { LocalAiEngine } from './engines/localAiEngine.js';
import { PermissionAndTrustEngine, safeJsonParse } from './engines/permissionEngine.js';
import { RiskIntelligenceEngine } from './engines/riskEngine.js';
import { AuthService, type AuthenticatedUser } from './modules/authService.js';
import {
  ConfigAndSupplyChainAnalyzer,
  type ConfigAnalysisKind,
} from './modules/configAndSupplyChainAnalyzer.js';
import { ErrorIntelligenceModule } from './modules/errorIntelligence.js';
import { DeviceIntelligenceModule } from './modules/deviceIntelligence.js';
import { NetworkIntelligenceModule } from './modules/networkIntelligence.js';
import { ThreatAndFileAnalyzer } from './modules/threatAndFileAnalyzer.js';
import { ThreatIntelligenceModule } from './modules/threatIntelligenceModule.js';
import { WebsiteAssessmentModule } from './modules/websiteAssessment.js';
import { IdentityPrivacyCryptoModule } from './modules/identityPrivacyCryptoModule.js';
import { ForensicsIncidentModule } from './modules/forensicsIncidentModule.js';
import { AiMlPredictiveModule } from './modules/aiMlPredictiveModule.js';
import { InfrastructureIotHardwareModule } from './modules/infrastructureIotHardwareModule.js';

interface AuthedRequest extends Request {
  user?: AuthenticatedUser;
}

export function createApiApp(db: DatabaseSync) {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  // Defensive response headers (omit X-Frame-Options so AI Studio preview iframe works properly)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  const auth = new AuthService(db);
  const permissions = new PermissionAndTrustEngine(db);
  const reality = new DigitalRealityEngine(db);
  const localAi = new LocalAiEngine();
  const evidence = new EvidenceIntelligenceEngine(db);
  const risk = new RiskIntelligenceEngine();
  const defensiveActions = new DefensiveActionEngine(db, permissions);
  const websiteModule = new WebsiteAssessmentModule(db, permissions);
  const networkModule = new NetworkIntelligenceModule(db, permissions);
  const deviceModule = new DeviceIntelligenceModule(db, permissions);
  const configAnalyzer = new ConfigAndSupplyChainAnalyzer(db);
  const errorModule = new ErrorIntelligenceModule(db, permissions);
  const threatAnalyzer = new ThreatAndFileAnalyzer();
  const threatModule = new ThreatIntelligenceModule();
  const identityModule = new IdentityPrivacyCryptoModule(db, permissions);
  const forensicsModule = new ForensicsIncidentModule(db, permissions);
  const aiMlModule = new AiMlPredictiveModule(db, permissions);
  const infraModule = new InfrastructureIotHardwareModule(db, permissions);

  const requireAuth = (req: AuthedRequest, res: Response, next: NextFunction) => {
    const user = auth.authenticateBearerToken(req.headers.authorization);
    if (!user) {
      res.status(401).json({ error: 'Operator authentication required. Sign in via Operator Session.' });
      return;
    }
    req.user = user;
    next();
  };

  const requireRole = (roles: UserRole[]) => {
    return (req: AuthedRequest, res: Response, next: NextFunction) => {
      if (!req.user) {
        res.status(401).json({ error: 'Authentication required.' });
        return;
      }
      if (!roles.includes(req.user.role)) {
        permissions.logAudit({
          actor: req.user.username,
          action: 'rbac.access_denied',
          resourceType: 'api_route',
          resourceId: req.path,
          scopeId: null,
          outcome: 'denied',
          details: { role: req.user.role, requiredRoles: roles },
        });
        res.status(403).json({ error: `Role "${req.user.role}" is not permitted for this action.` });
        return;
      }
      next();
    };
  };

  // --- Health ---
  app.get('/api/health', (_req, res) => {
    const migrationCount = (
      db.prepare('SELECT COUNT(*) as c FROM schema_migrations').get() as { c: number }
    ).c;
    res.json({
      status: 'OPERATIONAL',
      service: 'EM-SENTINEL',
      database: 'sqlite',
      migrationsApplied: migrationCount,
      offlineFirst: true,
      externalAiDependency: false,
      timestamp: new Date().toISOString(),
    });
  });

  // --- Auth & Operator Session ---
  app.get('/api/auth/status', (_req, res) => {
    res.json(auth.getAuthStatus());
  });

  app.post('/api/auth/setup-admin', (req, res) => {
    const schema = z.object({
      username: z.string().min(3).max(48),
      email: z.string().email().max(120),
      password: z.string().min(8).max(128),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid admin setup input.' });
      return;
    }
    try {
      const result = auth.claimInitialAdmin(
        parsed.data.username,
        parsed.data.email,
        parsed.data.password,
      );
      permissions.logAudit({
        actor: result.user.username,
        action: 'auth.initial_admin_claimed',
        resourceType: 'user',
        resourceId: result.user.id,
        scopeId: null,
        outcome: 'completed',
        details: { role: 'admin' },
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(409).json({ error: err instanceof Error ? err.message : 'Admin setup failed.' });
    }
  });

  app.post('/api/auth/login', (req, res) => {
    const schema = z.object({
      username: z.string().min(1).max(120),
      password: z.string().min(1).max(128),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }
    const session = auth.login(parsed.data.username, parsed.data.password);
    if (!session) {
      permissions.logAudit({
        actor: parsed.data.username,
        action: 'auth.login_failed',
        resourceType: 'session',
        resourceId: parsed.data.username,
        scopeId: null,
        outcome: 'denied',
        details: {},
      });
      res.status(401).json({ error: 'Invalid operator credentials.' });
      return;
    }
    permissions.logAudit({
      actor: session.user.username,
      action: 'auth.login_succeeded',
      resourceType: 'session',
      resourceId: session.user.id,
      scopeId: null,
      outcome: 'allowed',
      details: { role: session.user.role },
    });
    res.json(session);
  });

  app.post('/api/auth/logout', (req, res) => {
    auth.revokeBearerToken(req.headers.authorization);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.json({ user: req.user });
  });

  app.get('/api/users', requireAuth, requireRole(['admin', 'auditor']), (_req, res) => {
    res.json({ users: auth.listUsers() });
  });

  app.post('/api/users', requireAuth, requireRole(['admin']), (req: AuthedRequest, res) => {
    const schema = z.object({
      username: z.string().min(3).max(48),
      email: z.string().email().max(120),
      password: z.string().min(8).max(128),
      role: z.enum(['admin', 'analyst', 'auditor', 'viewer']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid user payload.' });
      return;
    }
    try {
      const created = auth.createOperatorUser(
        parsed.data.username,
        parsed.data.email,
        parsed.data.password,
        parsed.data.role,
      );
      permissions.logAudit({
        actor: req.user!.username,
        action: 'user.created',
        resourceType: 'user',
        resourceId: created.id,
        scopeId: null,
        outcome: 'completed',
        details: { role: created.role },
      });
      res.status(201).json({ user: created });
    } catch (err) {
      res.status(409).json({ error: err instanceof Error ? err.message : 'Unable to create user.' });
    }
  });

  // --- Dashboard & Seven Engines Status ---
  app.get('/api/dashboard/summary', (_req, res) => {
    const totalAssets = (db.prepare('SELECT COUNT(*) as c FROM assets').get() as { c: number }).c;
    const assessmentsPerformed = (
      db.prepare('SELECT COUNT(*) as c FROM assessments').get() as { c: number }
    ).c;
    const openFindings = (
      db
        .prepare(
          "SELECT COUNT(*) as c FROM findings WHERE verification_status NOT IN ('remediated', 'false_positive')",
        )
        .get() as { c: number }
    ).c;
    const criticalAndHighFindings = (
      db
        .prepare(
          "SELECT COUNT(*) as c FROM findings WHERE severity IN ('CRITICAL', 'HIGH') AND verification_status NOT IN ('remediated', 'false_positive')",
        )
        .get() as { c: number }
    ).c;
    const evidenceArtifacts = (
      db.prepare('SELECT COUNT(*) as c FROM evidence_items').get() as { c: number }
    ).c;
    const pendingActions = (
      db
        .prepare("SELECT COUNT(*) as c FROM defensive_actions WHERE approval_status = 'pending_approval'")
        .get() as { c: number }
    ).c;
    const diagnosticsLogged = (
      db.prepare('SELECT COUNT(*) as c FROM error_diagnostics').get() as { c: number }
    ).c;
    const auditRecords = (
      db.prepare('SELECT COUNT(*) as c FROM audit_logs').get() as { c: number }
    ).c;

    const sevRows = db
      .prepare('SELECT severity, COUNT(*) as c FROM findings GROUP BY severity')
      .all() as Array<{ severity: SeverityLevel; c: number }>;
    const severityBreakdown: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFORMATIONAL: 0,
    };
    for (const r of sevRows) {
      if (r.severity in severityBreakdown) {
        severityBreakdown[r.severity] = r.c;
      }
    }

    const recentAssessmentsRows = db
      .prepare('SELECT * FROM assessments ORDER BY started_at DESC LIMIT 8')
      .all() as Array<Record<string, unknown>>;
    const recentAssessments: AssessmentRecord[] = recentAssessmentsRows.map(mapAssessmentRow);
    const recentDiagnostics = errorModule.list(6);

    const lastAssessmentAt = recentAssessments[0]?.startedAt ?? null;
    const lastAudit = db
      .prepare('SELECT timestamp FROM audit_logs ORDER BY timestamp DESC LIMIT 1')
      .get() as { timestamp: string } | undefined;

    const engines: EngineDescriptor[] = [
      {
        id: 'engine-1',
        number: 1,
        name: 'Digital Reality Engine',
        role: 'Maintains structured asset inventory, relationships, and environment topology.',
        status: 'OPERATIONAL',
        executionLocality: 'local_deterministic',
        interfaces: ['registerAsset', 'buildRealityGraph', 'findAssetByTarget'],
        lastActivityAt: lastAssessmentAt,
      },
      {
        id: 'engine-2',
        number: 2,
        name: 'Local AI Engine',
        role: 'Executes local deterministic rules, Shannon entropy, Z-score anomalies, and baseline evaluation.',
        status: 'OPERATIONAL',
        executionLocality: 'local_rule_based',
        interfaces: ['analyzeEntropy', 'detectOutliers', 'evaluateDgaEntropyBaseline'],
        lastActivityAt: null,
      },
      {
        id: 'engine-3',
        number: 3,
        name: 'Evidence Intelligence Engine',
        role: 'Collects, timestamps, SHA-256 hashes, verifies, and exports immutable artifacts.',
        status: 'OPERATIONAL',
        executionLocality: 'local_deterministic',
        interfaces: ['collectArtifact', 'verifyIntegrity', 'exportFindingsAsCsv'],
        lastActivityAt: lastAssessmentAt,
      },
      {
        id: 'engine-4',
        number: 4,
        name: 'Reasoning Engine',
        role: 'Correlates observations into ranked hypotheses while separating fact from possibility.',
        status: 'OPERATIONAL',
        executionLocality: 'local_rule_based',
        interfaces: ['correlateWebFindings'],
        lastActivityAt: lastAssessmentAt,
      },
      {
        id: 'engine-5',
        number: 5,
        name: 'Risk Intelligence Engine',
        role: 'Computes deterministic Impact × Confidence × Criticality risk scores and remediation priority.',
        status: 'OPERATIONAL',
        executionLocality: 'local_deterministic',
        interfaces: ['calculateRisk'],
        lastActivityAt: lastAssessmentAt,
      },
      {
        id: 'engine-6',
        number: 6,
        name: 'Defensive Action Engine',
        role: 'Queues remediation proposals requiring explicit operator approval and verifies resolution.',
        status: 'OPERATIONAL',
        executionLocality: 'server_enforced',
        interfaces: ['proposeAction', 'approveAction', 'recordExecutionVerification'],
        lastActivityAt: lastAudit?.timestamp ?? null,
      },
      {
        id: 'engine-7',
        number: 7,
        name: 'Permission and Trust Engine',
        role: 'Enforces explicit consent scopes, SSRF IP/DNS blocking, rate limits, and immutable audit logs.',
        status: 'OPERATIONAL',
        executionLocality: 'server_enforced',
        interfaces: ['grantScope', 'verifyScopeForTarget', 'validateSafeExternalTarget', 'logAudit'],
        lastActivityAt: lastAudit?.timestamp ?? null,
      },
    ];

    const summary: DashboardSummary = {
      systemStatus: 'OPERATIONAL',
      databaseEngine: 'SQLite (WAL, migration-ready)',
      engines,
      counts: {
        totalAssets,
        assessmentsPerformed,
        openFindings,
        criticalAndHighFindings,
        evidenceArtifacts,
        pendingActions,
        diagnosticsLogged,
        auditRecords,
      },
      divisionProgress: getDivisionStats(),
      severityBreakdown,
      recentAssessments,
      recentDiagnostics,
    };

    res.json(summary);
  });

  // --- 40 Divisions ---
  app.get('/api/divisions', (_req, res) => {
    res.json({
      divisions: DIVISIONS,
      progress: getDivisionStats(),
    });
  });

  // --- Digital Reality Engine: Assets ---
  app.get('/api/assets', (_req, res) => {
    res.json({ assets: reality.listAssets() });
  });

  app.get('/api/reality/graph', (_req, res) => {
    res.json({ nodes: reality.buildRealityGraph() });
  });

  app.post('/api/assets', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      name: z.string().min(1).max(120),
      assetType: z.enum(['website', 'domain', 'api', 'network', 'server', 'device', 'container', 'application']),
      target: z.string().min(1).max(255),
      owner: z.string().min(1).max(120),
      environment: z.string().min(1).max(60),
      criticality: z.enum(['critical', 'high', 'medium', 'low']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid asset payload.' });
      return;
    }
    const asset = reality.registerAsset(parsed.data);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'asset.registered',
      resourceType: 'asset',
      resourceId: asset.id,
      scopeId: null,
      outcome: 'completed',
      details: { target: asset.target, assetType: asset.assetType },
    });
    res.status(201).json({ asset });
  });

  app.delete('/api/assets/:id', requireAuth, requireRole(['admin']), (req: AuthedRequest, res) => {
    const deleted = reality.deleteAsset(String(req.params.id));
    if (!deleted) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    permissions.logAudit({
      actor: req.user!.username,
      action: 'asset.deleted',
      resourceType: 'asset',
      resourceId: String(req.params.id),
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.json({ ok: true });
  });

  // --- Permission & Consent Scopes ---
  app.get('/api/scopes', (_req, res) => {
    res.json({ scopes: permissions.listScopes() });
  });

  app.post('/api/scopes', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      assetId: z.string().nullable().optional(),
      targetPattern: z.string().min(3).max(255),
      assessmentMode: z.enum(['passive', 'authorised_active']),
      consentText: z.string().min(10).max(500),
      scopeNotes: z.string().max(500).default(''),
      ttlHours: z.number().int().min(1).max(720).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid consent scope.' });
      return;
    }
    const scope = permissions.grantScope({
      ...parsed.data,
      consentGrantedBy: req.user!.username,
    });
    res.status(201).json({ scope });
  });

  app.post('/api/scopes/:id/revoke', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const ok = permissions.revokeScope(String(req.params.id), req.user!.username);
    if (!ok) {
      res.status(404).json({ error: 'Permission scope not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // --- Website, DNS, TLS & Performance Passive Assessment ---
  app.post('/api/assessments/website', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      target: z.string().min(3).max(255),
      permissionId: z.string().min(4).max(64),
      mode: z.enum(['passive', 'authorised_active']).default('passive'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid assessment request.' });
      return;
    }

    try {
      const timeoutSetting = db
        .prepare("SELECT value_json FROM system_settings WHERE key = 'request_timeout_ms'")
        .get() as { value_json: string } | undefined;
      const timeoutMs = timeoutSetting ? safeJsonParse(timeoutSetting.value_json, 8000) : 8000;

      const rateSetting = db
        .prepare("SELECT value_json FROM system_settings WHERE key = 'rate_limit_per_minute'")
        .get() as { value_json: string } | undefined;
      const rateLimitPerMinute = rateSetting ? safeJsonParse(rateSetting.value_json, 20) : 20;

      const result = await websiteModule.runPassiveAssessment({
        target: parsed.data.target,
        permissionId: parsed.data.permissionId,
        mode: parsed.data.mode,
        actor: req.user!.username,
        timeoutMs,
        rateLimitPerMinute,
      });
      res.status(201).json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Website assessment failed.';
      res.status(400).json({ error: message });
    }
  });

  app.get('/api/assessments', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM assessments ORDER BY started_at DESC LIMIT 100')
      .all() as Array<Record<string, unknown>>;
    res.json({ assessments: rows.map(mapAssessmentRow) });
  });

  app.get('/api/assessments/availability', (req, res) => {
    const hostname = typeof req.query.hostname === 'string' && req.query.hostname.trim()
      ? req.query.hostname.trim().toLowerCase()
      : undefined;
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 50;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), 200) : 50;
    res.json({ history: websiteModule.getAvailabilityHistory(hostname, limit) });
  });

  app.get('/api/reports/website', (_req, res) => {
    res.json({ reports: websiteModule.listWebsiteReports(50) });
  });

  app.get('/api/reports/website/:assessmentId', (req, res) => {
    const report = websiteModule.getWebsiteReport(String(req.params.assessmentId));
    if (!report) {
      res.status(404).json({ error: 'Website security report not found for this assessment.' });
      return;
    }
    res.json({ report });
  });

  app.get('/api/reports/website/:assessmentId/export.json', (req, res) => {
    const assessmentId = String(req.params.assessmentId);
    const report = websiteModule.getWebsiteReport(assessmentId);
    if (!report) {
      res.status(404).json({ error: 'Website security report not found for this assessment.' });
      return;
    }
    const safeId = assessmentId.replace(/[^a-zA-Z0-9_-]/g, '');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="em-sentinel-website-report-${safeId}.json"`,
    );
    res.json({
      exportedAt: new Date().toISOString(),
      platform: 'EM-SENTINEL',
      report,
    });
  });

  app.get('/api/reports/website/:assessmentId/export.csv', (req, res) => {
    const assessmentId = String(req.params.assessmentId);
    const report = websiteModule.getWebsiteReport(assessmentId);
    if (!report) {
      res.status(404).json({ error: 'Website security report not found for this assessment.' });
      return;
    }
    const safeId = assessmentId.replace(/[^a-zA-Z0-9_-]/g, '');
    const csv = websiteModule.exportWebsiteReportAsCsv(report);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="em-sentinel-website-report-${safeId}.csv"`,
    );
    res.send(csv);
  });

  // --- Findings & Universal Evidence ---
  app.get('/api/findings', (req, res) => {
    const severity = typeof req.query.severity === 'string' ? req.query.severity : '';
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    const clauses: string[] = [];
    const params: string[] = [];

    if (severity && severity !== 'ALL') {
      clauses.push('severity = ?');
      params.push(severity);
    }
    if (status && status !== 'ALL') {
      clauses.push('verification_status = ?');
      params.push(status);
    }

    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = db
      .prepare(`SELECT * FROM findings ${where} ORDER BY risk_score DESC, created_at DESC LIMIT 250`)
      .all(...params) as Array<Record<string, unknown>>;
    res.json({ findings: rows.map(mapFindingRow) });
  });

  app.patch('/api/findings/:id/status', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      verificationStatus: z.enum(['unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid verification status.' });
      return;
    }
    const now = new Date().toISOString();
    const resUpd = db
      .prepare('UPDATE findings SET verification_status = ?, updated_at = ? WHERE id = ?')
      .run(parsed.data.verificationStatus, now, String(req.params.id));
    if (resUpd.changes === 0) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    permissions.logAudit({
      actor: req.user!.username,
      action: 'finding.status_updated',
      resourceType: 'finding',
      resourceId: String(req.params.id),
      scopeId: null,
      outcome: 'completed',
      details: { verificationStatus: parsed.data.verificationStatus },
    });
    const updated = db
      .prepare('SELECT * FROM findings WHERE id = ?')
      .get(String(req.params.id)) as Record<string, unknown>;
    res.json({ finding: mapFindingRow(updated) });
  });

  app.get('/api/findings/export.json', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM findings ORDER BY risk_score DESC, created_at DESC')
      .all() as Array<Record<string, unknown>>;
    const findings = rows.map(mapFindingRow);
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-findings.json"');
    res.json({
      exportedAt: new Date().toISOString(),
      platform: 'EM-SENTINEL',
      count: findings.length,
      findings,
    });
  });

  app.get('/api/findings/export.csv', (_req, res) => {
    const rows = db
      .prepare('SELECT * FROM findings ORDER BY risk_score DESC, created_at DESC')
      .all() as Array<Record<string, unknown>>;
    const findings = rows.map(mapFindingRow);
    const csv = evidence.exportFindingsAsCsv(findings);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-findings.csv"');
    res.send(csv);
  });

  app.get('/api/evidence', (_req, res) => {
    res.json({ evidence: evidence.listEvidence(150) });
  });

  app.get('/api/evidence/:id/verify', (_req, res) => {
    const result = evidence.verifyIntegrity(String(_req.params.id));
    if (!result) {
      res.status(404).json({ error: 'Evidence artifact not found.' });
      return;
    }
    res.json(result);
  });

  // --- Error Intelligence ---
  app.get('/api/diagnostics', (_req, res) => {
    res.json({ diagnostics: errorModule.list(100) });
  });

  app.post('/api/diagnostics', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      sourceType: z.enum(['http_error', 'website_failure', 'application_error', 'server_error', 'config_error', 'dependency_error', 'network_error', 'os_diagnostic']),
      rawMessage: z.string().min(3).max(4000),
      statusCode: z.number().int().min(100).max(599).nullable().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid diagnostic input.' });
      return;
    }
    const diagnostic = errorModule.diagnose({
      sourceType: parsed.data.sourceType,
      rawMessage: parsed.data.rawMessage,
      statusCode: parsed.data.statusCode ?? null,
      actor: req.user!.username,
    });
    res.status(201).json({ diagnostic });
  });

  app.patch('/api/diagnostics/:id/verify', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      verificationStatus: z.enum(['resolved', 'persisting']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid diagnostic verification status.' });
      return;
    }
    const updated = errorModule.updateVerification(
      String(req.params.id),
      parsed.data.verificationStatus,
      req.user!.username,
    );
    if (!updated) {
      res.status(404).json({ error: 'Diagnostic record not found.' });
      return;
    }
    res.json({ diagnostic: updated });
  });

  // --- Defensive Actions (Approval-Gated) ---
  app.get('/api/actions', (_req, res) => {
    res.json({ actions: defensiveActions.listActions() });
  });

  app.post('/api/actions/:id/decision', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      decision: z.enum(['approved', 'rejected']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Decision must be approved or rejected.' });
      return;
    }
    const updated = defensiveActions.approveAction(
      String(req.params.id),
      req.user!.username,
      parsed.data.decision,
    );
    if (!updated) {
      res.status(404).json({ error: 'Defensive action not found.' });
      return;
    }
    res.json({ action: updated });
  });

  app.post('/api/actions/:id/verify', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      verified: z.boolean(),
      notes: z.string().min(2).max(500),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Verification notes are required.' });
      return;
    }
    try {
      const updated = defensiveActions.recordExecutionVerification(
        String(req.params.id),
        req.user!.username,
        parsed.data.verified,
        parsed.data.notes,
      );
      if (!updated) {
        res.status(404).json({ error: 'Defensive action not found.' });
        return;
      }
      res.json({ action: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to verify action.' });
    }
  });

  // --- Network Intelligence & Infrastructure Diagnostics (Phase 3) ---
  app.get('/api/network/host-telemetry', (_req, res) => {
    res.json(configAnalyzer.getHostEnvironmentTelemetry());
  });

  app.get('/api/network/status', (_req, res) => {
    res.json(networkModule.getNetworkStatus());
  });

  app.get('/api/network/interfaces', (_req, res) => {
    res.json(networkModule.collectAndPersistInterfaces('api_reader'));
  });

  app.post('/api/network/diagnose', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      target: z.string().min(2).max(255),
      port: z.number().int().min(1).max(65535).optional(),
      probeCount: z.number().int().min(2).max(6).optional(),
      permissionId: z.string().min(4).max(64),
      mode: z.enum(['passive', 'authorised_active']).default('passive'),
      timeoutMs: z.number().int().min(500).max(15000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid network diagnostic request.' });
      return;
    }
    try {
      const result = await networkModule.runFullDiagnose({
        target: parsed.data.target,
        port: parsed.data.port,
        probeCount: parsed.data.probeCount,
        permissionId: parsed.data.permissionId,
        mode: parsed.data.mode,
        actor: req.user!.username,
        timeoutMs: parsed.data.timeoutMs,
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Network diagnosis failed.' });
    }
  });

  app.post('/api/network/connectivity', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      target: z.string().min(2).max(255),
      port: z.number().int().min(1).max(65535).optional(),
      permissionId: z.string().min(4).max(64),
      mode: z.enum(['passive', 'authorised_active']).default('passive'),
      timeoutMs: z.number().int().min(500).max(15000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid connectivity request.' });
      return;
    }
    try {
      const result = await networkModule.runConnectivityCheck({
        target: parsed.data.target,
        port: parsed.data.port,
        permissionId: parsed.data.permissionId,
        mode: parsed.data.mode,
        actor: req.user!.username,
        timeoutMs: parsed.data.timeoutMs,
      });
      res.status(201).json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Connectivity check failed.' });
    }
  });

  app.post('/api/network/latency', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      target: z.string().min(2).max(255),
      port: z.number().int().min(1).max(65535).optional(),
      probeCount: z.number().int().min(2).max(6).optional(),
      permissionId: z.string().min(4).max(64),
      mode: z.enum(['passive', 'authorised_active']).default('passive'),
      timeoutMs: z.number().int().min(500).max(8000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid latency measurement request.' });
      return;
    }
    try {
      const result = await networkModule.runLatencyMeasurement({
        target: parsed.data.target,
        port: parsed.data.port,
        probeCount: parsed.data.probeCount,
        permissionId: parsed.data.permissionId,
        mode: parsed.data.mode,
        actor: req.user!.username,
        timeoutMs: parsed.data.timeoutMs,
      });
      res.status(201).json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Latency measurement failed.' });
    }
  });

  app.post('/api/network/dns', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      target: z.string().min(2).max(255),
      permissionId: z.string().min(4).max(64),
      mode: z.enum(['passive', 'authorised_active']).default('passive'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid DNS diagnostic request.' });
      return;
    }
    try {
      const result = await networkModule.runDnsDiagnostic({
        target: parsed.data.target,
        permissionId: parsed.data.permissionId,
        mode: parsed.data.mode,
        actor: req.user!.username,
      });
      res.status(201).json({ result });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'DNS diagnostic failed.' });
    }
  });

  app.get('/api/network/history', (req, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 60;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), 200) : 60;
    res.json(networkModule.listHistory(limit));
  });

  app.get('/api/network/findings', (req, res) => {
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    const target = typeof req.query.target === 'string' ? req.query.target : undefined;
    res.json({ findings: networkModule.listFindings(severity, target) });
  });

  app.patch('/api/network/findings/:id/status', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      verificationStatus: z.enum(['unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid verification status.' });
      return;
    }
    const ok = networkModule.updateFindingStatus(
      String(req.params.id),
      parsed.data.verificationStatus,
      req.user!.username,
    );
    if (!ok) {
      res.status(404).json({ error: 'Network finding not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/network/firewall', async (_req, res) => {
    const current = await networkModule.inspectFirewall({ actor: 'api_reader' });
    const history = networkModule.listFirewallObservations(20);
    res.json({ current, observations: history });
  });

  app.post('/api/network/firewall/review', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      staticRulesText: z.string().min(4).max(100_000),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid firewall configuration text is required.' });
      return;
    }
    const observation = await networkModule.inspectFirewall({
      staticRulesText: parsed.data.staticRulesText,
      actor: req.user!.username,
    });
    res.status(201).json({ observation });
  });

  app.get('/api/network/reports', (req, res) => {
    const target = typeof req.query.target === 'string' && req.query.target.trim() ? req.query.target.trim() : 'ALL';
    res.json({ report: networkModule.buildNetworkReport(target) });
  });

  app.get('/api/network/reports/export.json', (req, res) => {
    const target = typeof req.query.target === 'string' && req.query.target.trim() ? req.query.target.trim() : 'ALL';
    const report = networkModule.buildNetworkReport(target);
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-network-report.json"');
    res.json({
      exportedAt: new Date().toISOString(),
      platform: 'EM-SENTINEL',
      report,
    });
  });

  app.get('/api/network/reports/export.csv', (req, res) => {
    const target = typeof req.query.target === 'string' && req.query.target.trim() ? req.query.target.trim() : 'ALL';
    const report = networkModule.buildNetworkReport(target);
    const csv = networkModule.exportReportAsCsv(report);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-network-report.csv"');
    res.send(csv);
  });

  // --- Device Security & Endpoint Intelligence (Phase 4) ---
  app.get('/api/device/status', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.status_viewed',
      resourceType: 'device_intelligence',
      resourceId: 'summary',
      scopeId: null,
      outcome: 'allowed',
      details: {},
    });
    res.json(deviceModule.getDeviceStatus());
  });

  app.get('/api/device/agent/status', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const status = deviceModule.getDeviceStatus();
    const auditEvents = deviceModule.listAgentAuditEvents(40);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device_agent.status_viewed',
      resourceType: 'local_agent_pairing',
      resourceId: status.activePairing?.id || 'none',
      scopeId: status.activePairing?.permissionScopeId || null,
      outcome: 'allowed',
      details: {},
    });
    res.json({
      agentConnected: status.agentConnected,
      agentAuthenticated: status.agentAuthenticated,
      activePairing: status.activePairing,
      pairings: deviceModule.listPairings(),
      connectors: status.connectors,
      operationsCatalog: status.operationsCatalog,
      auditEvents,
    });
  });

  app.post('/api/device/agent/pair', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      deviceLabel: z.string().min(2).max(120),
      agentUrl: z.string().min(7).max(255),
      pairingSecret: z.string().min(6).max(256),
      approvedOperations: z.array(z.string()).min(1).max(10),
      consentText: z.string().min(5).max(500).optional(),
      ttlHours: z.number().int().min(1).max(168).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid agent pairing payload.' });
      return;
    }

    const approvedOps = parsed.data.approvedOperations.filter(isValidDeviceOperationId) as DeviceOperationId[];
    if (approvedOps.length !== parsed.data.approvedOperations.length) {
      res.status(400).json({ error: 'Pairing request contains unsupported operation identifiers.' });
      return;
    }

    try {
      const pairing = await deviceModule.pairWindowsAgent({
        deviceLabel: parsed.data.deviceLabel,
        agentUrl: parsed.data.agentUrl,
        pairingSecret: parsed.data.pairingSecret,
        approvedOperations: approvedOps,
        actor: req.user!.username,
        consentText:
          parsed.data.consentText ||
          `Authorised read-only Windows Local Agent session for ${parsed.data.deviceLabel}`,
        ttlHours: parsed.data.ttlHours,
        origin: typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
      });
      res.status(201).json({ pairing });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Agent pairing failed.' });
    }
  });

  app.post('/api/device/agent/disconnect', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({ pairingId: z.string().optional() });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid disconnect payload.' });
      return;
    }
    const updated = await deviceModule.disconnectAgent(
      parsed.data.pairingId,
      req.user!.username,
      typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
    );
    if (!updated) {
      res.status(404).json({ error: 'No active agent pairing found to disconnect.' });
      return;
    }
    res.json({ pairing: updated });
  });

  app.post('/api/device/agent/revoke', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({ pairingId: z.string().optional() });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid revoke payload.' });
      return;
    }
    const updated = await deviceModule.revokePairing(
      parsed.data.pairingId,
      req.user!.username,
      typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
    );
    if (!updated) {
      res.status(404).json({ error: 'No agent pairing found to revoke.' });
      return;
    }
    res.json({ pairing: updated });
  });

  app.post('/api/device/assess', requireAuth, requireRole(['admin', 'analyst']), async (req: AuthedRequest, res) => {
    const schema = z.object({
      pairingId: z.string().optional(),
      operations: z.array(z.string()).min(1).max(10).optional(),
      processLimit: z.number().int().min(5).max(200).optional(),
      softwareLimit: z.number().int().min(10).max(300).optional(),
      timeoutMs: z.number().int().min(500).max(15000).optional(),
    });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid device assessment payload.' });
      return;
    }

    let ops: DeviceOperationId[] | undefined;
    if (parsed.data.operations) {
      const valid = parsed.data.operations.filter(isValidDeviceOperationId) as DeviceOperationId[];
      if (valid.length !== parsed.data.operations.length) {
        res.status(400).json({ error: 'Assessment request contains unknown device operation identifiers.' });
        return;
      }
      ops = valid;
    }

    try {
      const result = await deviceModule.runDeviceAssessment({
        pairingId: parsed.data.pairingId,
        operations: ops,
        processLimit: parsed.data.processLimit,
        softwareLimit: parsed.data.softwareLimit,
        timeoutMs: parsed.data.timeoutMs,
        actor: req.user!.username,
        origin: typeof req.headers.origin === 'string' ? req.headers.origin : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Device assessment failed.';
      const status = /permission denied|not approved|revoked/i.test(msg) ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  });

  app.get('/api/device/inventory', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.inventory_viewed',
      resourceType: 'device_inventory',
      resourceId: 'latest',
      scopeId: null,
      outcome: 'allowed',
      details: {},
    });
    res.json({ inventory: deviceModule.getLatestInventory() });
  });

  app.get('/api/device/processes', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 100;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 5), 200) : 100;
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.processes_viewed',
      resourceType: 'device_processes',
      resourceId: 'latest',
      scopeId: null,
      outcome: 'allowed',
      details: { limit },
    });
    res.json({
      commandLineExcluded: true,
      processes: deviceModule.getLatestProcesses(limit),
    });
  });

  app.get('/api/device/software', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 200;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 10), 300) : 200;
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.software_viewed',
      resourceType: 'device_software',
      resourceId: 'latest',
      scopeId: null,
      outcome: 'allowed',
      details: { limit },
    });
    res.json({ software: deviceModule.getLatestSoftware(limit) });
  });

  app.get('/api/device/software/export.csv', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.software_exported_csv',
      resourceType: 'device_software',
      resourceId: 'export',
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    const csv = deviceModule.exportSoftwareAsCsv();
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-device-software.csv"');
    res.send(csv);
  });

  app.get('/api/device/startup', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.startup_viewed',
      resourceType: 'device_startup',
      resourceId: 'latest',
      scopeId: null,
      outcome: 'allowed',
      details: {},
    });
    res.json({ startup: deviceModule.getLatestStartup() });
  });

  app.get('/api/device/security-posture', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.posture_viewed',
      resourceType: 'device_security_posture',
      resourceId: 'latest',
      scopeId: null,
      outcome: 'allowed',
      details: {},
    });
    res.json({ securityPosture: deviceModule.getLatestSecurityPosture() });
  });

  app.get('/api/device/health', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.health_viewed',
      resourceType: 'device_health',
      resourceId: 'latest',
      scopeId: null,
      outcome: 'allowed',
      details: {},
    });
    res.json(deviceModule.getLatestAndHistoryHealth(40));
  });

  app.get('/api/device/findings', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.findings_viewed',
      resourceType: 'device_findings',
      resourceId: 'list',
      scopeId: null,
      outcome: 'allowed',
      details: { severity: severity || 'ALL' },
    });
    res.json({ findings: deviceModule.listFindings(severity) });
  });

  app.patch('/api/device/findings/:id/status', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      verificationStatus: z.enum(['unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid verification status.' });
      return;
    }
    const ok = deviceModule.updateFindingStatus(
      String(req.params.id),
      parsed.data.verificationStatus,
      req.user!.username,
    );
    if (!ok) {
      res.status(404).json({ error: 'Device finding not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/device/history', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 40;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 5), 100) : 40;
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.history_viewed',
      resourceType: 'device_history',
      resourceId: 'timeline',
      scopeId: null,
      outcome: 'allowed',
      details: { limit },
    });
    res.json(deviceModule.listHistory(limit));
  });

  app.get('/api/device/reports', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const assessmentId = typeof req.query.assessmentId === 'string' && req.query.assessmentId.trim() ? req.query.assessmentId.trim() : undefined;
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.report_viewed',
      resourceType: 'device_report',
      resourceId: assessmentId || 'latest',
      scopeId: null,
      outcome: 'allowed',
      details: {},
    });
    res.json({ report: deviceModule.buildDeviceReport(assessmentId) });
  });

  app.get('/api/device/reports/export.json', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const assessmentId = typeof req.query.assessmentId === 'string' && req.query.assessmentId.trim() ? req.query.assessmentId.trim() : undefined;
    const report = deviceModule.buildDeviceReport(assessmentId);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.report_exported_json',
      resourceType: 'device_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-device-report.json"');
    res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
  });

  app.get('/api/device/reports/export.csv', requireAuth, requireRole(['admin', 'analyst', 'auditor', 'viewer']), (req: AuthedRequest, res) => {
    const assessmentId = typeof req.query.assessmentId === 'string' && req.query.assessmentId.trim() ? req.query.assessmentId.trim() : undefined;
    const report = deviceModule.buildDeviceReport(assessmentId);
    const csv = deviceModule.exportReportAsCsv(report);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'device.report_exported_csv',
      resourceType: 'device_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-device-report.csv"');
    res.send(csv);
  });

  app.post('/api/analyzers/config', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      kind: z.enum([
        'firewall_rules',
        'sshd_config',
        'nginx_config',
        'dockerfile',
        'docker_compose',
        'iam_policy',
        'android_manifest',
        'package_json',
        'requirements_txt',
      ]),
      content: z.string().min(4).max(100_000),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid configuration payload.' });
      return;
    }
    const report = configAnalyzer.analyzeConfiguration(
      parsed.data.kind as ConfigAnalysisKind,
      parsed.data.content,
    );
    permissions.logAudit({
      actor: req.user!.username,
      action: 'analyzer.config_reviewed',
      resourceType: 'config_analysis',
      resourceId: report.analysisId,
      scopeId: null,
      outcome: 'completed',
      details: { kind: parsed.data.kind, findingCount: report.findings.length },
    });
    res.json(report);
  });

  app.get('/api/advisories', (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q : undefined;
    res.json({ advisories: configAnalyzer.listAdvisories(q) });
  });

  // --- Threat & Static File Analysis ---
  app.post('/api/threat/extract-iocs', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      text: z.string().min(1).max(100_000),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Input text is required.' });
      return;
    }
    const result = threatAnalyzer.extractIndicatorsAndCheckPii(parsed.data.text);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'threat.ioc_extraction',
      resourceType: 'threat_analysis',
      resourceId: `IOC-${Date.now()}`,
      scopeId: null,
      outcome: 'completed',
      details: {
        ipCount: result.ipv4.length,
        domainCount: result.domains.length,
        urlCount: result.urls.length,
      },
    });
    res.json(result);
  });

  app.post('/api/threat/triage-file', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      filename: z.string().min(1).max(255),
      contentBase64: z.string().min(1).max(750_000), // ~550KB binary cap
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid filename and bounded base64 content are required.' });
      return;
    }
    const safeName = parsed.data.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
    const buffer = Buffer.from(parsed.data.contentBase64, 'base64');
    if (buffer.length > 512 * 1024) {
      res.status(400).json({ error: 'File exceeds 512KB static triage limit.' });
      return;
    }
    const triage = threatAnalyzer.triageUploadedSample(safeName, buffer);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'threat.file_static_triage',
      resourceType: 'file_sample',
      resourceId: triage.sha256,
      scopeId: null,
      outcome: 'completed',
      details: { filename: safeName, sizeBytes: triage.sizeBytes },
    });
    res.json(triage);
  });

  // --- Audit History ---
  app.get('/api/audit-logs', (_req, res) => {
    res.json({ logs: permissions.listAuditLogs(200) });
  });

  // --- Risk Simulation & What-If ---
  app.post('/api/risk/calculate', (req, res) => {
    const schema = z.object({
      baseImpact: z.number().min(0).max(100),
      confidenceScore: z.number().min(0.1).max(1.0),
      assetCriticality: z.enum(['critical', 'high', 'medium', 'low']).optional(),
      exposureFactor: z.number().min(0.5).max(1.2).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid risk calculation parameters.' });
      return;
    }
    res.json(risk.calculateRisk(parsed.data));
  });

  // --- AI Research Lab ---
  app.get('/api/research/overview', (_req, res) => {
    const dsRows = db.prepare('SELECT * FROM ml_datasets ORDER BY created_at DESC').all() as Array<
      Record<string, unknown>
    >;
    const expRows = db.prepare('SELECT * FROM ml_experiments ORDER BY created_at DESC').all() as Array<
      Record<string, unknown>
    >;

    const datasets: MlDatasetRecord[] = dsRows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      domain: String(r.domain),
      license: String(r.license),
      sourceProvenance: String(r.source_provenance),
      recordCount: Number(r.record_count),
      preprocessingStatus: String(r.preprocessing_status),
      splitConfig: safeJsonParse(String(r.split_config_json), { train: 0.7, validation: 0.15, test: 0.15 }),
      createdAt: String(r.created_at),
    }));

    const experiments: MlExperimentRecord[] = expRows.map((r) => ({
      id: String(r.id),
      datasetId: r.dataset_id ? String(r.dataset_id) : null,
      modelName: String(r.model_name),
      architectureDoc: String(r.architecture_doc),
      algorithmType: r.algorithm_type as MlExperimentRecord['algorithmType'],
      hyperparameters: safeJsonParse(String(r.hyperparameters_json), {}),
      metrics: safeJsonParse(String(r.metrics_json), {}),
      status: r.status as MlExperimentRecord['status'],
      version: String(r.version),
      hardwareInfo: safeJsonParse(String(r.hardware_info_json), {}),
      createdAt: String(r.created_at),
    }));

    res.json({
      datasets,
      experiments,
      hardware: localAi.getLocalHardwareTelemetry(),
      externalAiUsed: false,
      researchPolicy:
        'Independent local research architecture only. Current intelligence runs deterministic and statistical baselines; neural training is structured as a separate offline phase.',
    });
  });

  app.post('/api/research/datasets', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      name: z.string().min(3).max(120),
      domain: z.string().min(3).max(120),
      license: z.string().min(2).max(120),
      sourceProvenance: z.string().min(3).max(300),
      recordCount: z.number().int().min(1).max(10_000_000),
      trainRatio: z.number().min(0.5).max(0.9),
      valRatio: z.number().min(0.05).max(0.3),
      testRatio: z.number().min(0.05).max(0.3),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid dataset schema.' });
      return;
    }
    const sum = parsed.data.trainRatio + parsed.data.valRatio + parsed.data.testRatio;
    if (Math.abs(sum - 1.0) > 0.02) {
      res.status(400).json({ error: 'Train, validation, and test split ratios must sum to 1.0.' });
      return;
    }

    const id = `DS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const split = {
      train: parsed.data.trainRatio,
      validation: parsed.data.valRatio,
      test: parsed.data.testRatio,
    };

    db.prepare(
      `INSERT INTO ml_datasets (id, name, domain, license, source_provenance, record_count, preprocessing_status, split_config_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'registered_awaiting_preprocessing', ?, ?)`,
    ).run(
      id,
      parsed.data.name,
      parsed.data.domain,
      parsed.data.license,
      parsed.data.sourceProvenance,
      parsed.data.recordCount,
      JSON.stringify(split),
      now,
    );

    permissions.logAudit({
      actor: req.user!.username,
      action: 'research.dataset_registered',
      resourceType: 'ml_dataset',
      resourceId: id,
      scopeId: null,
      outcome: 'completed',
      details: { license: parsed.data.license },
    });

    res.status(201).json({ id });
  });

  app.post('/api/research/evaluate-baseline', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      thresholdBits: z.number().min(1.0).max(5.5).default(3.65),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid threshold parameter.' });
      return;
    }

    const metrics = localAi.evaluateDgaEntropyBaseline(parsed.data.thresholdBits);
    const expId = `EXP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO ml_experiments (id, dataset_id, model_name, architecture_doc, algorithm_type, hyperparameters_json, metrics_json, status, version, hardware_info_json, created_at)
       VALUES (?, 'DS-DNS-ENTROPY-01', 'Shannon Entropy & Vowel-Ratio Domain Scorer', 'Deterministic statistical threshold evaluator on local labelled benchmark.', 'statistical_baseline', ?, ?, 'baseline_evaluated', ?, ?, ?)`,
    ).run(
      expId,
      JSON.stringify({ thresholdBits: parsed.data.thresholdBits }),
      JSON.stringify(metrics),
      `0.1.${Date.now() % 1000}-stat`,
      JSON.stringify(localAi.getLocalHardwareTelemetry()),
      now,
    );

    permissions.logAudit({
      actor: req.user!.username,
      action: 'research.baseline_evaluated',
      resourceType: 'ml_experiment',
      resourceId: expId,
      scopeId: null,
      outcome: 'completed',
      details: { f1Score: metrics.f1Score, accuracy: metrics.accuracy },
    });

    res.status(201).json({ experimentId: expId, metrics });
  });

  // --- Settings ---
  app.get('/api/settings', (_req, res) => {
    const rows = db.prepare('SELECT key, value_json, updated_at FROM system_settings').all() as Array<{
      key: string;
      value_json: string;
      updated_at: string;
    }>;
    const settings: Record<string, unknown> = {};
    for (const r of rows) {
      settings[r.key] = safeJsonParse(r.value_json, null);
    }
    res.json({ settings });
  });

  app.put('/api/settings', requireAuth, requireRole(['admin']), (req: AuthedRequest, res) => {
    const schema = z.object({
      offline_first_mode: z.boolean().optional(),
      online_threat_updates_enabled: z.boolean().optional(),
      request_timeout_ms: z.number().int().min(2000).max(15000).optional(),
      rate_limit_per_minute: z.number().int().min(5).max(60).optional(),
      require_explicit_consent: z.boolean().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid settings payload.' });
      return;
    }

    const now = new Date().toISOString();
    const upsert = db.prepare(
      `INSERT INTO system_settings (key, value_json, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
    );

    for (const [k, v] of Object.entries(parsed.data)) {
      if (v !== undefined) {
        upsert.run(k, JSON.stringify(v), now);
      }
    }

    permissions.logAudit({
      actor: req.user!.username,
      action: 'settings.updated',
      resourceType: 'system_settings',
      resourceId: 'global',
      scopeId: null,
      outcome: 'completed',
      details: parsed.data,
    });

    res.json({ ok: true });
  });

  // --- Phase 5: Threat & Vulnerability Intelligence Ecosystem ---
  app.get('/api/threat/overview', (_req, res) => {
    res.json(threatModule.getOverview());
  });

  app.get('/api/threat/datasets', (_req, res) => {
    res.json({ datasets: threatModule.getDatasets() });
  });

  app.get('/api/threat/cves', (req, res) => {
    const search = req.query.search as string | undefined;
    const severity = req.query.severity as string | undefined;
    res.json({ vulnerabilities: threatModule.getCves(search, severity) });
  });

  app.get('/api/threat/advisories', (_req, res) => {
    res.json({ advisories: threatModule.getAdvisories() });
  });

  app.get('/api/threat/actors', (_req, res) => {
    res.json({ threatActors: threatModule.getThreatActors() });
  });

  app.get('/api/threat/iocs', (_req, res) => {
    res.json({ indicators: threatModule.getIocs() });
  });

  app.post('/api/threat/iocs', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      indicatorType: z.enum(['file_hash', 'domain', 'ipv4', 'url', 'email']),
      indicatorValue: z.string().min(3).max(512),
      confidence: z.enum(['HIGH', 'MEDIUM', 'LOW']).default('HIGH'),
      source: z.string().min(2).max(120).default('Analyst Manual Entry'),
      expiresAt: z.string().optional(),
      context: z.record(z.string(), z.any()).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid IOC payload.' });
      return;
    }
    const created = threatModule.createIoc(parsed.data);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'threat.ioc_created',
      resourceType: 'threat_indicator',
      resourceId: created.id,
      scopeId: null,
      outcome: 'completed',
      details: { indicatorType: created.indicatorType, value: created.indicatorValue },
    });
    res.status(201).json(created);
  });

  app.delete('/api/threat/iocs/:id', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const success = threatModule.deleteIoc(req.params.id);
    if (!success) {
      res.status(404).json({ error: 'Indicator not found.' });
      return;
    }
    permissions.logAudit({
      actor: req.user!.username,
      action: 'threat.ioc_deleted',
      resourceType: 'threat_indicator',
      resourceId: req.params.id,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.json({ ok: true });
  });

  app.get('/api/threat/file-analysis', (_req, res) => {
    res.json({ analyses: threatModule.getFileAnalyses() });
  });

  app.post('/api/threat/file-analysis', requireAuth, requireRole(['admin', 'analyst']), (req: AuthedRequest, res) => {
    const schema = z.object({
      filename: z.string().min(1).max(256),
      base64Content: z.string().min(1),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid file payload.' });
      return;
    }
    try {
      const buffer = Buffer.from(parsed.data.base64Content, 'base64');
      if (buffer.length > 512 * 1024) {
        res.status(400).json({ error: 'Static file triage is capped at 512 KB.' });
        return;
      }
      const triage = threatAnalyzer.triageUploadedSample(parsed.data.filename, buffer);
      const saved = threatModule.saveFileAnalysis(triage);
      permissions.logAudit({
        actor: req.user!.username,
        action: 'threat.file_triaged',
        resourceType: 'file_analysis',
        resourceId: saved.id,
        scopeId: null,
        outcome: 'completed',
        details: { filename: saved.filename, sha256: saved.sha256Hash, entropy: saved.shannonEntropyBits },
      });
      res.status(201).json(saved);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'File triage failed.' });
    }
  });

  app.get('/api/threat/correlations', (_req, res) => {
    res.json({ correlations: threatModule.getCorrelations() });
  });

  app.post('/api/threat/software-risk', requireAuth, requireRole(['admin', 'analyst', 'auditor']), (req: AuthedRequest, res) => {
    const assessment = threatModule.evaluateSoftwareRisk();
    permissions.logAudit({
      actor: req.user!.username,
      action: 'threat.software_risk_assessed',
      resourceType: 'vulnerability_assessment',
      resourceId: assessment.id,
      scopeId: null,
      outcome: 'completed',
      details: { scanned: assessment.scannedItemsCount, matches: assessment.vulnerabilityMatchesCount },
    });
    res.status(201).json(assessment);
  });

  app.get('/api/threat/report', (req, res) => {
    const format = (req.query.format as string || 'json').toLowerCase();
    const report = threatModule.generateThreatReport();

    if (format === 'json') {
      res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
      return;
    }

    if (format === 'csv') {
      let csv = 'ReportID,GeneratedAt,TotalCVEs,TotalThreats,TotalIndicators,Correlations\n';
      csv += `"${report.reportId}","${report.generatedAt}",${report.scopeSummary.totalCves},${report.scopeSummary.totalThreatRecords},${report.scopeSummary.totalIndicators},${report.scopeSummary.totalCorrelations}\n\n`;
      csv += 'CVE_ID,Severity,CVSS,Title,Remediation\n';
      for (const v of report.vulnerabilities) {
        csv += `"${v.cveId}","${v.severity}",${v.cvssScore ?? 0},"${v.title.replace(/"/g, '""')}","${v.remediation.replace(/"/g, '""')}"\n`;
      }
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="emsentinel-threat-report-${report.reportId}.csv"`);
      res.send(csv);
      return;
    }

    res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
  });

  // --- Phase 6: Identity, Access, Privacy & Cryptographic Intelligence (Divisions 29-32) ---
  const p6ReadRoles: UserRole[] = ['admin', 'analyst', 'auditor', 'viewer'];
  const p6WriteRoles: UserRole[] = ['admin', 'analyst'];

  app.get('/api/identity/overview', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json(identityModule.getOverview());
  });

  app.get('/api/identity/accounts', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json({ accounts: identityModule.syncLocalOperatorAccounts() });
  });

  app.post('/api/identity/accounts', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      accountIdentifier: z.string().min(2).max(160),
      displayName: z.string().min(2).max(160),
      accountType: z.enum(['human', 'service', 'admin', 'operator']),
      sourceProvenance: z.string().min(2).max(160),
      roleName: z.string().min(2).max(80),
      mfaEnrolled: z.boolean().nullable(),
      status: z.enum(['active', 'inactive', 'disabled', 'unknown']),
      lastActivityAt: z.string().nullable().optional(),
      activityEvidenceReliable: z.boolean().default(false),
      privilegeLevel: z.enum(['standard', 'elevated', 'privileged']),
      metadata: z.record(z.string(), z.unknown()).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid identity account payload.' });
      return;
    }
    const account = identityModule.registerAccount(parsed.data, req.user!.username);
    res.status(201).json({ account });
  });

  app.post('/api/identity/access-assessment', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      targetScope: z.string().min(2).max(180).default('EM-SENTINEL RBAC & Identity Inventory'),
      iamPolicyJson: z.string().max(100_000).optional(),
      staleThresholdDays: z.number().int().min(7).max(730).optional(),
    });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid access assessment payload.' });
      return;
    }
    const result = identityModule.assessAccessControl({
      ...parsed.data,
      actor: req.user!.username,
    });
    res.status(201).json(result);
  });

  app.get('/api/identity/roles-permissions', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json({ roles: identityModule.listRolesPermissions() });
  });

  app.get('/api/identity/permission-reviews', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json({ reviews: identityModule.listPermissionReviews() });
  });

  app.post('/api/identity/permission-reviews', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      roleName: z.string().min(2).max(80),
      permissionScope: z.string().min(2).max(500),
      resourcePattern: z.string().min(1).max(255),
      privilegeTier: z.enum(['standard', 'elevated', 'privileged']),
      provenance: z.string().min(2).max(160).default('operator_permission_review'),
      notes: z.string().max(500).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid permission review payload.' });
      return;
    }
    const result = identityModule.recordPermissionReview(parsed.data, req.user!.username);
    res.status(201).json(result);
  });

  app.get('/api/identity/auth-security', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json(identityModule.getAuthSecuritySummary());
  });

  app.post('/api/identity/auth-policy-assessment', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      policyName: z.string().min(2).max(140),
      minPasswordLength: z.number().int().min(1).max(128),
      requiresComplexity: z.boolean(),
      mfaRequiredAll: z.boolean(),
      mfaRequiredAdmins: z.boolean(),
      maxSessionTtlMinutes: z.number().int().min(1).max(525600),
      idleTimeoutMinutes: z.number().int().min(1).max(10080),
      lockoutThreshold: z.number().int().min(0).max(100),
      lockoutDurationMinutes: z.number().int().min(0).max(1440),
      recoveryPolicyMode: z.string().min(2).max(120),
      tokenHashingAlgorithm: z.string().min(2).max(120),
      provenance: z.string().min(2).max(160).default('operator_policy_submission'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid auth policy payload.' });
      return;
    }
    const result = identityModule.assessAuthPolicy({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.post('/api/identity/auth-events/analyze', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const eventSchema = z.object({
      eventCategory: z.enum([
        'login_success',
        'login_failure',
        'mfa_challenge',
        'session_created',
        'session_revoked',
        'lockout_triggered',
        'policy_change',
      ]),
      actorLabel: z.string().min(1).max(120),
      sourceContext: z.string().min(1).max(180),
      observedAt: z.string().optional(),
    });
    const schema = z.object({
      provenance: z.string().min(2).max(160).default('sanitized_auth_log_batch'),
      events: z.array(eventSchema).min(1).max(200),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid auth events payload.' });
      return;
    }
    const result = identityModule.analyzeAuthEvents(parsed.data.events, parsed.data.provenance, req.user!.username);
    res.status(201).json(result);
  });

  app.post('/api/identity/session-assessment', requireAuth, requireRole(p6WriteRoles), async (req: AuthedRequest, res) => {
    const schema = z.object({
      targetSurface: z.string().min(2).max(180),
      sessionMechanism: z.string().min(2).max(120),
      httpOnly: z.boolean().nullable().optional(),
      secureFlag: z.boolean().nullable().optional(),
      sameSite: z.string().max(32).nullable().optional(),
      maxAgeSeconds: z.number().int().min(0).max(315_360_000).nullable().optional(),
      revocationSupported: z.boolean(),
      expirationEnforced: z.boolean(),
      permissionId: z.string().max(64).optional(),
      probeUrl: z.string().max(300).optional(),
      provenance: z.string().min(2).max(160).default('session_configuration_review'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid session assessment payload.' });
      return;
    }
    try {
      const result = await identityModule.assessSessionSecurity({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Session assessment failed.';
      res.status(/permission|scope|not permitted|ssrf|private/i.test(msg) ? 403 : 400).json({ error: msg });
    }
  });

  app.get('/api/identity/privacy', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json(identityModule.getPrivacyOverview());
  });

  app.get('/api/identity/data-assets', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json({ dataAssets: identityModule.getPrivacyOverview().dataAssets });
  });

  app.post('/api/identity/data-assets', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      assetName: z.string().min(2).max(160),
      dataCategory: z.enum(['pii', 'financial', 'health', 'credentials_metadata', 'operational', 'public']),
      storageLocation: z.string().min(2).max(200),
      owner: z.string().min(2).max(120),
      classificationBasis: z.enum(['metadata_only', 'authorized_sample', 'declared']),
      retentionDays: z.number().int().min(1).max(36500).nullable(),
      encryptionAtRestState: z.enum(['enabled', 'disabled', 'unknown']),
      backupPolicyState: z.enum(['configured', 'unconfigured', 'unknown']),
      sharingScope: z.enum(['internal', 'restricted', 'public', 'unknown']),
      metadata: z.record(z.string(), z.unknown()).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid data asset payload.' });
      return;
    }
    const asset = identityModule.registerDataAsset(parsed.data, req.user!.username);
    res.status(201).json({ asset });
  });

  app.post('/api/identity/data-protection-policies', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      policyName: z.string().min(2).max(140),
      retentionLimitDays: z.number().int().min(1).max(36500),
      minimizationEnforced: z.boolean(),
      backupEncryptionRequired: z.boolean(),
      backupFrequencyHours: z.number().int().min(1).max(8760),
      accessAuditEnabled: z.boolean(),
      sharingRestrictionLevel: z.enum(['strict_least_privilege', 'internal_only', 'permissive']),
      provenance: z.string().min(2).max(160).default('governance_policy_update'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid data protection policy payload.' });
      return;
    }
    const policy = identityModule.upsertDataProtectionPolicy(parsed.data, req.user!.username);
    res.status(201).json({ policy });
  });

  app.post('/api/identity/privacy-assessment', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      assetId: z.string().nullable().optional(),
      assessmentScope: z.string().min(2).max(180),
      metadataOrFilenames: z.array(z.string().max(255)).max(100).optional(),
      authorizedSampleText: z.string().max(64_000).optional(),
      unnecessaryFieldsCollected: z.array(z.string().max(120)).max(50).optional(),
      provenance: z.string().min(2).max(160).default('privacy_assessment_input'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid privacy assessment payload.' });
      return;
    }
    const result = identityModule.assessPrivacy({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.get('/api/identity/cryptography', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json(identityModule.getCryptographyOverview());
  });

  app.post('/api/identity/cryptography/assess', requireAuth, requireRole(p6WriteRoles), async (req: AuthedRequest, res) => {
    const schema = z.object({
      targetName: z.string().min(2).max(160),
      componentType: z.enum(['tls_endpoint', 'storage_volume', 'hash_usage', 'key_management', 'config_snippet']),
      protocolOrAlgorithm: z.string().min(2).max(200),
      keySizeBits: z.number().int().min(32).max(16384).nullable().optional(),
      encryptionInTransit: z.enum(['enforced', 'partial', 'absent', 'unknown']),
      encryptionAtRest: z.enum(['enforced', 'absent', 'unknown']),
      keyRotationDays: z.number().int().min(1).max(36500).nullable().optional(),
      configSnippet: z.string().max(64_000).optional(),
      tlsProbeUrl: z.string().max(300).optional(),
      permissionId: z.string().max(64).optional(),
      provenance: z.string().min(2).max(160).default('cryptographic_review'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid cryptographic assessment payload.' });
      return;
    }
    try {
      const result = await identityModule.assessCryptography({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Cryptographic assessment failed.';
      res.status(/permission|scope|not permitted/i.test(msg) ? 403 : 400).json({ error: msg });
    }
  });

  app.post('/api/identity/certificates/review', requireAuth, requireRole(p6WriteRoles), async (req: AuthedRequest, res) => {
    const schema = z.object({
      pemCertificate: z.string().max(32_000).optional(),
      hostname: z.string().max(255).optional(),
      permissionId: z.string().max(64).optional(),
      provenance: z.string().min(2).max(160).default('certificate_review'),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid certificate review payload.' });
      return;
    }
    try {
      const result = await identityModule.reviewCertificate({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Certificate review failed.';
      res.status(/permission|scope|not permitted/i.test(msg) ? 403 : 400).json({ error: msg });
    }
  });

  app.get('/api/identity/findings', requireAuth, requireRole(p6ReadRoles), (req, res) => {
    const divisionId = typeof req.query.divisionId === 'string' ? Number(req.query.divisionId) : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    res.json({ findings: identityModule.listFindings({ divisionId, severity }) });
  });

  app.patch('/api/identity/findings/:id/status', requireAuth, requireRole(p6WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      verificationStatus: z.enum(['unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid verification status.' });
      return;
    }
    const ok = identityModule.updateFindingStatus(
      String(req.params.id),
      parsed.data.verificationStatus,
      req.user!.username,
    );
    if (!ok) {
      res.status(404).json({ error: 'Identity/Privacy/Crypto finding not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/identity/history', requireAuth, requireRole(p6ReadRoles), (req, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 60;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 5), 200) : 60;
    res.json(identityModule.listHistory(limit));
  });

  app.get('/api/identity/reports', requireAuth, requireRole(p6ReadRoles), (_req, res) => {
    res.json({ report: identityModule.buildReport() });
  });

  app.get('/api/identity/reports/export.json', requireAuth, requireRole(p6ReadRoles), (req: AuthedRequest, res) => {
    const report = identityModule.buildReport();
    permissions.logAudit({
      actor: req.user!.username,
      action: 'identity.report_exported_json',
      resourceType: 'identity_privacy_crypto_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-identity-privacy-crypto-report.json"');
    res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
  });

  app.get('/api/identity/reports/export.csv', requireAuth, requireRole(p6ReadRoles), (req: AuthedRequest, res) => {
    const report = identityModule.buildReport();
    const csv = identityModule.exportReportAsCsv(report);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'identity.report_exported_csv',
      resourceType: 'identity_privacy_crypto_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-identity-privacy-crypto-report.csv"');
    res.send(csv);
  });

  // --- Phase 7: Digital Forensics & Incident Response (Divisions 33-34) ---
  const p7ReadRoles: UserRole[] = ['admin', 'analyst', 'auditor', 'viewer'];
  const p7WriteRoles: UserRole[] = ['admin', 'analyst'];

  app.get('/api/forensics/overview', requireAuth, requireRole(p7ReadRoles), (_req, res) => {
    res.json(forensicsModule.getOverview());
  });

  app.get('/api/forensics/cases', requireAuth, requireRole(p7ReadRoles), (_req, res) => {
    res.json({ cases: forensicsModule.listCases() });
  });

  app.post('/api/forensics/cases', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      title: z.string().min(3).max(180),
      description: z.string().min(5).max(2000),
      priority: z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']),
      authorizationScopeId: z.string().max(64).nullable().optional(),
      sourceProvenance: z.string().max(200).optional(),
      limitations: z.array(z.string().max(300)).max(12).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid forensic case payload.' });
      return;
    }
    try {
      const created = forensicsModule.createCase({ ...parsed.data, actor: req.user!.username });
      res.status(201).json({ caseRecord: created });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to create forensic case.' });
    }
  });

  app.get('/api/forensics/cases/:id', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const bundle = forensicsModule.getCaseBundle(String(req.params.id));
    if (!bundle) {
      res.status(404).json({ error: 'Forensic case not found.' });
      return;
    }
    res.json(bundle);
  });

  app.get('/api/forensics/evidence', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const caseId = typeof req.query.caseId === 'string' && req.query.caseId.trim() ? req.query.caseId.trim() : undefined;
    res.json({ evidence: forensicsModule.listEvidence(caseId) });
  });

  app.post('/api/forensics/evidence', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      caseId: z.string().min(3).max(64),
      assetId: z.string().max(64).nullable().optional(),
      evidenceTitle: z.string().min(2).max(180),
      artifactType: z.enum([
        'file_artifact',
        'directory_manifest',
        'log_export',
        'archive_package',
        'document_artifact',
        'metadata_snapshot',
      ]),
      artifactRole: z.enum(['original_reference', 'forensic_copy', 'derived_analysis']).optional(),
      parentEvidenceId: z.string().max(64).nullable().optional(),
      sourcePathOrOrigin: z.string().min(2).max(300),
      custodianOwner: z.string().min(2).max(140),
      contentBase64: z.string().max(750_000).optional(),
      submittedSha256: z.string().max(64).optional(),
      sizeBytes: z.number().int().min(0).max(100_000_000).optional(),
      isComplete: z.boolean().optional(),
      reliability: z.enum(['HIGH', 'MEDIUM', 'LOW']).optional(),
      reliabilityNote: z.string().max(400).optional(),
      handlingNotes: z.string().max(400).optional(),
      metadata: z.record(z.string(), z.unknown()).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid evidence registration payload.' });
      return;
    }
    try {
      const result = forensicsModule.registerEvidence({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to register forensic evidence.' });
    }
  });

  app.post('/api/forensics/evidence/:id/verify', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      contentBase64: z.string().max(750_000).optional(),
      submittedSha256: z.string().max(64).optional(),
      notes: z.string().max(400).optional(),
    });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid integrity verification payload.' });
      return;
    }
    try {
      const result = forensicsModule.verifyEvidenceIntegrity(
        String(req.params.id),
        req.user!.username,
        parsed.data,
      );
      if (!result) {
        res.status(404).json({ error: 'Forensic evidence record not found.' });
        return;
      }
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Integrity verification failed.' });
    }
  });

  app.get('/api/forensics/evidence/:id/custody', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const bundle = forensicsModule.getEvidenceCustodyAndChecks(String(req.params.id));
    if (!bundle) {
      res.status(404).json({ error: 'Forensic evidence record not found.' });
      return;
    }
    res.json(bundle);
  });

  app.post('/api/forensics/evidence/:id/custody', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      toCustodian: z.string().min(2).max(140),
      purpose: z.string().min(3).max(300),
      notes: z.string().max(400).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid custody transfer payload.' });
      return;
    }
    const result = forensicsModule.transferEvidenceCustody(
      String(req.params.id),
      req.user!.username,
      parsed.data,
    );
    if (!result) {
      res.status(404).json({ error: 'Forensic evidence record not found.' });
      return;
    }
    res.status(201).json(result);
  });

  app.post('/api/forensics/files/examine', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      filename: z.string().min(1).max(200),
      contentBase64: z.string().min(1).max(750_000),
      caseId: z.string().max(64).nullable().optional(),
      evidenceId: z.string().max(64).nullable().optional(),
      declaredCreatedAt: z.string().max(64).nullable().optional(),
      declaredModifiedAt: z.string().max(64).nullable().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid file examination payload.' });
      return;
    }
    try {
      const result = forensicsModule.examineFileArtifact({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'File examination failed.' });
    }
  });

  app.post('/api/forensics/logs/analyze', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      caseId: z.string().min(3).max(64),
      evidenceId: z.string().max(64).nullable().optional(),
      sourceSystem: z.string().min(2).max(160),
      reliability: z.enum(['HIGH', 'MEDIUM', 'LOW']).optional(),
      rawLogLines: z.array(z.string().max(2000)).min(1).max(200),
      analystNotes: z.string().max(1000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid log analysis payload.' });
      return;
    }
    try {
      const result = forensicsModule.analyzeLogBatch({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Log analysis failed.' });
    }
  });

  app.get('/api/forensics/analyses', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const caseId = typeof req.query.caseId === 'string' && req.query.caseId.trim() ? req.query.caseId.trim() : undefined;
    res.json({ analyses: forensicsModule.listAnalyses(caseId) });
  });

  app.get('/api/forensics/timeline', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const caseId = typeof req.query.caseId === 'string' && req.query.caseId.trim() ? req.query.caseId.trim() : undefined;
    const incidentId = typeof req.query.incidentId === 'string' && req.query.incidentId.trim() ? req.query.incidentId.trim() : undefined;
    const sourcePhase = typeof req.query.sourcePhase === 'string' ? req.query.sourcePhase : undefined;
    const sourceReliability = typeof req.query.sourceReliability === 'string' ? req.query.sourceReliability : undefined;
    const hideDuplicates = req.query.hideDuplicates === 'true';
    res.json({
      timeline: forensicsModule.listTimelineEvents({
        caseId,
        incidentId,
        sourcePhase,
        sourceReliability,
        hideDuplicates,
      }),
    });
  });

  app.post('/api/forensics/timeline/generate', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const eventSchema = z.object({
      sourcePhase: z.string().max(64).optional(),
      sourceSystem: z.string().min(2).max(160),
      sourceReliability: z.enum(['HIGH', 'MEDIUM', 'LOW']).optional(),
      originalTimestamp: z.string().min(4).max(64),
      eventType: z.string().min(2).max(80),
      title: z.string().min(2).max(200),
      description: z.string().min(2).max(1000),
      evidenceRef: z.string().max(64).nullable().optional(),
      actorOrAsset: z.string().max(160).optional(),
    });
    const schema = z.object({
      caseId: z.string().max(64).nullable().optional(),
      incidentId: z.string().max(64).nullable().optional(),
      includeSystemSources: z.boolean().optional(),
      events: z.array(eventSchema).max(150).optional(),
    });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid timeline generation payload.' });
      return;
    }
    try {
      const result = forensicsModule.ingestTimelineEvents({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Timeline generation failed.' });
    }
  });

  app.get('/api/forensics/correlations', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const caseId = typeof req.query.caseId === 'string' && req.query.caseId.trim() ? req.query.caseId.trim() : undefined;
    const incidentId = typeof req.query.incidentId === 'string' && req.query.incidentId.trim() ? req.query.incidentId.trim() : undefined;
    res.json({ correlations: forensicsModule.listCorrelations({ caseId, incidentId }) });
  });

  app.post('/api/forensics/correlations/run', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      caseId: z.string().max(64).nullable().optional(),
      incidentId: z.string().max(64).nullable().optional(),
    });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid correlation parameters.' });
      return;
    }
    const result = forensicsModule.runCrossPhaseCorrelation({
      ...parsed.data,
      actor: req.user!.username,
    });
    res.status(201).json(result);
  });

  app.get('/api/forensics/history', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 60;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 5), 200) : 60;
    res.json(forensicsModule.listHistory(limit));
  });

  app.get('/api/forensics/reports', requireAuth, requireRole(p7ReadRoles), (_req, res) => {
    res.json({ report: forensicsModule.buildReport() });
  });

  app.get('/api/forensics/reports/export.json', requireAuth, requireRole(p7ReadRoles), (req: AuthedRequest, res) => {
    const report = forensicsModule.buildReport();
    permissions.logAudit({
      actor: req.user!.username,
      action: 'forensics.report_exported_json',
      resourceType: 'forensics_incident_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-forensics-incident-report.json"');
    res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
  });

  app.get('/api/forensics/reports/export.csv', requireAuth, requireRole(p7ReadRoles), (req: AuthedRequest, res) => {
    const report = forensicsModule.buildReport();
    const csv = forensicsModule.exportReportAsCsv(report);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'forensics.report_exported_csv',
      resourceType: 'forensics_incident_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-forensics-incident-report.csv"');
    res.send(csv);
  });

  // --- Phase 7 Incident Response & Investigation Endpoints ---
  app.get('/api/incidents', requireAuth, requireRole(p7ReadRoles), (_req, res) => {
    res.json({ incidents: forensicsModule.listIncidents() });
  });

  app.post('/api/incidents', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      caseId: z.string().max(64).nullable().optional(),
      title: z.string().min(3).max(180),
      summary: z.string().min(5).max(2000),
      category: z.enum([
        'unauthorized_access',
        'suspicious_artifact',
        'configuration_exposure',
        'availability_disruption',
        'data_privacy_risk',
        'integrity_violation',
        'multi_signal_investigation',
      ]),
      attackVectorOrSource: z.string().min(2).max(240),
      baseImpact: z.number().min(0).max(100),
      confidenceScore: z.number().min(0.1).max(1.0),
      affectedAssets: z.array(z.string().max(180)).min(1).max(50),
      impactAssessment: z.string().min(3).max(1000),
      sourceReliability: z.enum(['HIGH', 'MEDIUM', 'LOW']).optional(),
      limitations: z.array(z.string().max(300)).max(12).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid incident payload.' });
      return;
    }
    try {
      const bundle = forensicsModule.createIncident({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(bundle);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to register incident.' });
    }
  });

  app.get('/api/incidents/reports', requireAuth, requireRole(p7ReadRoles), (_req, res) => {
    res.json({ report: forensicsModule.buildReport() });
  });

  app.get('/api/incidents/reports/export.json', requireAuth, requireRole(p7ReadRoles), (req: AuthedRequest, res) => {
    const report = forensicsModule.buildReport();
    permissions.logAudit({
      actor: req.user!.username,
      action: 'incidents.report_exported_json',
      resourceType: 'forensics_incident_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-incident-report.json"');
    res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
  });

  app.get('/api/incidents/reports/export.csv', requireAuth, requireRole(p7ReadRoles), (req: AuthedRequest, res) => {
    const report = forensicsModule.buildReport();
    const csv = forensicsModule.exportReportAsCsv(report);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'incidents.report_exported_csv',
      resourceType: 'forensics_incident_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-incident-report.csv"');
    res.send(csv);
  });

  app.get('/api/incidents/:id', requireAuth, requireRole(p7ReadRoles), (req, res) => {
    const bundle = forensicsModule.getIncidentBundle(String(req.params.id));
    if (!bundle) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    res.json(bundle);
  });

  app.patch('/api/incidents/:id/lifecycle', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      newStatus: z.enum([
        'DETECTED',
        'TRIAGED',
        'INVESTIGATING',
        'RESPONSE_RECOMMENDED',
        'UNDER_REVIEW',
        'RESOLVED',
        'CLOSED',
      ]),
      reason: z.string().min(3).max(500),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid lifecycle update payload.' });
      return;
    }
    try {
      const updated = forensicsModule.updateIncidentLifecycle(String(req.params.id), {
        ...parsed.data,
        actor: req.user!.username,
      });
      if (!updated) {
        res.status(404).json({ error: 'Incident not found.' });
        return;
      }
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid lifecycle transition.' });
    }
  });

  app.post('/api/incidents/:id/evidence', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      evidenceId: z.string().min(3).max(64),
      relevanceNote: z.string().min(3).max(500),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid evidence association payload.' });
      return;
    }
    try {
      const association = forensicsModule.associateEvidenceToIncident(String(req.params.id), {
        ...parsed.data,
        actor: req.user!.username,
      });
      res.status(201).json({ association });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to associate evidence.' });
    }
  });

  app.post('/api/incidents/:id/notes', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      noteType: z.enum(['investigation', 'triage', 'evidence_review', 'impact_assessment']),
      content: z.string().min(3).max(2000),
      evidenceRefs: z.array(z.string().max(64)).max(25).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid investigation note payload.' });
      return;
    }
    try {
      const note = forensicsModule.addIncidentNote(String(req.params.id), {
        ...parsed.data,
        actor: req.user!.username,
      });
      res.status(201).json({ note });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save investigation note.' });
    }
  });

  app.post('/api/incidents/:id/recommendations', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      title: z.string().min(3).max(180),
      actionSummary: z.string().min(5).max(1500),
      riskLevel: z.enum(['low', 'medium', 'high']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid response recommendation payload.' });
      return;
    }
    try {
      const recommendation = forensicsModule.addResponseRecommendation(String(req.params.id), {
        ...parsed.data,
        actor: req.user!.username,
      });
      res.status(201).json({ recommendation });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to propose recommendation.' });
    }
  });

  app.post('/api/incidents/:id/review', requireAuth, requireRole(p7WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      rootCauseSummary: z.string().min(5).max(2000),
      impactSummary: z.string().min(5).max(2000),
      whatWorkedWell: z.string().min(3).max(1000),
      lessonsLearned: z.array(z.string().max(400)).min(1).max(20),
      preventiveRecommendations: z.array(z.string().max(400)).min(1).max(20),
      limitations: z.string().max(600).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid post-incident review payload.' });
      return;
    }
    try {
      const review = forensicsModule.submitPostIncidentReview(String(req.params.id), {
        ...parsed.data,
        actor: req.user!.username,
      });
      res.status(201).json({ review });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save post-incident review.' });
    }
  });

  // --- Phase 8: AI/ML Security & Predictive Intelligence (Divisions 35-36) ---
  const p8ReadRoles: UserRole[] = ['admin', 'analyst', 'auditor', 'viewer'];
  const p8WriteRoles: UserRole[] = ['admin', 'analyst'];

  app.get('/api/ai-ml/overview', requireAuth, requireRole(p8ReadRoles), (_req, res) => {
    res.json(aiMlModule.getOverview());
  });

  app.get('/api/ai-ml/models', requireAuth, requireRole(p8ReadRoles), (_req, res) => {
    res.json({
      models: aiMlModule.listModels(),
      versions: aiMlModule.listModelVersions(),
      assessments: aiMlModule.listModelAssessments(),
      integrityRecords: aiMlModule.listModelIntegrityRecords(),
      dependencies: aiMlModule.listModelDependencies(),
    });
  });

  app.post('/api/ai-ml/models', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      assetId: z.string().max(64).nullable().optional(),
      modelName: z.string().min(2).max(160),
      modelFamily: z.string().min(2).max(120),
      architecture: z.string().min(2).max(160),
      artifactFormat: z.enum([
        'json_model_spec',
        'onnx',
        'safetensors',
        'tflite',
        'pytorch_pt',
        'pickle_pkl',
        'keras_h5',
        'gguf',
        'statistical_ts',
        'other',
      ]),
      framework: z.string().min(2).max(100),
      purpose: z.string().min(3).max(400),
      sourceOrigin: z.string().min(2).max(240),
      provenanceStatus: z.enum([
        'verified_internal',
        'verified_vendor',
        'unverified_external',
        'synthetic_test',
      ]),
      license: z.string().min(2).max(120),
      currentVersion: z.string().min(1).max(64),
      inputSchemaSummary: z.string().max(400),
      outputSchemaSummary: z.string().max(400),
      inputValidationConfigured: z.boolean().optional(),
      resourceLimitsConfigured: z.boolean().optional(),
      artifactBase64: z.string().max(1_450_000).optional(),
      manifestJson: z.record(z.string(), z.unknown()).optional(),
      dependencies: z
        .array(
          z.object({
            packageName: z.string().min(1).max(120),
            declaredVersion: z.string().min(1).max(60),
            ecosystem: z.enum(['python', 'nodejs', 'cpp_runtime', 'container', 'unknown']),
          }),
        )
        .max(40)
        .optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid model registration payload.' });
      return;
    }
    try {
      const result = aiMlModule.registerAndAssessModel({
        ...parsed.data,
        actor: req.user!.username,
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to register/assess model.' });
    }
  });

  app.post('/api/ai-ml/models/:id/verify-integrity', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      artifactBase64: z.string().max(1_450_000).optional(),
      submittedSha256: z.string().max(64).optional(),
      notes: z.string().max(400).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid model integrity verification payload.' });
      return;
    }
    try {
      const result = aiMlModule.verifyModelIntegrity(String(req.params.id), parsed.data, req.user!.username);
      if (!result) {
        res.status(404).json({ error: 'Model not found.' });
        return;
      }
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Integrity verification failed.' });
    }
  });

  app.post('/api/ai-ml/input-safety/scan', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      modelId: z.string().max(64).nullable().optional(),
      sampleInputs: z.array(z.string().max(2000)).min(1).max(100),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid input safety payload.' });
      return;
    }
    res.json(aiMlModule.scanPromptOrInputSafety({ ...parsed.data, actor: req.user!.username }));
  });

  app.get('/api/ai-ml/datasets', requireAuth, requireRole(p8ReadRoles), (_req, res) => {
    res.json({
      datasets: aiMlModule.listDatasets(),
      qualityAssessments: aiMlModule.listDatasetQualityAssessments(),
    });
  });

  app.post('/api/ai-ml/datasets', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      datasetName: z.string().min(2).max(160),
      domain: z.string().min(2).max(120),
      sourceProvenance: z.string().min(2).max(300),
      provenanceType: z.enum([
        'authorized_internal_export',
        'open_verified',
        'synthetic_benchmark',
        'unverified_external',
      ]),
      license: z.string().min(2).max(120),
      format: z.enum(['json', 'csv', 'manifest']),
      versionTag: z.string().min(1).max(64),
      trainRatio: z.number().min(0).max(1),
      validationRatio: z.number().min(0).max(1),
      testRatio: z.number().min(0).max(1),
      labelColumn: z.string().max(100).optional(),
      splitColumn: z.string().max(100).optional(),
      rows: z.array(z.record(z.string(), z.unknown())).max(4000).optional(),
      csvContent: z.string().max(1_100_000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid dataset registration payload.' });
      return;
    }
    try {
      const result = aiMlModule.registerAndAssessDataset({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Dataset assessment failed.' });
    }
  });

  app.get('/api/ai-ml/evaluations', requireAuth, requireRole(p8ReadRoles), (_req, res) => {
    res.json({
      evaluationRuns: aiMlModule.listEvaluationRuns(),
      metrics: aiMlModule.listEvaluationMetrics(),
      predictions: aiMlModule.listPredictions(),
    });
  });

  app.post('/api/ai-ml/evaluate', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      modelId: z.string().min(3).max(64),
      datasetId: z.string().max(64).nullable().optional(),
      algorithm: z.enum([
        'zscore_mad_anomaly',
        'isolation_forest',
        'linear_trend_forecast',
        'classification_baseline',
        'regression_baseline',
      ]),
      rows: z.array(z.record(z.string(), z.number())).max(2000).optional(),
      featureNames: z.array(z.string().max(80)).max(40).optional(),
      numericSeries: z.array(z.number()).max(2000).optional(),
      yTrue: z.array(z.number()).max(2000).optional(),
      yPred: z.array(z.number()).max(2000).optional(),
      anomalyThreshold: z.number().min(0.1).max(10).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid model evaluation payload.' });
      return;
    }
    try {
      const result = aiMlModule.runModelEvaluation({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Model evaluation failed.' });
    }
  });

  app.get('/api/ai-ml/drift', requireAuth, requireRole(p8ReadRoles), (_req, res) => {
    res.json({ driftObservations: aiMlModule.listDriftObservations() });
  });

  app.post('/api/ai-ml/drift', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      modelId: z.string().max(64).nullable().optional(),
      datasetId: z.string().max(64).nullable().optional(),
      driftType: z.enum(['data_distribution', 'feature_shift', 'prediction_shift']),
      featureName: z.string().min(1).max(120),
      baselineValues: z.array(z.number()).min(1).max(2000),
      currentValues: z.array(z.number()).min(1).max(2000),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid drift analysis payload.' });
      return;
    }
    try {
      const result = aiMlModule.analyzeDrift({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Drift analysis failed.' });
    }
  });

  app.get('/api/ai-ml/predictive-risk', requireAuth, requireRole(p8ReadRoles), (_req, res) => {
    res.json({ predictiveRiskAssessments: aiMlModule.listPredictiveRiskAssessments() });
  });

  app.post('/api/ai-ml/predictive-risk', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      targetScope: z.string().max(160).optional(),
      horizonDays: z.number().int().min(1).max(90).optional(),
      historicalRiskSeries: z.array(z.number().min(0).max(100)).max(200).optional(),
    });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid predictive risk payload.' });
      return;
    }
    const result = aiMlModule.runPredictiveRiskAssessment({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.get('/api/ai-ml/findings', requireAuth, requireRole(p8ReadRoles), (req, res) => {
    const divisionIdRaw = typeof req.query.divisionId === 'string' ? Number(req.query.divisionId) : undefined;
    const divisionId = divisionIdRaw && Number.isFinite(divisionIdRaw) ? divisionIdRaw : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    res.json({ findings: aiMlModule.listFindings({ divisionId, severity }) });
  });

  app.patch('/api/ai-ml/findings/:id/status', requireAuth, requireRole(p8WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      verificationStatus: z.enum(['unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid finding verificationStatus.' });
      return;
    }
    const ok = aiMlModule.updateFindingStatus(String(req.params.id), parsed.data.verificationStatus, req.user!.username);
    if (!ok) {
      res.status(404).json({ error: 'AI/ML finding not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/ai-ml/history', requireAuth, requireRole(p8ReadRoles), (req, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 60;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 5), 200) : 60;
    res.json(aiMlModule.listHistory(limit));
  });

  app.get('/api/ai-ml/reports', requireAuth, requireRole(p8ReadRoles), (_req, res) => {
    res.json({ report: aiMlModule.buildReport() });
  });

  app.get('/api/ai-ml/reports/export.json', requireAuth, requireRole(p8ReadRoles), (req: AuthedRequest, res) => {
    const report = aiMlModule.buildReport();
    permissions.logAudit({
      actor: req.user!.username,
      action: 'ai_ml.report_exported_json',
      resourceType: 'ai_ml_predictive_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-ai-ml-predictive-report.json"');
    res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
  });

  app.get('/api/ai-ml/reports/export.csv', requireAuth, requireRole(p8ReadRoles), (req: AuthedRequest, res) => {
    const report = aiMlModule.buildReport();
    const csv = aiMlModule.exportReportAsCsv(report);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'ai_ml.report_exported_csv',
      resourceType: 'ai_ml_predictive_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-ai-ml-predictive-report.csv"');
    res.send(csv);
  });

  // --- Phase 9: Advanced Infrastructure, IoT & Hardware Security Ecosystem ---
  const p9ReadRoles: UserRole[] = ['admin', 'analyst', 'auditor', 'viewer'];
  const p9WriteRoles: UserRole[] = ['admin', 'analyst'];

  app.get('/api/infrastructure/overview', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json(infraModule.getOverview());
  });

  app.get('/api/infrastructure/servers', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({
      servers: infraModule.listServers(),
      observations: infraModule.listServerObservations(),
    });
  });

  app.post('/api/infrastructure/servers', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      hostname: z.string().min(2).max(160),
      environment: z.string().min(2).max(80),
      owner: z.string().min(2).max(120),
      osName: z.string().min(2).max(80),
      osVersion: z.string().min(1).max(80),
      architecture: z.string().min(2).max(40),
      provenance: z.string().min(2).max(240),
      collectionMethod: z.enum(['authorized_evidence', 'local_host_runtime', 'local_agent']),
      patchStatus: z.enum(['up_to_date', 'updates_pending', 'end_of_life', 'unknown']),
      tlsStatus: z.enum(['strong', 'weak_or_expiring', 'absent', 'unknown']),
      healthStatus: z.enum(['healthy', 'degraded', 'critical', 'unknown']),
      configType: z.enum(['sshd', 'nginx', 'baseline_profile', 'tls_profile', 'service_inventory']),
      configSnippet: z.string().max(40_000).optional(),
      exposedServices: z
        .array(
          z.object({
            service: z.string().min(1).max(60),
            port: z.number().int().min(1).max(65535),
            protocol: z.string().min(2).max(16),
            bindScope: z.string().min(1).max(64),
          }),
        )
        .max(60)
        .optional(),
      tlsProtocol: z.string().max(40).nullable().optional(),
      tlsExpiryDays: z.number().int().min(-3650).max(3650).nullable().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid server security payload.' });
      return;
    }
    const result = infraModule.registerAndAssessServer({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.post('/api/infrastructure/servers/:id/assess', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      configType: z.enum(['sshd', 'nginx', 'baseline_profile', 'tls_profile', 'service_inventory']),
      configSnippet: z.string().max(40_000).optional(),
      exposedServices: z
        .array(
          z.object({
            service: z.string().min(1).max(60),
            port: z.number().int().min(1).max(65535),
            protocol: z.string().min(2).max(16),
            bindScope: z.string().min(1).max(64),
          }),
        )
        .max(60)
        .optional(),
      tlsProtocol: z.string().max(40).nullable().optional(),
      tlsExpiryDays: z.number().int().min(-3650).max(3650).nullable().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid server re-assessment payload.' });
      return;
    }
    try {
      const result = infraModule.assessExistingServer(String(req.params.id), {
        ...parsed.data,
        actor: req.user!.username,
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Server not found.' });
    }
  });

  app.get('/api/infrastructure/cloud', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({
      assets: infraModule.listCloudAssets(),
      assessments: infraModule.listCloudAssessments(),
      connectorBoundary: 'External live AWS/GCP/Azure account connectors remain disabled by default; offline authorised JSON/CSV imports only.',
    });
  });

  app.post('/api/infrastructure/cloud/import', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      importFormat: z.enum(['offline_json', 'offline_csv', 'manual_authorized']),
      provenance: z.string().min(2).max(240),
      csvContent: z.string().max(500_000).optional(),
      iamPolicyJson: z.string().max(100_000).optional(),
      assets: z
        .array(
          z.object({
            provider: z.enum(['aws', 'gcp', 'azure', 'oracle', 'private_cloud', 'other']),
            accountOrProject: z.string().min(2).max(120),
            region: z.string().min(2).max(80),
            resourceType: z.enum([
              'storage_bucket',
              'compute_instance',
              'network_acl',
              'iam_role',
              'database',
              'kms_key',
              'logging_sink',
              'other',
            ]),
            resourceName: z.string().min(2).max(160),
            publicExposure: z.boolean(),
            encryptionAtRest: z.enum(['enabled', 'disabled', 'unknown']),
            encryptionInTransit: z.enum(['enforced', 'partial', 'absent', 'unknown']),
            loggingEnabled: z.enum(['enabled', 'disabled', 'unknown']),
            backupConfigured: z.enum(['configured', 'unconfigured', 'unknown']),
            iamPosture: z.enum(['least_privilege', 'permissive', 'wildcard_risk', 'unknown']),
          }),
        )
        .max(200)
        .optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid offline cloud import payload.' });
      return;
    }
    try {
      const result = infraModule.importAndAssessCloudAssets({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Cloud posture import failed.' });
    }
  });

  app.get('/api/infrastructure/containers', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({
      containers: infraModule.listContainers(),
      assessments: infraModule.listContainerAssessments(),
    });
  });

  app.post('/api/infrastructure/containers', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      imageName: z.string().min(2).max(160),
      imageTag: z.string().min(1).max(80),
      imageDigestSha256: z.string().max(80).nullable().optional(),
      registrySource: z.string().min(2).max(160),
      provenanceStatus: z.enum(['verified_registry', 'signed_internal', 'unverified_external', 'local_manifest']),
      baseOs: z.string().min(2).max(80),
      manifestType: z.enum(['dockerfile', 'docker_compose', 'metadata_only']),
      manifestContent: z.string().max(60_000).optional(),
      privilegedFlag: z.boolean().optional(),
      rootUserFlag: z.boolean().optional(),
      resourceLimitsConfigured: z.boolean().optional(),
      networkIsolationStatus: z.enum(['isolated_bridge', 'host_network_risk', 'unknown']).optional(),
      mountPaths: z.array(z.string().max(240)).max(30).optional(),
      packages: z.array(z.object({ name: z.string().min(1).max(100), version: z.string().min(1).max(50) })).max(100).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid container inspection payload.' });
      return;
    }
    const result = infraModule.registerAndAssessContainer({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.get('/api/infrastructure/virtualisation', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({ virtualMachines: infraModule.listVirtualMachines() });
  });

  app.post('/api/infrastructure/virtualisation', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      vmName: z.string().min(2).max(140),
      hypervisor: z.enum(['kvm_qemu', 'vmware_esxi', 'hyperv', 'xen', 'proxmox', 'virtualbox', 'other']),
      hostIdentifier: z.string().min(2).max(140),
      guestOs: z.string().min(2).max(100),
      vcpuCount: z.number().int().min(1).max(512).nullable().optional(),
      memoryMb: z.number().int().min(64).max(16_777_216).nullable().optional(),
      storageGb: z.number().int().min(1).max(1_000_000).nullable().optional(),
      isolationStatus: z.enum(['isolated', 'shared_host_risk', 'nested_or_passthrough_review', 'unknown']),
      snapshotBackupConfigured: z.enum(['configured', 'unconfigured', 'unknown']),
      healthStatus: z.enum(['healthy', 'resource_pressure', 'degraded', 'unknown']),
      provenance: z.string().min(2).max(240),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid virtualisation posture payload.' });
      return;
    }
    const result = infraModule.assessVirtualMachine({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.get('/api/iot/devices', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({
      devices: infraModule.listIotDevices(),
      assessments: infraModule.listIotAssessments(),
    });
  });

  app.post('/api/iot/devices', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      deviceName: z.string().min(2).max(160),
      deviceClass: z.enum(['camera', 'sensor', 'industrial_plc', 'gateway_router', 'smart_appliance', 'medical_iot', 'other']),
      manufacturer: z.string().min(2).max(120),
      model: z.string().min(1).max(120),
      firmwareVersion: z.string().min(1).max(80),
      provenance: z.string().min(2).max(240),
      lifecycleStatus: z.enum(['supported', 'security_updates_only', 'end_of_support', 'unknown']),
      networkSegment: z.string().min(2).max(120),
      communicationProtocols: z.array(z.string().min(1).max(50)).min(1).max(20),
      networkExposureLevel: z.enum(['isolated_vlan', 'internal_flat_lan', 'internet_exposed', 'unknown']),
      defaultConfigRisk: z.enum(['low', 'default_credentials_or_ports_risk', 'unknown']),
      authPosture: z.enum(['strong_mfa_or_cert', 'password_only', 'weak_or_none', 'unknown']),
      encryptionPosture: z.enum(['tls_or_encrypted', 'mixed_cleartext', 'unencrypted_cleartext', 'unknown']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid IoT device assessment payload.' });
      return;
    }
    const result = infraModule.registerAndAssessIotDevice({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.get('/api/hardware/inventory', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({
      hardwareObservations: infraModule.listHardwareObservations(),
      firmwareInventory: infraModule.listFirmwareInventory(),
    });
  });

  app.post('/api/hardware/observations', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      systemName: z.string().min(2).max(160),
      manufacturer: z.string().min(2).max(120),
      model: z.string().min(1).max(120),
      serialNumber: z.string().max(120).optional(),
      cpuArchitecture: z.string().min(2).max(60),
      tpmAvailable: z.enum(['present_enabled', 'present_disabled', 'absent', 'unavailable']),
      tpmVersion: z.string().max(40).nullable().optional(),
      secureBootState: z.enum(['enabled', 'disabled', 'unsupported', 'unavailable']),
      uefiMode: z.enum(['uefi_enforced', 'legacy_bios', 'unavailable']),
      iommuOrDmaProtection: z.enum(['enabled', 'disabled', 'requires_agent', 'unavailable']).optional(),
      hardwareFeatures: z.array(z.string().max(80)).max(30).optional(),
      provenance: z.string().min(2).max(240),
      collectionMethod: z.enum(['authorized_evidence', 'local_host_metadata', 'local_agent']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid hardware security payload.' });
      return;
    }
    const result = infraModule.recordHardwareObservation({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.post('/api/hardware/firmware/inspect', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      hardwareId: z.string().max(64).nullable().optional(),
      iotDeviceId: z.string().max(64).nullable().optional(),
      componentName: z.string().min(2).max(160),
      vendor: z.string().min(2).max(120),
      version: z.string().min(1).max(80),
      releaseDate: z.string().max(40).nullable().optional(),
      expectedSha256: z.string().max(80).nullable().optional(),
      submittedSha256: z.string().max(80).nullable().optional(),
      firmwareBytesBase64: z.string().max(1_450_000).optional(),
      signatureStatus: z.enum(['signed_verified_metadata', 'unsigned_or_missing', 'unverified_external', 'unknown']),
      provenance: z.string().min(2).max(240),
      lifecycleStatus: z.enum(['current', 'update_available', 'end_of_support', 'unknown']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid firmware inspection payload.' });
      return;
    }
    try {
      const result = infraModule.registerAndVerifyFirmware({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Firmware inspection failed.' });
    }
  });

  app.get('/api/research/electromagnetic', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({
      datasets: infraModule.listEmDatasets(),
      assessments: infraModule.listMeasurementAssessments(),
    });
  });

  app.post('/api/research/electromagnetic', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      datasetName: z.string().min(2).max(160),
      experimentDomain: z.enum(['rf_noise_baseline', 'clock_jitter_benchmark', 'shielding_attenuation', 'em_compliance_audit']),
      sensorOrInstrument: z.string().min(2).max(140),
      calibrationStatus: z.enum(['calibrated', 'calibration_expired', 'uncalibrated', 'unavailable']),
      instrumentModel: z.string().min(2).max(120),
      calibratedAt: z.string().max(60).nullable().optional(),
      uncertaintyMarginDb: z.number().min(0).max(50).nullable().optional(),
      referenceStandard: z.string().min(2).max(160),
      sampleRateHz: z.number().positive().nullable().optional(),
      provenance: z.string().min(2).max(240),
      methodologyDoc: z.string().min(5).max(2000),
      nonInvasiveConfirmed: z.boolean(),
      samples: z.array(z.number()).min(3).max(5000),
      baselineSamples: z.array(z.number()).max(5000).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid electromagnetic research dataset payload.' });
      return;
    }
    try {
      const result = infraModule.registerAndAnalyzeEmDataset({ ...parsed.data, actor: req.user!.username });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Electromagnetic research governance check failed.' });
    }
  });

  app.get('/api/reliability/health', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({
      healthObservations: infraModule.listSystemHealthObservations(),
      reliabilityHistory: infraModule.listReliabilityHistory(),
    });
  });

  app.post('/api/reliability/health', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      sourceMode: z.enum(['local_runtime_os', 'authorized_submission', 'local_agent']),
      targetHost: z.string().max(140).optional(),
      cpuUtilizationPct: z.number().min(0).max(100).nullable().optional(),
      memoryTotalMb: z.number().positive().nullable().optional(),
      memoryUsedMb: z.number().min(0).nullable().optional(),
      storageTotalGb: z.number().positive().nullable().optional(),
      storageUsedGb: z.number().min(0).nullable().optional(),
      uptimeSeconds: z.number().min(0).nullable().optional(),
      serviceHealth: z
        .array(
          z.object({
            service: z.string().min(1).max(80),
            status: z.enum(['healthy', 'degraded', 'down', 'unknown']),
            detail: z.string().max(240),
          }),
        )
        .max(40)
        .optional(),
      errorMessage: z.string().max(1000).nullable().optional(),
      historicalReliabilityScores: z.array(z.number().min(0).max(100)).max(200).optional(),
      forecastHorizonDays: z.number().int().min(1).max(90).optional(),
    });
    const parsed = schema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid system reliability telemetry payload.' });
      return;
    }
    const result = infraModule.collectAndEvaluateSystemHealth({ ...parsed.data, actor: req.user!.username });
    res.status(201).json(result);
  });

  app.get('/api/infrastructure/findings', requireAuth, requireRole(p9ReadRoles), (req, res) => {
    const divisionIdRaw = typeof req.query.divisionId === 'string' ? Number(req.query.divisionId) : undefined;
    const divisionId = divisionIdRaw && Number.isFinite(divisionIdRaw) ? divisionIdRaw : undefined;
    const severity = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    res.json({ findings: infraModule.listFindings({ divisionId, severity }) });
  });

  app.patch('/api/infrastructure/findings/:id/status', requireAuth, requireRole(p9WriteRoles), (req: AuthedRequest, res) => {
    const schema = z.object({
      verificationStatus: z.enum(['unverified', 'verified_present', 'remediated', 'accepted_risk', 'false_positive']),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid finding verificationStatus.' });
      return;
    }
    const ok = infraModule.updateFindingStatus(String(req.params.id), parsed.data.verificationStatus, req.user!.username);
    if (!ok) {
      res.status(404).json({ error: 'Infrastructure finding not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.get('/api/infrastructure/history', requireAuth, requireRole(p9ReadRoles), (req, res) => {
    const limitRaw = typeof req.query.limit === 'string' ? Number(req.query.limit) : 60;
    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 5), 200) : 60;
    res.json(infraModule.listHistory(limit));
  });

  app.get('/api/infrastructure/reports', requireAuth, requireRole(p9ReadRoles), (_req, res) => {
    res.json({ report: infraModule.buildReport() });
  });

  app.get('/api/infrastructure/reports/export.json', requireAuth, requireRole(p9ReadRoles), (req: AuthedRequest, res) => {
    const report = infraModule.buildReport();
    permissions.logAudit({
      actor: req.user!.username,
      action: 'infrastructure.report_exported_json',
      resourceType: 'infrastructure_iot_hardware_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-infrastructure-iot-hardware-report.json"');
    res.json({ exportedAt: new Date().toISOString(), platform: 'EM-SENTINEL', report });
  });

  app.get('/api/infrastructure/reports/export.csv', requireAuth, requireRole(p9ReadRoles), (req: AuthedRequest, res) => {
    const report = infraModule.buildReport();
    const csv = infraModule.exportReportAsCsv(report);
    permissions.logAudit({
      actor: req.user!.username,
      action: 'infrastructure.report_exported_csv',
      resourceType: 'infrastructure_iot_hardware_report',
      resourceId: report.reportId,
      scopeId: null,
      outcome: 'completed',
      details: {},
    });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="em-sentinel-infrastructure-iot-hardware-report.csv"');
    res.send(csv);
  });

  return app;
}

function mapAssessmentRow(r: Record<string, unknown>): AssessmentRecord {
  return {
    id: String(r.id),
    assetId: r.asset_id ? String(r.asset_id) : null,
    target: String(r.target),
    permissionId: String(r.permission_id),
    divisionId: Number(r.division_id),
    divisionName: String(r.division_name),
    mode: r.mode as AssessmentRecord['mode'],
    status: r.status as AssessmentRecord['status'],
    startedAt: String(r.started_at),
    completedAt: r.completed_at ? String(r.completed_at) : null,
    durationMs: r.duration_ms != null ? Number(r.duration_ms) : null,
    summary: safeJsonParse(String(r.summary_json), {}),
    limitations: safeJsonParse(String(r.limitations_json), []),
    errorMessage: r.error_message ? String(r.error_message) : null,
  };
}

function mapFindingRow(r: Record<string, unknown>): FindingRecord {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    assetId: r.asset_id ? String(r.asset_id) : null,
    affectedAsset: String(r.affected_asset),
    divisionId: Number(r.division_id),
    divisionName: String(r.division_name),
    title: String(r.title),
    technicalDescription: String(r.technical_description),
    evidence: safeJsonParse(String(r.evidence_json), {}),
    severity: r.severity as SeverityLevel,
    confidence: r.confidence as FindingRecord['confidence'],
    confidenceScore: Number(r.confidence_score),
    riskScore: Number(r.risk_score),
    potentialImpact: String(r.potential_impact),
    recommendedRemediation: String(r.recommended_remediation),
    verificationStatus: r.verification_status as VerificationStatus,
    limitations: String(r.limitations),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}
