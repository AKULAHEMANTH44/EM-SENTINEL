import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';
import {
  IDENTITY_TABS,
  IdentityPrivacyCryptoView,
  buildIdentityPrivacyCryptoReportPdf,
} from '../src/client/components/IdentityPrivacyCryptoView';
import { DIVISIONS } from '../src/shared/divisions';
import { createApiApp } from '../src/server/app';
import { createDatabase } from '../src/server/db/database';
import { EvidenceIntelligenceEngine } from '../src/server/engines/evidenceEngine';
import { PermissionAndTrustEngine } from '../src/server/engines/permissionEngine';
import { AuthService } from '../src/server/modules/authService';
import { IdentityPrivacyCryptoModule } from '../src/server/modules/identityPrivacyCryptoModule';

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

function generateSelfSignedTestCert(commonName = 'sentinel-test.local'): {
  certPem: string;
  keyPem: string;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-cert-'));
  try {
    const keyPath = path.join(dir, 'test.key');
    const certPath = path.join(dir, 'test.crt');
    execFileSync('openssl', [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '365',
      '-subj',
      `/CN=${commonName}`,
      '-addext',
      `subjectAltName=DNS:${commonName}`,
    ]);
    return {
      certPem: fs.readFileSync(certPath, 'utf8'),
      keyPem: fs.readFileSync(keyPath, 'utf8'),
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Phase 6 — Identity, Access, Privacy & Cryptographic Intelligence', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it('migrates cleanly from Phase 5 to v6 while preserving existing records and seeding baseline policies', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-p6-mig-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const dbPath = path.join(tmpDir, 'upgrade.db');

    const legacy = new DatabaseSync(dbPath);
    legacy.exec(`
      CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
      INSERT INTO schema_migrations VALUES (1, 'initial_em_sentinel_schema', '2026-01-01T00:00:00Z');
      INSERT INTO schema_migrations VALUES (2, 'phase2_website_intelligence_reports', '2026-01-02T00:00:00Z');
      INSERT INTO schema_migrations VALUES (3, 'phase3_network_intelligence_diagnostics', '2026-01-03T00:00:00Z');
      INSERT INTO schema_migrations VALUES (4, 'phase4_device_security_endpoint_intelligence', '2026-01-04T00:00:00Z');
      INSERT INTO schema_migrations VALUES (5, 'phase5_threat_vulnerability_intelligence', '2026-01-05T00:00:00Z');
      CREATE TABLE assets (id TEXT PRIMARY KEY, name TEXT NOT NULL, asset_type TEXT NOT NULL, target TEXT NOT NULL, owner TEXT NOT NULL, environment TEXT NOT NULL, criticality TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE permissions_scope (id TEXT PRIMARY KEY, asset_id TEXT, target_pattern TEXT NOT NULL, assessment_mode TEXT NOT NULL, consent_granted_by TEXT NOT NULL, consent_text TEXT NOT NULL, scope_notes TEXT NOT NULL, expires_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
      CREATE TABLE assessments (id TEXT PRIMARY KEY, asset_id TEXT, target TEXT NOT NULL, permission_id TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, summary_json TEXT NOT NULL, limitations_json TEXT NOT NULL, error_message TEXT);
      CREATE TABLE findings (id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, asset_id TEXT, affected_asset TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, title TEXT NOT NULL, technical_description TEXT NOT NULL, evidence_json TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL, confidence_score REAL NOT NULL, risk_score REAL NOT NULL, potential_impact TEXT NOT NULL, recommended_remediation TEXT NOT NULL, verification_status TEXT NOT NULL, limitations TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE evidence_items (id TEXT PRIMARY KEY, finding_id TEXT, assessment_id TEXT NOT NULL, artifact_type TEXT NOT NULL, source TEXT NOT NULL, captured_at TEXT NOT NULL, sha256_hash TEXT NOT NULL, payload_json TEXT NOT NULL, validation_status TEXT NOT NULL);
      CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE, role TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL, last_login_at TEXT);
      CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL, created_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE audit_logs (id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, scope_id TEXT, outcome TEXT NOT NULL, details_json TEXT NOT NULL);
      CREATE TABLE system_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE error_diagnostics (id TEXT PRIMARY KEY, source_type TEXT NOT NULL, raw_error_excerpt TEXT NOT NULL, error_category TEXT NOT NULL, component_inferred TEXT NOT NULL, severity TEXT NOT NULL, root_cause TEXT NOT NULL, explanation TEXT NOT NULL, recommended_fix TEXT NOT NULL, verification_status TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE defensive_actions (id TEXT PRIMARY KEY, finding_id TEXT, diagnostic_id TEXT, title TEXT NOT NULL, action_type TEXT NOT NULL, command_or_guidance TEXT NOT NULL, risk_level TEXT NOT NULL, approval_status TEXT NOT NULL, approved_by TEXT, approved_at TEXT, execution_result_json TEXT, created_at TEXT NOT NULL);
      CREATE TABLE ml_datasets (id TEXT PRIMARY KEY, name TEXT NOT NULL, domain TEXT NOT NULL, license TEXT NOT NULL, source_provenance TEXT NOT NULL, record_count INTEGER NOT NULL, preprocessing_status TEXT NOT NULL, split_config_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE ml_experiments (id TEXT PRIMARY KEY, dataset_id TEXT, model_name TEXT NOT NULL, architecture_doc TEXT NOT NULL, algorithm_type TEXT NOT NULL, hyperparameters_json TEXT NOT NULL, metrics_json TEXT NOT NULL, status TEXT NOT NULL, version TEXT NOT NULL, hardware_info_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE local_advisories (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL, package_name TEXT NOT NULL, ecosystem TEXT NOT NULL, affected_range TEXT NOT NULL, severity TEXT NOT NULL, cwe_id TEXT NOT NULL, summary TEXT NOT NULL, remediation TEXT NOT NULL, reference_url TEXT NOT NULL);
      CREATE TABLE vulnerability_datasets (id TEXT PRIMARY KEY, name TEXT NOT NULL, source_provenance TEXT NOT NULL, record_count INTEGER NOT NULL, version TEXT NOT NULL, imported_at TEXT NOT NULL, checksum TEXT NOT NULL, status TEXT NOT NULL);
      CREATE TABLE vulnerability_records (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL UNIQUE, dataset_id TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, cvss_score REAL, severity TEXT NOT NULL, cwe_id TEXT NOT NULL, published_date TEXT NOT NULL, modified_date TEXT NOT NULL, remediation TEXT NOT NULL, patch_available INTEGER NOT NULL DEFAULT 1, references_json TEXT NOT NULL);
      CREATE TABLE vulnerability_products (id TEXT PRIMARY KEY, vulnerability_id TEXT NOT NULL, product_name TEXT NOT NULL, vendor TEXT, affected_version_range TEXT NOT NULL, vulnerable_flag INTEGER NOT NULL DEFAULT 1);
      CREATE TABLE security_advisories (id TEXT PRIMARY KEY, advisory_id TEXT NOT NULL UNIQUE, source TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, affected_products_json TEXT NOT NULL, published_date TEXT NOT NULL, reference_url TEXT NOT NULL);
      CREATE TABLE threat_records (id TEXT PRIMARY KEY, threat_name TEXT NOT NULL, threat_type TEXT NOT NULL, campaign_name TEXT, malware_family TEXT, attck_technique_id TEXT, description TEXT NOT NULL, confidence TEXT NOT NULL, confidence_score REAL NOT NULL, source TEXT NOT NULL, mitigations_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE threat_indicators (id TEXT PRIMARY KEY, indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, confidence TEXT NOT NULL, source TEXT NOT NULL, expires_at TEXT, context_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE file_analysis_records (id TEXT PRIMARY KEY, filename TEXT NOT NULL, size_bytes INTEGER NOT NULL, sha256_hash TEXT NOT NULL, detected_magic_type TEXT NOT NULL, extension_mismatch INTEGER NOT NULL, shannon_entropy_bits REAL NOT NULL, entropy_assessment TEXT NOT NULL, suspicious_strings_json TEXT NOT NULL, limitations_json TEXT NOT NULL, assessed_at TEXT NOT NULL);
      CREATE TABLE threat_correlations (id TEXT PRIMARY KEY, related_asset_id TEXT, related_indicators_json TEXT NOT NULL, supporting_evidence_json TEXT NOT NULL, reasoning_explanation TEXT NOT NULL, confidence TEXT NOT NULL, confidence_score REAL NOT NULL, severity TEXT NOT NULL, potential_impact TEXT NOT NULL, recommended_response TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE vulnerability_assessments (id TEXT PRIMARY KEY, software_inventory_id TEXT, scanned_items_count INTEGER NOT NULL, vulnerability_matches_count INTEGER NOT NULL, matches_json TEXT NOT NULL, summary TEXT NOT NULL, created_at TEXT NOT NULL);
      INSERT INTO assets VALUES ('AST-P5-KEEP', 'Threat Intel Asset', 'website', 'https://keep.example', 'admin', 'prod', 'high', '{}', '2026-01-05T00:00:00Z', '2026-01-05T00:00:00Z');
    `);
    legacy.close();

    const upgraded = createDatabase(dbPath);
    cleanups.push(() => upgraded.close());

    const migrations = upgraded
      .prepare('SELECT version FROM schema_migrations ORDER BY version')
      .all() as Array<{ version: number }>;
    expect(migrations.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

    const keptAsset = upgraded.prepare('SELECT id FROM assets WHERE id = ?').get('AST-P5-KEEP') as
      | { id: string }
      | undefined;
    expect(keptAsset?.id).toBe('AST-P5-KEEP');

    const p6Tables = upgraded
      .prepare(
        `SELECT name FROM sqlite_master WHERE type='table'
         AND name IN (
           'identity_accounts', 'identity_roles_permissions', 'identity_access_reviews',
           'auth_policies', 'auth_observations', 'session_security_observations',
           'data_asset_inventory', 'privacy_assessments', 'data_protection_policies',
           'crypto_inventories', 'certificate_assessments', 'encryption_observations',
           'identity_privacy_findings', 'phase6_assessments'
         ) ORDER BY name`,
      )
      .all() as Array<{ name: string }>;
    expect(p6Tables.length).toBe(14);
  });

  it('enforces identity least-privilege, reliable-activity stale checks, secret exclusion, and RBAC across /api/identity/*', async () => {
    const prevPass = process.env.EM_SENTINEL_ADMIN_PASSCODE;
    delete process.env.EM_SENTINEL_ADMIN_PASSCODE;
    cleanups.push(() => {
      if (prevPass !== undefined) process.env.EM_SENTINEL_ADMIN_PASSCODE = prevPass;
    });

    const db = createDatabase(':memory:');
    cleanups.push(() => db.close());
    const auth = new AuthService(db);
    const adminSetup = auth.claimInitialAdmin('p6admin', 'admin@example.local', 'StrongPass!123');
    const analystCreated = auth.createOperatorUser('p6analyst', 'analyst@example.local', 'StrongPass!123', 'analyst');
    const analystLogin = auth.login('p6analyst', 'StrongPass!123')!;
    const viewerCreated = auth.createOperatorUser('p6viewer', 'viewer@example.local', 'StrongPass!123', 'viewer');
    const viewerLogin = auth.login('p6viewer', 'StrongPass!123')!;
    expect(analystCreated.role).toBe('analyst');
    expect(viewerCreated.role).toBe('viewer');

    const srv = await startTestServer(db);
    cleanups.push(srv.close);

    // 1. Unauthenticated must get 401
    const unauthRes = await fetch(`${srv.baseUrl}/api/identity/overview`);
    expect(unauthRes.status).toBe(401);

    // 2. Viewer can read overview, but cannot mutate (403)
    const viewerGet = await fetch(`${srv.baseUrl}/api/identity/overview`, {
      headers: { Authorization: `Bearer ${viewerLogin.token}` },
    });
    expect(viewerGet.status).toBe(200);

    const viewerPost = await fetch(`${srv.baseUrl}/api/identity/access-assessment`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerLogin.token}`,
      },
      body: JSON.stringify({ targetScope: 'Unauthorized Mutation Attempt' }),
    });
    expect(viewerPost.status).toBe(403);

    // 3. Register accounts:
    //    (a) Stale reliable privileged account without MFA
    //    (b) Account with old date BUT activityEvidenceReliable=false (MUST NOT be flagged stale!)
    //    (c) Attempt passing forbidden secret metadata keys -> must be stripped
    const accRes1 = await fetch(`${srv.baseUrl}/api/identity/accounts`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystLogin.token}`,
      },
      body: JSON.stringify({
        accountIdentifier: 'svc:legacy-deployer',
        displayName: 'Legacy Deployer',
        accountType: 'service',
        sourceProvenance: 'ci_cd_inventory',
        roleName: 'deployer',
        mfaEnrolled: false,
        status: 'active',
        lastActivityAt: '2024-01-10T00:00:00.000Z',
        activityEvidenceReliable: true,
        privilegeLevel: 'privileged',
        metadata: { password: 'MUST_NEVER_BE_STORED', tokenHash: 'BAD', department: 'Platform' },
      }),
    });
    expect(accRes1.status).toBe(201);
    const accJson1 = (await accRes1.json()) as { account: { metadata: Record<string, unknown> } };
    expect(accJson1.account.metadata.password).toBeUndefined();
    expect(accJson1.account.metadata.tokenHash).toBeUndefined();
    expect(accJson1.account.metadata.department).toBe('Platform');

    const accRes2 = await fetch(`${srv.baseUrl}/api/identity/accounts`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystLogin.token}`,
      },
      body: JSON.stringify({
        accountIdentifier: 'ext:unverified-user',
        displayName: 'Unverified Telemetry User',
        accountType: 'human',
        sourceProvenance: 'csv_import',
        roleName: 'viewer',
        mfaEnrolled: true,
        status: 'inactive',
        lastActivityAt: '2023-01-01T00:00:00.000Z',
        activityEvidenceReliable: false,
        privilegeLevel: 'standard',
      }),
    });
    expect(accRes2.status).toBe(201);
    const accJson2 = (await accRes2.json()) as { account: { status: string; activityEvidenceReliable: boolean } };
    expect(accJson2.account.activityEvidenceReliable).toBe(false);
    expect(accJson2.account.status).toBe('unknown');

    // Verify synced local operator accounts never contain password_hash or token_hash anywhere in JSON
    const accListRes = await fetch(`${srv.baseUrl}/api/identity/accounts`, {
      headers: { Authorization: `Bearer ${adminSetup.token}` },
    });
    const accListText = await accListRes.text();
    expect(accListText).not.toContain('password_hash');
    expect(accListText).not.toContain('scrypt:');
    expect(accListText).not.toContain('StrongPass!123');
    expect(accListText).not.toContain('MUST_NEVER_BE_STORED');

    // 4. Conflicting role permission check
    const permRes = await fetch(`${srv.baseUrl}/api/identity/permission-reviews`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystLogin.token}`,
      },
      body: JSON.stringify({
        roleName: 'release_auditor',
        permissionScope: 'users:manage,audit:approve,*',
        resourcePattern: '*',
        privilegeTier: 'elevated',
        provenance: 'rbac_matrix_test',
      }),
    });
    expect(permRes.status).toBe(201);
    const permJson = (await permRes.json()) as {
      rolePermission: { leastPrivilegeStatus: string; conflictingWith: string | null };
    };
    expect(permJson.rolePermission.leastPrivilegeStatus).toBe('conflicting');
    expect(permJson.rolePermission.conflictingWith).toContain('Separation-of-Duty');

    // 5. Run access control assessment with wildcard IAM JSON
    const assessRes = await fetch(`${srv.baseUrl}/api/identity/access-assessment`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystLogin.token}`,
      },
      body: JSON.stringify({
        targetScope: 'Cloud & Local RBAC Scope',
        staleThresholdDays: 90,
        iamPolicyJson: JSON.stringify({
          Version: '2012-10-17',
          Statement: [{ Effect: 'Allow', Action: ['iam:PassRole', '*'], Resource: '*' }],
        }),
      }),
    });
    expect(assessRes.status).toBe(201);
    const assessJson = (await assessRes.json()) as {
      findings: Array<{ findingTitle: string; supportingEvidence: Record<string, unknown> }>;
      evidenceId: string;
    };
    expect(assessJson.findings.some((f) => f.findingTitle.includes('Dormant accounts'))).toBe(true);
    const dormantFinding = assessJson.findings.find((f) => f.findingTitle.includes('Dormant accounts'))!;
    expect(JSON.stringify(dormantFinding.supportingEvidence)).toContain('svc:legacy-deployer');
    expect(JSON.stringify(dormantFinding.supportingEvidence)).not.toContain('ext:unverified-user');
    expect(assessJson.findings.some((f) => f.findingTitle.includes('wildcard or privilege-escalation'))).toBe(true);

    // Verify SHA-256 evidence integrity + approval-gated DefensiveAction created
    const evidenceEngine = new EvidenceIntelligenceEngine(db);
    const integrity = evidenceEngine.verifyIntegrity(assessJson.evidenceId);
    expect(integrity?.valid).toBe(true);

    const actionsCount = (
      db.prepare("SELECT COUNT(*) as c FROM defensive_actions WHERE approval_status = 'pending_approval'").get() as {
        c: number;
      }
    ).c;
    expect(actionsCount).toBeGreaterThanOrEqual(1);
  });

  it('assesses auth policies, sanitized auth event outliers, session cookies (with SSRF guard), privacy separation, and crypto/X.509 PEMs', async () => {
    const db = createDatabase(':memory:');
    cleanups.push(() => db.close());
    const auth = new AuthService(db);
    const adminSetup = auth.claimInitialAdmin('p6secadmin', 'sec@example.local', 'SecurePass!456');
    const perms = new PermissionAndTrustEngine(db);
    const scope = perms.grantScope({
      targetPattern: 'https://example.com',
      assessmentMode: 'passive',
      consentGrantedBy: 'p6secadmin',
      consentText: 'Authorised passive TLS & session inspection',
      scopeNotes: 'Test scope',
    });

    const srv = await startTestServer(db);
    cleanups.push(srv.close);

    // 1. Weak auth policy assessment
    const polRes = await fetch(`${srv.baseUrl}/api/identity/auth-policy-assessment`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        policyName: 'Legacy App Auth Policy',
        minPasswordLength: 6,
        requiresComplexity: false,
        mfaRequiredAll: false,
        mfaRequiredAdmins: false,
        maxSessionTtlMinutes: 4320,
        idleTimeoutMinutes: 300,
        lockoutThreshold: 0,
        lockoutDurationMinutes: 0,
        recoveryPolicyMode: 'security_questions',
        tokenHashingAlgorithm: 'md5',
        provenance: 'legacy_audit',
      }),
    });
    expect(polRes.status).toBe(201);
    const polJson = (await polRes.json()) as { policy: { riskScore: number }; findings: Array<{ severity: string }> };
    expect(polJson.policy.riskScore).toBeGreaterThanOrEqual(80);
    expect(polJson.findings.length).toBeGreaterThanOrEqual(5);

    // 2. Sanitized auth events failure burst + Z-score detection
    const events = [
      ...Array.from({ length: 12 }, () => ({
        eventCategory: 'login_failure',
        actorLabel: 'brute-actor',
        sourceContext: 'gateway-eu',
      })),
      { eventCategory: 'login_failure', actorLabel: 'normal-a', sourceContext: 'gateway-us' },
      { eventCategory: 'login_failure', actorLabel: 'normal-b', sourceContext: 'gateway-us' },
      { eventCategory: 'login_success', actorLabel: 'normal-c', sourceContext: 'gateway-us' },
    ];
    const evRes = await fetch(`${srv.baseUrl}/api/identity/auth-events/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({ provenance: 'idp_sanitized_logs', events }),
    });
    expect(evRes.status).toBe(201);
    const evJson = (await evRes.json()) as {
      observations: Array<{ actorLabel: string; anomalyFlag: boolean; ruleTriggered: string | null }>;
      findings: Array<{ findingTitle: string }>;
    };
    expect(evJson.observations.some((o) => o.actorLabel === 'brute-actor' && o.anomalyFlag)).toBe(true);
    expect(evJson.findings.length).toBeGreaterThanOrEqual(1);

    // 3. Session security assessment + SSRF guard on private IP
    const sessSsrfRes = await fetch(`${srv.baseUrl}/api/identity/session-assessment`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        targetSurface: 'Internal Metadata SSRF Probe',
        sessionMechanism: 'Cookie',
        revocationSupported: true,
        expirationEnforced: true,
        probeUrl: 'http://169.254.169.254/latest/meta-data/',
        permissionId: scope.id,
        provenance: 'ssrf_test',
      }),
    });
    expect(sessSsrfRes.status).toBe(403);

    const sessWeakRes = await fetch(`${srv.baseUrl}/api/identity/session-assessment`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        targetSurface: 'Legacy Web Portal',
        sessionMechanism: 'Cookie SID',
        httpOnly: false,
        secureFlag: false,
        sameSite: 'None',
        revocationSupported: false,
        expirationEnforced: false,
        provenance: 'declared_session_config',
      }),
    });
    expect(sessWeakRes.status).toBe(201);
    const sessWeakJson = (await sessWeakRes.json()) as {
      observation: { severity: string };
      findings: Array<{ findingTitle: string }>;
    };
    expect(['CRITICAL', 'HIGH']).toContain(sessWeakJson.observation.severity);
    expect(sessWeakJson.findings.length).toBe(1);

    // 4. Privacy intelligence: separate metadata/filenames from confirmed redacted sample
    const assetRes = await fetch(`${srv.baseUrl}/api/identity/data-assets`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        assetName: 'Customer Records Export Bucket',
        dataCategory: 'pii',
        storageLocation: 's3://corp-exports',
        owner: 'Data Team',
        classificationBasis: 'authorized_sample',
        retentionDays: 730,
        encryptionAtRestState: 'disabled',
        backupPolicyState: 'unconfigured',
        sharingScope: 'public',
      }),
    });
    expect(assetRes.status).toBe(201);
    const { asset } = (await assetRes.json()) as { asset: { id: string } };

    // (a) Metadata-only assessment: possibleIndicatorsCount > 0, confirmedIndicatorsCount === 0
    const metaPrivRes = await fetch(`${srv.baseUrl}/api/identity/privacy-assessment`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        assessmentScope: 'Filename Metadata Sweep',
        metadataOrFilenames: ['payroll_2026_export.csv', 'customer_ssn_backup.parquet'],
        provenance: 'directory_listing_metadata',
      }),
    });
    expect(metaPrivRes.status).toBe(201);
    const metaPrivJson = (await metaPrivRes.json()) as {
      privacyAssessment: { confirmedIndicatorsCount: number; possibleIndicatorsCount: number };
    };
    expect(metaPrivJson.privacyAssessment.confirmedIndicatorsCount).toBe(0);
    expect(metaPrivJson.privacyAssessment.possibleIndicatorsCount).toBe(2);

    // (b) Authorised sample with email & API key: confirmedIndicatorsCount > 0, raw values NEVER persisted
    const samplePrivRes = await fetch(`${srv.baseUrl}/api/identity/privacy-assessment`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        assetId: asset.id,
        assessmentScope: 'Authorised Sample Inspection',
        authorizedSampleText: 'Contact alice.customer@example.org with token sk-supersecretkey1234567890abcd',
        unnecessaryFieldsCollected: ['mothers_maiden_name'],
        provenance: 'authorized_log_sample',
      }),
    });
    expect(samplePrivRes.status).toBe(201);
    const samplePrivJson = (await samplePrivRes.json()) as {
      privacyAssessment: {
        confirmedIndicatorsCount: number;
        retentionCompliant: boolean | null;
        minimizationCompliant: boolean | null;
      };
      redactedSamplePreview: string;
    };
    expect(samplePrivJson.privacyAssessment.confirmedIndicatorsCount).toBeGreaterThanOrEqual(2);
    expect(samplePrivJson.privacyAssessment.retentionCompliant).toBe(false); // 730 > 365 default policy
    expect(samplePrivJson.privacyAssessment.minimizationCompliant).toBe(false);
    expect(samplePrivJson.redactedSamplePreview).not.toContain('alice.customer@example.org');
    expect(samplePrivJson.redactedSamplePreview).not.toContain('sk-supersecretkey1234567890abcd');

    // 5. Cryptography classification (weak vs strong) and real X.509 PEM certificate inspection (rejecting private key)
    const weakCryptoRes = await fetch(`${srv.baseUrl}/api/identity/cryptography/assess`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        targetName: 'Legacy Payment Gateway',
        componentType: 'tls_endpoint',
        protocolOrAlgorithm: 'TLS 1.0 / TLS_RSA_WITH_3DES_EDE_CBC_SHA + MD5',
        keySizeBits: 1024,
        encryptionInTransit: 'partial',
        encryptionAtRest: 'absent',
        keyRotationDays: 720,
        provenance: 'crypto_audit',
      }),
    });
    expect(weakCryptoRes.status).toBe(201);
    const weakCryptoJson = (await weakCryptoRes.json()) as {
      inventory: { status: string };
      observation: { algorithmClassification: string };
      findings: Array<{ findingTitle: string }>;
    };
    expect(weakCryptoJson.inventory.status).toBe('deprecated');
    expect(weakCryptoJson.observation.algorithmClassification).toBe('broken');
    expect(weakCryptoJson.findings.length).toBeGreaterThanOrEqual(2);

    const { certPem, keyPem } = generateSelfSignedTestCert('auth.sentinel-test.local');

    // Must reject private keys!
    const privKeyAttempt = await fetch(`${srv.baseUrl}/api/identity/certificates/review`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        pemCertificate: `${certPem}\n${keyPem}`,
        provenance: 'rejected_private_key_test',
      }),
    });
    expect(privKeyAttempt.status).toBe(400);

    // Valid public X.509 cert inspection
    const certRes = await fetch(`${srv.baseUrl}/api/identity/certificates/review`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminSetup.token}`,
      },
      body: JSON.stringify({
        pemCertificate: certPem,
        hostname: 'auth.sentinel-test.local',
        provenance: 'test_x509_pem',
      }),
    });
    expect(certRes.status).toBe(201);
    const certJson = (await certRes.json()) as {
      certificate: { subjectCn: string; keyType: string; keySizeBits: number; hostnameVerified: boolean; renewalStatus: string };
    };
    expect(certJson.certificate.subjectCn).toBe('auth.sentinel-test.local');
    expect(certJson.certificate.keyType).toBe('rsa');
    expect(certJson.certificate.keySizeBits).toBe(2048);
    expect(certJson.certificate.hostnameVerified).toBe(true);
    expect(certJson.certificate.renewalStatus).toBe('healthy');

    // 6. Overview & cross-division correlations
    const ovRes = await fetch(`${srv.baseUrl}/api/identity/overview`, {
      headers: { Authorization: `Bearer ${adminSetup.token}` },
    });
    expect(ovRes.status).toBe(200);
    const ovJson = (await ovRes.json()) as {
      correlations: Array<{ statement: string }>;
      divisionCoverage: Array<{ divisionId: number; findingCount: number }>;
    };
    expect(ovJson.correlations.length).toBeGreaterThanOrEqual(2);
    expect(ovJson.divisionCoverage.map((d) => d.divisionId)).toEqual([29, 30, 31, 32]);

    // 7. Report JSON, PDF & formula-injection-protected CSV export
    const mod = new IdentityPrivacyCryptoModule(db, perms);
    // Insert a formula-prefixed finding title to verify csvEscape neutralization
    const report = mod.buildReport();
    report.findings.push({
      ...report.findings[0],
      id: 'IPF-CSV-INJ',
      findingTitle: '=HYPERLINK("http://evil.example","Click")',
    });
    const csv = mod.exportReportAsCsv(report);
    expect(csv).toContain(`"'=HYPERLINK(""http://evil.example"",""Click"")"`);

    const pdfDoc = buildIdentityPrivacyCryptoReportPdf(report);
    const pdfBytes = Buffer.from(pdfDoc.output('arraybuffer'));
    expect(pdfBytes.subarray(0, 5).toString('utf8')).toBe('%PDF-');

    const jsonExp = await fetch(`${srv.baseUrl}/api/identity/reports/export.json`, {
      headers: { Authorization: `Bearer ${adminSetup.token}` },
    });
    expect(jsonExp.status).toBe(200);
    const csvExp = await fetch(`${srv.baseUrl}/api/identity/reports/export.csv`, {
      headers: { Authorization: `Bearer ${adminSetup.token}` },
    });
    expect(csvExp.status).toBe(200);
    expect(csvExp.headers.get('content-type')).toContain('text/csv');
  });

  it('renders IdentityPrivacyCryptoView with all 13 tabs and keeps Divisions 29-32 accurate', () => {
    expect(IDENTITY_TABS.length).toBe(13);
    const div29To32 = DIVISIONS.filter((d) => d.id >= 29 && d.id <= 32);
    expect(div29To32.length).toBe(4);
    for (const d of div29To32) {
      expect(d.workbenchRoute).toBe('identity-privacy-crypto');
      expect(d.status).toBe('OPERATIONAL');
      expect(d.capabilities.length).toBe(5);
    }

    const htmlLoggedOut = renderToStaticMarkup(
      React.createElement(IdentityPrivacyCryptoView, {
        currentUser: null,
        scopes: [],
        onOpenAuth: () => {},
        onRefreshData: async () => {},
      }),
    );
    expect(htmlLoggedOut).toContain('Sign In as Operator');

    const htmlAuthed = renderToStaticMarkup(
      React.createElement(IdentityPrivacyCryptoView, {
        currentUser: { id: 'USR-1', username: 'admin', email: 'a@b.local', role: 'admin', createdAt: '2026-11-24T00:00:00Z' },
        scopes: [],
        onOpenAuth: () => {},
        onRefreshData: async () => {},
      }),
    );
    for (const tab of IDENTITY_TABS) {
      expect(htmlAuthed).toContain(tab.label.replace(/&/g, '&amp;'));
    }
    expect(htmlAuthed).not.toContain('NaN');
  });
});
