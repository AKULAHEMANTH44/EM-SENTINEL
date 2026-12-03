import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';
import {
  FORENSICS_TABS,
  DigitalForensicsIncidentView,
  buildForensicsIncidentReportPdf,
} from '../src/client/components/DigitalForensicsIncidentView';
import { createApiApp } from '../src/server/app';
import { createDatabase } from '../src/server/db/database';
import { AuthService } from '../src/server/modules/authService';
import { DIVISIONS } from '../src/shared/divisions';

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

/**
 * Minimal pure-Buffer store-mode ZIP builder for self-contained unit testing
 * (no external archive tools or network calls required).
 */
function buildStoredZip(
  entries: Array<{ name: string; data: Buffer; declaredUncompressedOverride?: number }>,
): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const uncompressedSize = entry.declaredUncompressedOverride ?? entry.data.length;
    const compressedSize = entry.data.length;

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8); // store
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(0, 14);
    localHeader.writeUInt32LE(compressedSize, 18);
    localHeader.writeUInt32LE(uncompressedSize, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(0, 16);
    centralHeader.writeUInt32LE(compressedSize, 20);
    centralHeader.writeUInt32LE(uncompressedSize, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    localChunks.push(localHeader, nameBuf, entry.data);
    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + entry.data.length;
  }

  const centralDir = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDir, eocd]);
}

describe('Phase 7 — Digital Forensics & Incident Response Intelligence', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it('migrates cleanly from v6 to v7 while preserving existing data and creating all 15 Phase 7 tables empty of fake records', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-p7-mig-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const dbPath = path.join(tmpDir, 'upgrade-p7.db');

    const legacy = new DatabaseSync(dbPath);
    legacy.exec(`
      CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
      INSERT INTO schema_migrations VALUES (1, 'initial_em_sentinel_schema', '2026-01-01T00:00:00Z');
      INSERT INTO schema_migrations VALUES (2, 'phase2_website_intelligence_reports', '2026-01-02T00:00:00Z');
      INSERT INTO schema_migrations VALUES (3, 'phase3_network_intelligence_diagnostics', '2026-01-03T00:00:00Z');
      INSERT INTO schema_migrations VALUES (4, 'phase4_device_security_endpoint_intelligence', '2026-01-04T00:00:00Z');
      INSERT INTO schema_migrations VALUES (5, 'phase5_threat_vulnerability_intelligence', '2026-01-05T00:00:00Z');
      INSERT INTO schema_migrations VALUES (6, 'phase6_identity_privacy_cryptography', '2026-01-06T00:00:00Z');
      CREATE TABLE assets (id TEXT PRIMARY KEY, name TEXT NOT NULL, asset_type TEXT NOT NULL, target TEXT NOT NULL, owner TEXT NOT NULL, environment TEXT NOT NULL, criticality TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE permissions_scope (id TEXT PRIMARY KEY, asset_id TEXT, target_pattern TEXT NOT NULL, assessment_mode TEXT NOT NULL, consent_granted_by TEXT NOT NULL, consent_text TEXT NOT NULL, scope_notes TEXT NOT NULL, expires_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
      CREATE TABLE assessments (id TEXT PRIMARY KEY, asset_id TEXT, target TEXT NOT NULL, permission_id TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, summary_json TEXT NOT NULL, limitations_json TEXT NOT NULL, error_message TEXT);
      CREATE TABLE findings (id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL, asset_id TEXT, affected_asset TEXT NOT NULL, division_id INTEGER NOT NULL, division_name TEXT NOT NULL, title TEXT NOT NULL, technical_description TEXT NOT NULL, evidence_json TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL, confidence_score REAL NOT NULL, risk_score REAL NOT NULL, potential_impact TEXT NOT NULL, recommended_remediation TEXT NOT NULL, verification_status TEXT NOT NULL, limitations TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE system_settings (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE ml_datasets (id TEXT PRIMARY KEY, name TEXT NOT NULL, domain TEXT NOT NULL, license TEXT NOT NULL, source_provenance TEXT NOT NULL, record_count INTEGER NOT NULL, preprocessing_status TEXT NOT NULL, split_config_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE ml_experiments (id TEXT PRIMARY KEY, dataset_id TEXT, model_name TEXT NOT NULL, architecture_doc TEXT NOT NULL, algorithm_type TEXT NOT NULL, hyperparameters_json TEXT NOT NULL, metrics_json TEXT NOT NULL, status TEXT NOT NULL, version TEXT NOT NULL, hardware_info_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE local_advisories (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL, package_name TEXT NOT NULL, ecosystem TEXT NOT NULL, affected_range TEXT NOT NULL, severity TEXT NOT NULL, cwe_id TEXT NOT NULL, summary TEXT NOT NULL, remediation TEXT NOT NULL, reference_url TEXT NOT NULL);
      CREATE TABLE vulnerability_datasets (id TEXT PRIMARY KEY, name TEXT NOT NULL, source_provenance TEXT NOT NULL, record_count INTEGER NOT NULL, version TEXT NOT NULL, imported_at TEXT NOT NULL, checksum TEXT NOT NULL, status TEXT NOT NULL);
      CREATE TABLE vulnerability_records (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL UNIQUE, dataset_id TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, cvss_score REAL, severity TEXT NOT NULL, cwe_id TEXT NOT NULL, published_date TEXT NOT NULL, modified_date TEXT NOT NULL, remediation TEXT NOT NULL, patch_available INTEGER NOT NULL DEFAULT 1, references_json TEXT NOT NULL);
      CREATE TABLE vulnerability_products (id TEXT PRIMARY KEY, vulnerability_id TEXT NOT NULL, product_name TEXT NOT NULL, vendor TEXT, affected_version_range TEXT NOT NULL, vulnerable_flag INTEGER NOT NULL DEFAULT 1);
      CREATE TABLE security_advisories (id TEXT PRIMARY KEY, advisory_id TEXT NOT NULL UNIQUE, source TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, affected_products_json TEXT NOT NULL, published_date TEXT NOT NULL, reference_url TEXT NOT NULL);
      CREATE TABLE threat_records (id TEXT PRIMARY KEY, threat_name TEXT NOT NULL, threat_type TEXT NOT NULL, campaign_name TEXT, malware_family TEXT, attck_technique_id TEXT, description TEXT NOT NULL, confidence TEXT NOT NULL, confidence_score REAL NOT NULL, source TEXT NOT NULL, mitigations_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE threat_indicators (id TEXT PRIMARY KEY, indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, confidence TEXT NOT NULL, source TEXT NOT NULL, expires_at TEXT, context_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE identity_roles_permissions (id TEXT PRIMARY KEY, role_name TEXT NOT NULL, permission_scope TEXT NOT NULL, resource_pattern TEXT NOT NULL, privilege_tier TEXT NOT NULL, least_privilege_status TEXT NOT NULL, conflicting_with TEXT, provenance TEXT NOT NULL, notes TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE auth_policies (id TEXT PRIMARY KEY, policy_name TEXT NOT NULL, min_password_length INTEGER NOT NULL, requires_complexity INTEGER NOT NULL, mfa_required_all INTEGER NOT NULL, mfa_required_admins INTEGER NOT NULL, max_session_ttl_minutes INTEGER NOT NULL, idle_timeout_minutes INTEGER NOT NULL, lockout_threshold INTEGER NOT NULL, lockout_duration_minutes INTEGER NOT NULL, recovery_policy_mode TEXT NOT NULL, token_hashing_algorithm TEXT NOT NULL, provenance TEXT NOT NULL, risk_score REAL NOT NULL, assessed_at TEXT NOT NULL);
      CREATE TABLE data_protection_policies (id TEXT PRIMARY KEY, policy_name TEXT NOT NULL, retention_limit_days INTEGER NOT NULL, minimization_enforced INTEGER NOT NULL, backup_encryption_required INTEGER NOT NULL, backup_frequency_hours INTEGER NOT NULL, access_audit_enabled INTEGER NOT NULL, sharing_restriction_level TEXT NOT NULL, provenance TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE crypto_inventories (id TEXT PRIMARY KEY, target_name TEXT NOT NULL, component_type TEXT NOT NULL, protocol_or_algorithm TEXT NOT NULL, key_size_bits INTEGER, encryption_in_transit TEXT NOT NULL, encryption_at_rest TEXT NOT NULL, key_rotation_days INTEGER, status TEXT NOT NULL, provenance TEXT NOT NULL, assessed_at TEXT NOT NULL);
      INSERT INTO assets VALUES ('AST-P6-KEEP', 'Portal Identity', 'application', 'https://portal.keep.local', 'sec', 'prod', 'high', '{}', '2026-01-06T00:00:00Z', '2026-01-06T00:00:00Z');
    `);
    legacy.close();

    const upgraded = createDatabase(dbPath);
    cleanups.push(() => upgraded.close());

    const migrations = upgraded
      .prepare('SELECT version FROM schema_migrations ORDER BY version')
      .all() as Array<{ version: number }>;
    expect(migrations.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

    const keptAsset = upgraded.prepare('SELECT id FROM assets WHERE id = ?').get('AST-P6-KEEP') as
      | { id: string }
      | undefined;
    expect(keptAsset?.id).toBe('AST-P6-KEEP');

    const p7Tables = upgraded
      .prepare(
        `SELECT name FROM sqlite_master WHERE type='table'
         AND name IN (
           'forensic_cases', 'forensic_evidence_records', 'forensic_evidence_integrity_checks',
           'forensic_chain_of_custody', 'forensic_observations', 'forensic_analysis_results',
           'incident_records', 'forensic_timeline_events', 'forensic_event_relationships',
           'incident_classifications', 'incident_evidence_associations', 'incident_investigation_notes',
           'incident_response_recommendations', 'incident_status_history', 'post_incident_reviews'
         ) ORDER BY name`,
      )
      .all() as Array<{ name: string }>;
    expect(p7Tables).toHaveLength(15);

    const caseCount = (upgraded.prepare('SELECT COUNT(*) as c FROM forensic_cases').get() as { c: number }).c;
    const incCount = (upgraded.prepare('SELECT COUNT(*) as c FROM incident_records').get() as { c: number }).c;
    expect(caseCount).toBe(0);
    expect(incCount).toBe(0);
  });

  it('marks Divisions 33 & 34 operational with honest REQUIRES_AGENT boundaries across 200 total capabilities', () => {
    expect(DIVISIONS).toHaveLength(40);
    const totalCaps = DIVISIONS.reduce((sum, d) => sum + d.capabilities.length, 0);
    expect(totalCaps).toBe(200);

    const d33 = DIVISIONS.find((d) => d.id === 33);
    const d34 = DIVISIONS.find((d) => d.id === 34);
    expect(d33?.status).toBe('OPERATIONAL');
    expect(d33?.workbenchRoute).toBe('forensics-incident');
    expect(d33?.capabilities.find((c) => c.id === 'D33-C5')?.status).toBe('REQUIRES_AGENT');

    expect(d34?.status).toBe('OPERATIONAL');
    expect(d34?.workbenchRoute).toBe('forensics-incident');
    expect(d34?.capabilities.find((c) => c.id === 'D34-C5')?.status).toBe('REQUIRES_AGENT');
  });

  it('supports end-to-end forensic evidence integrity, custody ledger, non-executing file/archive/PDF exams, timeline UTC normalization, cross-phase correlation, incident lifecycle, Engine 6 approvals, RBAC & exports', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-p7-e2e-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

    const db = createDatabase(path.join(tmpDir, 'phase7.db'));
    cleanups.push(() => db.close());

    const auth = new AuthService(db);
    auth.claimInitialAdmin('admin', 'admin@emsentinel.local', 'StrongAdminPass!23');
    auth.createOperatorUser('analyst', 'analyst@emsentinel.local', 'StrongAnalyst!23', 'analyst');
    auth.createOperatorUser('viewer', 'viewer@emsentinel.local', 'StrongViewer!23', 'viewer');

    const { baseUrl, close } = await startTestServer(db);
    cleanups.push(close);

    // 1. RBAC checks: unauthenticated blocked, viewer read-only, analyst write-enabled
    const unauthRes = await fetch(`${baseUrl}/api/forensics/overview`);
    expect(unauthRes.status).toBe(401);

    const viewerSession = auth.login('viewer', 'StrongViewer!23')!;
    const analystSession = auth.login('analyst', 'StrongAnalyst!23')!;
    expect(viewerSession).toBeTruthy();
    expect(analystSession).toBeTruthy();

    const viewerCaseAttempt = await fetch(`${baseUrl}/api/forensics/cases`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerSession.token}`,
      },
      body: JSON.stringify({
        title: 'Blocked Viewer Case',
        description: 'Viewers cannot mutate forensic state',
        priority: 'LOW',
      }),
    });
    expect(viewerCaseAttempt.status).toBe(403);

    const viewerRead = await fetch(`${baseUrl}/api/forensics/overview`, {
      headers: { Authorization: `Bearer ${viewerSession.token}` },
    });
    expect(viewerRead.status).toBe(200);

    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${analystSession.token}`,
    };

    // 2. Open forensic case with CSV-formula-triggering title edge case to verify export hardening later
    const caseRes = await fetch(`${baseUrl}/api/forensics/cases`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        title: '=HYPERLINK("http://evil.invalid") Portal Investigation',
        description: 'Authorised defensive investigation for portal.example.org',
        priority: 'HIGH',
      }),
    });
    expect(caseRes.status).toBe(201);
    const { caseRecord } = (await caseRes.json()) as { caseRecord: { id: string; caseNumber: string } };

    // 3. Register original evidence & forensic copy, verify SHA-256 preservation on tamper check, and custody ledger
    const origBytes = Buffer.from('2026-11-24T01:00:00Z portal.example.org evidence baseline\n', 'utf8');
    const origSha256 = crypto.createHash('sha256').update(origBytes).digest('hex');

    const evRes = await fetch(`${baseUrl}/api/forensics/evidence`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        caseId: caseRecord.id,
        evidenceTitle: 'Portal Baseline Export',
        artifactType: 'log_export',
        artifactRole: 'original_reference',
        sourcePathOrOrigin: 'https://portal.example.org/logs/export-01.log',
        custodianOwner: 'dfir-intake',
        contentBase64: origBytes.toString('base64'),
      }),
    });
    expect(evRes.status).toBe(201);
    const evBody = (await evRes.json()) as {
      evidence: { id: string; sha256Hash: string; integrityStatus: string; versionNumber: number };
      engineEvidenceId: string;
    };
    expect(evBody.evidence.sha256Hash).toBe(origSha256);
    expect(evBody.evidence.integrityStatus).toBe('verified');

    // Create distinct working forensic copy
    const copyRes = await fetch(`${baseUrl}/api/forensics/evidence`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        caseId: caseRecord.id,
        evidenceTitle: 'Portal Working Copy',
        artifactType: 'log_export',
        artifactRole: 'forensic_copy',
        parentEvidenceId: evBody.evidence.id,
        sourcePathOrOrigin: 'vault://copies/export-01-copy.log',
        custodianOwner: 'analyst',
        contentBase64: origBytes.toString('base64'),
      }),
    });
    expect(copyRes.status).toBe(201);
    const copyBody = (await copyRes.json()) as {
      evidence: { id: string; parentEvidenceId: string; artifactRole: string; versionNumber: number };
    };
    expect(copyBody.evidence.parentEvidenceId).toBe(evBody.evidence.id);
    expect(copyBody.evidence.artifactRole).toBe('forensic_copy');
    expect(copyBody.evidence.versionNumber).toBe(2);

    // Transfer custody
    const transferRes = await fetch(`${baseUrl}/api/forensics/evidence/${evBody.evidence.id}/custody`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        toCustodian: 'senior-ir-vault',
        purpose: 'Archive sealed original prior to static analysis',
      }),
    });
    expect(transferRes.status).toBe(201);

    // Verify matching digest, then tampered bytes — original sha256_hash must NEVER be overwritten!
    const okVerify = await fetch(`${baseUrl}/api/forensics/evidence/${evBody.evidence.id}/verify`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ contentBase64: origBytes.toString('base64') }),
    });
    expect(okVerify.status).toBe(200);
    expect((await okVerify.json()).check.matched).toBe(true);

    const tamperVerify = await fetch(`${baseUrl}/api/forensics/evidence/${evBody.evidence.id}/verify`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        contentBase64: Buffer.from('TAMPERED EVIDENCE BYTES', 'utf8').toString('base64'),
      }),
    });
    expect(tamperVerify.status).toBe(200);
    const tamperBody = (await tamperVerify.json()) as {
      evidence: { sha256Hash: string; integrityStatus: string };
      check: { matched: boolean; expectedSha256: string; computedSha256: string };
    };
    expect(tamperBody.check.matched).toBe(false);
    expect(tamperBody.check.expectedSha256).toBe(origSha256);
    expect(tamperBody.evidence.integrityStatus).toBe('mismatch_tampered');
    expect(tamperBody.evidence.sha256Hash).toBe(origSha256);

    const custodyLedgerRes = await fetch(`${baseUrl}/api/forensics/evidence/${evBody.evidence.id}/custody`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    const custodyLedger = (await custodyLedgerRes.json()) as {
      custodyHistory: Array<{ actionType: string }>;
      integrityChecks: Array<{ matched: boolean }>;
    };
    expect(custodyLedger.custodyHistory.length).toBeGreaterThanOrEqual(4);
    expect(custodyLedger.integrityChecks.length).toBeGreaterThanOrEqual(3);

    // 4. Safe Static File, PDF, and Bounded Archive Inspection
    // 4a: Extension mismatch (MZ header disguised as .txt)
    const disguisedPe = Buffer.concat([Buffer.from('MZ\x90\x00\x03\x00', 'latin1'), Buffer.alloc(64, 0x41)]);
    const peExamRes = await fetch(`${baseUrl}/api/forensics/files/examine`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'invoice_notes.txt',
        contentBase64: disguisedPe.toString('base64'),
        caseId: caseRecord.id,
        evidenceId: copyBody.evidence.id,
      }),
    });
    expect(peExamRes.status).toBe(201);
    const peExam = (await peExamRes.json()).examination;
    expect(peExam.detectedMagicType).toBe('Windows PE Executable (MZ)');
    expect(peExam.extensionConsistent).toBe(false);
    expect(peExam.executedCode).toBe(false);

    // 4b: PDF metadata & active content marker (/JavaScript)
    const pdfSample = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Title (Incident Report) /Author (TestAnalyst) >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n%%EOF',
      'utf8',
    );
    const pdfExamRes = await fetch(`${baseUrl}/api/forensics/files/examine`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'report.pdf',
        contentBase64: pdfSample.toString('base64'),
        caseId: caseRecord.id,
      }),
    });
    expect(pdfExamRes.status).toBe(201);
    const pdfExam = (await pdfExamRes.json()).examination;
    expect(pdfExam.documentMetadata.format).toBe('PDF');
    expect(pdfExam.documentMetadata.fields.Author).toBe('TestAnalyst');
    expect(pdfExam.documentMetadata.activeContentIndicators).toContain('/JavaScript');

    // 4c: Safe nested ZIP depth limit (depth 3: outer -> inner.zip -> deep.zip) & high-ratio bomb guard
    const deepZip = buildStoredZip([{ name: 'deep.txt', data: Buffer.from('inner') }]);
    const midZip = buildStoredZip([{ name: 'layer2.zip', data: deepZip }]);
    const outerZip = buildStoredZip([
      { name: 'layer1.zip', data: midZip },
      { name: 'inflated.bin', data: Buffer.from('AAAA'), declaredUncompressedOverride: 500_000 },
    ]);
    const zipExamRes = await fetch(`${baseUrl}/api/forensics/files/examine`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        filename: 'nested_bundle.zip',
        contentBase64: outerZip.toString('base64'),
        caseId: caseRecord.id,
      }),
    });
    expect(zipExamRes.status).toBe(201);
    const zipExam = (await zipExamRes.json()).examination;
    expect(zipExam.archiveInspection.isArchive).toBe(true);
    expect(zipExam.archiveInspection.limitTriggered).toBe(true);
    expect(zipExam.executedCode).toBe(false);

    // 5. Log Analysis with secret redaction + Timeline UTC normalization + Duplicate detection
    const logRes = await fetch(`${baseUrl}/api/forensics/logs/analyze`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        caseId: caseRecord.id,
        evidenceId: copyBody.evidence.id,
        sourceSystem: 'portal.example.org',
        rawLogLines: [
          '2026-11-24T03:00:00+02:00 failed login from portal.example.org password=SuperSecret123!',
          '2026-11-24T01:05:00Z sudo escalation check on portal.example.org',
        ],
      }),
    });
    expect(logRes.status).toBe(201);
    const logBody = (await logRes.json()) as {
      timelineEventsCreated: Array<{ normalizedTimestamp: string; description: string }>;
    };
    expect(logBody.timelineEventsCreated[0].normalizedTimestamp).toBe('2026-11-24T01:00:00.000Z');
    expect(logBody.timelineEventsCreated[0].description).not.toContain('SuperSecret123!');
    expect(logBody.timelineEventsCreated[0].description).toContain('[REDACTED_SECRET]');

    // Re-ingest exact same event to verify duplicate detection
    const dupRes = await fetch(`${baseUrl}/api/forensics/timeline/generate`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        caseId: caseRecord.id,
        events: [
          {
            sourceSystem: 'portal.example.org',
            originalTimestamp: '2026-11-24T03:00:00+02:00',
            eventType: 'suspicious_log_event',
            title: logBody.timelineEventsCreated[0].description.slice(0, 110),
            description: logBody.timelineEventsCreated[0].description,
            actorOrAsset: 'portal.example.org',
          },
        ],
      }),
    });
    expect(dupRes.status).toBe(201);
    expect((await dupRes.json()).duplicatesFlagged).toBe(1);

    // 6. Seed linked Phase 2 finding & unrelated signal, then test Cross-Phase Correlation
    const nowIso = new Date().toISOString();
    db.prepare(
      `INSERT INTO permissions_scope (id, asset_id, target_pattern, assessment_mode, consent_granted_by, consent_text, scope_notes, expires_at, revoked, created_at)
       VALUES ('SCP-P7-TEST', NULL, 'https://portal.example.org', 'passive', 'admin', 'Authorised', 'Test', '2028-01-01T00:00:00Z', 0, ?)`,
    ).run(nowIso);
    db.prepare(
      `INSERT INTO assessments (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, completed_at, duration_ms, summary_json, limitations_json, error_message)
       VALUES ('ASM-P2-LINK', NULL, 'https://portal.example.org', 'SCP-P7-TEST', 2, 'Website Security', 'passive', 'completed', ?, ?, 100, '{}', '[]', NULL)`,
    ).run(nowIso, nowIso);
    db.prepare(
      `INSERT INTO findings (id, assessment_id, asset_id, affected_asset, division_id, division_name, title, technical_description, evidence_json, severity, confidence, confidence_score, risk_score, potential_impact, recommended_remediation, verification_status, limitations, created_at, updated_at)
       VALUES ('FND-P2-LINK', 'ASM-P2-LINK', NULL, 'https://portal.example.org', 2, 'Website Security', 'Missing CSP on portal.example.org', 'CSP header missing', '{}', 'HIGH', 'HIGH', 0.9, 78, 'XSS exposure', 'Add CSP', 'unverified', 'Passive check', ?, ?)`,
    ).run(nowIso, nowIso);

    // Unrelated far-away signal (different asset, 10 days earlier)
    db.prepare(
      `INSERT INTO network_findings (id, diagnostic_id, affected_asset_or_interface, category, detection_method, observed_result, evidence_json, severity, confidence, confidence_score, risk_score, potential_impact, recommended_remediation, verification_status, limitations, created_at)
       VALUES ('NFND-UNREL', NULL, 'unrelated-printer-99.internal', 'observation', 'dns_probe', 'Slow DNS', '{}', 'LOW', 'MEDIUM', 0.6, 20, 'Minor latency', 'Monitor', 'unverified', 'None', '2026-01-01T00:00:00Z')`,
    ).run();

    const corrRes = await fetch(`${baseUrl}/api/forensics/correlations/run`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ caseId: caseRecord.id }),
    });
    expect(corrRes.status).toBe(201);
    const corrBody = (await corrRes.json()) as {
      signalsEvaluated: number;
      correlationsCreated: Array<{ sourceEventId: string; targetEventId: string; supportingEvidenceRefs: string[] }>;
      uncorrelatedSignalsCount: number;
    };
    expect(corrBody.correlationsCreated.length).toBeGreaterThanOrEqual(1);
    expect(
      corrBody.correlationsCreated.some(
        (c) =>
          (c.sourceEventId === 'FND-P2-LINK' || c.targetEventId === 'FND-P2-LINK') &&
          !c.sourceEventId.includes('NFND-UNREL') &&
          !c.targetEventId.includes('NFND-UNREL'),
      ),
    ).toBe(true);
    expect(corrBody.uncorrelatedSignalsCount).toBeGreaterThanOrEqual(1);

    // 7. Incident Registration, Lifecycle Validation, Engine 6 Recommendation, Post-Incident Review
    const incRes = await fetch(`${baseUrl}/api/incidents`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        caseId: caseRecord.id,
        title: 'Portal Tamper & Disguised Artifact Incident',
        summary: 'Tampered evidence digest plus disguised PE sample linked to portal investigation.',
        category: 'integrity_violation',
        attackVectorOrSource: 'Disguised PE & Auth Log Spike',
        baseImpact: 82,
        confidenceScore: 0.9,
        affectedAssets: ['portal.example.org'],
        impactAssessment: 'High integrity and credential compromise risk on portal host.',
      }),
    });
    expect(incRes.status).toBe(201);
    const incBundle = (await incRes.json()) as { incident: { id: string; lifecycleStatus: string; impactScore: number } };
    expect(incBundle.incident.lifecycleStatus).toBe('DETECTED');
    expect(incBundle.incident.impactScore).toBeGreaterThan(0);

    // Reject invalid skip DETECTED -> CLOSED
    const badSkip = await fetch(`${baseUrl}/api/incidents/${incBundle.incident.id}/lifecycle`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ newStatus: 'CLOSED', reason: 'Attempt invalid skip' }),
    });
    expect(badSkip.status).toBe(400);

    // Associate evidence, add note, queue Engine 6 approval-gated recommendation
    const assocRes = await fetch(`${baseUrl}/api/incidents/${incBundle.incident.id}/evidence`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        evidenceId: evBody.evidence.id,
        relevanceNote: 'Original intake baseline showed tampering mismatch',
      }),
    });
    expect(assocRes.status).toBe(201);

    const noteRes = await fetch(`${baseUrl}/api/incidents/${incBundle.incident.id}/notes`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        noteType: 'investigation',
        content: 'Confirmed password=[REDACTED] scrubbed and PE mismatch isolated.',
        evidenceRefs: [evBody.evidence.id],
      }),
    });
    expect(noteRes.status).toBe(201);

    const recRes = await fetch(`${baseUrl}/api/incidents/${incBundle.incident.id}/recommendations`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        title: 'Revoke Portal Operator Sessions & Quarantine Host Artifact',
        actionSummary: 'Require operator confirmation to revoke active sessions and isolate sample.',
        riskLevel: 'high',
      }),
    });
    expect(recRes.status).toBe(201);
    const recBody = (await recRes.json()) as {
      recommendation: { defensiveActionId: string; approvalStatus: string; requiresApproval: boolean };
    };
    expect(recBody.recommendation.requiresApproval).toBe(true);
    expect(recBody.recommendation.approvalStatus).toBe('pending_approval');

    const engine6Action = db
      .prepare('SELECT approval_status, approved_by FROM defensive_actions WHERE id = ?')
      .get(recBody.recommendation.defensiveActionId) as
      | { approval_status: string; approved_by: string | null }
      | undefined;
    expect(engine6Action?.approval_status).toBe('pending_approval');
    expect(engine6Action?.approved_by).toBeNull();

    // Step through valid audited lifecycle transitions to CLOSED
    for (const nextState of [
      'TRIAGED',
      'INVESTIGATING',
      'RESPONSE_RECOMMENDED',
      'UNDER_REVIEW',
      'RESOLVED',
      'CLOSED',
    ] as const) {
      const tr = await fetch(`${baseUrl}/api/incidents/${incBundle.incident.id}/lifecycle`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ newStatus: nextState, reason: `Verified step to ${nextState}` }),
      });
      expect(tr.status).toBe(200);
    }

    const revRes = await fetch(`${baseUrl}/api/incidents/${incBundle.incident.id}/review`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        rootCauseSummary: 'Unvalidated upload paired with stale portal session controls',
        impactSummary: 'Zero production outage; 1 host artifact quarantined',
        whatWorkedWell: 'SHA-256 baseline check and cross-phase correlation flagged issue promptly',
        lessonsLearned: ['Enforce magic-byte validation on ingress'],
        preventiveRecommendations: ['Enable CSP and mandatory MFA verification'],
      }),
    });
    expect(revRes.status).toBe(201);

    // 8. Export Verification: JSON, Formula-Hardened CSV, PDF & Audit Logs
    const repRes = await fetch(`${baseUrl}/api/forensics/reports`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(repRes.status).toBe(200);
    const { report } = await repRes.json();
    expect(report.scopeSummary.secretExclusionVerified).toBe(true);
    expect(report.cases.length).toBe(1);
    expect(report.incidents.length).toBe(1);

    const csvRes = await fetch(`${baseUrl}/api/forensics/reports/export.csv`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(csvRes.status).toBe(200);
    const csvText = await csvRes.text();
    expect(csvText).toContain(`"'=HYPERLINK`);
    expect(csvText).not.toContain('SuperSecret123!');

    const pdf = buildForensicsIncidentReportPdf(report);
    expect(pdf.output()).toContain('%PDF-');

    const auditRes = await fetch(`${baseUrl}/api/audit-logs`);
    const auditLogs = (await auditRes.json()).logs as Array<{ action: string }>;
    expect(auditLogs.some((l) => l.action === 'forensics.case_created')).toBe(true);
    expect(auditLogs.some((l) => l.action === 'incident.lifecycle_updated')).toBe(true);
  });

  it('renders the 14-tab Phase 7 workspace cleanly in both unauthenticated and authenticated modes', () => {
    expect(FORENSICS_TABS).toHaveLength(14);

    const unauthHtml = renderToStaticMarkup(
      React.createElement(DigitalForensicsIncidentView, {
        currentUser: null,
        scopes: [],
        onOpenAuth: () => {},
        onRefreshData: async () => {},
      }),
    );
    expect(unauthHtml).toContain('Operator Sign-In Required');

    const authedHtml = renderToStaticMarkup(
      React.createElement(DigitalForensicsIncidentView, {
        currentUser: {
          id: 'USR-1',
          username: 'analyst',
          email: 'analyst@emsentinel.local',
          role: 'analyst',
          createdAt: '2026-11-24T00:00:00.000Z',
        },
        scopes: [],
        onOpenAuth: () => {},
        onRefreshData: async () => {},
      }),
    );

    const decodedHtml = authedHtml.replace(/&amp;/g, '&');
    for (const tab of FORENSICS_TABS) {
      expect(decodedHtml).toContain(tab.label);
    }
  });
});
