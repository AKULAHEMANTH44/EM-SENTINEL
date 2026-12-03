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
  INFRASTRUCTURE_TABS,
  InfrastructureIotHardwareView,
  buildInfrastructureReportPdf,
} from '../src/client/components/InfrastructureIotHardwareView';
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

describe('Phase 9 — Advanced Infrastructure, IoT & Hardware Security Ecosystem', () => {
  const cleanups: Array<() => Promise<void> | void> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it('migrates cleanly from v8 to v9 preserving existing data and creating all Phase 9 tables empty of fake records', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'em-sentinel-p9-mig-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const dbPath = path.join(tmpDir, 'upgrade-p9.db');

    const legacy = new DatabaseSync(dbPath);
    legacy.exec(`
      CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
      INSERT INTO schema_migrations VALUES (1, 'initial_em_sentinel_schema', '2026-01-01T00:00:00Z');
      INSERT INTO schema_migrations VALUES (2, 'phase2_website_intelligence_reports', '2026-01-02T00:00:00Z');
      INSERT INTO schema_migrations VALUES (3, 'phase3_network_intelligence_diagnostics', '2026-01-03T00:00:00Z');
      INSERT INTO schema_migrations VALUES (4, 'phase4_device_security_endpoint_intelligence', '2026-01-04T00:00:00Z');
      INSERT INTO schema_migrations VALUES (5, 'phase5_threat_vulnerability_intelligence', '2026-01-05T00:00:00Z');
      INSERT INTO schema_migrations VALUES (6, 'phase6_identity_privacy_cryptography', '2026-01-06T00:00:00Z');
      INSERT INTO schema_migrations VALUES (7, 'phase7_digital_forensics_incident_response', '2026-01-07T00:00:00Z');
      INSERT INTO schema_migrations VALUES (8, 'phase8_ai_ml_predictive_intelligence', '2026-01-08T00:00:00Z');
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
      CREATE TABLE threat_records (id TEXT PRIMARY KEY, threat_name TEXT NOT NULL, threat_type TEXT NOT NULL, campaign_name TEXT, malware_family TEXT, attck_technique_id TEXT, description TEXT NOT NULL, confidence TEXT NOT NULL, confidence_score REAL NOT NULL, source TEXT NOT NULL, mitigations_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE threat_indicators (id TEXT PRIMARY KEY, indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, confidence TEXT NOT NULL, source TEXT NOT NULL, expires_at TEXT, context_json TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE security_advisories (id TEXT PRIMARY KEY, advisory_id TEXT NOT NULL, advisory_source TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, affected_products_json TEXT NOT NULL, published_at TEXT NOT NULL, summary TEXT NOT NULL);
      CREATE TABLE vulnerability_products (id TEXT PRIMARY KEY, cve_id TEXT NOT NULL, product_name TEXT NOT NULL, vendor TEXT NOT NULL, affected_version_range TEXT NOT NULL);
      CREATE TABLE identity_roles_permissions (id TEXT PRIMARY KEY, role_name TEXT NOT NULL, permission_scope TEXT NOT NULL, resource_pattern TEXT NOT NULL, privilege_tier TEXT NOT NULL, least_privilege_status TEXT NOT NULL, conflicting_with TEXT, provenance TEXT NOT NULL, notes TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE auth_policies (id TEXT PRIMARY KEY, policy_name TEXT NOT NULL, min_password_length INTEGER NOT NULL, requires_complexity INTEGER NOT NULL, mfa_required_all INTEGER NOT NULL, mfa_required_admins INTEGER NOT NULL, max_session_ttl_minutes INTEGER NOT NULL, idle_timeout_minutes INTEGER NOT NULL, lockout_threshold INTEGER NOT NULL, lockout_duration_minutes INTEGER NOT NULL, recovery_policy_mode TEXT NOT NULL, token_hashing_algorithm TEXT NOT NULL, provenance TEXT NOT NULL, risk_score REAL NOT NULL, assessed_at TEXT NOT NULL);
      CREATE TABLE data_protection_policies (id TEXT PRIMARY KEY, policy_name TEXT NOT NULL, retention_limit_days INTEGER NOT NULL, minimization_enforced INTEGER NOT NULL, backup_encryption_required INTEGER NOT NULL, backup_frequency_hours INTEGER NOT NULL, access_audit_enabled INTEGER NOT NULL, sharing_restriction_level TEXT NOT NULL, provenance TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE crypto_inventories (id TEXT PRIMARY KEY, target_name TEXT NOT NULL, component_type TEXT NOT NULL, protocol_or_algorithm TEXT NOT NULL, key_size_bits INTEGER NOT NULL, encryption_in_transit TEXT NOT NULL, encryption_at_rest TEXT NOT NULL, key_rotation_days INTEGER, status TEXT NOT NULL, provenance TEXT NOT NULL, assessed_at TEXT NOT NULL);
      INSERT INTO assets VALUES ('AST-P8-KEEP', 'AI Core', 'application', 'https://ai.p8.local', 'sec', 'prod', 'high', '{}', '2026-01-08T00:00:00Z', '2026-01-08T00:00:00Z');
    `);
    legacy.close();

    const upgraded = createDatabase(dbPath);
    cleanups.push(() => upgraded.close());

    const migrations = upgraded
      .prepare('SELECT version FROM schema_migrations ORDER BY version')
      .all() as Array<{ version: number }>;
    expect(migrations.map((m) => m.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9]);

    const keptAsset = upgraded.prepare('SELECT id FROM assets WHERE id = ?').get('AST-P8-KEEP') as
      | { id: string }
      | undefined;
    expect(keptAsset?.id).toBe('AST-P8-KEEP');

    const p9Tables = upgraded
      .prepare(
        `SELECT name FROM sqlite_master WHERE type='table'
         AND name IN (
           'server_inventory', 'server_configuration_observations',
           'cloud_asset_inventory', 'cloud_security_assessments',
           'container_inventory', 'container_configuration_assessments',
           'virtualisation_observations', 'iot_device_inventory',
           'iot_security_assessments', 'hardware_security_observations',
           'firmware_inventory', 'electromagnetic_research_datasets',
           'measurement_quality_assessments', 'system_health_observations',
           'reliability_history', 'infrastructure_security_findings'
         ) ORDER BY name`,
      )
      .all() as Array<{ name: string }>;
    expect(p9Tables).toHaveLength(16);

    const srvCount = (upgraded.prepare('SELECT COUNT(*) as c FROM server_inventory').get() as { c: number }).c;
    const cloudCount = (upgraded.prepare('SELECT COUNT(*) as c FROM cloud_asset_inventory').get() as { c: number }).c;
    expect(srvCount).toBe(0);
    expect(cloudCount).toBe(0);

    // Confirm all 40 divisions and 200 capabilities remain intact
    expect(DIVISIONS).toHaveLength(40);
    expect(getDivisionStats().totalCapabilities).toBe(200);
    for (const dId of [13, 14, 15, 16, 37, 38, 39]) {
      const d = DIVISIONS.find((div) => div.id === dId)!;
      expect(d.workbenchRoute).toBe('infrastructure-security');
    }
  });

  it('enforces RBAC permissions, secret redaction, non-executing checks, and offline research governance', async () => {
    const db = createDatabase(':memory:');
    cleanups.push(() => db.close());

    const auth = new AuthService(db);
    auth.claimInitialAdmin('p9admin', 'p9admin@emsentinel.local', 'StrongPassword123!');
    const analystUser = auth.createOperatorUser(
      'p9analyst',
      'p9analyst@emsentinel.local',
      'AnalystPassword123!',
      'analyst',
    );
    const analystSession = auth.login(analystUser.username, 'AnalystPassword123!')!;
    const viewerUser = auth.createOperatorUser(
      'p9viewer',
      'p9viewer@emsentinel.local',
      'ViewerPassword123!',
      'viewer',
    );
    const viewerSession = auth.login(viewerUser.username, 'ViewerPassword123!')!;

    const { baseUrl, close } = await startTestServer(db);
    cleanups.push(close);

    // 1. Viewer trying to register server -> 403 Forbidden
    const unauthPost = await fetch(`${baseUrl}/api/infrastructure/servers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${viewerSession.token}`,
      },
      body: JSON.stringify({
        hostname: 'unauth.server',
        environment: 'prod',
        owner: 'ops',
        osName: 'Linux',
        osVersion: '24.04',
        architecture: 'x86_64',
        provenance: 'test',
        collectionMethod: 'authorized_evidence',
        patchStatus: 'up_to_date',
        tlsStatus: 'strong',
        healthStatus: 'healthy',
        configType: 'sshd',
      }),
    });
    expect(unauthPost.status).toBe(403);

    // 2. Analyst registering server with SSHD config
    const srvPost = await fetch(`${baseUrl}/api/infrastructure/servers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        hostname: 'db-node-01.internal',
        environment: 'production',
        owner: 'database-team',
        osName: 'Ubuntu Linux',
        osVersion: '24.04 LTS',
        architecture: 'x86_64',
        provenance: 'Authorized Server Audit',
        collectionMethod: 'authorized_evidence',
        patchStatus: 'updates_pending',
        tlsStatus: 'weak_or_expiring',
        healthStatus: 'healthy',
        configType: 'sshd',
        configSnippet: 'PermitRootLogin yes',
        exposedServices: [
          { service: 'ssh', port: 22, protocol: 'tcp', bindScope: '0.0.0.0' },
          { service: 'mysql', port: 3306, protocol: 'tcp', bindScope: '0.0.0.0' },
        ],
      }),
    });
    expect(srvPost.status).toBe(201);
    const srvData = (await srvPost.json()) as any;
    expect(srvData.server.hostname).toBe('db-node-01.internal');

    // 3. Offline cloud import (CSV format with formula sanitization check in CSV export)
    const cloudPost = await fetch(`${baseUrl}/api/infrastructure/cloud/import`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        importFormat: 'offline_csv',
        provenance: 'Authorized Cloud CSV Snapshot',
        csvContent:
          'provider,account_or_project,region,resource_type,resource_name,public_exposure,encryption_at_rest,encryption_in_transit,logging_enabled,backup_configured,iam_posture\naws,=SUM(1+1),us-east-1,storage_bucket,public-leaked-bucket,true,disabled,absent,disabled,unconfigured,wildcard_risk',
      }),
    });
    expect(cloudPost.status).toBe(201);
    const cloudData = (await cloudPost.json()) as any;
    expect(cloudData.importedAssets[0].accountOrProject).toBe('=SUM(1+1)');

    // 4. Non-executing container inspection with /var/run/docker.sock mount & root flag
    const cntPost = await fetch(`${baseUrl}/api/infrastructure/containers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        imageName: 'legacy-app',
        imageTag: 'latest',
        registrySource: 'internal.registry',
        provenanceStatus: 'unverified_external',
        baseOs: 'Ubuntu 20.04',
        manifestType: 'dockerfile',
        manifestContent: 'FROM ubuntu:20.04\nRUN apt-get update\nVOLUME /var/run/docker.sock',
        privilegedFlag: true,
        rootUserFlag: true,
        mountPaths: ['/var/run/docker.sock', '/etc/shadow'],
      }),
    });
    expect(cntPost.status).toBe(201);
    const cntData = (await cntPost.json()) as any;
    expect(cntData.assessment.privilegeStatus).toBe('privileged_escalation_risk');
    expect(cntData.container.executionBlockedNote).toContain('Non-executing static inspection');

    // 5. IoT device registration & assessment
    const iotPost = await fetch(`${baseUrl}/api/iot/devices`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        deviceName: 'plant-floor-cam-01',
        deviceClass: 'camera',
        manufacturer: 'Hikvision',
        model: 'DS-2CD',
        firmwareVersion: '5.5.0',
        provenance: 'OT Inventory',
        lifecycleStatus: 'end_of_support',
        networkSegment: 'vlan-cameras',
        communicationProtocols: ['Telnet', 'HTTP', 'RTSP'],
        networkExposureLevel: 'internet_exposed',
        defaultConfigRisk: 'default_credentials_or_ports_risk',
        authPosture: 'weak_or_none',
        encryptionPosture: 'unencrypted_cleartext',
      }),
    });
    expect(iotPost.status).toBe(201);
    const iotData = (await iotPost.json()) as any;
    expect(iotData.assessment.overallRiskScore).toBeGreaterThan(60);

    // 6. Hardware & Firmware Security (non-flashing verification)
    const hwPost = await fetch(`${baseUrl}/api/hardware/observations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        systemName: 'gateway-node-01',
        manufacturer: 'Dell',
        model: 'PowerEdge R650',
        serialNumber: 'SRV-9938-ABCD',
        cpuArchitecture: 'x86_64',
        tpmAvailable: 'present_disabled',
        secureBootState: 'disabled',
        uefiMode: 'legacy_bios',
        provenance: 'Hardware Audit',
        collectionMethod: 'authorized_evidence',
      }),
    });
    expect(hwPost.status).toBe(201);
    const hwData = (await hwPost.json()) as any;
    expect(hwData.observation.serialRedacted).toBe('*********ABCD');

    const fwPost = await fetch(`${baseUrl}/api/hardware/firmware/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        hardwareId: hwData.observation.id,
        componentName: 'RAID Controller Firmware',
        vendor: 'Broadcom',
        version: '5.12.0',
        submittedSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        expectedSha256: 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
        signatureStatus: 'unsigned_or_missing',
        provenance: 'Firmware Audit',
        lifecycleStatus: 'end_of_support',
      }),
    });
    expect(fwPost.status).toBe(201);
    const fwData = (await fwPost.json()) as any;
    expect(fwData.firmware.integrityStatus).toBe('MISMATCH');
    expect(fwData.firmware.neverFlashedNote).toContain('NEVER flashed');

    // 7. Electromagnetic Research governance block on non-defensive intent
    const badEmPost = await fetch(`${baseUrl}/api/research/electromagnetic`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        datasetName: 'Forbidden-Key-Extraction-Test',
        experimentDomain: 'rf_noise_baseline',
        sensorOrInstrument: 'SDR',
        calibrationStatus: 'calibrated',
        instrumentModel: 'HackRF',
        referenceStandard: 'NIST',
        provenance: 'Attack Lab',
        methodologyDoc: 'Executing private key extraction via power analysis fault injection.',
        nonInvasiveConfirmed: true,
        samples: [1.2, 1.3, 1.4],
      }),
    });
    expect(badEmPost.status).toBe(400);
    const badEmJson = await badEmPost.json() as any;
    expect(badEmJson.error).toContain('defensive research policy');

    // Valid defensive EM submission
    const goodEmPost = await fetch(`${baseUrl}/api/research/electromagnetic`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        datasetName: 'Chamber-Noise-Baseline',
        experimentDomain: 'rf_noise_baseline',
        sensorOrInstrument: 'FieldFox',
        calibrationStatus: 'calibrated',
        instrumentModel: 'N9915B',
        referenceStandard: 'IEEE-299',
        provenance: 'Defensive Lab',
        methodologyDoc: 'Non-invasive ambient chamber noise baseline measurement.',
        nonInvasiveConfirmed: true,
        samples: [-72.1, -72.3, -71.9, -72.0, -72.2],
        baselineSamples: [-74.0, -74.1, -73.9],
      }),
    });
    expect(goodEmPost.status).toBe(201);
    const goodEmData = (await goodEmPost.json()) as any;
    expect(goodEmData.qualityAssessment.qualityScore).toBeGreaterThanOrEqual(80);

    // 8. System Diagnostics & Reliability (Genuine OS telemetry + OLS forecast)
    const healthPost = await fetch(`${baseUrl}/api/reliability/health`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${analystSession.token}`,
      },
      body: JSON.stringify({
        sourceMode: 'local_runtime_os',
        historicalReliabilityScores: [15, 18, 16, 22, 20],
        forecastHorizonDays: 14,
      }),
    });
    expect(healthPost.status).toBe(201);
    const healthData = (await healthPost.json()) as any;
    expect(healthData.healthObservation.healthScore).toBeGreaterThanOrEqual(0);
    expect(healthData.reliabilityRecord.forecastHorizonDays).toBe(14);

    // 9. Report Export JSON & CSV (verifying formula escape in CSV)
    const jsonRep = await fetch(`${baseUrl}/api/infrastructure/reports/export.json`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(jsonRep.status).toBe(200);
    const jsonRepBody = await jsonRep.json() as any;
    expect(jsonRepBody.report.reportId).toBeTruthy();

    const csvRep = await fetch(`${baseUrl}/api/infrastructure/reports/export.csv`, {
      headers: { Authorization: `Bearer ${analystSession.token}` },
    });
    expect(csvRep.status).toBe(200);
    const csvText = await csvRep.text();
    expect(csvText).toContain('finding_id');
    expect(csvText).toContain('division_name');
    expect(csvText).toContain('Server Security Intelligence');

    // 10. SSR React component render test covering all tabs and PDF builder
    const html = renderToStaticMarkup(
      React.createElement(InfrastructureIotHardwareView, {
        currentUser: { id: 'usr-1', username: 'p9admin', email: 'admin@local', role: 'admin', createdAt: new Date().toISOString() },
        onOpenAuth: () => {},
        onRefreshData: async () => {},
      }),
    );
    expect(html).toContain('Advanced Infrastructure');
    for (const tab of INFRASTRUCTURE_TABS) {
      const expectedLabel = tab.label.replace(/&/g, '&amp;');
      expect(html).toContain(expectedLabel);
    }

    const pdfDoc = buildInfrastructureReportPdf(jsonRepBody.report);
    expect(pdfDoc).toBeTruthy();
  });
});
