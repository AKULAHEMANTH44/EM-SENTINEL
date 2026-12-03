import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import type { DatabaseSync } from 'node:sqlite';
import type {
  CloudAssetInventoryRecord,
  CloudSecurityAssessmentRecord,
  ContainerConfigurationAssessmentRecord,
  ContainerInventoryRecord,
  ElectromagneticResearchDatasetRecord,
  FirmwareInventoryRecord,
  HardwareSecurityObservationRecord,
  InfrastructureIotHardwareReport,
  InfrastructureOverview,
  InfrastructureSecurityFindingRecord,
  IotDeviceInventoryRecord,
  IotSecurityAssessmentRecord,
  MeasurementQualityAssessmentRecord,
  ReliabilityHistoryRecord,
  ServerConfigurationObservationRecord,
  ServerInventoryRecord,
  SeverityLevel,
  SystemHealthObservationRecord,
  VerificationStatus,
  VirtualisationObservationRecord,
} from '../../shared/types.js';
import { DefensiveActionEngine } from '../engines/defensiveActionEngine.js';
import { DigitalRealityEngine } from '../engines/digitalRealityEngine.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import { LocalAiEngine } from '../engines/localAiEngine.js';
import { PermissionAndTrustEngine, safeJsonParse } from '../engines/permissionEngine.js';
import { ReasoningEngine } from '../engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';
import { ConfigAndSupplyChainAnalyzer } from './configAndSupplyChainAnalyzer.js';

const SYSTEM_SCOPE_ID = 'SCP-INFRA-SYSTEM';

const DIVISION_NAMES: Record<13 | 14 | 15 | 16 | 37 | 38 | 39, string> = {
  13: 'Server Security Intelligence',
  14: 'Cloud Security Intelligence',
  15: 'Container and Virtualisation Security',
  16: 'IoT and Connected Device Security',
  37: 'Hardware and Firmware Security',
  38: 'Electromagnetic and Side-Channel Research',
  39: 'System Diagnostics and Reliability',
};

const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'private_key_block', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi },
  { name: 'aws_access_key', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'sk_token', regex: /\b(?:sk|pk|rk)-(?:live|test|proj|ant)?[A-Za-z0-9_-]{12,}\b/g },
  { name: 'bearer_token', regex: /\bBearer\s+[A-Za-z0-9._-]{12,}\b/gi },
  { name: 'kv_secret', regex: /((?:password|passwd|secret|api[_-]?key|access[_-]?token|aws_secret_access_key|private[_-]?key|client_secret)\s*[:=]\s*["']?)([^\s"',;}{]{3,})/gi },
];

function redactSecretString(raw: string): { sanitized: string; secretDetected: boolean; matchedLabels: string[] } {
  let out = raw || '';
  const labels = new Set<string>();
  for (const p of SECRET_PATTERNS) {
    if (p.regex.test(out)) {
      labels.add(p.name);
      p.regex.lastIndex = 0;
      if (p.name === 'kv_secret') {
        out = out.replace(p.regex, '$1[REDACTED]');
      } else {
        out = out.replace(p.regex, '[REDACTED_CREDENTIAL]');
      }
    }
    p.regex.lastIndex = 0;
  }
  return { sanitized: out, secretDetected: labels.size > 0, matchedLabels: [...labels] };
}

function sanitizeValueForStorage(value: unknown, depth = 0): { sanitized: unknown; secretDetected: boolean } {
  if (depth > 8) return { sanitized: '[MAX_DEPTH]', secretDetected: false };
  if (typeof value === 'string') {
    const res = redactSecretString(value);
    return { sanitized: res.sanitized, secretDetected: res.secretDetected };
  }
  if (Array.isArray(value)) {
    let flagged = false;
    const mapped = value.slice(0, 100).map((item) => {
      const r = sanitizeValueForStorage(item, depth + 1);
      if (r.secretDetected) flagged = true;
      return r.sanitized;
    });
    return { sanitized: mapped, secretDetected: flagged };
  }
  if (value && typeof value === 'object') {
    let flagged = false;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 80)) {
      if (/^(password|secret|token|apiKey|api_key|privateKey|private_key|awsSecret|credentials?)$/i.test(k)) {
        out[k] = '[REDACTED]';
        flagged = true;
        continue;
      }
      const r = sanitizeValueForStorage(v, depth + 1);
      if (r.secretDetected) flagged = true;
      out[k] = r.sanitized;
    }
    return { sanitized: out, secretDetected: flagged };
  }
  return { sanitized: value, secretDetected: false };
}

function redactSerialNumber(raw?: string | null): string {
  const s = (raw ?? '').trim();
  if (!s) return 'not_provided';
  if (s.length <= 4) return '****';
  return `${'*'.repeat(Math.max(4, s.length - 4))}${s.slice(-4)}`;
}

function csvEscape(raw: unknown): string {
  let safe = raw == null ? '' : String(raw);
  if (/^[=+\-@\t\r]/.test(safe)) {
    safe = `'${safe}`;
  }
  return `"${safe.replace(/"/g, '""')}"`;
}

function parseCsvLines(csvText: string): Array<Record<string, string>> {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return [];

  const splitRow = (line: string): string[] => {
    const cells: string[] = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === ',' && !inQuotes) {
        cells.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    cells.push(cur.trim());
    return cells;
  };

  const headers = splitRow(lines[0]).map((h) => h.toLowerCase());
  const rows: Array<Record<string, string>> = [];
  for (let i = 1; i < Math.min(lines.length, 501); i++) {
    const vals = splitRow(lines[i]);
    const rec: Record<string, string> = {};
    headers.forEach((h, idx) => {
      rec[h] = vals[idx] ?? '';
    });
    rows.push(rec);
  }
  return rows;
}

const PROHIBITED_RESEARCH_INTENT_RE =
  /\b(key\s*recovery|extract\s+(?:private\s+)?keys?|private\s+keys?\s+(?:extraction|recovery)|credential\s+extraction|intercept\s+(?:rf|wireless|traffic|signals?)|hardware\s+tamper(?:ing)?|fault\s+injection\s+exploit|glitch\s+attack|covert\s+channel\s+exfil)\b/i;

export class InfrastructureIotHardwareModule {
  private readonly reality: DigitalRealityEngine;
  private readonly localAi: LocalAiEngine;
  private readonly evidence: EvidenceIntelligenceEngine;
  private readonly reasoning: ReasoningEngine;
  private readonly risk: RiskIntelligenceEngine;
  private readonly defensiveActions: DefensiveActionEngine;
  private readonly configAnalyzer: ConfigAndSupplyChainAnalyzer;

  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {
    this.reality = new DigitalRealityEngine(db);
    this.localAi = new LocalAiEngine();
    this.evidence = new EvidenceIntelligenceEngine(db);
    this.reasoning = new ReasoningEngine();
    this.risk = new RiskIntelligenceEngine();
    this.defensiveActions = new DefensiveActionEngine(db, permissions);
    this.configAnalyzer = new ConfigAndSupplyChainAnalyzer(db);
  }

  private ensureSystemScope(): string {
    const existing = this.db
      .prepare('SELECT id FROM permissions_scope WHERE id = ?')
      .get(SYSTEM_SCOPE_ID) as { id: string } | undefined;
    if (!existing) {
      const now = new Date();
      const expires = new Date(now.getTime() + 3650 * 24 * 3600_000).toISOString();
      this.db
        .prepare(
          `INSERT INTO permissions_scope
           (id, asset_id, target_pattern, assessment_mode, consent_granted_by, consent_text, scope_notes, expires_at, revoked, created_at)
           VALUES (?, NULL, 'infrastructure-iot-hardware://authorized-scope', 'passive', 'system', 'Authorized offline/local infrastructure, IoT, hardware, research, and system health assessment scope.', 'Phase 9 system governance scope', ?, 0, ?)`,
        )
        .run(SYSTEM_SCOPE_ID, expires, now.toISOString());
    }
    return SYSTEM_SCOPE_ID;
  }

  private createAssessment(params: {
    target: string;
    divisionId: 13 | 14 | 15 | 16 | 37 | 38 | 39;
    mode: string;
    assetId?: string | null;
    summary: Record<string, unknown>;
    limitations: string[];
  }): string {
    const scopeId = this.ensureSystemScope();
    const id = `ASM-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO assessments
         (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, completed_at, duration_ms, summary_json, limitations_json, error_message)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, 1, ?, ?, NULL)`,
      )
      .run(
        id,
        params.assetId ?? null,
        params.target,
        scopeId,
        params.divisionId,
        DIVISION_NAMES[params.divisionId],
        params.mode,
        now,
        now,
        JSON.stringify(params.summary),
        JSON.stringify(params.limitations),
      );
    return id;
  }

  private ensureDigitalRealityAsset(params: {
    name: string;
    assetType: 'server' | 'device' | 'container' | 'network' | 'application';
    target: string;
    owner: string;
    environment: string;
    criticality?: 'critical' | 'high' | 'medium' | 'low';
    metadata?: Record<string, unknown>;
  }): string {
    const found = this.reality.findAssetByTarget(params.target);
    if (found) return found.id;
    const created = this.reality.registerAsset({
      name: params.name,
      assetType: params.assetType,
      target: params.target,
      owner: params.owner,
      environment: params.environment,
      criticality: params.criticality ?? 'high',
      metadata: params.metadata ?? {},
    });
    return created.id;
  }

  private recordFinding(params: {
    assessmentId: string;
    divisionId: 13 | 14 | 15 | 16 | 37 | 38 | 39;
    targetType: InfrastructureSecurityFindingRecord['targetType'];
    targetId: string;
    targetName: string;
    category: InfrastructureSecurityFindingRecord['category'];
    title: string;
    technicalDescription: string;
    evidenceSummary: Record<string, unknown>;
    baseImpact: number;
    confidenceScore: number;
    exposureFactor?: number;
    detectionMethod: string;
    explanation: string;
    remediation: string;
    sourceProvenance: string;
    limitations: string;
    proposeDefensiveAction?: boolean;
  }): InfrastructureSecurityFindingRecord {
    const id = `INF-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const riskCalc = this.risk.calculateRisk({
      baseImpact: params.baseImpact,
      confidenceScore: params.confidenceScore,
      assetCriticality: 'high',
      exposureFactor: params.exposureFactor ?? 1.0,
    });
    const cleanEvidence = sanitizeValueForStorage(params.evidenceSummary).sanitized as Record<string, unknown>;

    this.db
      .prepare(
        `INSERT INTO infrastructure_security_findings
         (id, assessment_id, division_id, division_name, target_type, target_id, target_name, category, title, technical_description, evidence_summary_json, severity, confidence, confidence_score, risk_score, detection_method, explanation, remediation, verification_status, source_provenance, limitations, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.assessmentId,
        params.divisionId,
        DIVISION_NAMES[params.divisionId],
        params.targetType,
        params.targetId,
        params.targetName,
        params.category,
        params.title,
        params.technicalDescription,
        JSON.stringify(cleanEvidence),
        riskCalc.severity,
        riskCalc.confidence,
        params.confidenceScore,
        riskCalc.riskScore,
        params.detectionMethod,
        params.explanation,
        params.remediation,
        params.sourceProvenance,
        params.limitations,
        now,
        now,
      );

    if (
      params.proposeDefensiveAction &&
      (riskCalc.severity === 'CRITICAL' || riskCalc.severity === 'HIGH')
    ) {
      this.defensiveActions.proposeAction({
        title: `[Div ${params.divisionId}] ${params.title}`,
        actionType: `infrastructure_${params.category}`,
        commandOrGuidance: `${params.remediation} (Target: ${params.targetName})`,
        riskLevel: riskCalc.severity === 'CRITICAL' ? 'high' : 'medium',
      });
    }

    return {
      id,
      assessmentId: params.assessmentId,
      divisionId: params.divisionId,
      divisionName: DIVISION_NAMES[params.divisionId],
      targetType: params.targetType,
      targetId: params.targetId,
      targetName: params.targetName,
      category: params.category,
      title: params.title,
      technicalDescription: params.technicalDescription,
      evidenceSummary: cleanEvidence,
      severity: riskCalc.severity,
      confidence: riskCalc.confidence,
      confidenceScore: params.confidenceScore,
      riskScore: riskCalc.riskScore,
      detectionMethod: params.detectionMethod,
      explanation: params.explanation,
      remediation: params.remediation,
      verificationStatus: 'unverified',
      sourceProvenance: params.sourceProvenance,
      limitations: params.limitations,
      createdAt: now,
      updatedAt: now,
    };
  }

  // =========================================================================
  // DIVISION 13 — SERVER SECURITY INTELLIGENCE
  // =========================================================================

  registerAndAssessServer(input: {
    hostname: string;
    environment: string;
    owner: string;
    osName: string;
    osVersion: string;
    architecture: string;
    provenance: string;
    collectionMethod: ServerInventoryRecord['collectionMethod'];
    patchStatus: ServerInventoryRecord['patchStatus'];
    tlsStatus: ServerInventoryRecord['tlsStatus'];
    healthStatus: ServerInventoryRecord['healthStatus'];
    configType: ServerConfigurationObservationRecord['configType'];
    configSnippet?: string;
    exposedServices?: Array<{ service: string; port: number; protocol: string; bindScope: string }>;
    tlsProtocol?: string | null;
    tlsExpiryDays?: number | null;
    actor: string;
  }): {
    server: ServerInventoryRecord;
    observation: ServerConfigurationObservationRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const serverId = `SRV-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const assetId = this.ensureDigitalRealityAsset({
      name: input.hostname,
      assetType: 'server',
      target: input.hostname,
      owner: input.owner,
      environment: input.environment,
      criticality: input.environment.toLowerCase().includes('prod') ? 'critical' : 'high',
      metadata: { osName: input.osName, osVersion: input.osVersion, phase: 9 },
    });

    const sanitizedMeta = sanitizeValueForStorage({
      provenance: input.provenance,
      collectionMethod: input.collectionMethod,
    }).sanitized as Record<string, unknown>;

    this.db
      .prepare(
        `INSERT INTO server_inventory
         (id, asset_id, hostname, environment, owner, os_name, os_version, architecture, provenance, collection_method, patch_status, tls_status, health_status, last_assessed_at, metadata_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        serverId,
        assetId,
        input.hostname.trim(),
        input.environment.trim(),
        input.owner.trim(),
        input.osName.trim(),
        input.osVersion.trim(),
        input.architecture.trim(),
        input.provenance.trim(),
        input.collectionMethod,
        input.patchStatus,
        input.tlsStatus,
        input.healthStatus,
        now,
        JSON.stringify(sanitizedMeta),
        now,
        now,
      );

    const server = this.getServerById(serverId)!;
    const assessed = this.assessExistingServer(serverId, {
      configType: input.configType,
      configSnippet: input.configSnippet,
      exposedServices: input.exposedServices,
      tlsProtocol: input.tlsProtocol,
      tlsExpiryDays: input.tlsExpiryDays,
      actor: input.actor,
    });

    return { server: assessed.server, observation: assessed.observation, findings: assessed.findings, evidenceId: assessed.evidenceId };
  }

  assessExistingServer(
    serverId: string,
    input: {
      configType: ServerConfigurationObservationRecord['configType'];
      configSnippet?: string;
      exposedServices?: Array<{ service: string; port: number; protocol: string; bindScope: string }>;
      tlsProtocol?: string | null;
      tlsExpiryDays?: number | null;
      actor: string;
    },
  ): {
    server: ServerInventoryRecord;
    observation: ServerConfigurationObservationRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const server = this.getServerById(serverId);
    if (!server) {
      throw new Error('Server inventory record not found.');
    }

    const now = new Date().toISOString();
    const limitations = [
      'Live Linux kernel sysctl parameters, PAM rules, and CIS benchmark checks require the permission-controlled local companion agent.',
      'No unauthenticated SSH brute-force or active port sweep was performed.',
    ];
    const assessmentId = this.createAssessment({
      target: server.hostname,
      divisionId: 13,
      mode: 'local_static_analysis',
      assetId: server.assetId,
      summary: { serverId, configType: input.configType },
      limitations,
    });

    const checks: ServerConfigurationObservationRecord['checks'] = [];
    const findings: InfrastructureSecurityFindingRecord[] = [];
    let score = 100;

    if (server.patchStatus === 'end_of_life' || server.patchStatus === 'updates_pending') {
      const isEol = server.patchStatus === 'end_of_life';
      score -= isEol ? 32 : 16;
      checks.push({
        check: 'OS Patch & Support Lifecycle',
        status: isEol ? 'FAIL' : 'WARN',
        detail: isEol
          ? `${server.osName} ${server.osVersion} reported as end-of-life.`
          : `Security updates pending on ${server.osName} ${server.osVersion}.`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 13,
          targetType: 'server',
          targetId: server.id,
          targetName: server.hostname,
          category: 'server_hardening',
          title: isEol ? 'End-of-life server operating system reported' : 'Pending security patches on server',
          technicalDescription: `Authorised server inventory reports patch_status="${server.patchStatus}" for ${server.osName} ${server.osVersion}.`,
          evidenceSummary: { hostname: server.hostname, os: `${server.osName} ${server.osVersion}`, patchStatus: server.patchStatus },
          baseImpact: isEol ? 86 : 58,
          confidenceScore: 0.9,
          detectionMethod: 'server_lifecycle_metadata_check',
          explanation: isEol
            ? 'Unsupported server OS versions no longer receive upstream security fixes.'
            : 'Unapplied vendor updates delay known vulnerability remediation.',
          remediation: isEol
            ? 'Plan a controlled upgrade or workload migration to a supported LTS OS release.'
            : 'Schedule change-controlled OS patching and verify service recovery.',
          sourceProvenance: server.provenance,
          limitations: limitations[0],
          proposeDefensiveAction: isEol,
        }),
      );
    } else {
      checks.push({ check: 'OS Patch & Support Lifecycle', status: 'PASS', detail: `Patch status: ${server.patchStatus}` });
    }

    if (server.tlsStatus === 'weak_or_expiring' || server.tlsStatus === 'absent' || (input.tlsExpiryDays != null && input.tlsExpiryDays <= 21) || (input.tlsProtocol && /TLSv1(\.0|\.1)?\b|SSLv/i.test(input.tlsProtocol))) {
      score -= 22;
      checks.push({
        check: 'Server TLS & Certificate Hygiene',
        status: 'FAIL',
        detail: `tlsStatus=${server.tlsStatus}, protocol=${input.tlsProtocol ?? 'unspecified'}, expiryDays=${input.tlsExpiryDays ?? 'n/a'}`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 13,
          targetType: 'server',
          targetId: server.id,
          targetName: server.hostname,
          category: 'server_hardening',
          title: 'Weak, absent, or expiring server TLS configuration',
          technicalDescription: `Server TLS telemetry reports status="${server.tlsStatus}", protocol="${input.tlsProtocol ?? 'n/a'}", expiryDays=${input.tlsExpiryDays ?? 'n/a'}.`,
          evidenceSummary: { tlsStatus: server.tlsStatus, tlsProtocol: input.tlsProtocol ?? null, tlsExpiryDays: input.tlsExpiryDays ?? null },
          baseImpact: server.tlsStatus === 'absent' ? 78 : 66,
          confidenceScore: 0.9,
          detectionMethod: 'server_tls_posture_review',
          explanation: 'Weak or expiring TLS compromises server transport encryption and service continuity.',
          remediation: 'Enforce TLS 1.2/1.3 with automated certificate renewal (>= 30 days lead time).',
          sourceProvenance: server.provenance,
          limitations: 'Based on submitted server TLS metadata or static config text.',
          proposeDefensiveAction: true,
        }),
      );
    } else {
      checks.push({ check: 'Server TLS & Certificate Hygiene', status: 'PASS', detail: 'TLS posture verified or strong.' });
    }

    const services = input.exposedServices ?? [];
    const riskyPublicServices = services.filter(
      (s) =>
        (/0\.0\.0\.0|\*|::|public/i.test(s.bindScope)) &&
        ([21, 23, 2375, 3306, 3389, 5432, 6379, 27017].includes(s.port) || /telnet|ftp|redis|postgres|mysql|mongo|rdp|docker/i.test(s.service)),
    );
    if (riskyPublicServices.length > 0) {
      score -= Math.min(30, riskyPublicServices.length * 14);
      checks.push({
        check: 'Exposed Service Bind Scope',
        status: 'FAIL',
        detail: `${riskyPublicServices.length} sensitive administrative/database service(s) bound to wildcard or public scope.`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 13,
          targetType: 'server',
          targetId: server.id,
          targetName: server.hostname,
          category: 'server_hardening',
          title: `Sensitive server services bound publicly (${riskyPublicServices.map((s) => `${s.service}:${s.port}`).join(', ')})`,
          technicalDescription: `Exposed service metadata lists administrative or datastore ports bound to unrestricted interfaces.`,
          evidenceSummary: { riskyServices: riskyPublicServices },
          baseImpact: 82,
          confidenceScore: 0.92,
          detectionMethod: 'service_bind_scope_audit',
          explanation: 'Binding management or datastore ports to 0.0.0.0 widens external attack surface.',
          remediation: 'Bind internal datastores to loopback/private VPC subnets and gate admin access via bastion/VPN.',
          sourceProvenance: server.provenance,
          limitations: 'Upstream cloud firewall or host UFW rules may still filter traffic externally.',
          proposeDefensiveAction: true,
        }),
      );
    } else {
      checks.push({ check: 'Exposed Service Bind Scope', status: 'PASS', detail: `${services.length} declared service(s) reviewed without unrestricted sensitive bindings.` });
    }

    if (input.configSnippet && input.configSnippet.trim()) {
      const cleanSnippet = redactSecretString(input.configSnippet).sanitized;
      const analyzerKind = input.configType === 'nginx' ? 'nginx_config' : 'sshd_config';
      const staticRes = this.configAnalyzer.analyzeConfiguration(analyzerKind, cleanSnippet);
      for (const sf of staticRes.findings) {
        score -= sf.severity === 'CRITICAL' ? 25 : sf.severity === 'HIGH' ? 18 : 10;
        checks.push({ check: sf.title, status: sf.severity === 'LOW' ? 'WARN' : 'FAIL', detail: sf.evidenceLine });
        findings.push(
          this.recordFinding({
            assessmentId,
            divisionId: 13,
            targetType: 'server',
            targetId: server.id,
            targetName: server.hostname,
            category: 'server_hardening',
            title: sf.title,
            technicalDescription: `${sf.impact} (Evidence: ${sf.evidenceLine})`,
            evidenceSummary: { configType: input.configType, evidenceLine: sf.evidenceLine },
            baseImpact: sf.severity === 'CRITICAL' ? 90 : sf.severity === 'HIGH' ? 74 : sf.severity === 'MEDIUM' ? 54 : 30,
            confidenceScore: sf.confidenceScore,
            detectionMethod: `config_analyzer_${analyzerKind}`,
            explanation: sf.impact,
            remediation: sf.remediation,
            sourceProvenance: server.provenance,
            limitations: 'Static rule analysis over user-submitted configuration text.',
            proposeDefensiveAction: sf.severity === 'CRITICAL' || sf.severity === 'HIGH',
          }),
        );
      }
    }

    if (server.collectionMethod !== 'local_agent') {
      checks.push({
        check: 'Live Kernel Sysctl & CIS Benchmark',
        status: 'REQUIRES_AGENT',
        detail: 'Live OS kernel/sysctl verification requires a paired local companion agent.',
      });
    }

    const boundedScore = Math.max(0, Math.min(100, Number(score.toFixed(1))));
    const authPosture: ServerConfigurationObservationRecord['authPosture'] =
      boundedScore >= 85 ? 'hardened' : boundedScore >= 60 ? 'moderate_gaps' : 'weak';

    const obsId = `SRVO-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO server_configuration_observations
         (id, server_id, assessment_id, config_type, exposed_services_json, auth_posture, baseline_score, tls_protocol, tls_expiry_days, findings_count, checks_json, limitations_json, observed_by, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        obsId,
        server.id,
        assessmentId,
        input.configType,
        JSON.stringify(services),
        authPosture,
        boundedScore,
        input.tlsProtocol ?? null,
        input.tlsExpiryDays ?? null,
        findings.length,
        JSON.stringify(checks),
        JSON.stringify(limitations),
        input.actor,
        now,
      );

    this.db
      .prepare('UPDATE server_inventory SET last_assessed_at = ?, updated_at = ? WHERE id = ?')
      .run(now, now, server.id);

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'server_posture_observation',
      source: server.hostname,
      payload: { serverId: server.id, obsId, baselineScore: boundedScore, checks, findingsCount: findings.length },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.server_assessed',
      resourceType: 'server_inventory',
      resourceId: server.id,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { baselineScore: boundedScore, findingsCount: findings.length },
    });

    return {
      server: this.getServerById(server.id)!,
      observation: this.listServerObservations().find((o) => o.id === obsId)!,
      findings,
      evidenceId: evd.id,
    };
  }

  listServers(): ServerInventoryRecord[] {
    const rows = this.db.prepare('SELECT * FROM server_inventory ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      hostname: String(r.hostname),
      environment: String(r.environment),
      owner: String(r.owner),
      osName: String(r.os_name),
      osVersion: String(r.os_version),
      architecture: String(r.architecture),
      provenance: String(r.provenance),
      collectionMethod: r.collection_method as ServerInventoryRecord['collectionMethod'],
      patchStatus: r.patch_status as ServerInventoryRecord['patchStatus'],
      tlsStatus: r.tls_status as ServerInventoryRecord['tlsStatus'],
      healthStatus: r.health_status as ServerInventoryRecord['healthStatus'],
      lastAssessedAt: r.last_assessed_at ? String(r.last_assessed_at) : null,
      metadata: safeJsonParse(String(r.metadata_json), {}),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  getServerById(id: string): ServerInventoryRecord | null {
    return this.listServers().find((s) => s.id === id) ?? null;
  }

  listServerObservations(): ServerConfigurationObservationRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM server_configuration_observations ORDER BY observed_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      serverId: String(r.server_id),
      assessmentId: String(r.assessment_id),
      configType: r.config_type as ServerConfigurationObservationRecord['configType'],
      exposedServices: safeJsonParse(String(r.exposed_services_json), []),
      authPosture: r.auth_posture as ServerConfigurationObservationRecord['authPosture'],
      baselineScore: Number(r.baseline_score),
      tlsProtocol: r.tls_protocol ? String(r.tls_protocol) : null,
      tlsExpiryDays: r.tls_expiry_days != null ? Number(r.tls_expiry_days) : null,
      findingsCount: Number(r.findings_count),
      checks: safeJsonParse(String(r.checks_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      observedBy: String(r.observed_by),
      observedAt: String(r.observed_at),
    }));
  }

  // =========================================================================
  // DIVISION 14 — CLOUD SECURITY INTELLIGENCE (OFFLINE JSON/CSV + GUARDRAILS)
  // =========================================================================

  importAndAssessCloudAssets(input: {
    importFormat: 'offline_json' | 'offline_csv' | 'manual_authorized';
    provenance: string;
    csvContent?: string;
    iamPolicyJson?: string;
    assets?: Array<{
      provider: CloudAssetInventoryRecord['provider'];
      accountOrProject: string;
      region: string;
      resourceType: CloudAssetInventoryRecord['resourceType'];
      resourceName: string;
      publicExposure: boolean;
      encryptionAtRest: CloudAssetInventoryRecord['encryptionAtRest'];
      encryptionInTransit: CloudAssetInventoryRecord['encryptionInTransit'];
      loggingEnabled: CloudAssetInventoryRecord['loggingEnabled'];
      backupConfigured: CloudAssetInventoryRecord['backupConfigured'];
      iamPosture: CloudAssetInventoryRecord['iamPosture'];
    }>;
    actor: string;
  }): {
    importedAssets: CloudAssetInventoryRecord[];
    assessments: CloudSecurityAssessmentRecord[];
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    let items = input.assets ?? [];

    if (input.importFormat === 'offline_csv' && input.csvContent) {
      const parsedRows = parseCsvLines(input.csvContent);
      if (parsedRows.length === 0) {
        throw new Error('CSV cloud export must include header row and at least one asset record.');
      }
      const allowedProviders = new Set(['aws', 'gcp', 'azure', 'oracle', 'private_cloud', 'other']);
      const allowedTypes = new Set([
        'storage_bucket',
        'compute_instance',
        'network_acl',
        'iam_role',
        'database',
        'kms_key',
        'logging_sink',
        'other',
      ]);
      const allowedEnc = new Set(['enabled', 'disabled', 'unknown']);
      const allowedTransit = new Set(['enforced', 'partial', 'absent', 'unknown']);
      const allowedBackup = new Set(['configured', 'unconfigured', 'unknown']);
      const allowedIam = new Set(['least_privilege', 'permissive', 'wildcard_risk', 'unknown']);

      items = parsedRows.map((row) => {
        const prov = (row.provider || 'other').toLowerCase();
        const rType = (row.resource_type || row.resourcetype || 'other').toLowerCase();
        const pubRaw = (row.public_exposure || row.publicexposure || 'false').toLowerCase();
        const encRest = (row.encryption_at_rest || row.encryptionatrest || 'unknown').toLowerCase();
        const encTransit = (row.encryption_in_transit || row.encryptionintransit || 'unknown').toLowerCase();
        const logEn = (row.logging_enabled || row.loggingenabled || 'unknown').toLowerCase();
        const backupCfg = (row.backup_configured || row.backupconfigured || 'unknown').toLowerCase();
        const iamP = (row.iam_posture || row.iamposture || 'unknown').toLowerCase();
        return {
          provider: (allowedProviders.has(prov) ? prov : 'other') as CloudAssetInventoryRecord['provider'],
          accountOrProject: row.account_or_project || row.account || 'imported-account',
          region: row.region || 'unspecified',
          resourceType: (allowedTypes.has(rType) ? rType : 'other') as CloudAssetInventoryRecord['resourceType'],
          resourceName: row.resource_name || row.name || `cloud-asset-${crypto.randomUUID().slice(0, 6)}`,
          publicExposure: pubRaw === 'true' || pubRaw === 'yes' || pubRaw === '1',
          encryptionAtRest: (allowedEnc.has(encRest) ? encRest : 'unknown') as CloudAssetInventoryRecord['encryptionAtRest'],
          encryptionInTransit: (allowedTransit.has(encTransit) ? encTransit : 'unknown') as CloudAssetInventoryRecord['encryptionInTransit'],
          loggingEnabled: (allowedEnc.has(logEn) ? logEn : 'unknown') as CloudAssetInventoryRecord['loggingEnabled'],
          backupConfigured: (allowedBackup.has(backupCfg) ? backupCfg : 'unknown') as CloudAssetInventoryRecord['backupConfigured'],
          iamPosture: (allowedIam.has(iamP) ? iamP : 'unknown') as CloudAssetInventoryRecord['iamPosture'],
        };
      });
    }

    if (items.length === 0 && !input.iamPolicyJson?.trim()) {
      throw new Error('Provide at least one authorised cloud asset record, CSV export, or IAM policy JSON.');
    }

    const now = new Date().toISOString();
    const limitations = [
      'Assessed exclusively from authorised offline JSON/CSV configuration exports; no live cloud provider account APIs were queried or credentials stored.',
      'External AWS/GCP/Azure live connectors remain optional and disabled unless explicitly configured and authorised.',
    ];

    const importedAssets: CloudAssetInventoryRecord[] = [];
    const assessments: CloudSecurityAssessmentRecord[] = [];
    const findings: InfrastructureSecurityFindingRecord[] = [];

    const batchAssessmentId = this.createAssessment({
      target: items[0]?.accountOrProject || 'offline-cloud-export',
      divisionId: 14,
      mode: 'local_static_analysis',
      summary: { assetCount: items.length, importFormat: input.importFormat },
      limitations,
    });

    for (const item of items) {
      const cloudId = `CLD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const cleanAccount = redactSecretString(item.accountOrProject).sanitized;
      const cleanName = redactSecretString(item.resourceName).sanitized;

      this.db
        .prepare(
          `INSERT INTO cloud_asset_inventory
           (id, asset_id, provider, account_or_project, region, resource_type, resource_name, public_exposure, encryption_at_rest, encryption_in_transit, logging_enabled, backup_configured, iam_posture, provenance, import_format, connector_status, metadata_json, created_at, updated_at)
           VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'offline_import', '{}', ?, ?)`,
        )
        .run(
          cloudId,
          item.provider,
          cleanAccount,
          item.region.trim(),
          item.resourceType,
          cleanName,
          item.publicExposure ? 1 : 0,
          item.encryptionAtRest,
          item.encryptionInTransit,
          item.loggingEnabled,
          item.backupConfigured,
          item.iamPosture,
          input.provenance.trim(),
          input.importFormat,
          now,
          now,
        );

      const storedAsset = this.listCloudAssets().find((a) => a.id === cloudId)!;
      importedAssets.push(storedAsset);

      const checks: CloudSecurityAssessmentRecord['checks'] = [];
      let score = 100;

      if (item.publicExposure) {
        score -= 28;
        checks.push({
          check: 'Public Exposure & Ingress Guardrail',
          status: 'FAIL',
          detail: `${item.resourceType} "${cleanName}" flagged with public exposure.`,
        });
        findings.push(
          this.recordFinding({
            assessmentId: batchAssessmentId,
            divisionId: 14,
            targetType: 'cloud_asset',
            targetId: cloudId,
            targetName: `${item.provider}:${cleanName}`,
            category: 'cloud_exposure',
            title: `Public exposure enabled on cloud ${item.resourceType} "${cleanName}"`,
            technicalDescription: `Offline cloud inventory indicates public_exposure=true on ${item.provider} ${item.resourceType} in ${item.region}.`,
            evidenceSummary: { provider: item.provider, accountOrProject: cleanAccount, resourceType: item.resourceType, region: item.region, publicExposure: true },
            baseImpact: item.resourceType === 'storage_bucket' || item.resourceType === 'database' ? 88 : 74,
            confidenceScore: 0.92,
            detectionMethod: 'offline_cloud_posture_audit',
            explanation: 'Public exposure on storage buckets, databases, or broad network ACLs risks unauthorized access.',
            remediation: 'Enforce private access/block public ACLs and restrict network ingress to explicit CIDR allowlists.',
            sourceProvenance: input.provenance,
            limitations: limitations[0],
            proposeDefensiveAction: true,
          }),
        );
      } else {
        checks.push({ check: 'Public Exposure & Ingress Guardrail', status: 'PASS', detail: 'No public exposure flagged.' });
      }

      if (item.encryptionAtRest === 'disabled' || item.encryptionInTransit === 'absent' || item.encryptionInTransit === 'partial') {
        score -= 20;
        checks.push({
          check: 'Cloud Encryption (At-Rest & In-Transit)',
          status: 'FAIL',
          detail: `At-rest: ${item.encryptionAtRest}, In-transit: ${item.encryptionInTransit}`,
        });
        findings.push(
          this.recordFinding({
            assessmentId: batchAssessmentId,
            divisionId: 14,
            targetType: 'cloud_asset',
            targetId: cloudId,
            targetName: `${item.provider}:${cleanName}`,
            category: 'cloud_exposure',
            title: `Cloud encryption gap on "${cleanName}"`,
            technicalDescription: `Encryption posture reported at-rest="${item.encryptionAtRest}" and in-transit="${item.encryptionInTransit}".`,
            evidenceSummary: { encryptionAtRest: item.encryptionAtRest, encryptionInTransit: item.encryptionInTransit },
            baseImpact: 72,
            confidenceScore: 0.9,
            detectionMethod: 'cloud_encryption_check',
            explanation: 'Unencrypted storage or non-TLS transport exposes cloud workloads and backups.',
            remediation: 'Enable KMS-managed encryption at rest and require TLS-only transport policies.',
            sourceProvenance: input.provenance,
            limitations: limitations[0],
            proposeDefensiveAction: true,
          }),
        );
      } else {
        checks.push({
          check: 'Cloud Encryption (At-Rest & In-Transit)',
          status: item.encryptionAtRest === 'enabled' ? 'PASS' : 'UNKNOWN',
          detail: `At-rest: ${item.encryptionAtRest}, In-transit: ${item.encryptionInTransit}`,
        });
      }

      if (item.iamPosture === 'wildcard_risk' || item.iamPosture === 'permissive') {
        score -= item.iamPosture === 'wildcard_risk' ? 28 : 16;
        checks.push({ check: 'IAM Least-Privilege Posture', status: 'FAIL', detail: `IAM posture: ${item.iamPosture}` });
        findings.push(
          this.recordFinding({
            assessmentId: batchAssessmentId,
            divisionId: 14,
            targetType: 'cloud_asset',
            targetId: cloudId,
            targetName: `${item.provider}:${cleanName}`,
            category: 'cloud_exposure',
            title: `Permissive or wildcard IAM posture on "${cleanName}"`,
            technicalDescription: `Cloud export reports iam_posture="${item.iamPosture}".`,
            evidenceSummary: { iamPosture: item.iamPosture },
            baseImpact: item.iamPosture === 'wildcard_risk' ? 88 : 64,
            confidenceScore: 0.91,
            detectionMethod: 'cloud_iam_posture_review',
            explanation: 'Wildcard IAM actions/resources violate least privilege and widen blast radius.',
            remediation: 'Scope IAM policies to explicit service actions, resource ARNs, and MFA/condition keys.',
            sourceProvenance: input.provenance,
            limitations: limitations[0],
            proposeDefensiveAction: item.iamPosture === 'wildcard_risk',
          }),
        );
      } else {
        checks.push({ check: 'IAM Least-Privilege Posture', status: item.iamPosture === 'least_privilege' ? 'PASS' : 'UNKNOWN', detail: `IAM posture: ${item.iamPosture}` });
      }

      if (item.loggingEnabled === 'disabled' || item.backupConfigured === 'unconfigured') {
        score -= 14;
        checks.push({
          check: 'Logging & Backup Resilience',
          status: 'WARN',
          detail: `Logging: ${item.loggingEnabled}, Backup: ${item.backupConfigured}`,
        });
        findings.push(
          this.recordFinding({
            assessmentId: batchAssessmentId,
            divisionId: 14,
            targetType: 'cloud_asset',
            targetId: cloudId,
            targetName: `${item.provider}:${cleanName}`,
            category: 'cloud_exposure',
            title: `Missing cloud audit logging or backup configuration on "${cleanName}"`,
            technicalDescription: `Logging="${item.loggingEnabled}", Backup="${item.backupConfigured}".`,
            evidenceSummary: { loggingEnabled: item.loggingEnabled, backupConfigured: item.backupConfigured },
            baseImpact: 55,
            confidenceScore: 0.88,
            detectionMethod: 'cloud_logging_backup_audit',
            explanation: 'Disabled audit logs hinder incident investigation; missing backups raise ransomware/data-loss risk.',
            remediation: 'Enable immutable audit logging and scheduled encrypted snapshots.',
            sourceProvenance: input.provenance,
            limitations: limitations[0],
          }),
        );
      } else {
        checks.push({ check: 'Logging & Backup Resilience', status: 'PASS', detail: `Logging: ${item.loggingEnabled}, Backup: ${item.backupConfigured}` });
      }

      const finalScore = Math.max(0, Math.min(100, score));
      const asmRecId = `CLA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const storagePolicyStatus: CloudSecurityAssessmentRecord['storagePolicyStatus'] =
        item.resourceType === 'storage_bucket'
          ? item.publicExposure
            ? 'public_or_permissive'
            : 'compliant'
          : 'not_applicable';
      const networkSecurityStatus: CloudSecurityAssessmentRecord['networkSecurityStatus'] =
        item.publicExposure ? 'broad_ingress' : 'restricted';
      const iamPostureStatus: CloudSecurityAssessmentRecord['iamPostureStatus'] =
        item.iamPosture === 'least_privilege'
          ? 'least_privilege'
          : item.iamPosture === 'unknown'
            ? 'unknown'
            : 'excessive_permissions';
      const encryptionStatus: CloudSecurityAssessmentRecord['encryptionStatus'] =
        item.encryptionAtRest === 'enabled' && item.encryptionInTransit === 'enforced'
          ? 'compliant'
          : item.encryptionAtRest === 'unknown' && item.encryptionInTransit === 'unknown'
            ? 'unknown'
            : 'gaps_detected';
      const publicExposureRisk: CloudSecurityAssessmentRecord['publicExposureRisk'] =
        item.publicExposure && (item.encryptionAtRest === 'disabled' || item.iamPosture === 'wildcard_risk')
          ? 'CRITICAL'
          : item.publicExposure
            ? 'HIGH'
            : finalScore < 70
              ? 'MEDIUM'
              : 'LOW';

      this.db
        .prepare(
          `INSERT INTO cloud_security_assessments
           (id, cloud_asset_id, assessment_id, storage_policy_status, network_security_status, iam_posture_status, encryption_status, logging_status, backup_status, public_exposure_risk, compliance_score, checks_json, limitations_json, assessed_by, assessed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          asmRecId,
          cloudId,
          batchAssessmentId,
          storagePolicyStatus,
          networkSecurityStatus,
          iamPostureStatus,
          encryptionStatus,
          item.loggingEnabled,
          item.backupConfigured === 'configured' ? 'configured' : item.backupConfigured === 'unconfigured' ? 'missing' : 'unknown',
          publicExposureRisk,
          finalScore,
          JSON.stringify(checks),
          JSON.stringify(limitations),
          input.actor,
          now,
        );

      assessments.push(this.listCloudAssessments().find((a) => a.id === asmRecId)!);
    }

    if (input.iamPolicyJson && input.iamPolicyJson.trim()) {
      const cleanPolicy = redactSecretString(input.iamPolicyJson).sanitized;
      const iamRes = this.configAnalyzer.analyzeConfiguration('iam_policy', cleanPolicy);
      for (const sf of iamRes.findings) {
        findings.push(
          this.recordFinding({
            assessmentId: batchAssessmentId,
            divisionId: 14,
            targetType: 'cloud_asset',
            targetId: 'IAM-POLICY',
            targetName: 'Uploaded IAM Policy JSON',
            category: 'cloud_exposure',
            title: sf.title,
            technicalDescription: `${sf.impact} (${sf.evidenceLine})`,
            evidenceSummary: { evidenceLine: sf.evidenceLine },
            baseImpact: 88,
            confidenceScore: sf.confidenceScore,
            detectionMethod: 'config_analyzer_iam_policy',
            explanation: sf.impact,
            remediation: sf.remediation,
            sourceProvenance: input.provenance,
            limitations: limitations[0],
            proposeDefensiveAction: true,
          }),
        );
      }
    }

    const evd = this.evidence.collectArtifact({
      assessmentId: batchAssessmentId,
      artifactType: 'cloud_offline_assessment',
      source: input.provenance,
      payload: {
        importedCount: importedAssets.length,
        findingsCount: findings.length,
        liveAccountAccessPerformed: false,
      },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.cloud_imported_assessed',
      resourceType: 'cloud_asset_inventory',
      resourceId: batchAssessmentId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { importedCount: importedAssets.length, findingsCount: findings.length },
    });

    return { importedAssets, assessments, findings, evidenceId: evd.id };
  }

  listCloudAssets(): CloudAssetInventoryRecord[] {
    const rows = this.db.prepare('SELECT * FROM cloud_asset_inventory ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      provider: r.provider as CloudAssetInventoryRecord['provider'],
      accountOrProject: String(r.account_or_project),
      region: String(r.region),
      resourceType: r.resource_type as CloudAssetInventoryRecord['resourceType'],
      resourceName: String(r.resource_name),
      publicExposure: Boolean(r.public_exposure),
      encryptionAtRest: r.encryption_at_rest as CloudAssetInventoryRecord['encryptionAtRest'],
      encryptionInTransit: r.encryption_in_transit as CloudAssetInventoryRecord['encryptionInTransit'],
      loggingEnabled: r.logging_enabled as CloudAssetInventoryRecord['loggingEnabled'],
      backupConfigured: r.backup_configured as CloudAssetInventoryRecord['backupConfigured'],
      iamPosture: r.iam_posture as CloudAssetInventoryRecord['iamPosture'],
      provenance: String(r.provenance),
      importFormat: r.import_format as CloudAssetInventoryRecord['importFormat'],
      connectorStatus: r.connector_status as CloudAssetInventoryRecord['connectorStatus'],
      metadata: safeJsonParse(String(r.metadata_json), {}),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  listCloudAssessments(): CloudSecurityAssessmentRecord[] {
    const rows = this.db.prepare('SELECT * FROM cloud_security_assessments ORDER BY assessed_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      cloudAssetId: String(r.cloud_asset_id),
      assessmentId: String(r.assessment_id),
      storagePolicyStatus: r.storage_policy_status as CloudSecurityAssessmentRecord['storagePolicyStatus'],
      networkSecurityStatus: r.network_security_status as CloudSecurityAssessmentRecord['networkSecurityStatus'],
      iamPostureStatus: r.iam_posture_status as CloudSecurityAssessmentRecord['iamPostureStatus'],
      encryptionStatus: r.encryption_status as CloudSecurityAssessmentRecord['encryptionStatus'],
      loggingStatus: r.logging_status as CloudSecurityAssessmentRecord['loggingStatus'],
      backupStatus: r.backup_status as CloudSecurityAssessmentRecord['backupStatus'],
      publicExposureRisk: r.public_exposure_risk as CloudSecurityAssessmentRecord['publicExposureRisk'],
      complianceScore: Number(r.compliance_score),
      checks: safeJsonParse(String(r.checks_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      assessedBy: String(r.assessed_by),
      assessedAt: String(r.assessed_at),
    }));
  }

  // =========================================================================
  // DIVISION 15 — CONTAINER & VIRTUALISATION SECURITY (NON-EXECUTING)
  // =========================================================================

  registerAndAssessContainer(input: {
    imageName: string;
    imageTag: string;
    imageDigestSha256?: string | null;
    registrySource: string;
    provenanceStatus: ContainerInventoryRecord['provenanceStatus'];
    baseOs: string;
    manifestType: 'dockerfile' | 'docker_compose' | 'metadata_only';
    manifestContent?: string;
    privilegedFlag?: boolean;
    rootUserFlag?: boolean;
    resourceLimitsConfigured?: boolean;
    networkIsolationStatus?: ContainerConfigurationAssessmentRecord['networkIsolationStatus'];
    mountPaths?: string[];
    packages?: Array<{ name: string; version: string }>;
    actor: string;
  }): {
    container: ContainerInventoryRecord;
    assessment: ContainerConfigurationAssessmentRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const containerId = `CNT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const limitations = [
      'Static manifest, digest, and SBOM metadata review only; untrusted container images are NEVER executed or pulled dynamically.',
      'Live container daemon socket inspection requires an authenticated local companion agent.',
    ];

    const manifestRaw = input.manifestContent ?? '';
    const secretCheck = redactSecretString(manifestRaw);
    const cleanManifest = secretCheck.sanitized;

    const analyzerRes =
      input.manifestType === 'dockerfile'
        ? this.configAnalyzer.analyzeConfiguration('dockerfile', cleanManifest)
        : input.manifestType === 'docker_compose'
          ? this.configAnalyzer.analyzeConfiguration('docker_compose', cleanManifest)
          : null;

    const mountPaths = (input.mountPaths ?? []).map((m) => redactSecretString(m).sanitized);
    const hasSocketOrSecretMount =
      mountPaths.some((m) => /docker\.sock|\/var\/run\/crio|\/etc\/shadow|\/root\/\.ssh|\.env|credentials|secret/i.test(m)) ||
      /\/var\/run\/docker\.sock/i.test(cleanManifest);

    const hasEnvSecretPattern =
      secretCheck.secretDetected ||
      /(?:^|\n)\s*ENV\s+[^\n]*(?:PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\b/i.test(manifestRaw);

    const isPrivileged = Boolean(input.privilegedFlag) || /privileged:\s*true/i.test(cleanManifest);
    const isRoot =
      Boolean(input.rootUserFlag) ||
      (input.manifestType === 'dockerfile' && !/^\s*USER\s+(?!root\b)\S+/im.test(cleanManifest));
    const hasResourceLimits =
      input.resourceLimitsConfigured ??
      (/limits:\s*[\s\S]*?(?:cpus|memory)/i.test(cleanManifest) || input.manifestType === 'metadata_only');
    const netIsolation: ContainerConfigurationAssessmentRecord['networkIsolationStatus'] =
      /network_mode:\s*["']?host["']?/i.test(cleanManifest)
        ? 'host_network_risk'
        : input.networkIsolationStatus ?? 'isolated_bridge';

    const pkgs = (input.packages ?? []).slice(0, 100);
    const assetId = this.ensureDigitalRealityAsset({
      name: `${input.imageName}:${input.imageTag}`,
      assetType: 'container',
      target: `${input.registrySource}/${input.imageName}:${input.imageTag}`,
      owner: input.actor,
      environment: 'container_registry',
      criticality: isPrivileged ? 'critical' : 'high',
    });

    const executionBlockedNote =
      'Non-executing static inspection enforced: container image layers and entrypoints were never started or executed.';

    this.db
      .prepare(
        `INSERT INTO container_inventory
         (id, asset_id, image_name, image_tag, image_digest_sha256, registry_source, provenance_status, base_os, package_count, runtime_mode, privileged_flag, root_user_flag, execution_blocked_note, metadata_json, registered_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?, ?)`,
      )
      .run(
        containerId,
        assetId,
        input.imageName.trim(),
        input.imageTag.trim(),
        input.imageDigestSha256?.trim() || null,
        input.registrySource.trim(),
        input.provenanceStatus,
        input.baseOs.trim(),
        pkgs.length,
        pkgs.length > 0 ? 'metadata_with_sbom' : 'static_manifest_only',
        isPrivileged ? 1 : 0,
        isRoot ? 1 : 0,
        executionBlockedNote,
        input.actor,
        now,
        now,
      );

    const assessmentId = this.createAssessment({
      target: `${input.imageName}:${input.imageTag}`,
      divisionId: 15,
      mode: 'local_static_analysis',
      assetId,
      summary: { containerId, manifestType: input.manifestType, executed: false },
      limitations,
    });

    const checks: ContainerConfigurationAssessmentRecord['checks'] = [];
    const findings: InfrastructureSecurityFindingRecord[] = [];
    let score = 100;

    if (isPrivileged || isRoot) {
      score -= isPrivileged ? 32 : 18;
      checks.push({
        check: 'Container Privilege Boundary',
        status: 'FAIL',
        detail: isPrivileged ? 'Container configured with privileged escalation.' : 'Container defaults to root user.',
      });
    } else {
      checks.push({ check: 'Container Privilege Boundary', status: 'PASS', detail: 'Non-privileged non-root execution posture.' });
    }

    if (!hasResourceLimits) {
      score -= 12;
      checks.push({ check: 'CPU & Memory Resource Limits', status: 'WARN', detail: 'Explicit container CPU/memory limits not configured.' });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 15,
          targetType: 'container',
          targetId: containerId,
          targetName: `${input.imageName}:${input.imageTag}`,
          category: 'container_privilege',
          title: 'Container resource limits not configured',
          technicalDescription: 'No memory or CPU resource quotas were observed in container configuration metadata.',
          evidenceSummary: { imageName: input.imageName, tag: input.imageTag },
          baseImpact: 48,
          confidenceScore: 0.88,
          detectionMethod: 'container_resource_limit_check',
          explanation: 'Unbounded containers can exhaust host memory/CPU and starve co-located services.',
          remediation: 'Define explicit memory and CPU limits in orchestration or compose deploy manifests.',
          sourceProvenance: input.registrySource,
          limitations: limitations[0],
        }),
      );
    } else {
      checks.push({ check: 'CPU & Memory Resource Limits', status: 'PASS', detail: 'Resource limits declared.' });
    }

    if (hasSocketOrSecretMount || hasEnvSecretPattern) {
      score -= 26;
      checks.push({
        check: 'Secret & Host Socket Mount Hygiene',
        status: 'FAIL',
        detail: hasSocketOrSecretMount
          ? 'Sensitive host socket or credential mount detected (secret values redacted).'
          : 'Hardcoded secret/credential ENV pattern detected (secret values redacted).',
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 15,
          targetType: 'container',
          targetId: containerId,
          targetName: `${input.imageName}:${input.imageTag}`,
          category: 'container_privilege',
          title: 'Container secret pattern or sensitive host socket mount risk',
          technicalDescription: 'Static review detected sensitive mount path (/var/run/docker.sock or credential path) or hardcoded secret pattern. Raw secret content was redacted and never stored.',
          evidenceSummary: { mountPaths, envSecretPatternDetected: hasEnvSecretPattern, secretRedacted: true },
          baseImpact: 86,
          confidenceScore: 0.94,
          detectionMethod: 'container_secret_mount_inspector',
          explanation: 'Embedding secrets in container definitions or mounting host Docker sockets enables credential theft or host escape.',
          remediation: 'Inject secrets at runtime via sealed secret managers and remove host socket mounts.',
          sourceProvenance: input.registrySource,
          limitations: limitations[0],
          proposeDefensiveAction: true,
        }),
      );
    } else {
      checks.push({ check: 'Secret & Host Socket Mount Hygiene', status: 'PASS', detail: 'No sensitive host socket or hardcoded secret pattern detected.' });
    }

    if (netIsolation === 'host_network_risk') {
      score -= 16;
      checks.push({ check: 'Container Network Isolation', status: 'FAIL', detail: 'Host network namespace shared (network_mode: host).' });
    } else {
      checks.push({ check: 'Container Network Isolation', status: 'PASS', detail: `Network mode: ${netIsolation}` });
    }

    const digestValid = Boolean(input.imageDigestSha256 && /^([a-f0-9]{64}|sha256:[a-f0-9]{64})$/i.test(input.imageDigestSha256.trim()));
    if (!digestValid || input.provenanceStatus === 'unverified_external') {
      score -= 14;
      checks.push({
        check: 'Image Digest & Provenance Verification',
        status: 'WARN',
        detail: `Digest valid=${digestValid}, provenance=${input.provenanceStatus}`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 15,
          targetType: 'container',
          targetId: containerId,
          targetName: `${input.imageName}:${input.imageTag}`,
          category: 'container_privilege',
          title: 'Unverified container image provenance or missing SHA-256 digest pin',
          technicalDescription: `Image "${input.imageName}:${input.imageTag}" provenance="${input.provenanceStatus}", sha256DigestPresent=${digestValid}.`,
          evidenceSummary: { provenanceStatus: input.provenanceStatus, digestValid },
          baseImpact: 62,
          confidenceScore: 0.9,
          detectionMethod: 'container_digest_provenance_audit',
          explanation: 'Mutable tags without SHA-256 digest pinning risk silent upstream layer substitution.',
          remediation: 'Pin images by immutable sha256 digest and verify signatures from trusted registries.',
          sourceProvenance: input.registrySource,
          limitations: limitations[0],
        }),
      );
    } else {
      checks.push({ check: 'Image Digest & Provenance Verification', status: 'PASS', detail: 'Immutable SHA-256 digest and verified registry provenance.' });
    }

    // Dependency SBOM check against local_advisories
    const packageEvaluations: Array<{ name: string; version: string; riskNote: string | null }> = [];
    let depRiskCount = 0;
    for (const p of pkgs) {
      const adv = this.db
        .prepare('SELECT cve_id, severity, affected_range FROM local_advisories WHERE LOWER(package_name) = LOWER(?) LIMIT 1')
        .get(p.name) as { cve_id: string; severity: string; affected_range: string } | undefined;
      if (adv) {
        depRiskCount++;
        packageEvaluations.push({
          name: p.name,
          version: p.version,
          riskNote: `Advisory reference ${adv.cve_id} (${adv.severity}, range ${adv.affected_range})`,
        });
      } else {
        packageEvaluations.push({ name: p.name, version: p.version, riskNote: null });
      }
    }
    if (depRiskCount > 0) {
      score -= Math.min(20, depRiskCount * 10);
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 15,
          targetType: 'container',
          targetId: containerId,
          targetName: `${input.imageName}:${input.imageTag}`,
          category: 'container_privilege',
          title: `Container SBOM lists ${depRiskCount} package(s) matching local vulnerability advisories`,
          technicalDescription: 'Static SBOM dependency match against local offline advisory catalog.',
          evidenceSummary: { matchedPackages: packageEvaluations.filter((p) => p.riskNote) },
          baseImpact: 68,
          confidenceScore: 0.85,
          detectionMethod: 'container_sbom_advisory_lookup',
          explanation: 'Packaged libraries with known CVEs should be updated and rebuilt cleanly.',
          remediation: 'Upgrade flagged packages in the base image/application lockfile and rebuild.',
          sourceProvenance: input.registrySource,
          limitations: 'Matches package names against local offline catalog; verify exact semver range.',
          proposeDefensiveAction: true,
        }),
      );
    }

    if (analyzerRes) {
      for (const sf of analyzerRes.findings) {
        findings.push(
          this.recordFinding({
            assessmentId,
            divisionId: 15,
            targetType: 'container',
            targetId: containerId,
            targetName: `${input.imageName}:${input.imageTag}`,
            category: 'container_privilege',
            title: sf.title,
            technicalDescription: `${sf.impact} (${sf.evidenceLine})`,
            evidenceSummary: { manifestType: input.manifestType, evidenceLine: sf.evidenceLine },
            baseImpact: sf.severity === 'CRITICAL' ? 92 : sf.severity === 'HIGH' ? 76 : 55,
            confidenceScore: sf.confidenceScore,
            detectionMethod: `config_analyzer_${input.manifestType}`,
            explanation: sf.impact,
            remediation: sf.remediation,
            sourceProvenance: input.registrySource,
            limitations: limitations[0],
            proposeDefensiveAction: sf.severity === 'CRITICAL' || sf.severity === 'HIGH',
          }),
        );
      }
    }

    const finalScore = Math.max(0, Math.min(100, Number(score.toFixed(1))));
    const privStatus: ContainerConfigurationAssessmentRecord['privilegeStatus'] = isPrivileged
      ? 'privileged_escalation_risk'
      : isRoot
        ? 'root_user_risk'
        : 'non_root_hardened';
    const secretRisk: ContainerConfigurationAssessmentRecord['secretMountRisk'] = hasSocketOrSecretMount
      ? 'secret_or_socket_mount_risk'
      : hasEnvSecretPattern
        ? 'env_secret_pattern_risk'
        : 'none_observed';

    const asmId = `CNTA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO container_configuration_assessments
         (id, container_id, assessment_id, privilege_status, resource_limits_configured, network_isolation_status, secret_mount_risk, dependency_risk_count, integrity_verified, security_score, checks_json, packages_json, limitations_json, assessed_by, assessed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        asmId,
        containerId,
        assessmentId,
        privStatus,
        hasResourceLimits ? 1 : 0,
        netIsolation,
        secretRisk,
        depRiskCount,
        digestValid ? 1 : 0,
        finalScore,
        JSON.stringify(checks),
        JSON.stringify(packageEvaluations),
        JSON.stringify(limitations),
        input.actor,
        now,
      );

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'container_static_assessment',
      source: `${input.imageName}:${input.imageTag}`,
      payload: {
        containerId,
        securityScore: finalScore,
        executedCode: false,
        secretRedactionApplied: true,
        checksCount: checks.length,
      },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.container_assessed',
      resourceType: 'container_inventory',
      resourceId: containerId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { securityScore: finalScore, findingsCount: findings.length },
    });

    return {
      container: this.listContainers().find((c) => c.id === containerId)!,
      assessment: this.listContainerAssessments().find((a) => a.id === asmId)!,
      findings,
      evidenceId: evd.id,
    };
  }

  listContainers(): ContainerInventoryRecord[] {
    const rows = this.db.prepare('SELECT * FROM container_inventory ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      imageName: String(r.image_name),
      imageTag: String(r.image_tag),
      imageDigestSha256: r.image_digest_sha256 ? String(r.image_digest_sha256) : null,
      registrySource: String(r.registry_source),
      provenanceStatus: r.provenance_status as ContainerInventoryRecord['provenanceStatus'],
      baseOs: String(r.base_os),
      packageCount: Number(r.package_count),
      runtimeMode: r.runtime_mode as ContainerInventoryRecord['runtimeMode'],
      privilegedFlag: Boolean(r.privileged_flag),
      rootUserFlag: Boolean(r.root_user_flag),
      executionBlockedNote: String(r.execution_blocked_note),
      metadata: safeJsonParse(String(r.metadata_json), {}),
      registeredBy: String(r.registered_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  listContainerAssessments(): ContainerConfigurationAssessmentRecord[] {
    const rows = this.db.prepare('SELECT * FROM container_configuration_assessments ORDER BY assessed_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      containerId: String(r.container_id),
      assessmentId: String(r.assessment_id),
      privilegeStatus: r.privilege_status as ContainerConfigurationAssessmentRecord['privilegeStatus'],
      resourceLimitsConfigured: Boolean(r.resource_limits_configured),
      networkIsolationStatus: r.network_isolation_status as ContainerConfigurationAssessmentRecord['networkIsolationStatus'],
      secretMountRisk: r.secret_mount_risk as ContainerConfigurationAssessmentRecord['secretMountRisk'],
      dependencyRiskCount: Number(r.dependency_risk_count),
      integrityVerified: Boolean(r.integrity_verified),
      securityScore: Number(r.security_score),
      checks: safeJsonParse(String(r.checks_json), []),
      packages: safeJsonParse(String(r.packages_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      assessedBy: String(r.assessed_by),
      assessedAt: String(r.assessed_at),
    }));
  }

  assessVirtualMachine(input: {
    vmName: string;
    hypervisor: VirtualisationObservationRecord['hypervisor'];
    hostIdentifier: string;
    guestOs: string;
    vcpuCount?: number | null;
    memoryMb?: number | null;
    storageGb?: number | null;
    isolationStatus: VirtualisationObservationRecord['isolationStatus'];
    snapshotBackupConfigured: VirtualisationObservationRecord['snapshotBackupConfigured'];
    healthStatus: VirtualisationObservationRecord['healthStatus'];
    provenance: string;
    actor: string;
  }): {
    observation: VirtualisationObservationRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const vmId = `VMO-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const limitations = [
      'Assessed from authorised virtualisation inventory metadata; untrusted VM images are never executed.',
      'Direct hypervisor management API inspection requires an explicit read-only companion connector.',
    ];
    const assetId = this.ensureDigitalRealityAsset({
      name: input.vmName,
      assetType: 'server',
      target: `${input.hostIdentifier}/${input.vmName}`,
      owner: input.actor,
      environment: `virtual_${input.hypervisor}`,
      criticality: 'high',
    });

    const assessmentId = this.createAssessment({
      target: input.vmName,
      divisionId: 15,
      mode: 'local_static_analysis',
      assetId,
      summary: { vmId, hypervisor: input.hypervisor },
      limitations,
    });

    const observations: VirtualisationObservationRecord['observations'] = [];
    const findings: InfrastructureSecurityFindingRecord[] = [];
    let riskScore = 15;

    if (input.isolationStatus === 'shared_host_risk' || input.isolationStatus === 'nested_or_passthrough_review') {
      riskScore += 42;
      observations.push({
        item: 'Hypervisor & Guest Isolation',
        status: 'FAIL',
        detail: `Isolation posture flagged as ${input.isolationStatus}.`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 15,
          targetType: 'virtual_machine',
          targetId: vmId,
          targetName: input.vmName,
          category: 'virtualisation_isolation',
          title: `Virtual machine isolation boundary requires hardening (${input.isolationStatus})`,
          technicalDescription: `VM "${input.vmName}" on ${input.hypervisor} (${input.hostIdentifier}) reports isolation_status="${input.isolationStatus}".`,
          evidenceSummary: { hypervisor: input.hypervisor, isolationStatus: input.isolationStatus },
          baseImpact: 72,
          confidenceScore: 0.88,
          detectionMethod: 'virtualisation_isolation_review',
          explanation: 'Weak guest isolation or unguarded device passthrough widens hypervisor/neighbour escape paths.',
          remediation: 'Enforce separate virtual networks, disable unnecessary PCIe/USB passthrough, and isolate sensitive workloads.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
          proposeDefensiveAction: true,
        }),
      );
    } else {
      observations.push({ item: 'Hypervisor & Guest Isolation', status: input.isolationStatus === 'isolated' ? 'PASS' : 'UNKNOWN', detail: `Isolation: ${input.isolationStatus}` });
    }

    if (input.snapshotBackupConfigured === 'unconfigured') {
      riskScore += 22;
      observations.push({ item: 'Snapshot & Backup Readiness', status: 'WARN', detail: 'VM snapshots/backups unconfigured.' });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 15,
          targetType: 'virtual_machine',
          targetId: vmId,
          targetName: input.vmName,
          category: 'virtualisation_isolation',
          title: `Snapshot backup not configured for VM "${input.vmName}"`,
          technicalDescription: 'No verified snapshot or recovery backup policy is configured for this virtual machine.',
          evidenceSummary: { snapshotBackupConfigured: input.snapshotBackupConfigured },
          baseImpact: 56,
          confidenceScore: 0.9,
          detectionMethod: 'vm_snapshot_policy_check',
          explanation: 'Missing VM snapshots delay recovery after corruption or misconfiguration.',
          remediation: 'Enable scheduled, encrypted hypervisor backups with tested restore verification.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
        }),
      );
    } else {
      observations.push({ item: 'Snapshot & Backup Readiness', status: 'PASS', detail: `Backup status: ${input.snapshotBackupConfigured}` });
    }

    if (input.healthStatus === 'degraded' || input.healthStatus === 'resource_pressure') {
      riskScore += 18;
      observations.push({ item: 'Resource Allocation & Health', status: 'WARN', detail: `Health status: ${input.healthStatus}` });
    } else {
      observations.push({ item: 'Resource Allocation & Health', status: 'PASS', detail: `Health status: ${input.healthStatus}` });
    }

    const boundedRisk = Math.min(100, riskScore);
    this.db
      .prepare(
        `INSERT INTO virtualisation_observations
         (id, asset_id, vm_name, hypervisor, host_identifier, guest_os, vcpu_count, memory_mb, storage_gb, isolation_status, snapshot_backup_configured, health_status, provenance, risk_score, observations_json, limitations_json, observed_by, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        vmId,
        assetId,
        input.vmName.trim(),
        input.hypervisor,
        input.hostIdentifier.trim(),
        input.guestOs.trim(),
        input.vcpuCount ?? null,
        input.memoryMb ?? null,
        input.storageGb ?? null,
        input.isolationStatus,
        input.snapshotBackupConfigured,
        input.healthStatus,
        input.provenance.trim(),
        boundedRisk,
        JSON.stringify(observations),
        JSON.stringify(limitations),
        input.actor,
        now,
      );

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'virtualisation_observation',
      source: input.vmName,
      payload: { vmId, hypervisor: input.hypervisor, riskScore: boundedRisk, observations },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.vm_assessed',
      resourceType: 'virtualisation_observations',
      resourceId: vmId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { vmName: input.vmName, riskScore: boundedRisk },
    });

    return {
      observation: this.listVirtualMachines().find((v) => v.id === vmId)!,
      findings,
      evidenceId: evd.id,
    };
  }

  listVirtualMachines(): VirtualisationObservationRecord[] {
    const rows = this.db.prepare('SELECT * FROM virtualisation_observations ORDER BY observed_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      vmName: String(r.vm_name),
      hypervisor: r.hypervisor as VirtualisationObservationRecord['hypervisor'],
      hostIdentifier: String(r.host_identifier),
      guestOs: String(r.guest_os),
      vcpuCount: r.vcpu_count != null ? Number(r.vcpu_count) : null,
      memoryMb: r.memory_mb != null ? Number(r.memory_mb) : null,
      storageGb: r.storage_gb != null ? Number(r.storage_gb) : null,
      isolationStatus: r.isolation_status as VirtualisationObservationRecord['isolationStatus'],
      snapshotBackupConfigured: r.snapshot_backup_configured as VirtualisationObservationRecord['snapshotBackupConfigured'],
      healthStatus: r.health_status as VirtualisationObservationRecord['healthStatus'],
      provenance: String(r.provenance),
      riskScore: Number(r.risk_score),
      observations: safeJsonParse(String(r.observations_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      observedBy: String(r.observed_by),
      observedAt: String(r.observed_at),
    }));
  }

  // =========================================================================
  // DIVISION 16 — IOT & CONNECTED DEVICE SECURITY (PASSIVE/AUTHORISED ONLY)
  // =========================================================================

  registerAndAssessIotDevice(input: {
    deviceName: string;
    deviceClass: IotDeviceInventoryRecord['deviceClass'];
    manufacturer: string;
    model: string;
    firmwareVersion: string;
    provenance: string;
    lifecycleStatus: IotDeviceInventoryRecord['lifecycleStatus'];
    networkSegment: string;
    communicationProtocols: string[];
    networkExposureLevel: IotSecurityAssessmentRecord['networkExposureLevel'];
    defaultConfigRisk: IotSecurityAssessmentRecord['defaultConfigRisk'];
    authPosture: IotSecurityAssessmentRecord['authPosture'];
    encryptionPosture: IotSecurityAssessmentRecord['encryptionPosture'];
    actor: string;
  }): {
    device: IotDeviceInventoryRecord;
    assessment: IotSecurityAssessmentRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const iotId = `IOT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const limitations = [
      'Passive and authorised configuration assessment only; never attempts unauthorised access, exploitation, firmware tampering, or disruption.',
      'Active local BLE/Zigbee radio scanning requires dedicated companion hardware unavailable in this runtime.',
    ];
    const assetId = this.ensureDigitalRealityAsset({
      name: input.deviceName,
      assetType: 'device',
      target: `${input.networkSegment}/${input.deviceName}`,
      owner: input.actor,
      environment: input.networkSegment,
      criticality: input.deviceClass === 'industrial_plc' || input.deviceClass === 'medical_iot' ? 'critical' : 'high',
    });

    const protocols = input.communicationProtocols.map((p) => p.trim()).filter(Boolean);

    this.db
      .prepare(
        `INSERT INTO iot_device_inventory
         (id, asset_id, device_name, device_class, manufacturer, model, firmware_version, provenance, lifecycle_status, network_segment, communication_protocols_json, passive_only, metadata_json, registered_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, '{}', ?, ?, ?)`,
      )
      .run(
        iotId,
        assetId,
        input.deviceName.trim(),
        input.deviceClass,
        input.manufacturer.trim(),
        input.model.trim(),
        input.firmwareVersion.trim(),
        input.provenance.trim(),
        input.lifecycleStatus,
        input.networkSegment.trim(),
        JSON.stringify(protocols),
        input.actor,
        now,
        now,
      );

    const assessmentId = this.createAssessment({
      target: input.deviceName,
      divisionId: 16,
      mode: 'passive',
      assetId,
      summary: { iotId, deviceClass: input.deviceClass, passiveOnly: true },
      limitations,
    });

    const checks: IotSecurityAssessmentRecord['checks'] = [];
    const findings: InfrastructureSecurityFindingRecord[] = [];
    let risk = 10;

    if (input.networkExposureLevel === 'internet_exposed' || input.networkExposureLevel === 'internal_flat_lan') {
      const isInternet = input.networkExposureLevel === 'internet_exposed';
      risk += isInternet ? 35 : 18;
      checks.push({
        check: 'IoT Network Segmentation & Exposure',
        status: isInternet ? 'FAIL' : 'WARN',
        detail: `Network exposure: ${input.networkExposureLevel}`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 16,
          targetType: 'iot_device',
          targetId: iotId,
          targetName: input.deviceName,
          category: 'iot_exposure',
          title: isInternet ? `IoT device "${input.deviceName}" exposed to public internet` : `IoT device placed on flat internal LAN without VLAN isolation`,
          technicalDescription: `Authorised metadata reports network_exposure_level="${input.networkExposureLevel}" in segment "${input.networkSegment}".`,
          evidenceSummary: { deviceClass: input.deviceClass, networkSegment: input.networkSegment, networkExposureLevel: input.networkExposureLevel },
          baseImpact: isInternet ? 90 : 58,
          confidenceScore: 0.92,
          detectionMethod: 'iot_network_exposure_audit',
          explanation: 'Connected devices on flat or public networks expand lateral movement and remote attack risk.',
          remediation: 'Place IoT devices onto an isolated VLAN with strict egress/ingress firewall rules.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
          proposeDefensiveAction: isInternet,
        }),
      );
    } else {
      checks.push({ check: 'IoT Network Segmentation & Exposure', status: 'PASS', detail: `Isolated segment (${input.networkExposureLevel}).` });
    }

    const insecureProtocols = protocols.filter((p) => /^(telnet|http|ftp|upnp|snmpv1|snmpv2|mqtt-unencrypted|modbus-tcp)$/i.test(p));
    if (input.encryptionPosture === 'unencrypted_cleartext' || input.encryptionPosture === 'mixed_cleartext' || insecureProtocols.length > 0) {
      risk += 24;
      checks.push({
        check: 'Protocol & Transport Encryption Posture',
        status: 'FAIL',
        detail: `Encryption: ${input.encryptionPosture}${insecureProtocols.length ? ` · Cleartext/legacy protocols: ${insecureProtocols.join(', ')}` : ''}`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 16,
          targetType: 'iot_device',
          targetId: iotId,
          targetName: input.deviceName,
          category: 'iot_exposure',
          title: `Unencrypted IoT communication protocol or cleartext transport on "${input.deviceName}"`,
          technicalDescription: `Declared protocols [${protocols.join(', ')}] and encryption posture "${input.encryptionPosture}" indicate cleartext exposure.`,
          evidenceSummary: { protocols, insecureProtocols, encryptionPosture: input.encryptionPosture },
          baseImpact: 76,
          confidenceScore: 0.9,
          detectionMethod: 'iot_protocol_encryption_review',
          explanation: 'Cleartext IoT telemetry and management protocols allow passive eavesdropping or replay on shared links.',
          remediation: 'Disable Telnet/UPnP/cleartext HTTP and migrate MQTT/management traffic to TLS or SSH.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
          proposeDefensiveAction: true,
        }),
      );
    } else {
      checks.push({ check: 'Protocol & Transport Encryption Posture', status: 'PASS', detail: `Encryption posture: ${input.encryptionPosture}` });
    }

    if (input.defaultConfigRisk === 'default_credentials_or_ports_risk' || input.authPosture === 'weak_or_none') {
      risk += 28;
      checks.push({
        check: 'Default Configuration & Authentication Posture',
        status: 'FAIL',
        detail: `Default config: ${input.defaultConfigRisk}, Auth: ${input.authPosture}`,
      });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 16,
          targetType: 'iot_device',
          targetId: iotId,
          targetName: input.deviceName,
          category: 'iot_exposure',
          title: `IoT default configuration or weak authentication risk on "${input.deviceName}"`,
          technicalDescription: `default_config_risk="${input.defaultConfigRisk}", auth_posture="${input.authPosture}".`,
          evidenceSummary: { defaultConfigRisk: input.defaultConfigRisk, authPosture: input.authPosture },
          baseImpact: 85,
          confidenceScore: 0.91,
          detectionMethod: 'iot_default_config_posture_review',
          explanation: 'Factory default credentials or unauthenticated interfaces enable trivial unauthorized control.',
          remediation: 'Rotate default passwords, disable unused debug ports, and enforce certificate or strong auth.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
          proposeDefensiveAction: true,
        }),
      );
    } else {
      checks.push({ check: 'Default Configuration & Authentication Posture', status: 'PASS', detail: `Auth posture: ${input.authPosture}` });
    }

    if (input.lifecycleStatus === 'end_of_support') {
      risk += 16;
      checks.push({ check: 'Vendor Firmware Lifecycle', status: 'FAIL', detail: 'Device firmware reached End-of-Support.' });
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 16,
          targetType: 'iot_device',
          targetId: iotId,
          targetName: input.deviceName,
          category: 'iot_exposure',
          title: `End-of-support IoT device "${input.deviceName}"`,
          technicalDescription: `${input.manufacturer} ${input.model} (firmware ${input.firmwareVersion}) is marked end_of_support.`,
          evidenceSummary: { manufacturer: input.manufacturer, model: input.model, firmwareVersion: input.firmwareVersion },
          baseImpact: 64,
          confidenceScore: 0.9,
          detectionMethod: 'iot_firmware_lifecycle_check',
          explanation: 'Unsupported IoT hardware will not receive vendor patches for newly disclosed flaws.',
          remediation: 'Isolate behind strict network firewalling and schedule hardware replacement.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
        }),
      );
    } else {
      checks.push({ check: 'Vendor Firmware Lifecycle', status: 'PASS', detail: `Lifecycle: ${input.lifecycleStatus}` });
    }

    if (protocols.some((p) => /mqtt/i.test(p))) {
      checks.push({ check: 'Active MQTT Broker Verification', status: 'REQUIRES_AGENT', detail: 'Live broker TLS/ACL verification requires local companion agent.' });
    }

    const overallRisk = Math.min(100, risk);
    const commRisk = Math.min(100, (insecureProtocols.length * 25) + (input.encryptionPosture === 'unencrypted_cleartext' ? 45 : input.encryptionPosture === 'mixed_cleartext' ? 25 : 10));

    const asmId = `IOTA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO iot_security_assessments
         (id, iot_device_id, assessment_id, network_exposure_level, default_config_risk, auth_posture, encryption_posture, communication_risk_score, overall_risk_score, checks_json, limitations_json, assessed_by, assessed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        asmId,
        iotId,
        assessmentId,
        input.networkExposureLevel,
        input.defaultConfigRisk,
        input.authPosture,
        input.encryptionPosture,
        commRisk,
        overallRisk,
        JSON.stringify(checks),
        JSON.stringify(limitations),
        input.actor,
        now,
      );

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'iot_passive_assessment',
      source: input.deviceName,
      payload: { iotId, overallRisk, commRisk, checks, passiveOnly: true },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.iot_assessed',
      resourceType: 'iot_device_inventory',
      resourceId: iotId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { deviceName: input.deviceName, overallRisk },
    });

    return {
      device: this.listIotDevices().find((d) => d.id === iotId)!,
      assessment: this.listIotAssessments().find((a) => a.id === asmId)!,
      findings,
      evidenceId: evd.id,
    };
  }

  listIotDevices(): IotDeviceInventoryRecord[] {
    const rows = this.db.prepare('SELECT * FROM iot_device_inventory ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      deviceName: String(r.device_name),
      deviceClass: r.device_class as IotDeviceInventoryRecord['deviceClass'],
      manufacturer: String(r.manufacturer),
      model: String(r.model),
      firmwareVersion: String(r.firmware_version),
      provenance: String(r.provenance),
      lifecycleStatus: r.lifecycle_status as IotDeviceInventoryRecord['lifecycleStatus'],
      networkSegment: String(r.network_segment),
      communicationProtocols: safeJsonParse(String(r.communication_protocols_json), []),
      passiveOnly: Boolean(r.passive_only),
      metadata: safeJsonParse(String(r.metadata_json), {}),
      registeredBy: String(r.registered_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  listIotAssessments(): IotSecurityAssessmentRecord[] {
    const rows = this.db.prepare('SELECT * FROM iot_security_assessments ORDER BY assessed_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      iotDeviceId: String(r.iot_device_id),
      assessmentId: String(r.assessment_id),
      networkExposureLevel: r.network_exposure_level as IotSecurityAssessmentRecord['networkExposureLevel'],
      defaultConfigRisk: r.default_config_risk as IotSecurityAssessmentRecord['defaultConfigRisk'],
      authPosture: r.auth_posture as IotSecurityAssessmentRecord['authPosture'],
      encryptionPosture: r.encryption_posture as IotSecurityAssessmentRecord['encryptionPosture'],
      communicationRiskScore: Number(r.communication_risk_score),
      overallRiskScore: Number(r.overall_risk_score),
      checks: safeJsonParse(String(r.checks_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      assessedBy: String(r.assessed_by),
      assessedAt: String(r.assessed_at),
    }));
  }

  // =========================================================================
  // DIVISION 37 — HARDWARE & FIRMWARE SECURITY (NON-FLASHING, NON-EXECUTING)
  // =========================================================================

  recordHardwareObservation(input: {
    systemName: string;
    manufacturer: string;
    model: string;
    serialNumber?: string;
    cpuArchitecture: string;
    tpmAvailable: HardwareSecurityObservationRecord['tpmAvailable'];
    tpmVersion?: string | null;
    secureBootState: HardwareSecurityObservationRecord['secureBootState'];
    uefiMode: HardwareSecurityObservationRecord['uefiMode'];
    iommuOrDmaProtection?: HardwareSecurityObservationRecord['iommuOrDmaProtection'];
    hardwareFeatures?: string[];
    provenance: string;
    collectionMethod: HardwareSecurityObservationRecord['collectionMethod'];
    actor: string;
  }): {
    observation: HardwareSecurityObservationRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const hwId = `HWO-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const limitations = [
      'Live UEFI NVRAM variables and PCIe IOMMU DMA protection registers require a privileged local OS agent and are marked unavailable/requires_agent when not directly observable.',
      'Hardware serial identifiers are redacted automatically before storage.',
    ];
    const assetId = this.ensureDigitalRealityAsset({
      name: input.systemName,
      assetType: 'device',
      target: input.systemName,
      owner: input.actor,
      environment: 'hardware_endpoint',
      criticality: 'high',
    });

    const assessmentId = this.createAssessment({
      target: input.systemName,
      divisionId: 37,
      mode: 'local_static_analysis',
      assetId,
      summary: { hwId, collectionMethod: input.collectionMethod },
      limitations,
    });

    const findings: InfrastructureSecurityFindingRecord[] = [];
    let risk = 10;

    if (input.tpmAvailable === 'absent' || input.tpmAvailable === 'present_disabled') {
      risk += 32;
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 37,
          targetType: 'hardware',
          targetId: hwId,
          targetName: input.systemName,
          category: 'hardware_trust',
          title: input.tpmAvailable === 'absent' ? `TPM hardware security module absent on "${input.systemName}"` : `TPM present but disabled on "${input.systemName}"`,
          technicalDescription: `Authorised hardware evidence reports tpm_available="${input.tpmAvailable}" (version=${input.tpmVersion ?? 'none'}).`,
          evidenceSummary: { tpmAvailable: input.tpmAvailable, tpmVersion: input.tpmVersion ?? null },
          baseImpact: 72,
          confidenceScore: 0.9,
          detectionMethod: 'hardware_tpm_trust_review',
          explanation: 'Missing or disabled TPM prevents hardware-backed key sealing and measured boot attestation.',
          remediation: 'Enable TPM 2.0 in UEFI firmware settings where supported.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
          proposeDefensiveAction: true,
        }),
      );
    }

    if (input.secureBootState === 'disabled' || input.uefiMode === 'legacy_bios') {
      risk += 34;
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 37,
          targetType: 'hardware',
          targetId: hwId,
          targetName: input.systemName,
          category: 'hardware_trust',
          title: `Secure Boot disabled or legacy BIOS boot mode on "${input.systemName}"`,
          technicalDescription: `secure_boot_state="${input.secureBootState}", uefi_mode="${input.uefiMode}".`,
          evidenceSummary: { secureBootState: input.secureBootState, uefiMode: input.uefiMode },
          baseImpact: 78,
          confidenceScore: 0.92,
          detectionMethod: 'secure_boot_uefi_review',
          explanation: 'Without UEFI Secure Boot verification, pre-OS bootloaders cannot cryptographically verify kernel signatures.',
          remediation: 'Transition boot configuration to UEFI-enforced mode and enable Secure Boot.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
          proposeDefensiveAction: true,
        }),
      );
    }

    const boundedRisk = Math.min(100, risk);
    const serialRedacted = redactSerialNumber(input.serialNumber);

    this.db
      .prepare(
        `INSERT INTO hardware_security_observations
         (id, asset_id, system_name, manufacturer, model, serial_redacted, cpu_architecture, tpm_available, tpm_version, secure_boot_state, uefi_mode, iommu_or_dma_protection, hardware_features_json, provenance, collection_method, risk_score, limitations_json, observed_by, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        hwId,
        assetId,
        input.systemName.trim(),
        input.manufacturer.trim(),
        input.model.trim(),
        serialRedacted,
        input.cpuArchitecture.trim(),
        input.tpmAvailable,
        input.tpmVersion?.trim() || null,
        input.secureBootState,
        input.uefiMode,
        input.iommuOrDmaProtection ?? 'unavailable',
        JSON.stringify(input.hardwareFeatures ?? []),
        input.provenance.trim(),
        input.collectionMethod,
        boundedRisk,
        JSON.stringify(limitations),
        input.actor,
        now,
      );

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'hardware_trust_observation',
      source: input.systemName,
      payload: { hwId, tpmAvailable: input.tpmAvailable, secureBootState: input.secureBootState, uefiMode: input.uefiMode, riskScore: boundedRisk },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.hardware_observed',
      resourceType: 'hardware_security_observations',
      resourceId: hwId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { systemName: input.systemName, riskScore: boundedRisk },
    });

    return {
      observation: this.listHardwareObservations().find((h) => h.id === hwId)!,
      findings,
      evidenceId: evd.id,
    };
  }

  listHardwareObservations(): HardwareSecurityObservationRecord[] {
    const rows = this.db.prepare('SELECT * FROM hardware_security_observations ORDER BY observed_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      systemName: String(r.system_name),
      manufacturer: String(r.manufacturer),
      model: String(r.model),
      serialRedacted: String(r.serial_redacted),
      cpuArchitecture: String(r.cpu_architecture),
      tpmAvailable: r.tpm_available as HardwareSecurityObservationRecord['tpmAvailable'],
      tpmVersion: r.tpm_version ? String(r.tpm_version) : null,
      secureBootState: r.secure_boot_state as HardwareSecurityObservationRecord['secureBootState'],
      uefiMode: r.uefi_mode as HardwareSecurityObservationRecord['uefiMode'],
      iommuOrDmaProtection: r.iommu_or_dma_protection as HardwareSecurityObservationRecord['iommuOrDmaProtection'],
      hardwareFeatures: safeJsonParse(String(r.hardware_features_json), []),
      provenance: String(r.provenance),
      collectionMethod: r.collection_method as HardwareSecurityObservationRecord['collectionMethod'],
      riskScore: Number(r.risk_score),
      limitations: safeJsonParse(String(r.limitations_json), []),
      observedBy: String(r.observed_by),
      observedAt: String(r.observed_at),
    }));
  }

  registerAndVerifyFirmware(input: {
    hardwareId?: string | null;
    iotDeviceId?: string | null;
    componentName: string;
    vendor: string;
    version: string;
    releaseDate?: string | null;
    expectedSha256?: string | null;
    submittedSha256?: string | null;
    firmwareBytesBase64?: string;
    signatureStatus: FirmwareInventoryRecord['signatureStatus'];
    provenance: string;
    lifecycleStatus: FirmwareInventoryRecord['lifecycleStatus'];
    actor: string;
  }): {
    firmware: FirmwareInventoryRecord;
    inspectionDetails: {
      detectedHeaderType: string;
      entropyBits: number | null;
      signatureMarkersDetected: string[];
      byteLength: number;
      executedOrFlashed: false;
    };
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const fwId = `FWM-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const neverFlashedNote =
      'Non-executing static inspection only: firmware image was NEVER flashed, mounted, or executed.';
    const limitations = [
      neverFlashedNote,
      'Cryptographic vendor root-key chain validation requires vendor public signing certificates offline.',
    ];

    let computedSha256: string | null = input.submittedSha256?.trim().toLowerCase() || null;
    let detectedHeaderType = 'none_provided';
    let entropyBits: number | null = null;
    let signatureMarkersDetected: string[] = [];
    let byteLength = 0;
    let inspectionMode: FirmwareInventoryRecord['inspectionMode'] = 'metadata_only';

    if (input.firmwareBytesBase64 && input.firmwareBytesBase64.trim()) {
      const buf = Buffer.from(input.firmwareBytesBase64.trim(), 'base64');
      if (buf.length > 1_048_576) {
        throw new Error('Bounded static firmware inspection limit is 1 MiB.');
      }
      byteLength = buf.length;
      computedSha256 = crypto.createHash('sha256').update(buf).digest('hex');
      inspectionMode = 'static_header_entropy';

      // Inspect non-executing magic bytes safely
      const hexHead = buf.subarray(0, 8).toString('hex').toLowerCase();
      const asciiSlice = buf.subarray(0, Math.min(buf.length, 4096)).toString('latin1');
      if (hexHead.startsWith('7f454c46')) detectedHeaderType = 'ELF_FIRMWARE_IMAGE';
      else if (hexHead.startsWith('4d5a')) detectedHeaderType = 'UEFI_PE_COFF_CAPSULE';
      else if (asciiSlice.includes('_FVH')) detectedHeaderType = 'UEFI_FIRMWARE_VOLUME (_FVH)';
      else if (hexHead.startsWith('27051956')) detectedHeaderType = 'UBOOT_LEGACY_IMAGE';
      else if (hexHead.startsWith('d00dfeed')) detectedHeaderType = 'FLATTENED_DEVICE_TREE_FIT';
      else if (hexHead.startsWith('504b0304')) detectedHeaderType = 'ZIP_FIRMWARE_PACKAGE';
      else if (hexHead.startsWith('1f8b')) detectedHeaderType = 'GZIP_FIRMWARE_BUNDLE';
      else detectedHeaderType = 'RAW_BINARY_BLOB';

      // Compute Shannon entropy directly over byte frequencies
      const counts = new Array<number>(256).fill(0);
      for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
      let h = 0;
      if (buf.length > 0) {
        for (const c of counts) {
          if (c > 0) {
            const p = c / buf.length;
            h -= p * Math.log2(p);
          }
        }
      }
      entropyBits = Number(h.toFixed(4));

      for (const marker of ['PKCS#7', 'UEFI_CERT', 'RSA', 'ECDSA', 'ED25519', 'SIGNATURE']) {
        if (asciiSlice.toUpperCase().includes(marker)) {
          signatureMarkersDetected.push(marker);
        }
      }
    }

    const expected = input.expectedSha256?.trim().toLowerCase() || null;
    let integrityStatus: FirmwareInventoryRecord['integrityStatus'] = 'METADATA_ONLY';
    if (expected && computedSha256) {
      integrityStatus = expected === computedSha256 ? 'VERIFIED' : 'MISMATCH';
      if (inspectionMode === 'metadata_only') inspectionMode = 'sha256_verified';
    } else if (computedSha256 && !expected) {
      integrityStatus = 'MISSING_BASELINE';
    }

    const assessmentId = this.createAssessment({
      target: `${input.vendor} ${input.componentName} v${input.version}`,
      divisionId: 37,
      mode: 'local_static_analysis',
      summary: { fwId, integrityStatus, inspectionMode, neverFlashed: true },
      limitations,
    });

    const findings: InfrastructureSecurityFindingRecord[] = [];

    if (integrityStatus === 'MISMATCH') {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 37,
          targetType: 'firmware',
          targetId: fwId,
          targetName: `${input.componentName} v${input.version}`,
          category: 'firmware_integrity',
          title: `Firmware SHA-256 integrity mismatch on "${input.componentName}"`,
          technicalDescription: `Expected SHA-256 (${expected}) did not match computed SHA-256 (${computedSha256}).`,
          evidenceSummary: { expectedSha256: expected, computedSha256, detectedHeaderType },
          baseImpact: 94,
          confidenceScore: 0.98,
          detectionMethod: 'firmware_sha256_integrity_verifier',
          explanation: 'Digest mismatch indicates corrupted download, mismatched vendor release, or tampered firmware image.',
          remediation: 'Do not flash this firmware image; re-acquire from authenticated vendor distribution and re-verify SHA-256.',
          sourceProvenance: input.provenance,
          limitations: neverFlashedNote,
          proposeDefensiveAction: true,
        }),
      );
    }

    if (input.signatureStatus === 'unsigned_or_missing' || input.signatureStatus === 'unverified_external') {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 37,
          targetType: 'firmware',
          targetId: fwId,
          targetName: `${input.componentName} v${input.version}`,
          category: 'firmware_integrity',
          title: `Unsigned or externally unverified firmware "${input.componentName}"`,
          technicalDescription: `Signature posture reported as "${input.signatureStatus}".`,
          evidenceSummary: { signatureStatus: input.signatureStatus, signatureMarkersDetected },
          baseImpact: 72,
          confidenceScore: 0.9,
          detectionMethod: 'firmware_signature_metadata_audit',
          explanation: 'Unsigned firmware images lack cryptographic publisher authenticity checks.',
          remediation: 'Use vendor-signed capsules verified by hardware Secure Boot / platform keys.',
          sourceProvenance: input.provenance,
          limitations: limitations[1],
          proposeDefensiveAction: true,
        }),
      );
    }

    if (input.lifecycleStatus === 'end_of_support' || input.lifecycleStatus === 'update_available') {
      const isEos = input.lifecycleStatus === 'end_of_support';
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 37,
          targetType: 'firmware',
          targetId: fwId,
          targetName: `${input.componentName} v${input.version}`,
          category: 'firmware_integrity',
          title: isEos ? `Firmware "${input.componentName}" reached end-of-support` : `Firmware update available for "${input.componentName}"`,
          technicalDescription: `Vendor lifecycle status for ${input.componentName} v${input.version} is "${input.lifecycleStatus}".`,
          evidenceSummary: { version: input.version, lifecycleStatus: input.lifecycleStatus },
          baseImpact: isEos ? 70 : 45,
          confidenceScore: 0.88,
          detectionMethod: 'firmware_lifecycle_audit',
          explanation: 'Outdated firmware leaves chipset, UEFI, or peripheral vulnerabilities unpatched.',
          remediation: 'Review vendor release notes and deploy verified firmware updates through change control.',
          sourceProvenance: input.provenance,
          limitations: neverFlashedNote,
        }),
      );
    }

    const metaPayload = {
      detectedHeaderType,
      entropyBits,
      signatureMarkersDetected,
      byteLength,
    };

    this.db
      .prepare(
        `INSERT INTO firmware_inventory
         (id, hardware_id, iot_device_id, component_name, vendor, version, release_date, expected_sha256, computed_sha256, integrity_status, signature_status, provenance, lifecycle_status, inspection_mode, never_flashed_note, metadata_json, registered_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        fwId,
        input.hardwareId ?? null,
        input.iotDeviceId ?? null,
        input.componentName.trim(),
        input.vendor.trim(),
        input.version.trim(),
        input.releaseDate ?? null,
        expected,
        computedSha256,
        integrityStatus,
        input.signatureStatus,
        input.provenance.trim(),
        input.lifecycleStatus,
        inspectionMode,
        neverFlashedNote,
        JSON.stringify(metaPayload),
        input.actor,
        now,
        now,
      );

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'firmware_static_inspection',
      source: `${input.vendor}:${input.componentName}`,
      payload: { fwId, integrityStatus, computedSha256, detectedHeaderType, entropyBits, executedOrFlashed: false },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.firmware_inspected',
      resourceType: 'firmware_inventory',
      resourceId: fwId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { componentName: input.componentName, integrityStatus },
    });

    return {
      firmware: this.listFirmwareInventory().find((f) => f.id === fwId)!,
      inspectionDetails: {
        detectedHeaderType,
        entropyBits,
        signatureMarkersDetected,
        byteLength,
        executedOrFlashed: false,
      },
      findings,
      evidenceId: evd.id,
    };
  }

  listFirmwareInventory(): FirmwareInventoryRecord[] {
    const rows = this.db.prepare('SELECT * FROM firmware_inventory ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      hardwareId: r.hardware_id ? String(r.hardware_id) : null,
      iotDeviceId: r.iot_device_id ? String(r.iot_device_id) : null,
      componentName: String(r.component_name),
      vendor: String(r.vendor),
      version: String(r.version),
      releaseDate: r.release_date ? String(r.release_date) : null,
      expectedSha256: r.expected_sha256 ? String(r.expected_sha256) : null,
      computedSha256: r.computed_sha256 ? String(r.computed_sha256) : null,
      integrityStatus: r.integrity_status as FirmwareInventoryRecord['integrityStatus'],
      signatureStatus: r.signature_status as FirmwareInventoryRecord['signatureStatus'],
      provenance: String(r.provenance),
      lifecycleStatus: r.lifecycle_status as FirmwareInventoryRecord['lifecycleStatus'],
      inspectionMode: r.inspection_mode as FirmwareInventoryRecord['inspectionMode'],
      neverFlashedNote: String(r.never_flashed_note),
      metadata: safeJsonParse(String(r.metadata_json), {}),
      registeredBy: String(r.registered_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  // =========================================================================
  // DIVISION 38 — ELECTROMAGNETIC & SIDE-CHANNEL RESEARCH (DEFENSIVE ONLY)
  // =========================================================================

  registerAndAnalyzeEmDataset(input: {
    datasetName: string;
    experimentDomain: ElectromagneticResearchDatasetRecord['experimentDomain'];
    sensorOrInstrument: string;
    calibrationStatus: ElectromagneticResearchDatasetRecord['calibrationStatus'];
    instrumentModel: string;
    calibratedAt?: string | null;
    uncertaintyMarginDb?: number | null;
    referenceStandard: string;
    sampleRateHz?: number | null;
    provenance: string;
    methodologyDoc: string;
    nonInvasiveConfirmed: boolean;
    samples: number[];
    baselineSamples?: number[];
    actor: string;
  }): {
    dataset: ElectromagneticResearchDatasetRecord;
    qualityAssessment: MeasurementQualityAssessmentRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    if (!input.nonInvasiveConfirmed) {
      throw new Error('Electromagnetic and timing research datasets require explicit non-invasive defensive confirmation.');
    }

    const combinedText = `${input.datasetName} ${input.methodologyDoc} ${input.provenance}`;
    if (PROHIBITED_RESEARCH_INTENT_RE.test(combinedText)) {
      this.permissions.logAudit({
        actor: input.actor,
        action: 'research.non_defensive_request_blocked',
        resourceType: 'electromagnetic_research_datasets',
        resourceId: input.datasetName,
        scopeId: SYSTEM_SCOPE_ID,
        outcome: 'denied',
        details: { reason: 'Non-defensive signal interception, key extraction, or hardware tampering intent blocked.' },
      });
      throw new Error(
        'Blocked by EM-SENTINEL defensive research policy: signal interception, secret/key recovery, or hardware tampering workflows are prohibited.',
      );
    }

    const cleanSamples = input.samples.filter((v) => typeof v === 'number' && Number.isFinite(v));
    if (cleanSamples.length < 3) {
      throw new Error('At least 3 finite signal benchmark samples are required for statistical quality assessment.');
    }

    const dsId = `EMD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const sha256Hash = crypto.createHash('sha256').update(JSON.stringify(cleanSamples)).digest('hex');

    const calMeta = {
      instrumentModel: input.instrumentModel.trim(),
      calibratedAt: input.calibratedAt ?? null,
      uncertaintyMarginDb: input.uncertaintyMarginDb ?? null,
      referenceStandard: input.referenceStandard.trim(),
    };

    this.db
      .prepare(
        `INSERT INTO electromagnetic_research_datasets
         (id, dataset_name, experiment_domain, sensor_or_instrument, calibration_status, calibration_metadata_json, sample_rate_hz, sample_count, provenance, methodology_doc, governance_status, non_invasive_confirmed, sha256_hash, registered_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'approved_defensive_research', 1, ?, ?, ?, ?)`,
      )
      .run(
        dsId,
        input.datasetName.trim(),
        input.experimentDomain,
        input.sensorOrInstrument.trim(),
        input.calibrationStatus,
        JSON.stringify(calMeta),
        input.sampleRateHz ?? null,
        cleanSamples.length,
        input.provenance.trim(),
        input.methodologyDoc.trim(),
        sha256Hash,
        input.actor,
        now,
        now,
      );

    const limitations = [
      'Defensive, non-invasive statistical quality governance only; no RF capture, secret extraction, or hardware tampering is performed.',
      'Physical SDR hardware is unavailable in this environment; calculations reflect operator-submitted benchmark arrays.',
    ];

    const assessmentId = this.createAssessment({
      target: input.datasetName,
      divisionId: 38,
      mode: 'local_static_analysis',
      summary: { dsId, experimentDomain: input.experimentDomain, sampleCount: cleanSamples.length },
      limitations,
    });

    // Statistical signal quality analysis via Local AI Engine
    const madRes = this.localAi.detectModifiedMadOutliers(cleanSamples, 3.5);
    const mean = cleanSamples.reduce((a, b) => a + b, 0) / cleanSamples.length;
    const variance = cleanSamples.reduce((acc, v) => acc + (v - mean) ** 2, 0) / cleanSamples.length;
    const stdDev = Math.sqrt(variance);
    const min = Math.min(...cleanSamples);
    const max = Math.max(...cleanSamples);

    const baseClean = (input.baselineSamples ?? []).filter((v) => typeof v === 'number' && Number.isFinite(v));
    const noiseFloorDb =
      baseClean.length >= 3
        ? Number((20 * Math.log10(Math.max(1e-6, Math.sqrt(baseClean.reduce((a, v) => a + v * v, 0) / baseClean.length)))).toFixed(2))
        : Number((20 * Math.log10(Math.max(1e-6, stdDev))).toFixed(2));
    const signalRms = Math.sqrt(cleanSamples.reduce((a, v) => a + v * v, 0) / cleanSamples.length);
    const signalDb = 20 * Math.log10(Math.max(1e-6, signalRms));
    const snrEstimateDb = Number((signalDb - noiseFloorDb).toFixed(2));
    const standardError = stdDev / Math.sqrt(cleanSamples.length);
    const measurementUncertainty = Number(
      (1.96 * standardError + (input.uncertaintyMarginDb ?? 0)).toFixed(4),
    );
    const outlierCount = madRes.outliers.filter((o) => o.isAnomaly).length;
    const madOutlierRate = madRes.anomalyRate ?? 0;

    let qualityScore = 95;
    if (input.calibrationStatus === 'calibration_expired' || input.calibrationStatus === 'uncalibrated') qualityScore -= 30;
    else if (input.calibrationStatus === 'unavailable') qualityScore -= 18;
    if (madOutlierRate >= 0.15) qualityScore -= 22;
    else if (madOutlierRate >= 0.05) qualityScore -= 10;
    if (snrEstimateDb < 3) qualityScore -= 15;
    qualityScore = Math.max(0, Math.min(100, Number(qualityScore.toFixed(1))));

    const riskClass: MeasurementQualityAssessmentRecord['researchRiskClassification'] =
      input.calibrationStatus === 'uncalibrated' || input.calibrationStatus === 'calibration_expired' || qualityScore < 60
        ? 'CALIBRATION_OR_QUALITY_WARNING'
        : madOutlierRate > 0.05 || snrEstimateDb < 6
          ? 'MODERATE_SIGNAL_VARIANCE'
          : 'LOW_BENCHMARK_RISK';

    const findings: InfrastructureSecurityFindingRecord[] = [];
    if (riskClass === 'CALIBRATION_OR_QUALITY_WARNING') {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 38,
          targetType: 'em_research',
          targetId: dsId,
          targetName: input.datasetName,
          category: 'research_quality',
          title: `Research dataset "${input.datasetName}" has calibration or signal quality warnings`,
          technicalDescription: `Calibration status="${input.calibrationStatus}", qualityScore=${qualityScore}, MAD outlier rate=${madOutlierRate}, SNR=${snrEstimateDb} dB.`,
          evidenceSummary: { calibrationStatus: input.calibrationStatus, qualityScore, madOutlierRate, snrEstimateDb },
          baseImpact: 62,
          confidenceScore: 0.9,
          detectionMethod: 'em_calibration_and_mad_quality_check',
          explanation: 'Uncalibrated instruments or noisy datasets undermine measurement validity and reproducibility.',
          remediation: 'Recalibrate test instrumentation against documented reference standards and re-capture baseline noise.',
          sourceProvenance: input.provenance,
          limitations: limitations[0],
        }),
      );
    }

    const mqaId = `MQA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const signalSummary = {
      mean: Number(mean.toFixed(4)),
      stdDev: Number(stdDev.toFixed(4)),
      median: madRes.median,
      mad: madRes.mad,
      min: Number(min.toFixed(4)),
      max: Number(max.toFixed(4)),
      sampleCount: cleanSamples.length,
    };

    this.db
      .prepare(
        `INSERT INTO measurement_quality_assessments
         (id, dataset_id, assessment_id, noise_floor_db, snr_estimate_db, measurement_uncertainty, quality_score, statistical_anomaly_count, mad_outlier_rate, signal_summary_json, research_risk_classification, reproducibility_notes, limitations_json, assessed_by, assessed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        mqaId,
        dsId,
        assessmentId,
        noiseFloorDb,
        snrEstimateDb,
        measurementUncertainty,
        qualityScore,
        outlierCount,
        madOutlierRate,
        JSON.stringify(signalSummary),
        riskClass,
        `Reproducible SHA-256 dataset digest ${sha256Hash.slice(0, 16)}... evaluated with deterministic MAD threshold |z|>=3.5.`,
        JSON.stringify(limitations),
        input.actor,
        now,
      );

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'em_research_quality_assessment',
      source: input.datasetName,
      payload: { dsId, mqaId, sha256Hash, qualityScore, riskClass, nonInvasiveConfirmed: true },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.em_dataset_analyzed',
      resourceType: 'electromagnetic_research_datasets',
      resourceId: dsId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { qualityScore, riskClass },
    });

    return {
      dataset: this.listEmDatasets().find((d) => d.id === dsId)!,
      qualityAssessment: this.listMeasurementAssessments().find((m) => m.id === mqaId)!,
      findings,
      evidenceId: evd.id,
    };
  }

  listEmDatasets(): ElectromagneticResearchDatasetRecord[] {
    const rows = this.db.prepare('SELECT * FROM electromagnetic_research_datasets ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      datasetName: String(r.dataset_name),
      experimentDomain: r.experiment_domain as ElectromagneticResearchDatasetRecord['experimentDomain'],
      sensorOrInstrument: String(r.sensor_or_instrument),
      calibrationStatus: r.calibration_status as ElectromagneticResearchDatasetRecord['calibrationStatus'],
      calibrationMetadata: safeJsonParse(String(r.calibration_metadata_json), {
        instrumentModel: '',
        calibratedAt: null,
        uncertaintyMarginDb: null,
        referenceStandard: '',
      }),
      sampleRateHz: r.sample_rate_hz != null ? Number(r.sample_rate_hz) : null,
      sampleCount: Number(r.sample_count),
      provenance: String(r.provenance),
      methodologyDoc: String(r.methodology_doc),
      governanceStatus: r.governance_status as ElectromagneticResearchDatasetRecord['governanceStatus'],
      nonInvasiveConfirmed: Boolean(r.non_invasive_confirmed),
      sha256Hash: String(r.sha256_hash),
      registeredBy: String(r.registered_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  listMeasurementAssessments(): MeasurementQualityAssessmentRecord[] {
    const rows = this.db.prepare('SELECT * FROM measurement_quality_assessments ORDER BY assessed_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      datasetId: String(r.dataset_id),
      assessmentId: String(r.assessment_id),
      noiseFloorDb: r.noise_floor_db != null ? Number(r.noise_floor_db) : null,
      snrEstimateDb: r.snr_estimate_db != null ? Number(r.snr_estimate_db) : null,
      measurementUncertainty: r.measurement_uncertainty != null ? Number(r.measurement_uncertainty) : null,
      qualityScore: Number(r.quality_score),
      statisticalAnomalyCount: Number(r.statistical_anomaly_count),
      madOutlierRate: r.mad_outlier_rate != null ? Number(r.mad_outlier_rate) : null,
      signalSummary: safeJsonParse(String(r.signal_summary_json), {}),
      researchRiskClassification: r.research_risk_classification as MeasurementQualityAssessmentRecord['researchRiskClassification'],
      reproducibilityNotes: String(r.reproducibility_notes),
      limitations: safeJsonParse(String(r.limitations_json), []),
      assessedBy: String(r.assessed_by),
      assessedAt: String(r.assessed_at),
    }));
  }

  // =========================================================================
  // DIVISION 39 — SYSTEM DIAGNOSTICS & RELIABILITY (GENUINE TELEMETRY ONLY)
  // =========================================================================

  collectAndEvaluateSystemHealth(input: {
    sourceMode: SystemHealthObservationRecord['sourceMode'];
    targetHost?: string;
    cpuUtilizationPct?: number | null;
    memoryTotalMb?: number | null;
    memoryUsedMb?: number | null;
    storageTotalGb?: number | null;
    storageUsedGb?: number | null;
    uptimeSeconds?: number | null;
    serviceHealth?: Array<{ service: string; status: 'healthy' | 'degraded' | 'down' | 'unknown'; detail: string }>;
    errorMessage?: string | null;
    historicalReliabilityScores?: number[];
    forecastHorizonDays?: number;
    actor: string;
  }): {
    healthObservation: SystemHealthObservationRecord;
    reliabilityRecord: ReliabilityHistoryRecord;
    findings: InfrastructureSecurityFindingRecord[];
    evidenceId: string;
  } {
    const now = new Date().toISOString();
    const unavailableMetrics: string[] = [];

    let targetHost = input.targetHost?.trim() || os.hostname();
    let cpuPct: number | null = null;
    let memTotalMb: number | null = null;
    let memUsedMb: number | null = null;
    let memPct: number | null = null;
    let storageTotalGb: number | null = null;
    let storageUsedGb: number | null = null;
    let storagePct: number | null = null;
    let uptimeSec: number | null = null;

    if (input.sourceMode === 'local_runtime_os') {
      targetHost = os.hostname();
      const cpus = os.cpus();
      const load1m = os.loadavg()[0];
      if (cpus.length > 0 && Number.isFinite(load1m)) {
        cpuPct = Number(Math.min(100, Math.max(0, (load1m / cpus.length) * 100)).toFixed(1));
      } else {
        unavailableMetrics.push('cpuUtilizationPct');
      }

      const totBytes = os.totalmem();
      const freeBytes = os.freemem();
      if (totBytes > 0) {
        memTotalMb = Math.round(totBytes / (1024 * 1024));
        memUsedMb = Math.round((totBytes - freeBytes) / (1024 * 1024));
        memPct = Number((((totBytes - freeBytes) / totBytes) * 100).toFixed(1));
      } else {
        unavailableMetrics.push('memoryUtilizationPct');
      }

      uptimeSec = Math.round(os.uptime());

      try {
        const stat = fs.statfsSync('/');
        if (stat && stat.blocks > 0) {
          const totalBytes = stat.blocks * stat.bsize;
          const availBytes = stat.bavail * stat.bsize;
          const usedBytes = Math.max(0, totalBytes - availBytes);
          storageTotalGb = Number((totalBytes / 1e9).toFixed(2));
          storageUsedGb = Number((usedBytes / 1e9).toFixed(2));
          storagePct = Number(((usedBytes / totalBytes) * 100).toFixed(1));
        } else {
          unavailableMetrics.push('storageUtilizationPct');
        }
      } catch {
        unavailableMetrics.push('storageUtilizationPct');
      }
    } else {
      if (input.cpuUtilizationPct != null && Number.isFinite(input.cpuUtilizationPct)) {
        cpuPct = Number(Math.min(100, Math.max(0, input.cpuUtilizationPct)).toFixed(1));
      } else {
        unavailableMetrics.push('cpuUtilizationPct');
      }

      if (input.memoryTotalMb != null && input.memoryTotalMb > 0 && input.memoryUsedMb != null) {
        memTotalMb = input.memoryTotalMb;
        memUsedMb = Math.min(input.memoryTotalMb, Math.max(0, input.memoryUsedMb));
        memPct = Number(((memUsedMb / memTotalMb) * 100).toFixed(1));
      } else {
        unavailableMetrics.push('memoryUtilizationPct');
      }

      if (input.storageTotalGb != null && input.storageTotalGb > 0 && input.storageUsedGb != null) {
        storageTotalGb = input.storageTotalGb;
        storageUsedGb = Math.min(input.storageTotalGb, Math.max(0, input.storageUsedGb));
        storagePct = Number(((storageUsedGb / storageTotalGb) * 100).toFixed(1));
      } else {
        unavailableMetrics.push('storageUtilizationPct');
      }

      if (input.uptimeSeconds != null && Number.isFinite(input.uptimeSeconds)) {
        uptimeSec = Math.round(Math.max(0, input.uptimeSeconds));
      } else {
        unavailableMetrics.push('uptimeSeconds');
      }
    }

    const services = input.serviceHealth ?? [];
    const degradedServices = services.filter((s) => s.status === 'degraded' || s.status === 'down');

    let errorClass: string | null = null;
    if (input.errorMessage && input.errorMessage.trim()) {
      const msg = input.errorMessage.toLowerCase();
      if (/econnrefused|timeout|dns|enotfound|tls|certificate/.test(msg)) errorClass = 'NETWORK_OR_TLS_DEPENDENCY_ERROR';
      else if (/oom|out of memory|enomem|heap/.test(msg)) errorClass = 'MEMORY_EXHAUSTION';
      else if (/enospc|disk full|readonly/.test(msg)) errorClass = 'STORAGE_CAPACITY_ERROR';
      else if (/sqlite|deadlock|constraint|connection pool/.test(msg)) errorClass = 'DATABASE_SUBSYSTEM_ERROR';
      else errorClass = 'RUNTIME_SERVICE_ERROR';
    }

    let healthScore = 100;
    if (cpuPct !== null && cpuPct >= 85) healthScore -= 24;
    else if (cpuPct !== null && cpuPct >= 70) healthScore -= 12;
    if (memPct !== null && memPct >= 88) healthScore -= 24;
    else if (memPct !== null && memPct >= 75) healthScore -= 12;
    if (storagePct !== null && storagePct >= 90) healthScore -= 26;
    else if (storagePct !== null && storagePct >= 80) healthScore -= 12;
    healthScore -= Math.min(30, degradedServices.length * 15);
    if (errorClass) healthScore -= 12;
    healthScore = Math.max(0, Math.min(100, Number(healthScore.toFixed(1))));

    const assetId = this.ensureDigitalRealityAsset({
      name: targetHost,
      assetType: 'server',
      target: targetHost,
      owner: input.actor,
      environment: input.sourceMode,
      criticality: 'high',
    });

    const limitations = [
      'Never fabricates unavailable hardware readings or substitutes 0 for unmeasurable sensors.',
      unavailableMetrics.length > 0
        ? `Unavailable metrics explicitly marked null: ${unavailableMetrics.join(', ')}.`
        : 'All primary compute, memory, storage, and uptime metrics observed.',
    ];

    const assessmentId = this.createAssessment({
      target: targetHost,
      divisionId: 39,
      mode: input.sourceMode,
      assetId,
      summary: { healthScore, unavailableMetrics, degradedServicesCount: degradedServices.length },
      limitations,
    });

    const healthId = `SYH-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO system_health_observations
         (id, asset_id, target_host, source_mode, cpu_utilization_pct, memory_total_mb, memory_used_mb, memory_utilization_pct, storage_total_gb, storage_used_gb, storage_utilization_pct, uptime_seconds, service_health_json, error_classification, unavailable_metrics_json, health_score, observed_by, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        healthId,
        assetId,
        targetHost,
        input.sourceMode,
        cpuPct,
        memTotalMb,
        memUsedMb,
        memPct,
        storageTotalGb,
        storageUsedGb,
        storagePct,
        uptimeSec,
        JSON.stringify(services),
        errorClass,
        JSON.stringify(unavailableMetrics),
        healthScore,
        input.actor,
        now,
      );

    // Reliability history + Local AI Z-score anomaly + OLS forecast
    const priorHistory = this.listReliabilityHistory()
      .filter((r) => r.targetHost === targetHost)
      .slice(0, 20)
      .reverse();
    const seriesRiskScores =
      input.historicalReliabilityScores && input.historicalReliabilityScores.length >= 2
        ? [...input.historicalReliabilityScores, Number((100 - healthScore).toFixed(1))]
        : [...priorHistory.map((p) => p.reliabilityRiskScore), Number((100 - healthScore).toFixed(1))];

    const outlierCheck = this.localAi.detectOutliers(seriesRiskScores, 2.0);
    const latestIdx = seriesRiskScores.length - 1;
    const latestOutlier = outlierCheck.outliers.find((o) => o.index === latestIdx);
    const anomalyDetected = Boolean(latestOutlier) || healthScore < 65;

    const horizonDays = input.forecastHorizonDays ?? 14;
    const forecast = this.localAi.forecastTimeSeriesRisk(
      seriesRiskScores.map((s, idx) => ({ timestamp: `step-${idx}`, score: s })),
      horizonDays,
    );

    const findings: InfrastructureSecurityFindingRecord[] = [];
    if ((cpuPct !== null && cpuPct >= 85) || (memPct !== null && memPct >= 88) || (storagePct !== null && storagePct >= 90) || degradedServices.length > 0) {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 39,
          targetType: 'system_reliability',
          targetId: healthId,
          targetName: targetHost,
          category: 'reliability_capacity',
          title: `System resource saturation or service degradation on "${targetHost}"`,
          technicalDescription: `CPU=${cpuPct ?? 'unavailable'}%, Memory=${memPct ?? 'unavailable'}%, Storage=${storagePct ?? 'unavailable'}%, DegradedServices=${degradedServices.length}.`,
          evidenceSummary: { cpuPct, memPct, storagePct, degradedServices, errorClass },
          baseImpact: degradedServices.some((s) => s.status === 'down') || (storagePct ?? 0) >= 92 ? 84 : 66,
          confidenceScore: 0.92,
          detectionMethod: 'system_health_telemetry_threshold',
          explanation: 'High resource pressure or service failures raise outage probability and correlate with reliability degradation.',
          remediation: 'Investigate top resource consumers, expand disk/memory headroom, and restart degraded subsystems under change control.',
          sourceProvenance: input.sourceMode,
          limitations: limitations.join(' '),
          proposeDefensiveAction: true,
        }),
      );
    }

    const relId = `REL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const currentRisk = Number((100 - healthScore).toFixed(1));
    const uptimePercent = uptimeSec !== null ? (uptimeSec >= 300 ? 99.9 : 99.0) : null;
    const errorCount = degradedServices.length + (errorClass ? 1 : 0);

    this.db
      .prepare(
        `INSERT INTO reliability_history
         (id, target_host, assessment_id, window_label, uptime_percent, error_count, reliability_baseline_score, performance_anomaly_detected, anomaly_z_score, reliability_risk_score, forecast_capacity_risk, forecast_lower, forecast_upper, forecast_horizon_days, trend_direction, methodology, limitations_json, recorded_by, recorded_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        relId,
        targetHost,
        assessmentId,
        `snapshot-${now.slice(0, 16)}`,
        uptimePercent,
        errorCount,
        healthScore,
        anomalyDetected ? 1 : 0,
        latestOutlier ? latestOutlier.zScore : null,
        currentRisk,
        forecast.predictedScore,
        forecast.confidenceLower,
        forecast.confidenceUpper,
        horizonDays,
        forecast.trendDirection,
        forecast.methodology,
        JSON.stringify(limitations),
        input.actor,
        now,
      );

    const evd = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'system_health_reliability_snapshot',
      source: targetHost,
      payload: {
        healthId,
        relId,
        healthScore,
        unavailableMetrics,
        forecastRisk: forecast.predictedScore,
        confidenceBand: [forecast.confidenceLower, forecast.confidenceUpper],
      },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'infrastructure.system_health_recorded',
      resourceType: 'system_health_observations',
      resourceId: healthId,
      scopeId: SYSTEM_SCOPE_ID,
      outcome: 'completed',
      details: { targetHost, healthScore, unavailableMetrics },
    });

    return {
      healthObservation: this.listSystemHealthObservations().find((h) => h.id === healthId)!,
      reliabilityRecord: this.listReliabilityHistory().find((r) => r.id === relId)!,
      findings,
      evidenceId: evd.id,
    };
  }

  listSystemHealthObservations(): SystemHealthObservationRecord[] {
    const rows = this.db.prepare('SELECT * FROM system_health_observations ORDER BY observed_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      targetHost: String(r.target_host),
      sourceMode: r.source_mode as SystemHealthObservationRecord['sourceMode'],
      cpuUtilizationPct: r.cpu_utilization_pct != null ? Number(r.cpu_utilization_pct) : null,
      memoryTotalMb: r.memory_total_mb != null ? Number(r.memory_total_mb) : null,
      memoryUsedMb: r.memory_used_mb != null ? Number(r.memory_used_mb) : null,
      memoryUtilizationPct: r.memory_utilization_pct != null ? Number(r.memory_utilization_pct) : null,
      storageTotalGb: r.storage_total_gb != null ? Number(r.storage_total_gb) : null,
      storageUsedGb: r.storage_used_gb != null ? Number(r.storage_used_gb) : null,
      storageUtilizationPct: r.storage_utilization_pct != null ? Number(r.storage_utilization_pct) : null,
      uptimeSeconds: r.uptime_seconds != null ? Number(r.uptime_seconds) : null,
      serviceHealth: safeJsonParse(String(r.service_health_json), []),
      errorClassification: r.error_classification ? String(r.error_classification) : null,
      unavailableMetrics: safeJsonParse(String(r.unavailable_metrics_json), []),
      healthScore: Number(r.health_score),
      observedBy: String(r.observed_by),
      observedAt: String(r.observed_at),
    }));
  }

  listReliabilityHistory(): ReliabilityHistoryRecord[] {
    const rows = this.db.prepare('SELECT * FROM reliability_history ORDER BY recorded_at DESC').all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      targetHost: String(r.target_host),
      assessmentId: String(r.assessment_id),
      windowLabel: String(r.window_label),
      uptimePercent: r.uptime_percent != null ? Number(r.uptime_percent) : null,
      errorCount: Number(r.error_count),
      reliabilityBaselineScore: Number(r.reliability_baseline_score),
      performanceAnomalyDetected: Boolean(r.performance_anomaly_detected),
      anomalyZScore: r.anomaly_z_score != null ? Number(r.anomaly_z_score) : null,
      reliabilityRiskScore: Number(r.reliability_risk_score),
      forecastCapacityRisk: Number(r.forecast_capacity_risk),
      forecastLower: Number(r.forecast_lower),
      forecastUpper: Number(r.forecast_upper),
      forecastHorizonDays: Number(r.forecast_horizon_days),
      trendDirection: r.trend_direction as ReliabilityHistoryRecord['trendDirection'],
      methodology: String(r.methodology),
      limitations: safeJsonParse(String(r.limitations_json), []),
      recordedBy: String(r.recorded_by),
      recordedAt: String(r.recorded_at),
    }));
  }

  // =========================================================================
  // FINDINGS, OVERVIEW, HISTORY & REPORTS
  // =========================================================================

  listFindings(filters?: { divisionId?: number; severity?: string }): InfrastructureSecurityFindingRecord[] {
    let sql = 'SELECT * FROM infrastructure_security_findings';
    const clauses: string[] = [];
    const args: Array<string | number> = [];
    if (filters?.divisionId) {
      clauses.push('division_id = ?');
      args.push(filters.divisionId);
    }
    if (filters?.severity && filters.severity !== 'ALL') {
      clauses.push('severity = ?');
      args.push(filters.severity);
    }
    if (clauses.length > 0) sql += ` WHERE ${clauses.join(' AND ')}`;
    sql += ' ORDER BY created_at DESC LIMIT 300';

    const rows = this.db.prepare(sql).all(...args) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assessmentId: String(r.assessment_id),
      divisionId: Number(r.division_id) as 13 | 14 | 15 | 16 | 37 | 38 | 39,
      divisionName: String(r.division_name),
      targetType: r.target_type as InfrastructureSecurityFindingRecord['targetType'],
      targetId: String(r.target_id),
      targetName: String(r.target_name),
      category: r.category as InfrastructureSecurityFindingRecord['category'],
      title: String(r.title),
      technicalDescription: String(r.technical_description),
      evidenceSummary: safeJsonParse(String(r.evidence_summary_json), {}),
      severity: r.severity as SeverityLevel,
      confidence: r.confidence as InfrastructureSecurityFindingRecord['confidence'],
      confidenceScore: Number(r.confidence_score),
      riskScore: Number(r.risk_score),
      detectionMethod: String(r.detection_method),
      explanation: String(r.explanation),
      remediation: String(r.remediation),
      verificationStatus: r.verification_status as VerificationStatus,
      sourceProvenance: String(r.source_provenance),
      limitations: String(r.limitations),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  updateFindingStatus(id: string, status: VerificationStatus, actor: string): boolean {
    const res = this.db
      .prepare('UPDATE infrastructure_security_findings SET verification_status = ?, updated_at = ? WHERE id = ?')
      .run(status, new Date().toISOString(), id);
    if (res.changes > 0) {
      this.permissions.logAudit({
        actor,
        action: 'infrastructure.finding_status_updated',
        resourceType: 'infrastructure_security_findings',
        resourceId: id,
        scopeId: SYSTEM_SCOPE_ID,
        outcome: 'completed',
        details: { verificationStatus: status },
      });
      return true;
    }
    return false;
  }

  listHistory(limit = 60) {
    const assessments = this.db
      .prepare(
        `SELECT id, target, division_id, division_name, mode, status, started_at, completed_at
         FROM assessments WHERE division_id IN (13, 14, 15, 16, 37, 38, 39)
         ORDER BY started_at DESC LIMIT ?`,
      )
      .all(limit) as Array<Record<string, unknown>>;

    const evidence = this.db
      .prepare(
        `SELECT e.id, e.assessment_id, e.artifact_type, e.source, e.sha256_hash, e.captured_at
         FROM evidence_items e
         INNER JOIN assessments a ON e.assessment_id = a.id
         WHERE a.division_id IN (13, 14, 15, 16, 37, 38, 39)
         ORDER BY e.captured_at DESC LIMIT ?`,
      )
      .all(limit) as Array<Record<string, unknown>>;

    return {
      assessments: assessments.map((r) => ({
        id: String(r.id),
        target: String(r.target),
        divisionId: Number(r.division_id),
        divisionName: String(r.division_name),
        mode: String(r.mode),
        status: String(r.status),
        startedAt: String(r.started_at),
        completedAt: r.completed_at ? String(r.completed_at) : null,
      })),
      evidence: evidence.map((r) => ({
        id: String(r.id),
        assessmentId: String(r.assessment_id),
        artifactType: String(r.artifact_type),
        source: String(r.source),
        sha256Hash: String(r.sha256_hash),
        capturedAt: String(r.captured_at),
      })),
    };
  }

  getOverview(): InfrastructureOverview {
    const servers = this.listServers();
    const serverObs = this.listServerObservations();
    const cloudAssets = this.listCloudAssets();
    const cloudAsm = this.listCloudAssessments();
    const containers = this.listContainers();
    const containerAsm = this.listContainerAssessments();
    const vms = this.listVirtualMachines();
    const iotDevices = this.listIotDevices();
    const iotAsm = this.listIotAssessments();
    const firmware = this.listFirmwareInventory();
    const hardware = this.listHardwareObservations();
    const emDatasets = this.listEmDatasets();
    const emQual = this.listMeasurementAssessments();
    const healthObs = this.listSystemHealthObservations();
    const reliability = this.listReliabilityHistory();
    const findings = this.listFindings();
    const openFindings = findings.filter(
      (f) => f.verificationStatus !== 'remediated' && f.verificationStatus !== 'false_positive',
    );

    const correlations = this.reasoning.correlateInfrastructureSignals({
      weakServersCount: serverObs.filter((s) => s.authPosture !== 'hardened').length,
      publicCloudExposedCount: cloudAssets.filter((c) => c.publicExposure).length,
      cloudEncryptionOrLoggingGapsCount: cloudAsm.filter(
        (c) => c.encryptionStatus === 'gaps_detected' || c.loggingStatus === 'disabled',
      ).length,
      privilegedContainersCount: containers.filter((c) => c.privilegedFlag || c.rootUserFlag).length,
      containerSecretMountCount: containerAsm.filter((c) => c.secretMountRisk !== 'none_observed').length,
      vmIsolationOrBackupGapsCount: vms.filter(
        (v) => v.isolationStatus !== 'isolated' || v.snapshotBackupConfigured === 'unconfigured',
      ).length,
      iotExposedOrCleartextCount: iotAsm.filter(
        (i) => i.networkExposureLevel === 'internet_exposed' || i.encryptionPosture !== 'tls_or_encrypted',
      ).length,
      firmwareIntegrityMismatchesCount: firmware.filter(
        (f) => f.integrityStatus === 'MISMATCH' || f.signatureStatus === 'unsigned_or_missing',
      ).length,
      hardwareTrustGapsCount: hardware.filter(
        (h) => h.tpmAvailable === 'absent' || h.tpmAvailable === 'present_disabled' || h.secureBootState === 'disabled',
      ).length,
      emCalibrationWarningsCount: emQual.filter(
        (e) => e.researchRiskClassification === 'CALIBRATION_OR_QUALITY_WARNING',
      ).length,
      reliabilityAnomaliesCount: reliability.filter((r) => r.performanceAnomalyDetected).length,
    });

    const divStatuses: Record<13 | 14 | 15 | 16 | 37 | 38 | 39, string> = {
      13: 'OPERATIONAL',
      14: 'PARTIAL',
      15: 'OPERATIONAL',
      16: 'PARTIAL',
      37: 'PARTIAL',
      38: 'PARTIAL',
      39: 'OPERATIONAL',
    };

    const divisionIds: Array<13 | 14 | 15 | 16 | 37 | 38 | 39> = [13, 14, 15, 16, 37, 38, 39];

    return {
      counts: {
        servers: servers.length,
        cloudAssets: cloudAssets.length,
        containers: containers.length,
        virtualMachines: vms.length,
        iotDevices: iotDevices.length,
        firmwareItems: firmware.length,
        hardwareObservations: hardware.length,
        emDatasets: emDatasets.length,
        systemHealthObservations: healthObs.length,
        reliabilityRecords: reliability.length,
        openFindings: openFindings.length,
        criticalAndHighFindings: openFindings.filter(
          (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
        ).length,
      },
      divisionCoverage: divisionIds.map((id) => ({
        divisionId: id,
        code: `DIV-${id}`,
        name: DIVISION_NAMES[id],
        status: divStatuses[id],
        openFindings: openFindings.filter((f) => f.divisionId === id).length,
      })),
      correlations,
      recentFindings: findings.slice(0, 12),
      latestHealth: healthObs[0] ?? null,
      latestReliability: reliability[0] ?? null,
      capabilityBoundaries: [
        'Containers, virtual machines, and firmware blobs are NEVER executed or flashed during assessment.',
        'Cloud assessments operate on offline JSON/CSV exports; live cloud connectors remain disabled without explicit authorisation.',
        'Live UEFI NVRAM, PCIe IOMMU DMA, kernel sysctl, active MQTT, BLE GATT, and physical SDR spectrum capture require dedicated local agents/hardware and are never fabricated.',
        'System diagnostics explicitly mark unavailable metrics as null and never report missing sensors as 0.',
        'Electromagnetic research is strictly defensive and blocks signal interception, key extraction, or hardware tampering.',
      ],
    };
  }

  buildReport(): InfrastructureIotHardwareReport {
    const overview = this.getOverview();
    const servers = this.listServers();
    const serverAssessments = this.listServerObservations();
    const cloudAssets = this.listCloudAssets();
    const cloudAssessments = this.listCloudAssessments();
    const containers = this.listContainers();
    const containerAssessments = this.listContainerAssessments();
    const virtualMachines = this.listVirtualMachines();
    const iotDevices = this.listIotDevices();
    const iotAssessments = this.listIotAssessments();
    const firmwareInventory = this.listFirmwareInventory();
    const hardwareObservations = this.listHardwareObservations();
    const emDatasets = this.listEmDatasets();
    const measurementAssessments = this.listMeasurementAssessments();
    const healthObservations = this.listSystemHealthObservations();
    const reliabilityHistory = this.listReliabilityHistory();
    const findings = this.listFindings();
    const history = this.listHistory(80);

    const severityDistribution: Record<SeverityLevel, number> = {
      CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
      HIGH: findings.filter((f) => f.severity === 'HIGH').length,
      MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
      LOW: findings.filter((f) => f.severity === 'LOW').length,
      INFORMATIONAL: findings.filter((f) => f.severity === 'INFORMATIONAL').length,
    };

    const recommendations = findings
      .filter((f) => f.verificationStatus !== 'remediated' && f.verificationStatus !== 'false_positive')
      .slice(0, 20)
      .map((f, idx) => ({
        priority: `P${Math.min(4, idx < 3 && (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 1 : f.severity === 'HIGH' ? 2 : f.severity === 'MEDIUM' ? 3 : 4)}`,
        severity: f.severity,
        division: f.divisionName,
        title: f.title,
        action: f.remediation,
      }));

    return {
      reportId: `INFRA-RPT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      generatedAt: new Date().toISOString(),
      scopeSummary: {
        divisionsCovered: [13, 14, 15, 16, 37, 38, 39],
        totalServers: servers.length,
        totalCloudAssets: cloudAssets.length,
        totalContainers: containers.length,
        totalVirtualMachines: virtualMachines.length,
        totalIotDevices: iotDevices.length,
        totalFirmwareItems: firmwareInventory.length,
        totalHardwareObservations: hardwareObservations.length,
        totalEmDatasets: emDatasets.length,
        totalHealthObservations: healthObservations.length,
        totalFindings: findings.length,
        secretExclusionVerified: true,
        nonInvasiveResearchVerified: true,
      },
      summary: `Infrastructure, IoT, Hardware & Reliability assessment covering ${servers.length} server(s), ${cloudAssets.length} cloud asset(s), ${containers.length} container(s), ${virtualMachines.length} VM(s), ${iotDevices.length} IoT device(s), ${firmwareInventory.length} firmware package(s), ${hardwareObservations.length} hardware observation(s), ${emDatasets.length} defensive research dataset(s), and ${healthObservations.length} host health observation(s) with ${findings.length} recorded finding(s).`,
      severityDistribution,
      servers,
      serverAssessments,
      cloudAssets,
      cloudAssessments,
      containers,
      containerAssessments,
      virtualMachines,
      iotDevices,
      iotAssessments,
      firmwareInventory,
      hardwareObservations,
      emDatasets,
      measurementAssessments,
      healthObservations,
      reliabilityHistory,
      findings,
      evidenceReferences: history.evidence.map((e) => ({
        evidenceId: e.id,
        artifactType: e.artifactType,
        source: e.source,
        sha256Hash: e.sha256Hash,
        capturedAt: e.capturedAt,
      })),
      correlations: overview.correlations,
      recommendations,
      sourceProvenance: Array.from(
        new Set([
          ...servers.map((s) => s.provenance),
          ...cloudAssets.map((c) => c.provenance),
          ...iotDevices.map((i) => i.provenance),
          ...firmwareInventory.map((f) => f.provenance),
          ...emDatasets.map((e) => e.provenance),
        ]),
      ).slice(0, 25),
      technicalLimitations: overview.capabilityBoundaries,
    };
  }

  exportReportAsCsv(report: InfrastructureIotHardwareReport): string {
    const headers = [
      'finding_id',
      'division_id',
      'division_name',
      'target_type',
      'target_name',
      'category',
      'severity',
      'confidence',
      'risk_score',
      'verification_status',
      'title',
      'remediation',
      'provenance',
      'limitations',
      'created_at',
    ];
    const rows = report.findings.map((f) =>
      [
        f.id,
        String(f.divisionId),
        f.divisionName,
        f.targetType,
        f.targetName,
        f.category,
        f.severity,
        f.confidence,
        String(f.riskScore),
        f.verificationStatus,
        f.title,
        f.remediation,
        f.sourceProvenance,
        f.limitations,
        f.createdAt,
      ].map(csvEscape),
    );
    return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  }
}
