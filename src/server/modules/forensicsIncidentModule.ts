import crypto from 'node:crypto';
import zlib from 'node:zlib';
import type { DatabaseSync } from 'node:sqlite';
import type {
  ArchiveEntryMetadata,
  ChainOfCustodyEventRecord,
  ConfidenceLevel,
  EventRelationshipRecord,
  EvidenceIntegrityCheckRecord,
  ForensicAnalysisRecord,
  ForensicArtifactRole,
  ForensicCaseRecord,
  ForensicEvidenceRecord,
  ForensicFileExaminationResult,
  ForensicIntegrityStatus,
  ForensicObservationRecord,
  ForensicsIncidentOverview,
  ForensicsIncidentReport,
  IncidentClassificationRecord,
  IncidentDetailBundle,
  IncidentEvidenceAssociationRecord,
  IncidentLifecycleStatus,
  IncidentNoteRecord,
  IncidentRecord,
  IncidentResponseRecommendationRecord,
  IncidentStatusHistoryRecord,
  PostIncidentReviewRecord,
  SeverityLevel,
  TimelineEventRecord,
} from '../../shared/types.js';
import { DefensiveActionEngine } from '../engines/defensiveActionEngine.js';
import { DigitalRealityEngine } from '../engines/digitalRealityEngine.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import { LocalAiEngine } from '../engines/localAiEngine.js';
import { PermissionAndTrustEngine, safeJsonParse } from '../engines/permissionEngine.js';
import { ReasoningEngine } from '../engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';

const MAX_STATIC_EXAM_BYTES = 512 * 1024;
const MAX_ARCHIVE_ENTRIES = 64;
const MAX_ARCHIVE_NESTING_DEPTH = 2;
const MAX_UNCOMPRESSED_ENTRY_BYTES = 2 * 1024 * 1024;
const MAX_COMPRESSION_RATIO = 50;

const FORBIDDEN_SECRET_KEYS = new Set([
  'password',
  'passwordhash',
  'password_hash',
  'passwd',
  'secret',
  'token',
  'tokenhash',
  'token_hash',
  'rawtoken',
  'raw_token',
  'sessiontoken',
  'session_token',
  'recoverycode',
  'recoverycodes',
  'recovery_code',
  'recovery_codes',
  'privatekey',
  'private_key',
  'apikey',
  'api_key',
  'authorization',
]);

const RAW_SECRET_PATTERNS: Array<{ regex: RegExp; replacement: string }> = [
  {
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  { regex: /\bsk-[a-zA-Z0-9_-]{16,}\b/g, replacement: '[REDACTED_API_KEY]' },
  { regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, replacement: '[REDACTED_GH_TOKEN]' },
  { regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g, replacement: '[REDACTED_GOOGLE_KEY]' },
  { regex: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { regex: /\bBearer\s+[A-Za-z0-9._-]{16,}\b/gi, replacement: 'Bearer [REDACTED_TOKEN]' },
  {
    regex: /\b(password|passwd|pwd|secret|token|private_key)\s*[:=]\s*(['"]?)[^\s'",;]{4,}\2/gi,
    replacement: '$1=[REDACTED_SECRET]',
  },
];

const VALID_LIFECYCLE_TRANSITIONS: Record<IncidentLifecycleStatus, IncidentLifecycleStatus[]> = {
  DETECTED: ['TRIAGED', 'INVESTIGATING'],
  TRIAGED: ['INVESTIGATING', 'RESPONSE_RECOMMENDED', 'UNDER_REVIEW'],
  INVESTIGATING: ['RESPONSE_RECOMMENDED', 'UNDER_REVIEW', 'RESOLVED'],
  RESPONSE_RECOMMENDED: ['INVESTIGATING', 'UNDER_REVIEW', 'RESOLVED'],
  UNDER_REVIEW: ['INVESTIGATING', 'RESPONSE_RECOMMENDED', 'RESOLVED', 'CLOSED'],
  RESOLVED: ['UNDER_REVIEW', 'CLOSED', 'INVESTIGATING'],
  CLOSED: ['UNDER_REVIEW'],
};

function redactSensitiveText(raw: string): string {
  let out = raw || '';
  for (const p of RAW_SECRET_PATTERNS) {
    out = out.replace(p.regex, p.replacement);
  }
  return out;
}

function sanitizeMetadata(obj: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!obj || typeof obj !== 'object') return {};
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    const norm = k.toLowerCase().replace(/[^a-z0-9_]/g, '');
    if (FORBIDDEN_SECRET_KEYS.has(norm)) continue;
    if (typeof v === 'string') {
      clean[k] = redactSensitiveText(v).slice(0, 600);
    } else if (Array.isArray(v)) {
      clean[k] = v.slice(0, 60).map((item) =>
        typeof item === 'string'
          ? redactSensitiveText(item).slice(0, 300)
          : item && typeof item === 'object'
            ? sanitizeMetadata(item as Record<string, unknown>)
            : item,
      );
    } else if (v && typeof v === 'object') {
      clean[k] = sanitizeMetadata(v as Record<string, unknown>);
    } else {
      clean[k] = v;
    }
  }
  return clean;
}

function csvEscape(raw: string): string {
  let safe = raw ?? '';
  if (/^[=+\-@\t\r]/.test(safe)) {
    safe = `'${safe}`;
  }
  return `"${safe.replace(/"/g, '""')}"`;
}

function normalizeToUtcIso(rawTimestamp: string): string | null {
  const trimmed = (rawTimestamp || '').trim();
  if (!trimmed) return null;
  const parsed = Date.parse(trimmed);
  if (!Number.isFinite(parsed)) {
    // Support YYYY-MM-DD HH:mm:ss without timezone -> interpret as UTC
    const isoLike = trimmed.match(/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/);
    if (isoLike) {
      const coerced = Date.parse(`${isoLike[1]}T${isoLike[2]}Z`);
      if (Number.isFinite(coerced)) return new Date(coerced).toISOString();
    }
    return null;
  }
  return new Date(parsed).toISOString();
}

export class ForensicsIncidentModule {
  private readonly reality: DigitalRealityEngine;
  private readonly localAi: LocalAiEngine;
  private readonly evidenceEngine: EvidenceIntelligenceEngine;
  private readonly reasoning: ReasoningEngine;
  private readonly riskEngine: RiskIntelligenceEngine;
  private readonly defensiveActions: DefensiveActionEngine;

  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {
    this.reality = new DigitalRealityEngine(db);
    this.localAi = new LocalAiEngine();
    this.evidenceEngine = new EvidenceIntelligenceEngine(db);
    this.reasoning = new ReasoningEngine();
    this.riskEngine = new RiskIntelligenceEngine();
    this.defensiveActions = new DefensiveActionEngine(db, permissions);
  }

  private ensureLocalGovernanceScope(actor: string): string {
    const scopeId = 'SCP-P7-LOCAL';
    const existing = this.db
      .prepare('SELECT id FROM permissions_scope WHERE id = ?')
      .get(scopeId) as { id: string } | undefined;
    if (!existing) {
      const now = new Date();
      const expiresAt = new Date(now.getTime() + 3650 * 24 * 3600_000).toISOString();
      this.db
        .prepare(
          `INSERT INTO permissions_scope
           (id, asset_id, target_pattern, assessment_mode, consent_granted_by, consent_text, scope_notes, expires_at, revoked, created_at)
           VALUES (?, NULL, ?, 'passive', ?, ?, ?, ?, 0, ?)`,
        )
        .run(
          scopeId,
          'local://forensics-incident-governance',
          actor,
          'Authorised Phase 7 digital forensics & incident response local evidence workspace.',
          'Internal defensive forensic casework and incident lifecycle ledger.',
          expiresAt,
          now.toISOString(),
        );
    }
    return scopeId;
  }

  private registerEngine3Evidence(params: {
    target: string;
    divisionId: 33 | 34;
    artifactType: string;
    source: string;
    actor: string;
    payload: Record<string, unknown>;
  }): string {
    const scopeId = this.ensureLocalGovernanceScope(params.actor);
    const assessmentId = `ASM-P7-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const divName =
      params.divisionId === 33 ? 'Digital Forensics' : 'Incident Response and Investigation';

    this.db
      .prepare(
        `INSERT INTO assessments
         (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, completed_at, duration_ms, summary_json, limitations_json, error_message)
         VALUES (?, NULL, ?, ?, ?, ?, 'passive', 'completed', ?, ?, 1, ?, ?, NULL)`,
      )
      .run(
        assessmentId,
        params.target,
        scopeId,
        params.divisionId,
        divName,
        now,
        now,
        JSON.stringify({ artifactType: params.artifactType }),
        JSON.stringify(['Static defensive forensic evidence capture; no code executed.']),
      );

    const item = this.evidenceEngine.collectArtifact({
      assessmentId,
      artifactType: params.artifactType,
      source: params.source,
      payload: sanitizeMetadata(params.payload),
    });
    return item.id;
  }

  // --- Cases ---

  createCase(input: {
    title: string;
    description: string;
    priority: SeverityLevel;
    authorizationScopeId?: string | null;
    sourceProvenance?: string;
    limitations?: string[];
    actor: string;
  }): ForensicCaseRecord {
    const id = `CASE-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const caseNumber = `EM-IR-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${id.slice(5, 9)}`;
    const now = new Date().toISOString();
    const scopeId = input.authorizationScopeId?.trim() || null;
    if (scopeId) {
      const exists = this.db.prepare('SELECT id FROM permissions_scope WHERE id = ?').get(scopeId);
      if (!exists) {
        throw new Error(`Authorisation scope "${scopeId}" not found.`);
      }
    }

    const limitations = input.limitations?.length
      ? input.limitations.map((l) => redactSensitiveText(l))
      : [
          'Browser/server runtime handles static artifacts and authorised logs only.',
          'Raw disk imaging and volatile RAM capture require a privileged local companion agent.',
        ];

    const record: ForensicCaseRecord = {
      id,
      caseNumber,
      title: redactSensitiveText(input.title.trim()),
      description: redactSensitiveText(input.description.trim()),
      status: 'open',
      priority: input.priority,
      leadInvestigator: input.actor,
      authorizationScopeId: scopeId,
      sourceProvenance: redactSensitiveText(input.sourceProvenance?.trim() || 'operator_case_intake'),
      limitations,
      createdAt: now,
      updatedAt: now,
    };

    this.db
      .prepare(
        `INSERT INTO forensic_cases
         (id, case_number, title, description, status, priority, lead_investigator, authorization_scope_id, source_provenance, limitations_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.id,
        record.caseNumber,
        record.title,
        record.description,
        record.status,
        record.priority,
        record.leadInvestigator,
        record.authorizationScopeId,
        record.sourceProvenance,
        JSON.stringify(record.limitations),
        record.createdAt,
        record.updatedAt,
      );

    this.permissions.logAudit({
      actor: input.actor,
      action: 'forensics.case_created',
      resourceType: 'forensic_case',
      resourceId: record.id,
      scopeId: record.authorizationScopeId,
      outcome: 'completed',
      details: { caseNumber: record.caseNumber, priority: record.priority },
    });

    return record;
  }

  listCases(): ForensicCaseRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM forensic_cases ORDER BY updated_at DESC LIMIT 100')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapCaseRow(r));
  }

  getCaseBundle(caseId: string): {
    caseRecord: ForensicCaseRecord;
    evidence: ForensicEvidenceRecord[];
    observations: ForensicObservationRecord[];
    analyses: ForensicAnalysisRecord[];
    custodyHistory: ChainOfCustodyEventRecord[];
  } | null {
    const row = this.db.prepare('SELECT * FROM forensic_cases WHERE id = ?').get(caseId) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;

    const evidence = (
      this.db
        .prepare('SELECT * FROM forensic_evidence_records WHERE case_id = ? ORDER BY acquired_at DESC')
        .all(caseId) as Array<Record<string, unknown>>
    ).map((r) => this.mapEvidenceRow(r));

    const observations = (
      this.db
        .prepare('SELECT * FROM forensic_observations WHERE case_id = ? ORDER BY observed_at DESC')
        .all(caseId) as Array<Record<string, unknown>>
    ).map((r) => this.mapObservationRow(r));

    const analyses = (
      this.db
        .prepare('SELECT * FROM forensic_analysis_results WHERE case_id = ? ORDER BY created_at DESC')
        .all(caseId) as Array<Record<string, unknown>>
    ).map((r) => this.mapAnalysisRow(r));

    const custodyHistory = (
      this.db
        .prepare('SELECT * FROM forensic_chain_of_custody WHERE case_id = ? ORDER BY occurred_at ASC')
        .all(caseId) as Array<Record<string, unknown>>
    ).map((r) => this.mapCustodyRow(r));

    return {
      caseRecord: this.mapCaseRow(row),
      evidence,
      observations,
      analyses,
      custodyHistory,
    };
  }

  // --- Evidence Registration, Integrity & Chain of Custody ---

  registerEvidence(input: {
    caseId: string;
    assetId?: string | null;
    evidenceTitle: string;
    artifactType: ForensicEvidenceRecord['artifactType'];
    artifactRole?: ForensicArtifactRole;
    parentEvidenceId?: string | null;
    sourcePathOrOrigin: string;
    custodianOwner: string;
    contentBase64?: string;
    submittedSha256?: string;
    sizeBytes?: number;
    isComplete?: boolean;
    reliability?: ConfidenceLevel;
    reliabilityNote?: string;
    handlingNotes?: string;
    metadata?: Record<string, unknown>;
    actor: string;
  }): {
    evidence: ForensicEvidenceRecord;
    custodyEvent: ChainOfCustodyEventRecord;
    integrityCheck: EvidenceIntegrityCheckRecord;
    engineEvidenceId: string;
  } {
    const caseRow = this.db.prepare('SELECT id FROM forensic_cases WHERE id = ?').get(input.caseId);
    if (!caseRow) {
      throw new Error(`Forensic case "${input.caseId}" not found.`);
    }

    if (input.assetId) {
      const asset = this.reality.getAsset(input.assetId);
      if (!asset) {
        throw new Error(`Referenced asset "${input.assetId}" not found.`);
      }
    }

    let parentRow: ForensicEvidenceRecord | null = null;
    if (input.parentEvidenceId) {
      const pr = this.db
        .prepare('SELECT * FROM forensic_evidence_records WHERE id = ?')
        .get(input.parentEvidenceId) as Record<string, unknown> | undefined;
      if (!pr) {
        throw new Error(`Parent evidence "${input.parentEvidenceId}" not found.`);
      }
      parentRow = this.mapEvidenceRow(pr);
    }

    const cleanMeta = sanitizeMetadata(input.metadata);
    let computedSha256: string;
    let sizeBytes = input.sizeBytes ?? 0;

    if (input.contentBase64) {
      const buf = Buffer.from(input.contentBase64, 'base64');
      if (buf.length > MAX_STATIC_EXAM_BYTES) {
        throw new Error(`Submitted forensic sample exceeds ${MAX_STATIC_EXAM_BYTES} byte limit.`);
      }
      computedSha256 = crypto.createHash('sha256').update(buf).digest('hex');
      sizeBytes = buf.length;
    } else if (input.submittedSha256 && /^[a-f0-9]{64}$/i.test(input.submittedSha256.trim())) {
      computedSha256 = input.submittedSha256.trim().toLowerCase();
    } else {
      const canonical = JSON.stringify({
        caseId: input.caseId,
        evidenceTitle: input.evidenceTitle.trim(),
        sourcePathOrOrigin: input.sourcePathOrOrigin.trim(),
        metadata: cleanMeta,
      });
      computedSha256 = crypto.createHash('sha256').update(canonical).digest('hex');
    }

    const expectedMatch =
      input.submittedSha256 && /^[a-f0-9]{64}$/i.test(input.submittedSha256.trim())
        ? input.submittedSha256.trim().toLowerCase() === computedSha256
        : true;

    const isComplete = input.isComplete ?? true;
    const integrityStatus: ForensicIntegrityStatus = !expectedMatch
      ? 'mismatch_tampered'
      : !isComplete
        ? 'incomplete'
        : 'verified';

    const now = new Date().toISOString();
    const id = `FEVD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const role: ForensicArtifactRole = input.artifactRole ?? 'original_reference';
    const reliability: ConfidenceLevel = input.reliability ?? (isComplete ? 'HIGH' : 'MEDIUM');
    const reliabilityNote = redactSensitiveText(
      input.reliabilityNote?.trim() ||
        (isComplete
          ? 'Complete acquisition digest recorded at intake.'
          : 'Marked incomplete by submitter; partial artifact boundaries apply.'),
    );

    const evidence: ForensicEvidenceRecord = {
      id,
      caseId: input.caseId,
      assetId: input.assetId || null,
      evidenceTitle: redactSensitiveText(input.evidenceTitle.trim()),
      artifactType: input.artifactType,
      artifactRole: role,
      parentEvidenceId: parentRow ? parentRow.id : null,
      sourcePathOrOrigin: redactSensitiveText(input.sourcePathOrOrigin.trim()),
      custodianOwner: redactSensitiveText(input.custodianOwner.trim()),
      acquiredBy: input.actor,
      acquiredAt: now,
      sizeBytes,
      sha256Hash: computedSha256,
      integrityStatus,
      versionNumber: parentRow ? parentRow.versionNumber + 1 : 1,
      isComplete,
      reliability,
      reliabilityNote,
      handlingNotes: redactSensitiveText(
        input.handlingNotes?.trim() || 'Preserved read-only without code execution.',
      ),
      metadata: cleanMeta,
      createdAt: now,
      updatedAt: now,
    };

    this.db
      .prepare(
        `INSERT INTO forensic_evidence_records
         (id, case_id, asset_id, evidence_title, artifact_type, artifact_role, parent_evidence_id, source_path_or_origin, custodian_owner, acquired_by, acquired_at, size_bytes, sha256_hash, integrity_status, version_number, is_complete, reliability, reliability_note, handling_notes, metadata_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        evidence.id,
        evidence.caseId,
        evidence.assetId,
        evidence.evidenceTitle,
        evidence.artifactType,
        evidence.artifactRole,
        evidence.parentEvidenceId,
        evidence.sourcePathOrOrigin,
        evidence.custodianOwner,
        evidence.acquiredBy,
        evidence.acquiredAt,
        evidence.sizeBytes,
        evidence.sha256Hash,
        evidence.integrityStatus,
        evidence.versionNumber,
        evidence.isComplete ? 1 : 0,
        evidence.reliability,
        evidence.reliabilityNote,
        evidence.handlingNotes,
        JSON.stringify(evidence.metadata),
        evidence.createdAt,
        evidence.updatedAt,
      );

    const checkId = `FINT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const expectedSha = input.submittedSha256?.trim().toLowerCase() || computedSha256;
    const integrityCheck: EvidenceIntegrityCheckRecord = {
      id: checkId,
      evidenceId: evidence.id,
      expectedSha256: expectedSha,
      computedSha256,
      matched: expectedMatch,
      status: integrityStatus,
      checkedBy: input.actor,
      verificationMethod: input.contentBase64 ? 're_submitted_bytes' : 'stored_sha256_recheck',
      notes: expectedMatch
        ? 'Initial acquisition SHA-256 verification succeeded.'
        : 'Submitted SHA-256 did not match acquired byte digest.',
      checkedAt: now,
    };

    this.db
      .prepare(
        `INSERT INTO forensic_evidence_integrity_checks
         (id, evidence_id, expected_sha256, computed_sha256, matched, status, checked_by, verification_method, notes, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        integrityCheck.id,
        integrityCheck.evidenceId,
        integrityCheck.expectedSha256,
        integrityCheck.computedSha256,
        integrityCheck.matched ? 1 : 0,
        integrityCheck.status,
        integrityCheck.checkedBy,
        integrityCheck.verificationMethod,
        integrityCheck.notes,
        integrityCheck.checkedAt,
      );

    const custodyAction: ChainOfCustodyEventRecord['actionType'] =
      role === 'forensic_copy' ? 'forensic_copy_created' : 'acquired';
    const custodyEvent = this.appendCustodyEvent({
      evidenceId: evidence.id,
      caseId: evidence.caseId,
      actionType: custodyAction,
      actor: input.actor,
      fromCustodian: parentRow ? parentRow.custodianOwner : null,
      toCustodian: evidence.custodianOwner,
      purpose:
        role === 'forensic_copy'
          ? `Created working forensic copy from ${parentRow?.id}`
          : 'Initial authorised evidence intake and hash sealing',
      integrityVerified: expectedMatch,
      sha256AtEvent: evidence.sha256Hash,
      notes: evidence.handlingNotes,
    });

    this.db
      .prepare('UPDATE forensic_cases SET updated_at = ? WHERE id = ?')
      .run(now, evidence.caseId);

    const engineEvidenceId = this.registerEngine3Evidence({
      target: evidence.sourcePathOrOrigin,
      divisionId: 33,
      artifactType: `forensic_${evidence.artifactType}`,
      source: `Case ${evidence.caseId} (${evidence.custodianOwner})`,
      actor: input.actor,
      payload: {
        forensicEvidenceId: evidence.id,
        role: evidence.artifactRole,
        sha256Hash: evidence.sha256Hash,
        sizeBytes: evidence.sizeBytes,
        integrityStatus: evidence.integrityStatus,
      },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'forensics.evidence_registered',
      resourceType: 'forensic_evidence',
      resourceId: evidence.id,
      scopeId: null,
      outcome: 'completed',
      details: {
        caseId: evidence.caseId,
        role: evidence.artifactRole,
        sha256Hash: evidence.sha256Hash,
        integrityStatus: evidence.integrityStatus,
      },
    });

    return { evidence, custodyEvent, integrityCheck, engineEvidenceId };
  }

  listEvidence(caseId?: string): ForensicEvidenceRecord[] {
    const rows = caseId
      ? (this.db
          .prepare('SELECT * FROM forensic_evidence_records WHERE case_id = ? ORDER BY acquired_at DESC')
          .all(caseId) as Array<Record<string, unknown>>)
      : (this.db
          .prepare('SELECT * FROM forensic_evidence_records ORDER BY acquired_at DESC LIMIT 200')
          .all() as Array<Record<string, unknown>>);
    return rows.map((r) => this.mapEvidenceRow(r));
  }

  verifyEvidenceIntegrity(
    evidenceId: string,
    actor: string,
    input?: {
      contentBase64?: string;
      submittedSha256?: string;
      notes?: string;
    },
  ): {
    evidence: ForensicEvidenceRecord;
    check: EvidenceIntegrityCheckRecord;
    custodyEvent: ChainOfCustodyEventRecord;
  } | null {
    const row = this.db
      .prepare('SELECT * FROM forensic_evidence_records WHERE id = ?')
      .get(evidenceId) as Record<string, unknown> | undefined;
    if (!row) return null;

    const existing = this.mapEvidenceRow(row);
    let computedSha256 = existing.sha256Hash;
    let verificationMethod: EvidenceIntegrityCheckRecord['verificationMethod'] =
      'stored_sha256_recheck';

    if (input?.contentBase64) {
      const buf = Buffer.from(input.contentBase64, 'base64');
      if (buf.length > MAX_STATIC_EXAM_BYTES) {
        throw new Error(`Verification payload exceeds ${MAX_STATIC_EXAM_BYTES} byte cap.`);
      }
      computedSha256 = crypto.createHash('sha256').update(buf).digest('hex');
      verificationMethod = 're_submitted_bytes';
    } else if (input?.submittedSha256) {
      const cleaned = input.submittedSha256.trim().toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(cleaned)) {
        throw new Error('submittedSha256 must be a valid 64-character SHA-256 hex digest.');
      }
      computedSha256 = cleaned;
      verificationMethod = 're_submitted_digest';
    }

    const matched = computedSha256 === existing.sha256Hash;
    const status: ForensicIntegrityStatus = !matched
      ? 'mismatch_tampered'
      : !existing.isComplete
        ? 'incomplete'
        : 'verified';
    const now = new Date().toISOString();

    const check: EvidenceIntegrityCheckRecord = {
      id: `FINT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      evidenceId: existing.id,
      expectedSha256: existing.sha256Hash,
      computedSha256,
      matched,
      status,
      checkedBy: actor,
      verificationMethod,
      notes: redactSensitiveText(
        input?.notes?.trim() ||
          (matched
            ? 'SHA-256 integrity verified against original baseline digest.'
            : 'CRITICAL: SHA-256 mismatch detected; original baseline digest preserved for forensic audit.'),
      ),
      checkedAt: now,
    };

    this.db
      .prepare(
        `INSERT INTO forensic_evidence_integrity_checks
         (id, evidence_id, expected_sha256, computed_sha256, matched, status, checked_by, verification_method, notes, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        check.id,
        check.evidenceId,
        check.expectedSha256,
        check.computedSha256,
        check.matched ? 1 : 0,
        check.status,
        check.checkedBy,
        check.verificationMethod,
        check.notes,
        check.checkedAt,
      );

    // Update integrity_status without ever overwriting the original sha256_hash
    this.db
      .prepare('UPDATE forensic_evidence_records SET integrity_status = ?, updated_at = ? WHERE id = ?')
      .run(status, now, existing.id);

    const custodyEvent = this.appendCustodyEvent({
      evidenceId: existing.id,
      caseId: existing.caseId,
      actionType: 'integrity_checked',
      actor,
      fromCustodian: existing.custodianOwner,
      toCustodian: existing.custodianOwner,
      purpose: `SHA-256 integrity verification (${verificationMethod})`,
      integrityVerified: matched,
      sha256AtEvent: computedSha256,
      notes: check.notes,
    });

    if (!matched) {
      this.createObservation({
        caseId: existing.caseId,
        evidenceId: existing.id,
        observationType: 'integrity_mismatch',
        source: 'SHA-256 Integrity Monitor',
        summary: `Integrity mismatch detected for evidence ${existing.evidenceTitle} (${existing.id})`,
        confidence: 'HIGH',
        confidenceScore: 0.99,
        severity: 'HIGH',
        reliability: 'HIGH',
        details: {
          expectedSha256: existing.sha256Hash,
          computedSha256,
          verificationMethod,
        },
        limitations:
          'Digest mismatch proves the compared bytes/hash differ from baseline intake, not which host process modified them.',
      });
    }

    this.permissions.logAudit({
      actor,
      action: 'forensics.integrity_verified',
      resourceType: 'forensic_evidence',
      resourceId: existing.id,
      scopeId: null,
      outcome: matched ? 'completed' : 'failed',
      details: { matched, verificationMethod, status },
    });

    const updated = this.mapEvidenceRow(
      this.db
        .prepare('SELECT * FROM forensic_evidence_records WHERE id = ?')
        .get(existing.id) as Record<string, unknown>,
    );
    return { evidence: updated, check, custodyEvent };
  }

  getEvidenceCustodyAndChecks(evidenceId: string): {
    evidence: ForensicEvidenceRecord;
    custodyHistory: ChainOfCustodyEventRecord[];
    integrityChecks: EvidenceIntegrityCheckRecord[];
  } | null {
    const row = this.db
      .prepare('SELECT * FROM forensic_evidence_records WHERE id = ?')
      .get(evidenceId) as Record<string, unknown> | undefined;
    if (!row) return null;

    const custodyHistory = (
      this.db
        .prepare('SELECT * FROM forensic_chain_of_custody WHERE evidence_id = ? ORDER BY occurred_at ASC')
        .all(evidenceId) as Array<Record<string, unknown>>
    ).map((r) => this.mapCustodyRow(r));

    const integrityChecks = (
      this.db
        .prepare('SELECT * FROM forensic_evidence_integrity_checks WHERE evidence_id = ? ORDER BY checked_at DESC')
        .all(evidenceId) as Array<Record<string, unknown>>
    ).map((r) => this.mapIntegrityCheckRow(r));

    return {
      evidence: this.mapEvidenceRow(row),
      custodyHistory,
      integrityChecks,
    };
  }

  transferEvidenceCustody(
    evidenceId: string,
    actor: string,
    input: { toCustodian: string; purpose: string; notes?: string },
  ): { evidence: ForensicEvidenceRecord; custodyEvent: ChainOfCustodyEventRecord } | null {
    const row = this.db
      .prepare('SELECT * FROM forensic_evidence_records WHERE id = ?')
      .get(evidenceId) as Record<string, unknown> | undefined;
    if (!row) return null;

    const existing = this.mapEvidenceRow(row);
    const now = new Date().toISOString();
    const toCustodian = redactSensitiveText(input.toCustodian.trim());
    const nextVersion = existing.versionNumber + 1;

    this.db
      .prepare(
        `UPDATE forensic_evidence_records
         SET custodian_owner = ?, version_number = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(toCustodian, nextVersion, now, existing.id);

    const custodyEvent = this.appendCustodyEvent({
      evidenceId: existing.id,
      caseId: existing.caseId,
      actionType: 'custody_transferred',
      actor,
      fromCustodian: existing.custodianOwner,
      toCustodian,
      purpose: redactSensitiveText(input.purpose.trim()),
      integrityVerified: existing.integrityStatus === 'verified',
      sha256AtEvent: existing.sha256Hash,
      notes: redactSensitiveText(input.notes?.trim() || 'Custody transfer recorded.'),
    });

    this.permissions.logAudit({
      actor,
      action: 'forensics.custody_transferred',
      resourceType: 'forensic_evidence',
      resourceId: existing.id,
      scopeId: null,
      outcome: 'completed',
      details: {
        fromCustodian: existing.custodianOwner,
        toCustodian,
        versionNumber: nextVersion,
      },
    });

    const updated = this.mapEvidenceRow(
      this.db
        .prepare('SELECT * FROM forensic_evidence_records WHERE id = ?')
        .get(existing.id) as Record<string, unknown>,
    );
    return { evidence: updated, custodyEvent };
  }

  private appendCustodyEvent(input: {
    evidenceId: string;
    caseId: string;
    actionType: ChainOfCustodyEventRecord['actionType'];
    actor: string;
    fromCustodian: string | null;
    toCustodian: string | null;
    purpose: string;
    integrityVerified: boolean;
    sha256AtEvent: string;
    notes: string;
  }): ChainOfCustodyEventRecord {
    const id = `FCOC-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const occurredAt = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO forensic_chain_of_custody
         (id, evidence_id, case_id, action_type, actor, from_custodian, to_custodian, purpose, integrity_verified, sha256_at_event, notes, occurred_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.evidenceId,
        input.caseId,
        input.actionType,
        input.actor,
        input.fromCustodian,
        input.toCustodian,
        input.purpose,
        input.integrityVerified ? 1 : 0,
        input.sha256AtEvent,
        input.notes,
        occurredAt,
      );

    return {
      id,
      evidenceId: input.evidenceId,
      caseId: input.caseId,
      actionType: input.actionType,
      actor: input.actor,
      fromCustodian: input.fromCustodian,
      toCustodian: input.toCustodian,
      purpose: input.purpose,
      integrityVerified: input.integrityVerified,
      sha256AtEvent: input.sha256AtEvent,
      notes: input.notes,
      occurredAt,
    };
  }

  // --- Safe Static File, Archive & Document Metadata Examination (NEVER executes) ---

  examineFileArtifact(input: {
    filename: string;
    contentBase64: string;
    caseId?: string | null;
    evidenceId?: string | null;
    declaredCreatedAt?: string | null;
    declaredModifiedAt?: string | null;
    actor: string;
  }): {
    examination: ForensicFileExaminationResult;
    analysisRecord: ForensicAnalysisRecord | null;
    observations: ForensicObservationRecord[];
    engineEvidenceId: string;
  } {
    const safeName = input.filename.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 200) || 'artifact.bin';
    const rawBuf = Buffer.from(input.contentBase64, 'base64');
    if (rawBuf.length === 0) {
      throw new Error('Uploaded forensic artifact payload is empty.');
    }
    if (rawBuf.length > MAX_STATIC_EXAM_BYTES) {
      throw new Error(
        `Artifact exceeds maximum ${MAX_STATIC_EXAM_BYTES} byte static inspection limit.`,
      );
    }

    if (input.caseId) {
      const c = this.db.prepare('SELECT id FROM forensic_cases WHERE id = ?').get(input.caseId);
      if (!c) throw new Error(`Forensic case "${input.caseId}" not found.`);
    }
    if (input.evidenceId) {
      const e = this.db
        .prepare('SELECT id FROM forensic_evidence_records WHERE id = ?')
        .get(input.evidenceId);
      if (!e) throw new Error(`Forensic evidence "${input.evidenceId}" not found.`);
    }

    const sha256Hash = crypto.createHash('sha256').update(rawBuf).digest('hex');
    const ext = safeName.includes('.') ? safeName.split('.').pop()!.toLowerCase() : '';
    const sig = this.detectMagicSignature(rawBuf);
    const extensionConsistent = this.checkExtensionConsistency(ext, sig.type);

    // Byte Shannon entropy
    const freq = new Array<number>(256).fill(0);
    for (let i = 0; i < rawBuf.length; i++) freq[rawBuf[i]]++;
    let entropy = 0;
    for (const count of freq) {
      if (count > 0) {
        const p = count / rawBuf.length;
        entropy -= p * Math.log2(p);
      }
    }
    const shannonEntropyBits = Number(entropy.toFixed(4));
    const entropyClassification =
      shannonEntropyBits >= 7.4
        ? 'very_high_entropy_packed_or_encrypted'
        : shannonEntropyBits >= 6.0
          ? 'elevated_entropy'
          : 'normal_or_text_entropy';

    // Static archive inspection (strict entry, size, compression ratio & nesting depth <= 2)
    const archiveInspection = this.inspectArchiveSafely(rawBuf, sig.type, ext);

    // Static document metadata inspection
    const documentMetadata = this.extractDocumentMetadataSafely(
      rawBuf,
      sig.type,
      ext,
      archiveInspection.entries,
    );

    const suspiciousIndicators: string[] = [];
    if (!extensionConsistent) {
      suspiciousIndicators.push(
        `Extension ".${ext || 'none'}" conflicts with detected magic signature "${sig.type}"`,
      );
    }
    if (shannonEntropyBits >= 7.4 && sig.type !== 'ZIP/OOXML' && sig.type !== 'GZIP' && sig.type !== 'PNG' && sig.type !== 'JPEG') {
      suspiciousIndicators.push(`Very high byte entropy (${shannonEntropyBits} bits/byte)`);
    }
    if (archiveInspection.limitTriggered && archiveInspection.limitReason) {
      suspiciousIndicators.push(archiveInspection.limitReason);
    }
    for (const marker of documentMetadata.activeContentIndicators) {
      suspiciousIndicators.push(`Document active/embedded marker detected: ${marker}`);
    }

    // Static text indicators on readable text buffers (secrets scrubbed first)
    const sampleText = redactSensitiveText(
      rawBuf.subarray(0, Math.min(rawBuf.length, 65536)).toString('utf8'),
    );
    if (sig.type === 'Text/Script' || sig.type === 'JSON/Data') {
      const staticPatterns: Array<[string, RegExp]> = [
        ['Encoded PowerShell flag (-enc / FromBase64String)', /(?:-enc\b|-encodedcommand\b|frombase64string)/i],
        ['Dynamic evaluation primitive (eval / Function)', /\b(?:eval|new\s+Function)\s*\(/i],
        ['Process execution API token (child_process / WScript.Shell)', /\b(?:child_process|WScript\.Shell|ShellExecute)\b/i],
        ['Outbound download cradle token (Invoke-WebRequest / curl | sh)', /\b(?:Invoke-WebRequest|curl\s+[^\n|]*\|\s*(?:sh|bash)|wget\s+[^\n|]*\|\s*(?:sh|bash))\b/i],
      ];
      for (const [label, regex] of staticPatterns) {
        if (regex.test(sampleText)) {
          suspiciousIndicators.push(`Static text pattern: ${label}`);
        }
      }
    }

    const now = new Date().toISOString();
    const analysisId = `FEX-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const examination: ForensicFileExaminationResult = {
      analysisId,
      caseId: input.caseId || null,
      evidenceId: input.evidenceId || null,
      filename: safeName,
      declaredExtension: ext || 'none',
      detectedMagicType: sig.type,
      mimeType: sig.mimeType,
      extensionConsistent,
      sizeBytes: rawBuf.length,
      sha256Hash,
      shannonEntropyBits,
      entropyClassification,
      fileTimestamps: {
        declaredCreatedAt: input.declaredCreatedAt ? normalizeToUtcIso(input.declaredCreatedAt) : null,
        declaredModifiedAt: input.declaredModifiedAt ? normalizeToUtcIso(input.declaredModifiedAt) : null,
        examinedAt: now,
      },
      archiveInspection,
      documentMetadata,
      suspiciousIndicators,
      provenanceNote: 'Non-executing static byte, signature, metadata, and bounded archive header analysis.',
      limitations: [
        'Submitted artifact was never executed, detonated, or parsed by an external document engine.',
        `Static upload inspection is strictly capped at ${MAX_STATIC_EXAM_BYTES} bytes, ${MAX_ARCHIVE_ENTRIES} archive entries, and nesting depth ${MAX_ARCHIVE_NESTING_DEPTH}.`,
        'Static indicators alone do not confirm malicious intent without contextual provenance review.',
      ],
      executedCode: false,
    };

    const observations: ForensicObservationRecord[] = [];
    let analysisRecord: ForensicAnalysisRecord | null = null;

    if (input.caseId) {
      if (!extensionConsistent) {
        observations.push(
          this.createObservation({
            caseId: input.caseId,
            evidenceId: input.evidenceId || null,
            observationType: 'file_signature_mismatch',
            source: `FileExamination:${safeName}`,
            summary: `File signature "${sig.type}" mismatches extension ".${ext || 'none'}" on "${safeName}"`,
            confidence: 'HIGH',
            confidenceScore: 0.94,
            severity: 'HIGH',
            reliability: 'HIGH',
            details: { detectedMagicType: sig.type, declaredExtension: ext, sha256Hash },
            limitations: 'Magic-byte inspection confirms header bytes only; benign misnamed exports can occur.',
          }),
        );
      }

      if (archiveInspection.limitTriggered) {
        observations.push(
          this.createObservation({
            caseId: input.caseId,
            evidenceId: input.evidenceId || null,
            observationType: 'archive_limit_or_nesting',
            source: `ArchiveInspector:${safeName}`,
            summary: archiveInspection.limitReason || `Archive inspection limit triggered on "${safeName}"`,
            confidence: 'HIGH',
            confidenceScore: 0.91,
            severity: 'HIGH',
            reliability: 'HIGH',
            details: {
              entryCount: archiveInspection.entryCount,
              maxNestingDepthObserved: archiveInspection.maxNestingDepthObserved,
            },
            limitations: 'Inspection intentionally halts beyond configured nesting/compression safety caps.',
          }),
        );
      }

      if (documentMetadata.activeContentIndicators.length > 0) {
        observations.push(
          this.createObservation({
            caseId: input.caseId,
            evidenceId: input.evidenceId || null,
            observationType: 'document_active_marker',
            source: `DocumentInspector:${safeName}`,
            summary: `Active/embedded content markers (${documentMetadata.activeContentIndicators.join(', ')}) found in "${safeName}"`,
            confidence: 'MEDIUM',
            confidenceScore: 0.78,
            severity: 'MEDIUM',
            reliability: 'HIGH',
            details: { indicators: documentMetadata.activeContentIndicators },
            limitations: 'Static marker detection does not evaluate macro or script behavior.',
          }),
        );
      }

      if (suspiciousIndicators.length > 0 && observations.length === 0) {
        observations.push(
          this.createObservation({
            caseId: input.caseId,
            evidenceId: input.evidenceId || null,
            observationType: 'static_indicator',
            source: `StaticExam:${safeName}`,
            summary: `Static examination flagged ${suspiciousIndicators.length} indicator(s) in "${safeName}"`,
            confidence: 'MEDIUM',
            confidenceScore: 0.7,
            severity: 'MEDIUM',
            reliability: 'MEDIUM',
            details: { suspiciousIndicators },
            limitations: 'Static pattern flags require analyst context to determine benign vs malicious usage.',
          }),
        );
      }

      analysisRecord = this.saveAnalysisResult({
        caseId: input.caseId,
        evidenceId: input.evidenceId || null,
        analysisType: 'file_metadata_exam',
        reproducibleParams: {
          filename: safeName,
          sha256Hash,
          maxBytes: MAX_STATIC_EXAM_BYTES,
          maxNestingDepth: MAX_ARCHIVE_NESTING_DEPTH,
          maxEntries: MAX_ARCHIVE_ENTRIES,
        },
        findingsSummary:
          suspiciousIndicators.length > 0
            ? `Static metadata exam of "${safeName}" (${sig.type}, ${rawBuf.length} bytes) identified ${suspiciousIndicators.length} indicator(s).`
            : `Static metadata exam of "${safeName}" (${sig.type}, ${rawBuf.length} bytes) completed with no anomalies.`,
        suspiciousIndicators,
        evidenceLinks: input.evidenceId ? [input.evidenceId] : [],
        analystNotes: `SHA-256: ${sha256Hash}; Entropy: ${shannonEntropyBits} bits/byte.`,
        confidence: 'HIGH',
        confidenceScore: 0.9,
        limitations: examination.limitations,
        createdBy: input.actor,
      });

      if (input.evidenceId) {
        const evRow = this.db
          .prepare('SELECT sha256_hash FROM forensic_evidence_records WHERE id = ?')
          .get(input.evidenceId) as { sha256_hash: string } | undefined;
        if (evRow) {
          this.appendCustodyEvent({
            evidenceId: input.evidenceId,
            caseId: input.caseId,
            actionType: 'examined_static',
            actor: input.actor,
            fromCustodian: null,
            toCustodian: null,
            purpose: `Static metadata & archive exam of ${safeName}`,
            integrityVerified: evRow.sha256_hash === sha256Hash,
            sha256AtEvent: sha256Hash,
            notes: `Non-executing static exam completed (${sig.type}).`,
          });
        }
      }
    }

    const engineEvidenceId = this.registerEngine3Evidence({
      target: safeName,
      divisionId: 33,
      artifactType: 'forensic_file_examination',
      source: `Static Examiner (${safeName})`,
      actor: input.actor,
      payload: {
        analysisId,
        filename: safeName,
        sha256Hash,
        detectedMagicType: sig.type,
        extensionConsistent,
        archiveLimitTriggered: archiveInspection.limitTriggered,
        suspiciousIndicators,
        executedCode: false,
      },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'forensics.file_examined',
      resourceType: 'forensic_file_exam',
      resourceId: analysisId,
      scopeId: null,
      outcome: 'completed',
      details: {
        filename: safeName,
        sha256Hash,
        detectedMagicType: sig.type,
        extensionConsistent,
        indicatorCount: suspiciousIndicators.length,
      },
    });

    return { examination, analysisRecord, observations, engineEvidenceId };
  }

  private detectMagicSignature(buf: Buffer): { type: string; mimeType: string } {
    if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
      return { type: 'Windows PE Executable (MZ)', mimeType: 'application/vnd.microsoft.portable-executable' };
    }
    if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
      return { type: 'Linux ELF Binary', mimeType: 'application/x-elf' };
    }
    if (buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-') {
      return { type: 'PDF Document', mimeType: 'application/pdf' };
    }
    if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05)) {
      return { type: 'ZIP/OOXML', mimeType: 'application/zip' };
    }
    if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
      return { type: 'GZIP', mimeType: 'application/gzip' };
    }
    if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
      return { type: 'PNG', mimeType: 'image/png' };
    }
    if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
      return { type: 'JPEG', mimeType: 'image/jpeg' };
    }
    if (buf.length >= 15 && buf.subarray(0, 15).toString('ascii') === 'SQLite format 3') {
      return { type: 'SQLite Database', mimeType: 'application/vnd.sqlite3' };
    }

    // Check ASCII / UTF-8 text heuristic
    let printable = 0;
    const sampleLen = Math.min(buf.length, 4096);
    for (let i = 0; i < sampleLen; i++) {
      const b = buf[i];
      if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) printable++;
    }
    if (sampleLen > 0 && printable / sampleLen >= 0.88) {
      const trimmed = buf.toString('utf8', 0, Math.min(buf.length, 256)).trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        return { type: 'JSON/Data', mimeType: 'application/json' };
      }
      return { type: 'Text/Script', mimeType: 'text/plain' };
    }
    return { type: 'Unknown Binary', mimeType: 'application/octet-stream' };
  }

  private checkExtensionConsistency(ext: string, magicType: string): boolean {
    if (!ext) return true;
    const map: Record<string, string[]> = {
      exe: ['Windows PE Executable (MZ)'],
      dll: ['Windows PE Executable (MZ)'],
      sys: ['Windows PE Executable (MZ)'],
      elf: ['Linux ELF Binary'],
      pdf: ['PDF Document'],
      zip: ['ZIP/OOXML'],
      docx: ['ZIP/OOXML'],
      xlsx: ['ZIP/OOXML'],
      pptx: ['ZIP/OOXML'],
      jar: ['ZIP/OOXML'],
      gz: ['GZIP'],
      tgz: ['GZIP'],
      png: ['PNG'],
      jpg: ['JPEG'],
      jpeg: ['JPEG'],
      db: ['SQLite Database'],
      sqlite: ['SQLite Database'],
      json: ['JSON/Data', 'Text/Script'],
      txt: ['Text/Script', 'JSON/Data'],
      log: ['Text/Script', 'JSON/Data'],
      csv: ['Text/Script'],
      ps1: ['Text/Script'],
      sh: ['Text/Script'],
      py: ['Text/Script'],
      js: ['Text/Script'],
    };
    const expected = map[ext];
    if (!expected) return true;
    return expected.includes(magicType);
  }

  private inspectArchiveSafely(
    buf: Buffer,
    magicType: string,
    ext: string,
    currentDepth = 1,
  ): ForensicFileExaminationResult['archiveInspection'] {
    if (magicType !== 'ZIP/OOXML' && magicType !== 'GZIP') {
      return {
        isArchive: false,
        archiveFormat: null,
        entryCount: 0,
        entries: [],
        maxNestingDepthObserved: 0,
        nestingLimitEnforced: MAX_ARCHIVE_NESTING_DEPTH,
        sizeLimitBytes: MAX_STATIC_EXAM_BYTES,
        limitTriggered: false,
        limitReason: null,
      };
    }

    if (magicType === 'GZIP') {
      const isize = buf.length >= 4 ? buf.readUInt32LE(buf.length - 4) : 0;
      const ratio = buf.length > 0 ? Number((isize / buf.length).toFixed(2)) : 0;
      const entries: ArchiveEntryMetadata[] = [
        {
          entryName: ext ? `payload.${ext.replace(/^gz$/, 'bin')}` : 'gzip_stream',
          compressedBytes: buf.length,
          uncompressedBytes: isize,
          compressionMethod: 8,
          isDirectory: false,
          compressionRatio: ratio,
          nestedArchiveDetected: false,
        },
      ];
      let limitTriggered = false;
      let limitReason: string | null = null;
      if (isize > MAX_UNCOMPRESSED_ENTRY_BYTES || ratio > MAX_COMPRESSION_RATIO) {
        limitTriggered = true;
        limitReason = `GZIP declared uncompressed size (${isize} bytes) or ratio (${ratio}x) exceeds safety limit.`;
      }
      return {
        isArchive: true,
        archiveFormat: 'GZIP',
        entryCount: 1,
        entries,
        maxNestingDepthObserved: currentDepth,
        nestingLimitEnforced: MAX_ARCHIVE_NESTING_DEPTH,
        sizeLimitBytes: MAX_STATIC_EXAM_BYTES,
        limitTriggered,
        limitReason,
      };
    }

    // Pure-Buffer ZIP Central Directory parser (never writes to disk, never shells out)
    const parsed = this.parseZipCentralDirectory(buf);
    let maxDepthObserved = currentDepth;
    let limitTriggered = parsed.limitTriggered;
    let limitReason = parsed.limitReason;

    for (const entry of parsed.entries) {
      if (entry.nestedArchiveDetected) {
        if (currentDepth >= MAX_ARCHIVE_NESTING_DEPTH) {
          maxDepthObserved = Math.max(maxDepthObserved, currentDepth + 1);
          limitTriggered = true;
          limitReason = `Archive nesting depth limit (${MAX_ARCHIVE_NESTING_DEPTH}) exceeded at nested archive "${entry.entryName}".`;
          break;
        }
        // Safely inspect bounded stored or small deflated nested zip payload
        const nestedBuf = this.extractBoundedZipEntryBytes(buf, entry.entryName, 128 * 1024);
        if (nestedBuf && nestedBuf.length >= 4 && nestedBuf[0] === 0x50 && nestedBuf[1] === 0x4b) {
          const child = this.inspectArchiveSafely(
            nestedBuf,
            'ZIP/OOXML',
            'zip',
            currentDepth + 1,
          );
          maxDepthObserved = Math.max(maxDepthObserved, child.maxNestingDepthObserved);
          if (child.limitTriggered) {
            limitTriggered = true;
            limitReason = child.limitReason;
            break;
          }
        }
      }
    }

    return {
      isArchive: true,
      archiveFormat: ext === 'docx' || ext === 'xlsx' || ext === 'pptx' ? `OOXML (${ext.toUpperCase()})` : 'ZIP',
      entryCount: parsed.totalEntriesDeclared,
      entries: parsed.entries,
      maxNestingDepthObserved: maxDepthObserved,
      nestingLimitEnforced: MAX_ARCHIVE_NESTING_DEPTH,
      sizeLimitBytes: MAX_STATIC_EXAM_BYTES,
      limitTriggered,
      limitReason,
    };
  }

  private parseZipCentralDirectory(buf: Buffer): {
    totalEntriesDeclared: number;
    entries: ArchiveEntryMetadata[];
    limitTriggered: boolean;
    limitReason: string | null;
  } {
    // Locate End of Central Directory (PK\x05\x06) searching backwards within last 65KB
    const minOff = Math.max(0, buf.length - 65557);
    let eocdOffset = -1;
    for (let i = buf.length - 22; i >= minOff; i--) {
      if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
        eocdOffset = i;
        break;
      }
    }
    if (eocdOffset < 0) {
      return {
        totalEntriesDeclared: 0,
        entries: [],
        limitTriggered: false,
        limitReason: 'ZIP End-of-Central-Directory record not found (truncated or malformed archive).',
      };
    }

    const totalEntriesDeclared = buf.readUInt16LE(eocdOffset + 10);
    const cdSize = buf.readUInt32LE(eocdOffset + 12);
    const cdOffset = buf.readUInt32LE(eocdOffset + 16);

    const entries: ArchiveEntryMetadata[] = [];
    let limitTriggered = false;
    let limitReason: string | null = null;

    if (totalEntriesDeclared > MAX_ARCHIVE_ENTRIES) {
      limitTriggered = true;
      limitReason = `Archive entry count (${totalEntriesDeclared}) exceeds safe metadata limit of ${MAX_ARCHIVE_ENTRIES}.`;
    }

    let pos = cdOffset;
    const end = Math.min(buf.length, cdOffset + cdSize);
    while (pos + 46 <= end && entries.length < MAX_ARCHIVE_ENTRIES) {
      if (buf[pos] !== 0x50 || buf[pos + 1] !== 0x4b || buf[pos + 2] !== 0x01 || buf[pos + 3] !== 0x02) {
        break;
      }
      const method = buf.readUInt16LE(pos + 10);
      const compressedBytes = buf.readUInt32LE(pos + 20);
      const uncompressedBytes = buf.readUInt32LE(pos + 24);
      const nameLen = buf.readUInt16LE(pos + 28);
      const extraLen = buf.readUInt16LE(pos + 30);
      const commentLen = buf.readUInt16LE(pos + 32);

      const nameEnd = Math.min(end, pos + 46 + nameLen);
      const entryName = redactSensitiveText(buf.subarray(pos + 46, nameEnd).toString('utf8'));
      const ratio =
        compressedBytes > 0 ? Number((uncompressedBytes / compressedBytes).toFixed(2)) : null;

      if (
        uncompressedBytes > MAX_UNCOMPRESSED_ENTRY_BYTES ||
        (ratio !== null && ratio > MAX_COMPRESSION_RATIO)
      ) {
        limitTriggered = true;
        limitReason = `Archive entry "${entryName}" exceeds uncompressed cap (${uncompressedBytes} B) or compression ratio (${ratio}x).`;
      }

      const lowerName = entryName.toLowerCase();
      const nestedArchiveDetected =
        lowerName.endsWith('.zip') ||
        lowerName.endsWith('.gz') ||
        lowerName.endsWith('.tar') ||
        lowerName.endsWith('.tgz') ||
        lowerName.endsWith('.7z');

      entries.push({
        entryName,
        compressedBytes,
        uncompressedBytes,
        compressionMethod: method,
        isDirectory: entryName.endsWith('/'),
        compressionRatio: ratio,
        nestedArchiveDetected,
      });

      pos += 46 + nameLen + extraLen + commentLen;
    }

    return { totalEntriesDeclared, entries, limitTriggered, limitReason };
  }

  private extractBoundedZipEntryBytes(
    zipBuf: Buffer,
    targetEntryName: string,
    maxBytes: number,
  ): Buffer | null {
    // Walk local file headers safely without traversing paths
    let pos = 0;
    let inspected = 0;
    while (pos + 30 <= zipBuf.length && inspected < MAX_ARCHIVE_ENTRIES) {
      if (
        zipBuf[pos] !== 0x50 ||
        zipBuf[pos + 1] !== 0x4b ||
        zipBuf[pos + 2] !== 0x03 ||
        zipBuf[pos + 3] !== 0x04
      ) {
        break;
      }
      const flags = zipBuf.readUInt16LE(pos + 6);
      const method = zipBuf.readUInt16LE(pos + 8);
      const compressedSize = zipBuf.readUInt32LE(pos + 18);
      const uncompressedSize = zipBuf.readUInt32LE(pos + 22);
      const nameLen = zipBuf.readUInt16LE(pos + 26);
      const extraLen = zipBuf.readUInt16LE(pos + 28);
      const dataStart = pos + 30 + nameLen + extraLen;
      const entryName = zipBuf.subarray(pos + 30, pos + 30 + nameLen).toString('utf8');

      // Guard against data descriptor bit or oversized entries
      if ((flags & 0x08) !== 0 || compressedSize === 0 || dataStart + compressedSize > zipBuf.length) {
        break;
      }

      if (entryName === targetEntryName) {
        if (compressedSize > maxBytes || uncompressedSize > maxBytes) {
          return null;
        }
        const slice = zipBuf.subarray(dataStart, dataStart + compressedSize);
        if (method === 0) return Buffer.from(slice);
        if (method === 8) {
          try {
            return zlib.inflateRawSync(slice, { maxOutputLength: maxBytes });
          } catch {
            return null;
          }
        }
        return null;
      }

      pos = dataStart + compressedSize;
      inspected++;
    }
    return null;
  }

  private extractDocumentMetadataSafely(
    buf: Buffer,
    magicType: string,
    ext: string,
    zipEntries: ArchiveEntryMetadata[],
  ): ForensicFileExaminationResult['documentMetadata'] {
    if (magicType === 'PDF Document') {
      const text = buf.toString('latin1');
      const fields: Record<string, string> = {};
      const verMatch = text.match(/%PDF-(\d\.\d)/);
      if (verMatch) fields.pdfVersion = verMatch[1];

      const tagRegexes: Array<[string, RegExp]> = [
        ['Title', /\/Title\s*\(([^()]{1,180})\)/],
        ['Author', /\/Author\s*\(([^()]{1,180})\)/],
        ['Creator', /\/Creator\s*\(([^()]{1,180})\)/],
        ['Producer', /\/Producer\s*\(([^()]{1,180})\)/],
        ['CreationDate', /\/CreationDate\s*\(([^()]{1,80})\)/],
        ['ModDate', /\/ModDate\s*\(([^()]{1,80})\)/],
      ];
      for (const [k, rx] of tagRegexes) {
        const m = text.match(rx);
        if (m?.[1]) fields[k] = redactSensitiveText(m[1]);
      }

      const activeContentIndicators: string[] = [];
      const activeMarkers: Array<[string, RegExp]> = [
        ['/JavaScript', /\/JavaScript\b/],
        ['/JS', /\/JS\b/],
        ['/OpenAction', /\/OpenAction\b/],
        ['/AA', /\/AA\b/],
        ['/Launch', /\/Launch\b/],
        ['/EmbeddedFile', /\/EmbeddedFile\b/],
      ];
      for (const [label, rx] of activeMarkers) {
        if (rx.test(text)) activeContentIndicators.push(label);
      }

      return { format: 'PDF', fields, activeContentIndicators };
    }

    if (magicType === 'ZIP/OOXML' && zipEntries.length > 0) {
      const fields: Record<string, string> = {};
      const activeContentIndicators: string[] = [];
      const coreEntry = zipEntries.find((e) => e.entryName.toLowerCase() === 'docprops/core.xml');
      if (coreEntry) {
        const xmlBytes = this.extractBoundedZipEntryBytes(buf, coreEntry.entryName, 64 * 1024);
        if (xmlBytes) {
          const xml = xmlBytes.toString('utf8');
          const extractTag = (tag: string) => {
            const m = xml.match(new RegExp(`<${tag}[^>]*>([^<]{1,200})<\\/${tag}>`, 'i'));
            return m?.[1] ? redactSensitiveText(m[1].trim()) : null;
          };
          const title = extractTag('dc:title');
          const creator = extractTag('dc:creator');
          const modifiedBy = extractTag('cp:lastModifiedBy');
          const created = extractTag('dcterms:created');
          const modified = extractTag('dcterms:modified');
          if (title) fields.Title = title;
          if (creator) fields.Creator = creator;
          if (modifiedBy) fields.LastModifiedBy = modifiedBy;
          if (created) fields.Created = created;
          if (modified) fields.Modified = modified;
        }
      }

      if (zipEntries.some((e) => e.entryName.toLowerCase().includes('vbaproject.bin'))) {
        activeContentIndicators.push('vbaProject.bin (Office Macro Container)');
      }

      const isOoxml =
        ext === 'docx' ||
        ext === 'xlsx' ||
        ext === 'pptx' ||
        zipEntries.some((e) => e.entryName === '[Content_Types].xml');

      if (isOoxml || Object.keys(fields).length > 0 || activeContentIndicators.length > 0) {
        return {
          format: `OOXML (${ext ? ext.toUpperCase() : 'Office'})`,
          fields,
          activeContentIndicators,
        };
      }
    }

    return { format: null, fields: {}, activeContentIndicators: [] };
  }

  // --- Log Analysis & Forensic Observations ---

  analyzeLogBatch(input: {
    caseId: string;
    evidenceId?: string | null;
    sourceSystem: string;
    reliability?: ConfidenceLevel;
    rawLogLines: string[];
    analystNotes?: string;
    actor: string;
  }): {
    analysis: ForensicAnalysisRecord;
    observations: ForensicObservationRecord[];
    timelineEventsCreated: TimelineEventRecord[];
    outliersDetected: number;
  } {
    const caseRow = this.db.prepare('SELECT id FROM forensic_cases WHERE id = ?').get(input.caseId);
    if (!caseRow) throw new Error(`Forensic case "${input.caseId}" not found.`);

    const lines = input.rawLogLines
      .map((l) => redactSensitiveText(l.trim()))
      .filter(Boolean)
      .slice(0, 200);
    if (lines.length === 0) {
      throw new Error('At least one non-empty log line is required for forensic analysis.');
    }

    const suspiciousIndicators: string[] = [];
    const hourBuckets = new Map<string, number>();
    const normalizedEventsInput: Array<{
      sourcePhase: string;
      sourceSystem: string;
      sourceReliability: ConfidenceLevel;
      originalTimestamp: string;
      eventType: string;
      title: string;
      description: string;
      evidenceRef: string | null;
      actorOrAsset: string;
    }> = [];

    const suspRules: Array<[string, RegExp]> = [
      ['Authentication failure / brute-force indicator', /\b(?:failed\s+login|invalid\s+password|authentication\s+failure|401|403)\b/i],
      ['Privilege escalation / sudo / admin grant event', /\b(?:sudo|privilege\s+escalation|admin_grant|role_elevated)\b/i],
      ['Suspicious process or encoded command flag', /\b(?:powershell.*-enc|cmd\.exe|\/bin\/sh|wget|curl)\b/i],
      ['Integrity or tamper warning', /\b(?:checksum\s+mismatch|tamper|hash\s+mismatch|corrupt)\b/i],
    ];

    lines.forEach((line, idx) => {
      const tsMatch = line.match(
        /(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/,
      );
      const rawTs = tsMatch?.[1] || new Date().toISOString();
      const normTs = normalizeToUtcIso(rawTs) || new Date().toISOString();
      const bucket = normTs.slice(0, 13);
      hourBuckets.set(bucket, (hourBuckets.get(bucket) ?? 0) + 1);

      let matchedType = 'log_entry';
      for (const [label, rx] of suspRules) {
        if (rx.test(line)) {
          matchedType = 'suspicious_log_event';
          if (!suspiciousIndicators.includes(label)) suspiciousIndicators.push(label);
        }
      }

      const entropy = this.localAi.analyzeEntropy(line);
      if (entropy.shannonEntropyBits >= 5.1) {
        suspiciousIndicators.push(`High-entropy string in log line #${idx + 1} (${entropy.shannonEntropyBits} bits)`);
      }

      normalizedEventsInput.push({
        sourcePhase: 'phase7_forensics',
        sourceSystem: input.sourceSystem,
        sourceReliability: input.reliability ?? 'HIGH',
        originalTimestamp: rawTs,
        eventType: matchedType,
        title: line.slice(0, 110),
        description: line.slice(0, 400),
        evidenceRef: input.evidenceId ?? null,
        actorOrAsset: input.sourceSystem,
      });
    });

    const outlierCheck = this.localAi.detectOutliers(Array.from(hourBuckets.values()), 1.8);
    if (outlierCheck.outliers.length > 0) {
      suspiciousIndicators.push(
        `Hourly log volume statistical Z-score spike (${outlierCheck.outliers.length} outlier bucket(s))`,
      );
    }

    const observations: ForensicObservationRecord[] = [];
    if (suspiciousIndicators.length > 0) {
      observations.push(
        this.createObservation({
          caseId: input.caseId,
          evidenceId: input.evidenceId ?? null,
          observationType: 'log_anomaly',
          source: input.sourceSystem,
          summary: `Log analysis on "${input.sourceSystem}" flagged ${suspiciousIndicators.length} indicator(s) across ${lines.length} line(s).`,
          confidence: outlierCheck.outliers.length > 0 ? 'HIGH' : 'MEDIUM',
          confidenceScore: outlierCheck.outliers.length > 0 ? 0.85 : 0.72,
          severity: suspiciousIndicators.length >= 2 ? 'HIGH' : 'MEDIUM',
          reliability: input.reliability ?? 'HIGH',
          details: {
            lineCount: lines.length,
            suspiciousIndicators,
            outlierStats: outlierCheck,
          },
          limitations:
            'Deterministic token and statistical Z-score log analysis over supplied sanitized lines; missing log rotation segments are not visible.',
        }),
      );
    }

    const timelineResult = this.ingestTimelineEvents({
      caseId: input.caseId,
      events: normalizedEventsInput,
      actor: input.actor,
    });

    const analysis = this.saveAnalysisResult({
      caseId: input.caseId,
      evidenceId: input.evidenceId ?? null,
      analysisType: 'log_correlation',
      reproducibleParams: {
        sourceSystem: input.sourceSystem,
        linesAnalyzed: lines.length,
        zThreshold: 1.8,
      },
      findingsSummary: `Analyzed ${lines.length} sanitized log entries from ${input.sourceSystem}; normalized into timeline (${timelineResult.created.length} entries) with ${suspiciousIndicators.length} flagged indicators.`,
      suspiciousIndicators,
      evidenceLinks: input.evidenceId ? [input.evidenceId] : [],
      analystNotes: redactSensitiveText(input.analystNotes?.trim() || 'Authorized log batch reviewed.'),
      confidence: input.reliability === 'LOW' ? 'LOW' : 'HIGH',
      confidenceScore: input.reliability === 'LOW' ? 0.45 : 0.85,
      limitations: [
        'Operates strictly on supplied sanitized logs; credentials/tokens are scrubbed before storage.',
      ],
      createdBy: input.actor,
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'forensics.log_analyzed',
      resourceType: 'forensic_analysis',
      resourceId: analysis.id,
      scopeId: null,
      outcome: 'completed',
      details: { caseId: input.caseId, lineCount: lines.length, indicators: suspiciousIndicators.length },
    });

    return {
      analysis,
      observations,
      timelineEventsCreated: timelineResult.created,
      outliersDetected: outlierCheck.outliers.length,
    };
  }

  private createObservation(input: {
    caseId: string;
    evidenceId: string | null;
    observationType: ForensicObservationRecord['observationType'];
    source: string;
    summary: string;
    confidence: ConfidenceLevel;
    confidenceScore: number;
    severity: SeverityLevel;
    reliability: ConfidenceLevel;
    details: Record<string, unknown>;
    limitations: string;
  }): ForensicObservationRecord {
    const id = `FOBS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const observedAt = new Date().toISOString();
    const cleanDetails = sanitizeMetadata(input.details);

    this.db
      .prepare(
        `INSERT INTO forensic_observations
         (id, case_id, evidence_id, observation_type, source, summary, confidence, confidence_score, severity, reliability, details_json, limitations, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.caseId,
        input.evidenceId,
        input.observationType,
        redactSensitiveText(input.source),
        redactSensitiveText(input.summary),
        input.confidence,
        input.confidenceScore,
        input.severity,
        input.reliability,
        JSON.stringify(cleanDetails),
        redactSensitiveText(input.limitations),
        observedAt,
      );

    return {
      id,
      caseId: input.caseId,
      evidenceId: input.evidenceId,
      observationType: input.observationType,
      source: redactSensitiveText(input.source),
      summary: redactSensitiveText(input.summary),
      confidence: input.confidence,
      confidenceScore: input.confidenceScore,
      severity: input.severity,
      reliability: input.reliability,
      details: cleanDetails,
      limitations: redactSensitiveText(input.limitations),
      observedAt,
    };
  }

  private saveAnalysisResult(input: {
    caseId: string;
    evidenceId: string | null;
    analysisType: ForensicAnalysisRecord['analysisType'];
    reproducibleParams: Record<string, unknown>;
    findingsSummary: string;
    suspiciousIndicators: string[];
    evidenceLinks: string[];
    analystNotes: string;
    confidence: ConfidenceLevel;
    confidenceScore: number;
    limitations: string[];
    createdBy: string;
  }): ForensicAnalysisRecord {
    const id = `FANA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const createdAt = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO forensic_analysis_results
         (id, case_id, evidence_id, analysis_type, reproducible_params_json, findings_summary, suspicious_indicators_json, evidence_links_json, analyst_notes, confidence, confidence_score, limitations_json, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.caseId,
        input.evidenceId,
        input.analysisType,
        JSON.stringify(sanitizeMetadata(input.reproducibleParams)),
        redactSensitiveText(input.findingsSummary),
        JSON.stringify(input.suspiciousIndicators.map((s) => redactSensitiveText(s))),
        JSON.stringify(input.evidenceLinks),
        redactSensitiveText(input.analystNotes),
        input.confidence,
        input.confidenceScore,
        JSON.stringify(input.limitations),
        input.createdBy,
        createdAt,
      );

    return {
      id,
      caseId: input.caseId,
      evidenceId: input.evidenceId,
      analysisType: input.analysisType,
      reproducibleParams: sanitizeMetadata(input.reproducibleParams),
      findingsSummary: redactSensitiveText(input.findingsSummary),
      suspiciousIndicators: input.suspiciousIndicators.map((s) => redactSensitiveText(s)),
      evidenceLinks: input.evidenceLinks,
      analystNotes: redactSensitiveText(input.analystNotes),
      confidence: input.confidence,
      confidenceScore: input.confidenceScore,
      limitations: input.limitations,
      createdBy: input.createdBy,
      createdAt,
    };
  }

  listAnalyses(caseId?: string): ForensicAnalysisRecord[] {
    const rows = caseId
      ? (this.db
          .prepare('SELECT * FROM forensic_analysis_results WHERE case_id = ? ORDER BY created_at DESC')
          .all(caseId) as Array<Record<string, unknown>>)
      : (this.db
          .prepare('SELECT * FROM forensic_analysis_results ORDER BY created_at DESC LIMIT 120')
          .all() as Array<Record<string, unknown>>);
    return rows.map((r) => this.mapAnalysisRow(r));
  }

  // --- Timeline Intelligence ---

  ingestTimelineEvents(input: {
    caseId?: string | null;
    incidentId?: string | null;
    includeSystemSources?: boolean;
    events?: Array<{
      sourcePhase?: string;
      sourceSystem: string;
      sourceReliability?: ConfidenceLevel;
      originalTimestamp: string;
      eventType: string;
      title: string;
      description: string;
      evidenceRef?: string | null;
      actorOrAsset?: string;
    }>;
    actor: string;
  }): {
    created: TimelineEventRecord[];
    duplicatesFlagged: number;
    timeline: TimelineEventRecord[];
  } {
    const caseId = input.caseId || null;
    const incidentId = input.incidentId || null;

    if (caseId && !this.db.prepare('SELECT id FROM forensic_cases WHERE id = ?').get(caseId)) {
      throw new Error(`Forensic case "${caseId}" not found.`);
    }
    if (incidentId && !this.db.prepare('SELECT id FROM incident_records WHERE id = ?').get(incidentId)) {
      throw new Error(`Incident "${incidentId}" not found.`);
    }

    const candidates: Array<{
      sourcePhase: string;
      sourceSystem: string;
      sourceReliability: ConfidenceLevel;
      originalTimestamp: string;
      normalizedTimestamp: string;
      eventType: string;
      title: string;
      description: string;
      evidenceRef: string | null;
      actorOrAsset: string;
    }> = [];

    for (const ev of input.events || []) {
      const normalized = normalizeToUtcIso(ev.originalTimestamp) || new Date().toISOString();
      candidates.push({
        sourcePhase: ev.sourcePhase || 'phase7_forensics',
        sourceSystem: redactSensitiveText(ev.sourceSystem),
        sourceReliability: ev.sourceReliability ?? 'HIGH',
        originalTimestamp: ev.originalTimestamp,
        normalizedTimestamp: normalized,
        eventType: redactSensitiveText(ev.eventType),
        title: redactSensitiveText(ev.title),
        description: redactSensitiveText(ev.description),
        evidenceRef: ev.evidenceRef || null,
        actorOrAsset: redactSensitiveText(ev.actorOrAsset || ev.sourceSystem),
      });
    }

    if (input.includeSystemSources) {
      // Pull real recorded evidence & custody events from Phase 7
      const custodyRows = this.db
        .prepare('SELECT * FROM forensic_chain_of_custody ORDER BY occurred_at DESC LIMIT 40')
        .all() as Array<Record<string, unknown>>;
      for (const c of custodyRows) {
        if (caseId && String(c.case_id) !== caseId) continue;
        const ts = String(c.occurred_at);
        candidates.push({
          sourcePhase: 'phase7_forensics',
          sourceSystem: 'Forensic Chain of Custody',
          sourceReliability: 'HIGH',
          originalTimestamp: ts,
          normalizedTimestamp: normalizeToUtcIso(ts) || ts,
          eventType: String(c.action_type),
          title: `Custody: ${String(c.action_type)} (${String(c.evidence_id)})`,
          description: String(c.purpose),
          evidenceRef: String(c.evidence_id),
          actorOrAsset: String(c.actor),
        });
      }

      const obsRows = this.db
        .prepare('SELECT * FROM forensic_observations ORDER BY observed_at DESC LIMIT 40')
        .all() as Array<Record<string, unknown>>;
      for (const o of obsRows) {
        if (caseId && String(o.case_id) !== caseId) continue;
        const ts = String(o.observed_at);
        candidates.push({
          sourcePhase: 'phase7_forensics',
          sourceSystem: String(o.source),
          sourceReliability: o.reliability as ConfidenceLevel,
          originalTimestamp: ts,
          normalizedTimestamp: normalizeToUtcIso(ts) || ts,
          eventType: String(o.observation_type),
          title: String(o.summary).slice(0, 120),
          description: String(o.summary),
          evidenceRef: o.evidence_id ? String(o.evidence_id) : String(o.id),
          actorOrAsset: String(o.source),
        });
      }

      // Cross-phase findings (Phases 2-6)
      const p1Findings = this.db
        .prepare('SELECT id, affected_asset, title, severity, created_at FROM findings ORDER BY created_at DESC LIMIT 20')
        .all() as Array<Record<string, unknown>>;
      for (const f of p1Findings) {
        const ts = String(f.created_at);
        candidates.push({
          sourcePhase: 'phase2_website',
          sourceSystem: 'Website Intelligence',
          sourceReliability: 'HIGH',
          originalTimestamp: ts,
          normalizedTimestamp: normalizeToUtcIso(ts) || ts,
          eventType: 'website_finding',
          title: String(f.title),
          description: `[${String(f.severity)}] ${String(f.title)} on ${String(f.affected_asset)}`,
          evidenceRef: String(f.id),
          actorOrAsset: String(f.affected_asset),
        });
      }

      const authObs = this.db
        .prepare('SELECT id, event_category, actor_label, source_context, explanation, observed_at FROM auth_observations ORDER BY observed_at DESC LIMIT 20')
        .all() as Array<Record<string, unknown>>;
      for (const a of authObs) {
        const ts = String(a.observed_at);
        candidates.push({
          sourcePhase: 'phase6_identity',
          sourceSystem: 'Authentication Intelligence',
          sourceReliability: 'MEDIUM',
          originalTimestamp: ts,
          normalizedTimestamp: normalizeToUtcIso(ts) || ts,
          eventType: String(a.event_category),
          title: `Auth ${String(a.event_category)}: ${String(a.actor_label)}`,
          description: String(a.explanation),
          evidenceRef: String(a.id),
          actorOrAsset: String(a.source_context),
        });
      }
    }

    // Build signature map of existing timeline events for duplicate detection
    const existingRows = this.db
      .prepare('SELECT id, normalized_timestamp, source_system, title, actor_or_asset FROM forensic_timeline_events')
      .all() as Array<Record<string, unknown>>;
    const sigMap = new Map<string, string>();
    for (const r of existingRows) {
      const sig = `${String(r.normalized_timestamp)}|${String(r.source_system).toLowerCase()}|${String(r.title).toLowerCase()}|${String(r.actor_or_asset).toLowerCase()}`;
      sigMap.set(sig, String(r.id));
    }

    const created: TimelineEventRecord[] = [];
    let duplicatesFlagged = 0;
    const now = new Date().toISOString();

    const insertStmt = this.db.prepare(
      `INSERT INTO forensic_timeline_events
       (id, case_id, incident_id, source_phase, source_system, source_reliability, normalized_timestamp, original_timestamp, event_type, title, description, evidence_ref, is_duplicate, duplicate_of_id, actor_or_asset, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const c of candidates) {
      const sig = `${c.normalizedTimestamp}|${c.sourceSystem.toLowerCase()}|${c.title.toLowerCase()}|${c.actorOrAsset.toLowerCase()}`;
      const existingDupId = sigMap.get(sig) ?? null;
      const isDuplicate = existingDupId !== null;
      if (isDuplicate) duplicatesFlagged++;

      const id = `FTL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      if (!isDuplicate) sigMap.set(sig, id);

      insertStmt.run(
        id,
        caseId,
        incidentId,
        c.sourcePhase,
        c.sourceSystem,
        c.sourceReliability,
        c.normalizedTimestamp,
        c.originalTimestamp,
        c.eventType,
        c.title,
        c.description,
        c.evidenceRef,
        isDuplicate ? 1 : 0,
        existingDupId,
        c.actorOrAsset,
        now,
      );

      created.push({
        id,
        caseId,
        incidentId,
        sourcePhase: c.sourcePhase,
        sourceSystem: c.sourceSystem,
        sourceReliability: c.sourceReliability,
        normalizedTimestamp: c.normalizedTimestamp,
        originalTimestamp: c.originalTimestamp,
        eventType: c.eventType,
        title: c.title,
        description: c.description,
        evidenceRef: c.evidenceRef,
        isDuplicate,
        duplicateOfId: existingDupId,
        actorOrAsset: c.actorOrAsset,
        createdAt: now,
      });
    }

    this.permissions.logAudit({
      actor: input.actor,
      action: 'forensics.timeline_generated',
      resourceType: 'forensic_timeline',
      resourceId: caseId || incidentId || 'global',
      scopeId: null,
      outcome: 'completed',
      details: { createdCount: created.length, duplicatesFlagged },
    });

    return {
      created,
      duplicatesFlagged,
      timeline: this.listTimelineEvents({ caseId: caseId || undefined, incidentId: incidentId || undefined }),
    };
  }

  listTimelineEvents(filters?: {
    caseId?: string;
    incidentId?: string;
    sourcePhase?: string;
    sourceReliability?: string;
    hideDuplicates?: boolean;
  }): TimelineEventRecord[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters?.caseId) {
      clauses.push('case_id = ?');
      params.push(filters.caseId);
    }
    if (filters?.incidentId) {
      clauses.push('incident_id = ?');
      params.push(filters.incidentId);
    }
    if (filters?.sourcePhase && filters.sourcePhase !== 'ALL') {
      clauses.push('source_phase = ?');
      params.push(filters.sourcePhase);
    }
    if (filters?.sourceReliability && filters.sourceReliability !== 'ALL') {
      clauses.push('source_reliability = ?');
      params.push(filters.sourceReliability);
    }
    if (filters?.hideDuplicates) {
      clauses.push('is_duplicate = 0');
    }

    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM forensic_timeline_events ${where} ORDER BY normalized_timestamp ASC LIMIT 300`)
      .all(...params) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapTimelineRow(r));
  }

  // --- Cross-Phase Correlation (Phases 2–7) ---

  runCrossPhaseCorrelation(input: {
    caseId?: string | null;
    incidentId?: string | null;
    actor: string;
  }): {
    signalsEvaluated: number;
    correlationsCreated: EventRelationshipRecord[];
    uncorrelatedSignalsCount: number;
  } {
    const signals: Array<{
      id: string;
      phase: 'phase2_website' | 'phase3_network' | 'phase4_device' | 'phase5_threat' | 'phase6_identity' | 'phase7_forensics';
      assetOrHost: string;
      indicatorOrTopic: string;
      severity: SeverityLevel;
      timestamp: string;
      evidenceRef: string;
      reliability: ConfidenceLevel;
      summary: string;
    }> = [];

    // Phase 2 Website findings
    for (const r of this.db
      .prepare('SELECT id, affected_asset, title, severity, created_at FROM findings ORDER BY created_at DESC LIMIT 30')
      .all() as Array<Record<string, unknown>>) {
      signals.push({
        id: String(r.id),
        phase: 'phase2_website',
        assetOrHost: String(r.affected_asset),
        indicatorOrTopic: String(r.title).split(' ')[0] || 'website',
        severity: r.severity as SeverityLevel,
        timestamp: String(r.created_at),
        evidenceRef: String(r.id),
        reliability: 'HIGH',
        summary: String(r.title),
      });
    }

    // Phase 3 Network findings
    for (const r of this.db
      .prepare('SELECT id, affected_asset_or_interface, observed_result, category, severity, created_at FROM network_findings ORDER BY created_at DESC LIMIT 30')
      .all() as Array<Record<string, unknown>>) {
      signals.push({
        id: String(r.id),
        phase: 'phase3_network',
        assetOrHost: String(r.affected_asset_or_interface),
        indicatorOrTopic: String(r.category),
        severity: r.severity as SeverityLevel,
        timestamp: String(r.created_at),
        evidenceRef: String(r.id),
        reliability: 'HIGH',
        summary: String(r.observed_result),
      });
    }

    // Phase 4 Device findings
    for (const r of this.db
      .prepare('SELECT id, device_id, observation, severity, created_at FROM device_findings ORDER BY created_at DESC LIMIT 30')
      .all() as Array<Record<string, unknown>>) {
      signals.push({
        id: String(r.id),
        phase: 'phase4_device',
        assetOrHost: String(r.device_id),
        indicatorOrTopic: String(r.observation).slice(0, 48),
        severity: r.severity as SeverityLevel,
        timestamp: String(r.created_at),
        evidenceRef: String(r.id),
        reliability: 'HIGH',
        summary: String(r.observation),
      });
    }

    // Phase 5 Threat indicators & file analyses
    for (const r of this.db
      .prepare('SELECT id, indicator_type, indicator_value, confidence, created_at FROM threat_indicators ORDER BY created_at DESC LIMIT 30')
      .all() as Array<Record<string, unknown>>) {
      signals.push({
        id: String(r.id),
        phase: 'phase5_threat',
        assetOrHost: String(r.indicator_value),
        indicatorOrTopic: String(r.indicator_value),
        severity: 'MEDIUM',
        timestamp: String(r.created_at),
        evidenceRef: String(r.id),
        reliability: r.confidence as ConfidenceLevel,
        summary: `Threat indicator (${String(r.indicator_type)}): ${String(r.indicator_value)}`,
      });
    }

    // Phase 6 Identity / Auth findings
    for (const r of this.db
      .prepare('SELECT id, category, finding_title, severity, created_at FROM identity_privacy_findings ORDER BY created_at DESC LIMIT 30')
      .all() as Array<Record<string, unknown>>) {
      signals.push({
        id: String(r.id),
        phase: 'phase6_identity',
        assetOrHost: String(r.category),
        indicatorOrTopic: String(r.finding_title).slice(0, 48),
        severity: r.severity as SeverityLevel,
        timestamp: String(r.created_at),
        evidenceRef: String(r.id),
        reliability: 'HIGH',
        summary: String(r.finding_title),
      });
    }

    // Phase 7 Forensic observations & evidence
    for (const r of this.db
      .prepare('SELECT id, evidence_id, source, summary, severity, reliability, observed_at FROM forensic_observations ORDER BY observed_at DESC LIMIT 40')
      .all() as Array<Record<string, unknown>>) {
      signals.push({
        id: String(r.id),
        phase: 'phase7_forensics',
        assetOrHost: String(r.source),
        indicatorOrTopic: String(r.summary).slice(0, 64),
        severity: r.severity as SeverityLevel,
        timestamp: String(r.observed_at),
        evidenceRef: r.evidence_id ? String(r.evidence_id) : String(r.id),
        reliability: r.reliability as ConfidenceLevel,
        summary: String(r.summary),
      });
    }

    for (const r of this.db
      .prepare('SELECT id, source_path_or_origin, evidence_title, sha256_hash, integrity_status, reliability, acquired_at FROM forensic_evidence_records ORDER BY acquired_at DESC LIMIT 40')
      .all() as Array<Record<string, unknown>>) {
      signals.push({
        id: String(r.id),
        phase: 'phase7_forensics',
        assetOrHost: String(r.source_path_or_origin),
        indicatorOrTopic: String(r.sha256_hash),
        severity: String(r.integrity_status) === 'mismatch_tampered' ? 'HIGH' : 'INFORMATIONAL',
        timestamp: String(r.acquired_at),
        evidenceRef: String(r.id),
        reliability: r.reliability as ConfidenceLevel,
        summary: `Forensic evidence "${String(r.evidence_title)}"`,
      });
    }

    const correlated = this.reasoning.correlateCrossPhaseIncidentSignals(signals);
    const existingPairs = new Set<string>(
      (
        this.db
          .prepare('SELECT source_event_id, target_event_id FROM forensic_event_relationships')
          .all() as Array<{ source_event_id: string; target_event_id: string }>
      ).map((p) => `${p.source_event_id}|${p.target_event_id}`),
    );

    const created: EventRelationshipRecord[] = [];
    const linkedSignalIds = new Set<string>();
    const insertRel = this.db.prepare(
      `INSERT INTO forensic_event_relationships
       (id, case_id, incident_id, source_event_id, target_event_id, relationship_type, explanation, confidence, confidence_score, severity, supporting_evidence_refs_json, source_reliability, limitations, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const c of correlated) {
      linkedSignalIds.add(c.sourceSignalId);
      linkedSignalIds.add(c.targetSignalId);
      const pairKey = `${c.sourceSignalId}|${c.targetSignalId}`;
      const revKey = `${c.targetSignalId}|${c.sourceSignalId}`;
      if (existingPairs.has(pairKey) || existingPairs.has(revKey)) continue;
      existingPairs.add(pairKey);

      const id = `FREL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      insertRel.run(
        id,
        input.caseId || null,
        input.incidentId || null,
        c.sourceSignalId,
        c.targetSignalId,
        c.relationshipType,
        c.relationshipExplanation,
        c.confidence,
        c.confidenceScore,
        c.severity,
        JSON.stringify(c.supportingEvidenceRefs),
        c.sourceReliability,
        c.limitations,
        c.timestamp,
      );

      created.push({
        id,
        caseId: input.caseId || null,
        incidentId: input.incidentId || null,
        sourceEventId: c.sourceSignalId,
        targetEventId: c.targetSignalId,
        relationshipType: c.relationshipType,
        explanation: c.relationshipExplanation,
        confidence: c.confidence,
        confidenceScore: c.confidenceScore,
        severity: c.severity,
        supportingEvidenceRefs: c.supportingEvidenceRefs,
        sourceReliability: c.sourceReliability,
        limitations: c.limitations,
        createdAt: c.timestamp,
      });
    }

    this.permissions.logAudit({
      actor: input.actor,
      action: 'forensics.cross_phase_correlation_run',
      resourceType: 'forensic_correlation',
      resourceId: input.incidentId || input.caseId || 'global',
      scopeId: null,
      outcome: 'completed',
      details: {
        signalsEvaluated: signals.length,
        newCorrelations: created.length,
        uncorrelatedSignalsCount: Math.max(0, signals.length - linkedSignalIds.size),
      },
    });

    return {
      signalsEvaluated: signals.length,
      correlationsCreated: created,
      uncorrelatedSignalsCount: Math.max(0, signals.length - linkedSignalIds.size),
    };
  }

  listCorrelations(filters?: { caseId?: string; incidentId?: string }): EventRelationshipRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (filters?.caseId) {
      clauses.push('case_id = ?');
      params.push(filters.caseId);
    }
    if (filters?.incidentId) {
      clauses.push('incident_id = ?');
      params.push(filters.incidentId);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM forensic_event_relationships ${where} ORDER BY created_at DESC LIMIT 150`)
      .all(...params) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRelationshipRow(r));
  }

  // --- Incident Response & Lifecycle Management ---

  createIncident(input: {
    caseId?: string | null;
    title: string;
    summary: string;
    category: IncidentClassificationRecord['category'];
    attackVectorOrSource: string;
    baseImpact: number;
    confidenceScore: number;
    affectedAssets: string[];
    impactAssessment: string;
    sourceReliability?: ConfidenceLevel;
    limitations?: string[];
    actor: string;
  }): IncidentDetailBundle {
    if (input.caseId && !this.db.prepare('SELECT id FROM forensic_cases WHERE id = ?').get(input.caseId)) {
      throw new Error(`Forensic case "${input.caseId}" not found.`);
    }

    const riskEval = this.riskEngine.calculateRisk({
      baseImpact: input.baseImpact,
      confidenceScore: input.confidenceScore,
      assetCriticality: input.baseImpact >= 80 ? 'critical' : input.baseImpact >= 55 ? 'high' : 'medium',
      exposureFactor: 1.0,
    });

    const id = `INC-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const reliability: ConfidenceLevel = input.sourceReliability ?? 'HIGH';
    const limitations = input.limitations?.length
      ? input.limitations.map((l) => redactSensitiveText(l))
      : [
          'Incident scope reflects analyst-verified and correlated observations; unconfirmed signals require evidence verification.',
        ];

    const incident: IncidentRecord = {
      id,
      caseId: input.caseId || null,
      title: redactSensitiveText(input.title.trim()),
      summary: redactSensitiveText(input.summary.trim()),
      lifecycleStatus: 'DETECTED',
      severity: riskEval.severity,
      confidence: riskEval.confidence,
      confidenceScore: Number(input.confidenceScore.toFixed(2)),
      impactScore: riskEval.riskScore,
      impactAssessment: redactSensitiveText(input.impactAssessment.trim()),
      affectedAssets: input.affectedAssets.map((a) => redactSensitiveText(a.trim())).filter(Boolean),
      leadResponder: input.actor,
      sourceReliability: reliability,
      limitations,
      detectedAt: now,
      updatedAt: now,
      closedAt: null,
    };

    this.db
      .prepare(
        `INSERT INTO incident_records
         (id, case_id, title, summary, lifecycle_status, severity, confidence, confidence_score, impact_score, impact_assessment, affected_assets_json, lead_responder, source_reliability, limitations_json, detected_at, updated_at, closed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .run(
        incident.id,
        incident.caseId,
        incident.title,
        incident.summary,
        incident.lifecycleStatus,
        incident.severity,
        incident.confidence,
        incident.confidenceScore,
        incident.impactScore,
        incident.impactAssessment,
        JSON.stringify(incident.affectedAssets),
        incident.leadResponder,
        incident.sourceReliability,
        JSON.stringify(incident.limitations),
        incident.detectedAt,
        incident.updatedAt,
      );

    const clsId = `ICLS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO incident_classifications
         (id, incident_id, category, attack_vector_or_source, confidence, confidence_score, classified_by, rationale, classified_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        clsId,
        incident.id,
        input.category,
        redactSensitiveText(input.attackVectorOrSource.trim()),
        riskEval.confidence,
        incident.confidenceScore,
        input.actor,
        `Initial classification (${riskEval.formulaExplanation})`,
        now,
      );

    const histId = `IHST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO incident_status_history
         (id, incident_id, previous_status, new_status, changed_by, reason, changed_at)
         VALUES (?, ?, NULL, 'DETECTED', ?, ?, ?)`,
      )
      .run(histId, incident.id, input.actor, 'Initial incident registration', now);

    this.permissions.logAudit({
      actor: input.actor,
      action: 'incident.created',
      resourceType: 'incident',
      resourceId: incident.id,
      scopeId: null,
      outcome: 'completed',
      details: {
        severity: incident.severity,
        category: input.category,
        affectedAssets: incident.affectedAssets,
      },
    });

    return this.getIncidentBundle(incident.id)!;
  }

  listIncidents(): IncidentRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM incident_records ORDER BY updated_at DESC LIMIT 120')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapIncidentRow(r));
  }

  getIncidentBundle(incidentId: string): IncidentDetailBundle | null {
    const row = this.db.prepare('SELECT * FROM incident_records WHERE id = ?').get(incidentId) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;

    const clsRow = this.db
      .prepare('SELECT * FROM incident_classifications WHERE incident_id = ? ORDER BY classified_at DESC LIMIT 1')
      .get(incidentId) as Record<string, unknown> | undefined;

    const assocRows = this.db
      .prepare(
        `SELECT a.*, e.evidence_title, e.sha256_hash, e.integrity_status
         FROM incident_evidence_associations a
         LEFT JOIN forensic_evidence_records e ON e.id = a.evidence_id
         WHERE a.incident_id = ?
         ORDER BY a.associated_at DESC`,
      )
      .all(incidentId) as Array<Record<string, unknown>>;

    const noteRows = this.db
      .prepare('SELECT * FROM incident_investigation_notes WHERE incident_id = ? ORDER BY created_at DESC')
      .all(incidentId) as Array<Record<string, unknown>>;

    const recRows = this.db
      .prepare(
        `SELECT r.*, d.approval_status AS engine_approval_status, d.approved_by AS engine_approved_by
         FROM incident_response_recommendations r
         LEFT JOIN defensive_actions d ON d.id = r.defensive_action_id
         WHERE r.incident_id = ?
         ORDER BY r.created_at DESC`,
      )
      .all(incidentId) as Array<Record<string, unknown>>;

    const histRows = this.db
      .prepare('SELECT * FROM incident_status_history WHERE incident_id = ? ORDER BY changed_at ASC')
      .all(incidentId) as Array<Record<string, unknown>>;

    const revRow = this.db
      .prepare('SELECT * FROM post_incident_reviews WHERE incident_id = ?')
      .get(incidentId) as Record<string, unknown> | undefined;

    return {
      incident: this.mapIncidentRow(row),
      classification: clsRow ? this.mapClassificationRow(clsRow) : null,
      evidenceAssociations: assocRows.map((a) => ({
        id: String(a.id),
        incidentId: String(a.incident_id),
        evidenceId: String(a.evidence_id),
        associatedBy: String(a.associated_by),
        relevanceNote: String(a.relevance_note),
        associatedAt: String(a.associated_at),
        evidenceTitle: a.evidence_title ? String(a.evidence_title) : undefined,
        sha256Hash: a.sha256_hash ? String(a.sha256_hash) : undefined,
        integrityStatus: a.integrity_status ? String(a.integrity_status) : undefined,
      })),
      notes: noteRows.map((n) => this.mapNoteRow(n)),
      recommendations: recRows.map((r) => ({
        id: String(r.id),
        incidentId: String(r.incident_id),
        defensiveActionId: r.defensive_action_id ? String(r.defensive_action_id) : null,
        title: String(r.title),
        actionSummary: String(r.action_summary),
        riskLevel: r.risk_level as 'low' | 'medium' | 'high',
        requiresApproval: Boolean(r.requires_approval),
        approvalStatus: (r.engine_approval_status || r.approval_status) as IncidentResponseRecommendationRecord['approvalStatus'],
        approvedBy: r.engine_approved_by
          ? String(r.engine_approved_by)
          : r.approved_by
            ? String(r.approved_by)
            : null,
        recommendedBy: String(r.recommended_by),
        createdAt: String(r.created_at),
      })),
      statusHistory: histRows.map((h) => this.mapStatusHistoryRow(h)),
      timelineEvents: this.listTimelineEvents({ incidentId }),
      relationships: this.listCorrelations({ incidentId }),
      postIncidentReview: revRow ? this.mapReviewRow(revRow) : null,
    };
  }

  updateIncidentLifecycle(
    incidentId: string,
    input: { newStatus: IncidentLifecycleStatus; reason: string; actor: string },
  ): IncidentDetailBundle | null {
    const row = this.db.prepare('SELECT * FROM incident_records WHERE id = ?').get(incidentId) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;

    const current = this.mapIncidentRow(row);
    const allowedNext = VALID_LIFECYCLE_TRANSITIONS[current.lifecycleStatus] || [];
    if (!allowedNext.includes(input.newStatus)) {
      throw new Error(
        `Invalid incident lifecycle transition from ${current.lifecycleStatus} to ${input.newStatus}. Allowed next states: ${allowedNext.join(', ')}.`,
      );
    }

    const now = new Date().toISOString();
    const closedAt = input.newStatus === 'CLOSED' ? now : current.closedAt;

    this.db
      .prepare('UPDATE incident_records SET lifecycle_status = ?, updated_at = ?, closed_at = ? WHERE id = ?')
      .run(input.newStatus, now, closedAt, incidentId);

    const histId = `IHST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO incident_status_history
         (id, incident_id, previous_status, new_status, changed_by, reason, changed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        histId,
        incidentId,
        current.lifecycleStatus,
        input.newStatus,
        input.actor,
        redactSensitiveText(input.reason.trim()),
        now,
      );

    this.permissions.logAudit({
      actor: input.actor,
      action: 'incident.lifecycle_updated',
      resourceType: 'incident',
      resourceId: incidentId,
      scopeId: null,
      outcome: 'completed',
      details: {
        previousStatus: current.lifecycleStatus,
        newStatus: input.newStatus,
        reason: redactSensitiveText(input.reason.trim()),
      },
    });

    return this.getIncidentBundle(incidentId);
  }

  associateEvidenceToIncident(
    incidentId: string,
    input: { evidenceId: string; relevanceNote: string; actor: string },
  ): IncidentEvidenceAssociationRecord {
    if (!this.db.prepare('SELECT id FROM incident_records WHERE id = ?').get(incidentId)) {
      throw new Error(`Incident "${incidentId}" not found.`);
    }
    const evRow = this.db
      .prepare('SELECT * FROM forensic_evidence_records WHERE id = ?')
      .get(input.evidenceId) as Record<string, unknown> | undefined;
    if (!evRow) {
      throw new Error(`Forensic evidence "${input.evidenceId}" not found.`);
    }
    const evidence = this.mapEvidenceRow(evRow);

    const id = `IEVD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO incident_evidence_associations
         (id, incident_id, evidence_id, associated_by, relevance_note, associated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(incident_id, evidence_id) DO UPDATE SET relevance_note = excluded.relevance_note, associated_at = excluded.associated_at`,
      )
      .run(id, incidentId, evidence.id, input.actor, redactSensitiveText(input.relevanceNote.trim()), now);

    this.appendCustodyEvent({
      evidenceId: evidence.id,
      caseId: evidence.caseId,
      actionType: 'associated_to_incident',
      actor: input.actor,
      fromCustodian: null,
      toCustodian: null,
      purpose: `Linked to incident ${incidentId}`,
      integrityVerified: evidence.integrityStatus === 'verified',
      sha256AtEvent: evidence.sha256Hash,
      notes: redactSensitiveText(input.relevanceNote.trim()),
    });

    this.db.prepare('UPDATE incident_records SET updated_at = ? WHERE id = ?').run(now, incidentId);

    this.permissions.logAudit({
      actor: input.actor,
      action: 'incident.evidence_associated',
      resourceType: 'incident',
      resourceId: incidentId,
      scopeId: null,
      outcome: 'completed',
      details: { evidenceId: evidence.id },
    });

    return {
      id,
      incidentId,
      evidenceId: evidence.id,
      associatedBy: input.actor,
      relevanceNote: redactSensitiveText(input.relevanceNote.trim()),
      associatedAt: now,
    };
  }

  addIncidentNote(
    incidentId: string,
    input: {
      noteType: IncidentNoteRecord['noteType'];
      content: string;
      evidenceRefs?: string[];
      actor: string;
    },
  ): IncidentNoteRecord {
    if (!this.db.prepare('SELECT id FROM incident_records WHERE id = ?').get(incidentId)) {
      throw new Error(`Incident "${incidentId}" not found.`);
    }

    const id = `INOT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const content = redactSensitiveText(input.content.trim());
    const refs = (input.evidenceRefs || []).map((r) => r.trim()).filter(Boolean);

    this.db
      .prepare(
        `INSERT INTO incident_investigation_notes
         (id, incident_id, author, note_type, content, evidence_refs_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, incidentId, input.actor, input.noteType, content, JSON.stringify(refs), now);

    this.db.prepare('UPDATE incident_records SET updated_at = ? WHERE id = ?').run(now, incidentId);

    this.permissions.logAudit({
      actor: input.actor,
      action: 'incident.note_added',
      resourceType: 'incident',
      resourceId: incidentId,
      scopeId: null,
      outcome: 'completed',
      details: { noteType: input.noteType },
    });

    return {
      id,
      incidentId,
      author: input.actor,
      noteType: input.noteType,
      content,
      evidenceRefs: refs,
      createdAt: now,
    };
  }

  addResponseRecommendation(
    incidentId: string,
    input: {
      title: string;
      actionSummary: string;
      riskLevel: 'low' | 'medium' | 'high';
      actor: string;
    },
  ): IncidentResponseRecommendationRecord {
    if (!this.db.prepare('SELECT id FROM incident_records WHERE id = ?').get(incidentId)) {
      throw new Error(`Incident "${incidentId}" not found.`);
    }

    const title = redactSensitiveText(input.title.trim());
    const summary = redactSensitiveText(input.actionSummary.trim());

    // Always route through Engine 6 (DefensiveActionEngine) as pending_approval
    const defensiveAction = this.defensiveActions.proposeAction({
      title: `[Incident ${incidentId}] ${title}`,
      actionType: 'incident_response_recommendation',
      commandOrGuidance: summary,
      riskLevel: input.riskLevel,
    });

    const id = `IREC-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO incident_response_recommendations
         (id, incident_id, defensive_action_id, title, action_summary, risk_level, requires_approval, approval_status, approved_by, recommended_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, 'pending_approval', NULL, ?, ?)`,
      )
      .run(id, incidentId, defensiveAction.id, title, summary, input.riskLevel, input.actor, now);

    this.db.prepare('UPDATE incident_records SET updated_at = ? WHERE id = ?').run(now, incidentId);

    this.permissions.logAudit({
      actor: input.actor,
      action: 'incident.recommendation_proposed',
      resourceType: 'incident_recommendation',
      resourceId: id,
      scopeId: null,
      outcome: 'completed',
      details: { incidentId, defensiveActionId: defensiveAction.id, riskLevel: input.riskLevel },
    });

    return {
      id,
      incidentId,
      defensiveActionId: defensiveAction.id,
      title,
      actionSummary: summary,
      riskLevel: input.riskLevel,
      requiresApproval: true,
      approvalStatus: 'pending_approval',
      approvedBy: null,
      recommendedBy: input.actor,
      createdAt: now,
    };
  }

  submitPostIncidentReview(
    incidentId: string,
    input: {
      rootCauseSummary: string;
      impactSummary: string;
      whatWorkedWell: string;
      lessonsLearned: string[];
      preventiveRecommendations: string[];
      limitations?: string;
      actor: string;
    },
  ): PostIncidentReviewRecord {
    const incRow = this.db.prepare('SELECT * FROM incident_records WHERE id = ?').get(incidentId) as
      | Record<string, unknown>
      | undefined;
    if (!incRow) throw new Error(`Incident "${incidentId}" not found.`);

    const id = `PIR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const record: PostIncidentReviewRecord = {
      id,
      incidentId,
      reviewer: input.actor,
      rootCauseSummary: redactSensitiveText(input.rootCauseSummary.trim()),
      impactSummary: redactSensitiveText(input.impactSummary.trim()),
      whatWorkedWell: redactSensitiveText(input.whatWorkedWell.trim()),
      lessonsLearned: input.lessonsLearned.map((l) => redactSensitiveText(l.trim())).filter(Boolean),
      preventiveRecommendations: input.preventiveRecommendations
        .map((p) => redactSensitiveText(p.trim()))
        .filter(Boolean),
      limitations: redactSensitiveText(
        input.limitations?.trim() ||
          'Review summarizes available digital evidence and operator findings at incident closure.',
      ),
      reviewedAt: now,
    };

    this.db
      .prepare(
        `INSERT INTO post_incident_reviews
         (id, incident_id, reviewer, root_cause_summary, impact_summary, what_worked_well, lessons_learned_json, preventive_recommendations_json, limitations, reviewed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(incident_id) DO UPDATE SET
           reviewer = excluded.reviewer,
           root_cause_summary = excluded.root_cause_summary,
           impact_summary = excluded.impact_summary,
           what_worked_well = excluded.what_worked_well,
           lessons_learned_json = excluded.lessons_learned_json,
           preventive_recommendations_json = excluded.preventive_recommendations_json,
           limitations = excluded.limitations,
           reviewed_at = excluded.reviewed_at`,
      )
      .run(
        record.id,
        record.incidentId,
        record.reviewer,
        record.rootCauseSummary,
        record.impactSummary,
        record.whatWorkedWell,
        JSON.stringify(record.lessonsLearned),
        JSON.stringify(record.preventiveRecommendations),
        record.limitations,
        record.reviewedAt,
      );

    this.permissions.logAudit({
      actor: input.actor,
      action: 'incident.post_incident_review_saved',
      resourceType: 'post_incident_review',
      resourceId: record.id,
      scopeId: null,
      outcome: 'completed',
      details: { incidentId },
    });

    return record;
  }

  // --- Overview, History & Reporting ---

  getOverview(): ForensicsIncidentOverview {
    const cases = this.listCases();
    const evidence = this.listEvidence();
    const incidents = this.listIncidents();
    const correlations = this.listCorrelations();
    const timeline = this.listTimelineEvents();

    const custodyCount = (
      this.db.prepare('SELECT COUNT(*) as c FROM forensic_chain_of_custody').get() as { c: number }
    ).c;
    const examCount = (
      this.db
        .prepare("SELECT COUNT(*) as c FROM forensic_analysis_results WHERE analysis_type = 'file_metadata_exam'")
        .get() as { c: number }
    ).c;
    const obsCount = (
      this.db.prepare('SELECT COUNT(*) as c FROM forensic_observations').get() as { c: number }
    ).c;
    const pendingRecsCount = (
      this.db
        .prepare("SELECT COUNT(*) as c FROM incident_response_recommendations WHERE approval_status = 'pending_approval'")
        .get() as { c: number }
    ).c;
    const reviewsCount = (
      this.db.prepare('SELECT COUNT(*) as c FROM post_incident_reviews').get() as { c: number }
    ).c;

    const lifecycleBreakdown: Record<IncidentLifecycleStatus, number> = {
      DETECTED: 0,
      TRIAGED: 0,
      INVESTIGATING: 0,
      RESPONSE_RECOMMENDED: 0,
      UNDER_REVIEW: 0,
      RESOLVED: 0,
      CLOSED: 0,
    };
    const severityBreakdown: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFORMATIONAL: 0,
    };

    for (const inc of incidents) {
      lifecycleBreakdown[inc.lifecycleStatus]++;
      severityBreakdown[inc.severity]++;
    }

    return {
      counts: {
        cases: cases.length,
        openCases: cases.filter((c) => c.status !== 'closed').length,
        evidenceItems: evidence.length,
        integrityVerified: evidence.filter((e) => e.integrityStatus === 'verified').length,
        integrityMismatches: evidence.filter((e) => e.integrityStatus === 'mismatch_tampered').length,
        custodyEvents: custodyCount,
        fileExaminations: examCount,
        observations: obsCount,
        timelineEvents: timeline.length,
        duplicateTimelineEvents: timeline.filter((t) => t.isDuplicate).length,
        correlations: correlations.length,
        incidents: incidents.length,
        openIncidents: incidents.filter((i) => i.lifecycleStatus !== 'CLOSED').length,
        closedIncidents: incidents.filter((i) => i.lifecycleStatus === 'CLOSED').length,
        pendingRecommendations: pendingRecsCount,
        postIncidentReviews: reviewsCount,
      },
      lifecycleBreakdown,
      severityBreakdown,
      recentCases: cases.slice(0, 12),
      recentIncidents: incidents.slice(0, 12),
      recentCorrelations: correlations.slice(0, 12),
      capabilityBoundaries: [
        'Defensive forensic analysis only: uploaded files, archives, scripts, and macros are never executed.',
        'Archive inspection strictly bounds payload size (512 KB), entry count (64), compression ratio (50x), and nesting depth (2).',
        'Original evidence SHA-256 digests are preserved immutably; copies and derived analyses are tracked separately.',
        'Live raw disk imaging (MFT) and volatile RAM acquisition require a privileged local companion agent (REQUIRES_AGENT).',
      ],
    };
  }

  listHistory(limit = 60): {
    analyses: ForensicAnalysisRecord[];
    integrityChecks: EvidenceIntegrityCheckRecord[];
    custodyEvents: ChainOfCustodyEventRecord[];
    statusHistory: IncidentStatusHistoryRecord[];
  } {
    const analyses = (
      this.db
        .prepare('SELECT * FROM forensic_analysis_results ORDER BY created_at DESC LIMIT ?')
        .all(limit) as Array<Record<string, unknown>>
    ).map((r) => this.mapAnalysisRow(r));

    const integrityChecks = (
      this.db
        .prepare('SELECT * FROM forensic_evidence_integrity_checks ORDER BY checked_at DESC LIMIT ?')
        .all(limit) as Array<Record<string, unknown>>
    ).map((r) => this.mapIntegrityCheckRow(r));

    const custodyEvents = (
      this.db
        .prepare('SELECT * FROM forensic_chain_of_custody ORDER BY occurred_at DESC LIMIT ?')
        .all(limit) as Array<Record<string, unknown>>
    ).map((r) => this.mapCustodyRow(r));

    const statusHistory = (
      this.db
        .prepare('SELECT * FROM incident_status_history ORDER BY changed_at DESC LIMIT ?')
        .all(limit) as Array<Record<string, unknown>>
    ).map((r) => this.mapStatusHistoryRow(r));

    return { analyses, integrityChecks, custodyEvents, statusHistory };
  }

  buildReport(): ForensicsIncidentReport {
    const cases = this.listCases();
    const evidenceInventory = this.listEvidence();
    const integrityChecks = (
      this.db
        .prepare('SELECT * FROM forensic_evidence_integrity_checks ORDER BY checked_at DESC LIMIT 200')
        .all() as Array<Record<string, unknown>>
    ).map((r) => this.mapIntegrityCheckRow(r));
    const custodyHistory = (
      this.db
        .prepare('SELECT * FROM forensic_chain_of_custody ORDER BY occurred_at ASC LIMIT 300')
        .all() as Array<Record<string, unknown>>
    ).map((r) => this.mapCustodyRow(r));
    const timelineObservations = this.listTimelineEvents();
    const correlations = this.listCorrelations();
    const incidents = this.listIncidents();
    const investigationNotes = (
      this.db
        .prepare('SELECT * FROM incident_investigation_notes ORDER BY created_at DESC LIMIT 200')
        .all() as Array<Record<string, unknown>>
    ).map((r) => this.mapNoteRow(r));
    const recommendations = (
      this.db
        .prepare(
          `SELECT r.*, d.approval_status AS engine_approval_status, d.approved_by AS engine_approved_by
           FROM incident_response_recommendations r
           LEFT JOIN defensive_actions d ON d.id = r.defensive_action_id
           ORDER BY r.created_at DESC LIMIT 200`,
        )
        .all() as Array<Record<string, unknown>>
    ).map((r) => ({
      id: String(r.id),
      incidentId: String(r.incident_id),
      defensiveActionId: r.defensive_action_id ? String(r.defensive_action_id) : null,
      title: String(r.title),
      actionSummary: String(r.action_summary),
      riskLevel: r.risk_level as 'low' | 'medium' | 'high',
      requiresApproval: Boolean(r.requires_approval),
      approvalStatus: (r.engine_approval_status || r.approval_status) as IncidentResponseRecommendationRecord['approvalStatus'],
      approvedBy: r.engine_approved_by
        ? String(r.engine_approved_by)
        : r.approved_by
          ? String(r.approved_by)
          : null,
      recommendedBy: String(r.recommended_by),
      createdAt: String(r.created_at),
    }));
    const postIncidentReviews = (
      this.db
        .prepare('SELECT * FROM post_incident_reviews ORDER BY reviewed_at DESC LIMIT 100')
        .all() as Array<Record<string, unknown>>
    ).map((r) => this.mapReviewRow(r));

    const severityDistribution: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFORMATIONAL: 0,
    };
    const lifecycleDistribution: Record<IncidentLifecycleStatus, number> = {
      DETECTED: 0,
      TRIAGED: 0,
      INVESTIGATING: 0,
      RESPONSE_RECOMMENDED: 0,
      UNDER_REVIEW: 0,
      RESOLVED: 0,
      CLOSED: 0,
    };
    for (const inc of incidents) {
      severityDistribution[inc.severity]++;
      lifecycleDistribution[inc.lifecycleStatus]++;
    }

    return {
      reportId: `REP-P7-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      generatedAt: new Date().toISOString(),
      scopeSummary: {
        divisionsCovered: [33, 34],
        totalCases: cases.length,
        totalEvidence: evidenceInventory.length,
        totalIncidents: incidents.length,
        totalTimelineEvents: timelineObservations.length,
        totalCorrelations: correlations.length,
        secretExclusionVerified: true,
      },
      summary: `Phase 7 report covering ${cases.length} forensic case(s), ${evidenceInventory.length} integrity-tracked evidence record(s), ${timelineObservations.length} timeline event(s), ${correlations.length} cross-phase correlation(s), and ${incidents.length} incident(s).`,
      severityDistribution,
      lifecycleDistribution,
      cases,
      evidenceInventory,
      integrityChecks,
      custodyHistory,
      timelineObservations,
      correlations,
      incidents,
      investigationNotes,
      recommendations,
      postIncidentReviews,
      provenanceAndLimitations: [
        'All evidence records preserve original intake SHA-256 digests without alteration.',
        'Submitted files and archives are analyzed statically and never executed.',
        'Cross-phase correlations link only records sharing verified assets, hosts, or indicators.',
        'Sensitive response recommendations are approval-gated through Engine 6 and never perform automatic destructive changes.',
      ],
    };
  }

  exportReportAsCsv(report: ForensicsIncidentReport): string {
    const lines: string[] = [];
    lines.push(
      [
        'RecordType',
        'ID',
        'ParentOrCaseID',
        'TitleOrEvent',
        'StatusOrIntegrity',
        'SeverityOrReliability',
        'ConfidenceOrSHA256',
        'Timestamp',
        'SummaryOrLimitations',
      ].join(','),
    );

    for (const c of report.cases) {
      lines.push(
        [
          csvEscape('FORENSIC_CASE'),
          csvEscape(c.id),
          csvEscape(c.caseNumber),
          csvEscape(c.title),
          csvEscape(c.status),
          csvEscape(c.priority),
          csvEscape(c.leadInvestigator),
          csvEscape(c.createdAt),
          csvEscape(c.description),
        ].join(','),
      );
    }

    for (const ev of report.evidenceInventory) {
      lines.push(
        [
          csvEscape('FORENSIC_EVIDENCE'),
          csvEscape(ev.id),
          csvEscape(ev.caseId),
          csvEscape(ev.evidenceTitle),
          csvEscape(ev.integrityStatus),
          csvEscape(ev.reliability),
          csvEscape(ev.sha256Hash),
          csvEscape(ev.acquiredAt),
          csvEscape(`${ev.artifactRole}; ${ev.sourcePathOrOrigin}`),
        ].join(','),
      );
    }

    for (const inc of report.incidents) {
      lines.push(
        [
          csvEscape('INCIDENT'),
          csvEscape(inc.id),
          csvEscape(inc.caseId || ''),
          csvEscape(inc.title),
          csvEscape(inc.lifecycleStatus),
          csvEscape(inc.severity),
          csvEscape(`${inc.confidence} (${Math.round(inc.confidenceScore * 100)}%)`),
          csvEscape(inc.detectedAt),
          csvEscape(inc.impactAssessment),
        ].join(','),
      );
    }

    for (const corr of report.correlations) {
      lines.push(
        [
          csvEscape('CORRELATION'),
          csvEscape(corr.id),
          csvEscape(corr.incidentId || corr.caseId || ''),
          csvEscape(`${corr.sourceEventId} -> ${corr.targetEventId}`),
          csvEscape(corr.relationshipType),
          csvEscape(corr.severity),
          csvEscape(`${corr.confidence} (${Math.round(corr.confidenceScore * 100)}%)`),
          csvEscape(corr.createdAt),
          csvEscape(`${corr.explanation} | Limitations: ${corr.limitations}`),
        ].join(','),
      );
    }

    for (const tl of report.timelineObservations) {
      lines.push(
        [
          csvEscape('TIMELINE_EVENT'),
          csvEscape(tl.id),
          csvEscape(tl.caseId || tl.incidentId || ''),
          csvEscape(tl.title),
          csvEscape(tl.isDuplicate ? `DUPLICATE(${tl.duplicateOfId})` : 'UNIQUE'),
          csvEscape(tl.sourceReliability),
          csvEscape(tl.sourcePhase),
          csvEscape(tl.normalizedTimestamp),
          csvEscape(tl.description),
        ].join(','),
      );
    }

    return lines.join('\n');
  }

  // --- Row Mappers ---

  private mapCaseRow(r: Record<string, unknown>): ForensicCaseRecord {
    return {
      id: String(r.id),
      caseNumber: String(r.case_number),
      title: String(r.title),
      description: String(r.description),
      status: r.status as ForensicCaseRecord['status'],
      priority: r.priority as SeverityLevel,
      leadInvestigator: String(r.lead_investigator),
      authorizationScopeId: r.authorization_scope_id ? String(r.authorization_scope_id) : null,
      sourceProvenance: String(r.source_provenance),
      limitations: safeJsonParse(String(r.limitations_json), []),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapEvidenceRow(r: Record<string, unknown>): ForensicEvidenceRecord {
    return {
      id: String(r.id),
      caseId: String(r.case_id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      evidenceTitle: String(r.evidence_title),
      artifactType: r.artifact_type as ForensicEvidenceRecord['artifactType'],
      artifactRole: r.artifact_role as ForensicArtifactRole,
      parentEvidenceId: r.parent_evidence_id ? String(r.parent_evidence_id) : null,
      sourcePathOrOrigin: String(r.source_path_or_origin),
      custodianOwner: String(r.custodian_owner),
      acquiredBy: String(r.acquired_by),
      acquiredAt: String(r.acquired_at),
      sizeBytes: Number(r.size_bytes),
      sha256Hash: String(r.sha256_hash),
      integrityStatus: r.integrity_status as ForensicIntegrityStatus,
      versionNumber: Number(r.version_number),
      isComplete: Boolean(r.is_complete),
      reliability: r.reliability as ConfidenceLevel,
      reliabilityNote: String(r.reliability_note),
      handlingNotes: String(r.handling_notes),
      metadata: safeJsonParse(String(r.metadata_json), {}),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapIntegrityCheckRow(r: Record<string, unknown>): EvidenceIntegrityCheckRecord {
    return {
      id: String(r.id),
      evidenceId: String(r.evidence_id),
      expectedSha256: String(r.expected_sha256),
      computedSha256: String(r.computed_sha256),
      matched: Boolean(r.matched),
      status: r.status as ForensicIntegrityStatus,
      checkedBy: String(r.checked_by),
      verificationMethod: r.verification_method as EvidenceIntegrityCheckRecord['verificationMethod'],
      notes: String(r.notes),
      checkedAt: String(r.checked_at),
    };
  }

  private mapCustodyRow(r: Record<string, unknown>): ChainOfCustodyEventRecord {
    return {
      id: String(r.id),
      evidenceId: String(r.evidence_id),
      caseId: String(r.case_id),
      actionType: r.action_type as ChainOfCustodyEventRecord['actionType'],
      actor: String(r.actor),
      fromCustodian: r.from_custodian ? String(r.from_custodian) : null,
      toCustodian: r.to_custodian ? String(r.to_custodian) : null,
      purpose: String(r.purpose),
      integrityVerified: Boolean(r.integrity_verified),
      sha256AtEvent: String(r.sha256_at_event),
      notes: String(r.notes),
      occurredAt: String(r.occurred_at),
    };
  }

  private mapObservationRow(r: Record<string, unknown>): ForensicObservationRecord {
    return {
      id: String(r.id),
      caseId: String(r.case_id),
      evidenceId: r.evidence_id ? String(r.evidence_id) : null,
      observationType: r.observation_type as ForensicObservationRecord['observationType'],
      source: String(r.source),
      summary: String(r.summary),
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      severity: r.severity as SeverityLevel,
      reliability: r.reliability as ConfidenceLevel,
      details: safeJsonParse(String(r.details_json), {}),
      limitations: String(r.limitations),
      observedAt: String(r.observed_at),
    };
  }

  private mapAnalysisRow(r: Record<string, unknown>): ForensicAnalysisRecord {
    return {
      id: String(r.id),
      caseId: String(r.case_id),
      evidenceId: r.evidence_id ? String(r.evidence_id) : null,
      analysisType: r.analysis_type as ForensicAnalysisRecord['analysisType'],
      reproducibleParams: safeJsonParse(String(r.reproducible_params_json), {}),
      findingsSummary: String(r.findings_summary),
      suspiciousIndicators: safeJsonParse(String(r.suspicious_indicators_json), []),
      evidenceLinks: safeJsonParse(String(r.evidence_links_json), []),
      analystNotes: String(r.analyst_notes),
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      limitations: safeJsonParse(String(r.limitations_json), []),
      createdBy: String(r.created_by),
      createdAt: String(r.created_at),
    };
  }

  private mapTimelineRow(r: Record<string, unknown>): TimelineEventRecord {
    return {
      id: String(r.id),
      caseId: r.case_id ? String(r.case_id) : null,
      incidentId: r.incident_id ? String(r.incident_id) : null,
      sourcePhase: String(r.source_phase),
      sourceSystem: String(r.source_system),
      sourceReliability: r.source_reliability as ConfidenceLevel,
      normalizedTimestamp: String(r.normalized_timestamp),
      originalTimestamp: String(r.original_timestamp),
      eventType: String(r.event_type),
      title: String(r.title),
      description: String(r.description),
      evidenceRef: r.evidence_ref ? String(r.evidence_ref) : null,
      isDuplicate: Boolean(r.is_duplicate),
      duplicateOfId: r.duplicate_of_id ? String(r.duplicate_of_id) : null,
      actorOrAsset: String(r.actor_or_asset),
      createdAt: String(r.created_at),
    };
  }

  private mapRelationshipRow(r: Record<string, unknown>): EventRelationshipRecord {
    return {
      id: String(r.id),
      caseId: r.case_id ? String(r.case_id) : null,
      incidentId: r.incident_id ? String(r.incident_id) : null,
      sourceEventId: String(r.source_event_id),
      targetEventId: String(r.target_event_id),
      relationshipType: r.relationship_type as EventRelationshipRecord['relationshipType'],
      explanation: String(r.explanation),
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      severity: r.severity as SeverityLevel,
      supportingEvidenceRefs: safeJsonParse(String(r.supporting_evidence_refs_json), []),
      sourceReliability: r.source_reliability as ConfidenceLevel,
      limitations: String(r.limitations),
      createdAt: String(r.created_at),
    };
  }

  private mapIncidentRow(r: Record<string, unknown>): IncidentRecord {
    return {
      id: String(r.id),
      caseId: r.case_id ? String(r.case_id) : null,
      title: String(r.title),
      summary: String(r.summary),
      lifecycleStatus: r.lifecycle_status as IncidentLifecycleStatus,
      severity: r.severity as SeverityLevel,
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      impactScore: Number(r.impact_score),
      impactAssessment: String(r.impact_assessment),
      affectedAssets: safeJsonParse(String(r.affected_assets_json), []),
      leadResponder: String(r.lead_responder),
      sourceReliability: r.source_reliability as ConfidenceLevel,
      limitations: safeJsonParse(String(r.limitations_json), []),
      detectedAt: String(r.detected_at),
      updatedAt: String(r.updated_at),
      closedAt: r.closed_at ? String(r.closed_at) : null,
    };
  }

  private mapClassificationRow(r: Record<string, unknown>): IncidentClassificationRecord {
    return {
      id: String(r.id),
      incidentId: String(r.incident_id),
      category: r.category as IncidentClassificationRecord['category'],
      attackVectorOrSource: String(r.attack_vector_or_source),
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      classifiedBy: String(r.classified_by),
      rationale: String(r.rationale),
      classifiedAt: String(r.classified_at),
    };
  }

  private mapNoteRow(r: Record<string, unknown>): IncidentNoteRecord {
    return {
      id: String(r.id),
      incidentId: String(r.incident_id),
      author: String(r.author),
      noteType: r.note_type as IncidentNoteRecord['noteType'],
      content: String(r.content),
      evidenceRefs: safeJsonParse(String(r.evidence_refs_json), []),
      createdAt: String(r.created_at),
    };
  }

  private mapStatusHistoryRow(r: Record<string, unknown>): IncidentStatusHistoryRecord {
    return {
      id: String(r.id),
      incidentId: String(r.incident_id),
      previousStatus: r.previous_status ? (String(r.previous_status) as IncidentLifecycleStatus) : null,
      newStatus: r.new_status as IncidentLifecycleStatus,
      changedBy: String(r.changed_by),
      reason: String(r.reason),
      changedAt: String(r.changed_at),
    };
  }

  private mapReviewRow(r: Record<string, unknown>): PostIncidentReviewRecord {
    return {
      id: String(r.id),
      incidentId: String(r.incident_id),
      reviewer: String(r.reviewer),
      rootCauseSummary: String(r.root_cause_summary),
      impactSummary: String(r.impact_summary),
      whatWorkedWell: String(r.what_worked_well),
      lessonsLearned: safeJsonParse(String(r.lessons_learned_json), []),
      preventiveRecommendations: safeJsonParse(String(r.preventive_recommendations_json), []),
      limitations: String(r.limitations),
      reviewedAt: String(r.reviewed_at),
    };
  }
}
