import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { EvidenceItemRecord, FindingRecord } from '../../shared/types.js';
import { safeJsonParse } from './permissionEngine.js';

export interface CollectEvidenceInput {
  findingId?: string | null;
  assessmentId: string;
  artifactType: string;
  source: string;
  payload: Record<string, unknown>;
}

export class EvidenceIntelligenceEngine {
  constructor(private readonly db: DatabaseSync) {}

  collectArtifact(input: CollectEvidenceInput): EvidenceItemRecord {
    const id = `EVD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const capturedAt = new Date().toISOString();
    const canonicalJson = JSON.stringify(input.payload);
    const sha256Hash = crypto.createHash('sha256').update(canonicalJson).digest('hex');

    this.db
      .prepare(
        `INSERT INTO evidence_items
         (id, finding_id, assessment_id, artifact_type, source, captured_at, sha256_hash, payload_json, validation_status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.findingId ?? null,
        input.assessmentId,
        input.artifactType,
        input.source,
        capturedAt,
        sha256Hash,
        canonicalJson,
        'verified_integrity',
      );

    return {
      id,
      findingId: input.findingId ?? null,
      assessmentId: input.assessmentId,
      artifactType: input.artifactType,
      source: input.source,
      capturedAt,
      sha256Hash,
      payload: input.payload,
      validationStatus: 'verified_integrity',
    };
  }

  verifyIntegrity(evidenceId: string): { valid: boolean; storedHash: string; computedHash: string } | null {
    const row = this.db
      .prepare('SELECT sha256_hash, payload_json FROM evidence_items WHERE id = ?')
      .get(evidenceId) as { sha256_hash: string; payload_json: string } | undefined;
    if (!row) return null;
    const computedHash = crypto.createHash('sha256').update(row.payload_json).digest('hex');
    return {
      valid: computedHash === row.sha256_hash,
      storedHash: row.sha256_hash,
      computedHash,
    };
  }

  listEvidence(limit = 150): EvidenceItemRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM evidence_items ORDER BY captured_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      findingId: r.finding_id ? String(r.finding_id) : null,
      assessmentId: String(r.assessment_id),
      artifactType: String(r.artifact_type),
      source: String(r.source),
      capturedAt: String(r.captured_at),
      sha256Hash: String(r.sha256_hash),
      payload: safeJsonParse(String(r.payload_json), {}),
      validationStatus: r.validation_status as EvidenceItemRecord['validationStatus'],
    }));
  }

  exportFindingsAsCsv(findings: FindingRecord[]): string {
    const headers = [
      'finding_id',
      'assessment_id',
      'affected_asset',
      'division_id',
      'division_name',
      'title',
      'severity',
      'confidence',
      'confidence_score',
      'risk_score',
      'verification_status',
      'potential_impact',
      'recommended_remediation',
      'limitations',
      'created_at',
    ];
    const rows = findings.map((f) =>
      [
        f.id,
        f.assessmentId,
        f.affectedAsset,
        String(f.divisionId),
        f.divisionName,
        f.title,
        f.severity,
        f.confidence,
        String(f.confidenceScore),
        String(f.riskScore),
        f.verificationStatus,
        f.potentialImpact,
        f.recommendedRemediation,
        f.limitations,
        f.createdAt,
      ].map(csvEscape),
    );
    return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  }
}

function csvEscape(raw: string): string {
  let safe = raw ?? '';
  // Guard against spreadsheet formula injection
  if (/^[=+\-@\t\r]/.test(safe)) {
    safe = `'${safe}`;
  }
  const escaped = safe.replace(/"/g, '""');
  return `"${escaped}"`;
}
