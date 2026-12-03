import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AiMlPredictiveOverview,
  AiMlPredictiveReport,
  AiMlSecurityFindingRecord,
  ConfidenceLevel,
  MlArtifactFormat,
  MlDatasetInventoryRecord,
  MlDatasetQualityAssessmentRecord,
  MlDatasetVersionRecord,
  MlDriftObservationRecord,
  MlEvaluationAlgorithm,
  MlEvaluationMetricRecord,
  MlEvaluationRunRecord,
  MlModelAssessmentRecord,
  MlModelDependencyObservation,
  MlModelInspectionMode,
  MlModelIntegrityRecord,
  MlModelInventoryRecord,
  MlModelRiskTier,
  MlModelVersionRecord,
  MlPredictionRecord,
  PredictiveRiskAssessmentRecord,
  SeverityLevel,
  VerificationStatus,
} from '../../shared/types.js';
import { DefensiveActionEngine } from '../engines/defensiveActionEngine.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import { LocalAiEngine } from '../engines/localAiEngine.js';
import { PermissionAndTrustEngine, safeJsonParse } from '../engines/permissionEngine.js';
import { ReasoningEngine } from '../engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';

const MAX_BOUNDED_BYTES = 1024 * 1024; // 1 MB hard static ceiling
const MAX_DATASET_ROWS = 4000;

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

function redactText(raw: string): string {
  let out = raw || '';
  for (const p of RAW_SECRET_PATTERNS) {
    out = out.replace(p.regex, p.replacement);
  }
  return out;
}

function sanitizeObject(obj: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!obj || typeof obj !== 'object') return {};
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    const norm = k.toLowerCase().replace(/[^a-z0-9_]/g, '');
    if (FORBIDDEN_SECRET_KEYS.has(norm)) continue;
    if (typeof v === 'string') {
      clean[k] = redactText(v).slice(0, 600);
    } else if (Array.isArray(v)) {
      clean[k] = v.slice(0, 60).map((item) =>
        typeof item === 'string'
          ? redactText(item).slice(0, 300)
          : item && typeof item === 'object'
            ? sanitizeObject(item as Record<string, unknown>)
            : item,
      );
    } else if (v && typeof v === 'object') {
      clean[k] = sanitizeObject(v as Record<string, unknown>);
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

function parseCsvRows(csvText: string): Array<Record<string, unknown>> {
  const lines = csvText
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) return [];

  const splitLine = (line: string): string[] => {
    const cells: string[] = [];
    let current = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          current += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === ',' && !inQuotes) {
        cells.push(current.trim());
        current = '';
      } else {
        current += ch;
      }
    }
    cells.push(current.trim());
    return cells;
  };

  const headers = splitLine(lines[0]).map((h, idx) => h || `col_${idx}`);
  const rows: Array<Record<string, unknown>> = [];
  for (let i = 1; i < lines.length && rows.length < MAX_DATASET_ROWS; i++) {
    const vals = splitLine(lines[i]);
    const row: Record<string, unknown> = {};
    for (let c = 0; c < headers.length; c++) {
      const raw = vals[c] ?? '';
      if (raw === '' || raw.toLowerCase() === 'null' || raw.toLowerCase() === 'na') {
        row[headers[c]] = null;
      } else if (raw === 'true' || raw === 'false') {
        row[headers[c]] = raw === 'true';
      } else {
        const num = Number(raw);
        row[headers[c]] = !Number.isNaN(num) && /^-?\d+(\.\d+)?$/.test(raw) ? num : redactText(raw);
      }
    }
    rows.push(row);
  }
  return rows;
}

export class AiMlPredictiveModule {
  private readonly evidenceEngine: EvidenceIntelligenceEngine;
  private readonly localAi: LocalAiEngine;
  private readonly riskEngine: RiskIntelligenceEngine;
  private readonly reasoningEngine: ReasoningEngine;
  private readonly defensiveEngine: DefensiveActionEngine;

  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {
    this.evidenceEngine = new EvidenceIntelligenceEngine(db);
    this.localAi = new LocalAiEngine();
    this.riskEngine = new RiskIntelligenceEngine();
    this.reasoningEngine = new ReasoningEngine();
    this.defensiveEngine = new DefensiveActionEngine(db, permissions);
  }

  private ensurePhase8ScopeAndAssessment(params: {
    target: string;
    divisionId: number;
    divisionName: string;
    actor: string;
    summary: Record<string, unknown>;
    limitations: string[];
  }): string {
    const scopeId = 'SCP-P8-LOCAL';
    const existingScope = this.db
      .prepare('SELECT id FROM permissions_scope WHERE id = ?')
      .get(scopeId) as { id: string } | undefined;

    const now = new Date().toISOString();
    if (!existingScope) {
      const expiresAt = new Date(Date.now() + 365 * 24 * 3600_000).toISOString();
      this.db
        .prepare(
          `INSERT INTO permissions_scope
           (id, asset_id, target_pattern, assessment_mode, consent_granted_by, consent_text, scope_notes, expires_at, revoked, created_at)
           VALUES (?, NULL, ?, ?, ?, ?, ?, ?, 0, ?)`,
        )
        .run(
          scopeId,
          'ai-ml-predictive://local-authorized',
          'passive',
          params.actor,
          'Authorized offline-first AI/ML model inspection, dataset validation, and predictive risk assessment scope.',
          'Phase 8 AI/ML Security & Predictive Intelligence non-executing inspection scope',
          expiresAt,
          now,
        );
    }

    const assessmentId = `ASM-P8-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO assessments
         (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, completed_at, duration_ms, summary_json, limitations_json, error_message)
         VALUES (?, NULL, ?, ?, ?, ?, 'local_static_analysis', 'completed', ?, ?, 0, ?, ?, NULL)`,
      )
      .run(
        assessmentId,
        params.target,
        scopeId,
        params.divisionId,
        params.divisionName,
        now,
        now,
        JSON.stringify(sanitizeObject(params.summary)),
        JSON.stringify(params.limitations),
      );
    return assessmentId;
  }

  private recordFinding(params: {
    assessmentId: string;
    divisionId: number;
    divisionName: string;
    targetType: AiMlSecurityFindingRecord['targetType'];
    targetId: string;
    targetName: string;
    category: AiMlSecurityFindingRecord['category'];
    title: string;
    technicalDescription: string;
    evidenceSummary: Record<string, unknown>;
    severity: SeverityLevel;
    confidenceScore: number;
    baseImpact: number;
    remediation: string;
    limitations: string;
  }): AiMlSecurityFindingRecord {
    const id = `AML-FND-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const confidence = this.localAi.evaluateConfidenceLabel(params.confidenceScore);
    const riskScore = this.riskEngine.calculateRisk({
      baseImpact: params.baseImpact,
      confidenceScore: params.confidenceScore,
      assetCriticality: params.severity === 'CRITICAL' ? 'critical' : params.severity === 'HIGH' ? 'high' : 'medium',
      exposureFactor: 1.0,
    }).riskScore;
    const createdAt = new Date().toISOString();
    const cleanEvidence = sanitizeObject(params.evidenceSummary);

    this.db
      .prepare(
        `INSERT INTO ai_ml_security_findings
         (id, assessment_id, division_id, division_name, target_type, target_id, target_name, category, title, technical_description, evidence_summary_json, severity, confidence, confidence_score, risk_score, remediation, verification_status, limitations, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?)`,
      )
      .run(
        id,
        params.assessmentId,
        params.divisionId,
        params.divisionName,
        params.targetType,
        params.targetId,
        redactText(params.targetName),
        params.category,
        redactText(params.title),
        redactText(params.technicalDescription),
        JSON.stringify(cleanEvidence),
        params.severity,
        confidence,
        params.confidenceScore,
        riskScore,
        redactText(params.remediation),
        redactText(params.limitations),
        createdAt,
      );

    return {
      id,
      assessmentId: params.assessmentId,
      divisionId: params.divisionId,
      divisionName: params.divisionName,
      targetType: params.targetType,
      targetId: params.targetId,
      targetName: redactText(params.targetName),
      category: params.category,
      title: redactText(params.title),
      technicalDescription: redactText(params.technicalDescription),
      evidenceSummary: cleanEvidence,
      severity: params.severity,
      confidence,
      confidenceScore: params.confidenceScore,
      riskScore,
      remediation: redactText(params.remediation),
      verificationStatus: 'unverified',
      limitations: redactText(params.limitations),
      createdAt,
    };
  }

  private inspectArtifactBufferStatically(params: {
    artifactFormat: MlArtifactFormat;
    buffer?: Buffer;
    manifestJson?: Record<string, unknown>;
  }): {
    inspectionMode: MlModelInspectionMode;
    deserializationSafety: MlModelAssessmentRecord['deserializationSafety'];
    sha256Hash: string | null;
    fileSizeBytes: number;
    parsedParameterSummary: Record<string, unknown>;
    staticSignals: string[];
  } {
    const signals: string[] = [];
    if (params.buffer && params.buffer.length > 0) {
      if (params.buffer.length > MAX_BOUNDED_BYTES) {
        throw new Error(`Model artifact exceeds bounded static inspection ceiling (${MAX_BOUNDED_BYTES} bytes).`);
      }
      const sha256Hash = crypto.createHash('sha256').update(params.buffer).digest('hex');
      const head = params.buffer.subarray(0, Math.min(params.buffer.length, 4096));
      const asciiPreview = head.toString('latin1');

      const hasPickleOpcode =
        (head.length >= 2 && head[0] === 0x80 && head[1] >= 2 && head[1] <= 5) ||
        /(__reduce__|posix\nsystem|os\nsystem|subprocess|builtins\neval|c__builtin__\nexec)/i.test(asciiPreview);
      const isZipContainer = head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b && head[2] === 0x03 && head[3] === 0x04;
      const containsPklEntry = isZipContainer && asciiPreview.includes('data.pkl');

      if (params.artifactFormat === 'pickle_pkl' || hasPickleOpcode || containsPklEntry) {
        signals.push(
          'Detected pickle serialization header/opcodes or data.pkl container; arbitrary code execution risk if unpickled.',
        );
        return {
          inspectionMode: 'unsupported_execution',
          deserializationSafety: 'unsafe_deserialization_risk',
          sha256Hash,
          fileSizeBytes: params.buffer.length,
          parsedParameterSummary: { bytePreviewChecked: head.length, containerZip: isZipContainer },
          staticSignals: signals,
        };
      }

      if (params.artifactFormat === 'json_model_spec' || params.artifactFormat === 'statistical_ts') {
        try {
          const parsed = JSON.parse(params.buffer.toString('utf8')) as Record<string, unknown>;
          const clean = sanitizeObject(parsed);
          signals.push('Parsed static JSON model specification without executing external runtime code.');
          return {
            inspectionMode: 'manifest_parsed',
            deserializationSafety: 'safe_static_format',
            sha256Hash,
            fileSizeBytes: params.buffer.length,
            parsedParameterSummary: clean,
            staticSignals: signals,
          };
        } catch {
          signals.push('JSON model specification could not be parsed cleanly; downgraded to metadata-only review.');
        }
      }

      if (params.artifactFormat === 'safetensors' && head.length >= 8) {
        const headerLen = Number(head.readBigUInt64LE(0));
        if (headerLen > 0 && headerLen <= 100_000 && 8 + headerLen <= params.buffer.length) {
          try {
            const headerObj = JSON.parse(params.buffer.subarray(8, 8 + headerLen).toString('utf8')) as Record<string, unknown>;
            signals.push('Parsed SafeTensors JSON header bounds safely (weights never executed).');
            return {
              inspectionMode: 'manifest_parsed',
              deserializationSafety: 'safe_static_format',
              sha256Hash,
              fileSizeBytes: params.buffer.length,
              parsedParameterSummary: { tensorKeys: Object.keys(headerObj).slice(0, 25) },
              staticSignals: signals,
            };
          } catch {
            signals.push('SafeTensors header JSON malformed; treated as metadata-only.');
          }
        }
      }

      const needsSandbox =
        params.artifactFormat === 'pytorch_pt' ||
        params.artifactFormat === 'keras_h5' ||
        params.artifactFormat === 'onnx' ||
        params.artifactFormat === 'tflite' ||
        params.artifactFormat === 'gguf';

      signals.push(
        needsSandbox
          ? 'Binary model weights inspected by SHA-256 and header signature only; native execution requires isolated sandbox runner.'
          : 'Static byte header reviewed; model execution disabled.',
      );

      return {
        inspectionMode: 'metadata_only',
        deserializationSafety:
          params.artifactFormat === 'pytorch_pt' || params.artifactFormat === 'keras_h5'
            ? 'requires_sandbox_verification'
            : 'safe_static_format',
        sha256Hash,
        fileSizeBytes: params.buffer.length,
        parsedParameterSummary: { headerMagicHex: head.subarray(0, 8).toString('hex') },
        staticSignals: signals,
      };
    }

    if (params.manifestJson && Object.keys(params.manifestJson).length > 0) {
      const clean = sanitizeObject(params.manifestJson);
      const sha256Hash = crypto.createHash('sha256').update(JSON.stringify(clean)).digest('hex');
      const unsafeFormat = params.artifactFormat === 'pickle_pkl';
      signals.push('Evaluated declared JSON manifest metadata only; no model weights executed.');
      return {
        inspectionMode: unsafeFormat ? 'unsupported_execution' : 'manifest_parsed',
        deserializationSafety: unsafeFormat
          ? 'unsafe_deserialization_risk'
          : params.artifactFormat === 'pytorch_pt' || params.artifactFormat === 'keras_h5'
            ? 'requires_sandbox_verification'
            : 'safe_static_format',
        sha256Hash,
        fileSizeBytes: Buffer.byteLength(JSON.stringify(clean), 'utf8'),
        parsedParameterSummary: clean,
        staticSignals: signals,
      };
    }

    signals.push('No binary artifact or manifest supplied; registration reflects operator-declared metadata only.');
    return {
      inspectionMode:
        params.artifactFormat === 'pickle_pkl'
          ? 'unsupported_execution'
          : params.artifactFormat === 'statistical_ts'
            ? 'evaluated_locally'
            : 'metadata_only',
      deserializationSafety:
        params.artifactFormat === 'pickle_pkl'
          ? 'unsafe_deserialization_risk'
          : params.artifactFormat === 'pytorch_pt' || params.artifactFormat === 'keras_h5'
            ? 'requires_sandbox_verification'
            : 'safe_static_format',
      sha256Hash: null,
      fileSizeBytes: 0,
      parsedParameterSummary: {},
      staticSignals: signals,
    };
  }

  registerAndAssessModel(params: {
    assetId?: string | null;
    modelName: string;
    modelFamily: string;
    architecture: string;
    artifactFormat: MlArtifactFormat;
    framework: string;
    purpose: string;
    sourceOrigin: string;
    provenanceStatus: MlModelInventoryRecord['provenanceStatus'];
    license: string;
    currentVersion: string;
    inputSchemaSummary: string;
    outputSchemaSummary: string;
    inputValidationConfigured?: boolean;
    resourceLimitsConfigured?: boolean;
    artifactBase64?: string;
    manifestJson?: Record<string, unknown>;
    dependencies?: Array<{
      packageName: string;
      declaredVersion: string;
      ecosystem: MlModelDependencyObservation['ecosystem'];
    }>;
    actor: string;
  }): {
    model: MlModelInventoryRecord;
    versionRecord: MlModelVersionRecord;
    assessment: MlModelAssessmentRecord;
    integrityRecord: MlModelIntegrityRecord | null;
    dependencies: MlModelDependencyObservation[];
    findings: AiMlSecurityFindingRecord[];
    evidenceId: string;
  } {
    const buffer = params.artifactBase64 ? Buffer.from(params.artifactBase64, 'base64') : undefined;
    const staticCheck = this.inspectArtifactBufferStatically({
      artifactFormat: params.artifactFormat,
      buffer,
      manifestJson: params.manifestJson,
    });

    const modelId = `MDL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();

    const limitations = [
      ...staticCheck.staticSignals,
      'EM-SENTINEL never executes untrusted binary weights or Python pickle/marshal payloads on the application server.',
    ];

    const checks: MlModelAssessmentRecord['checks'] = [];
    const findings: AiMlSecurityFindingRecord[] = [];
    let securityScore = 92;

    // 1. Deserialization safety check
    if (staticCheck.deserializationSafety === 'unsafe_deserialization_risk') {
      securityScore -= 42;
      checks.push({
        checkId: 'DESERIALIZATION_SAFETY',
        label: 'Safe Artifact Format & Deserialization Boundary',
        status: 'FAIL',
        detail: `Format "${params.artifactFormat}" or pickle byte signature poses arbitrary code execution risk upon deserialization.`,
      });
    } else if (staticCheck.deserializationSafety === 'requires_sandbox_verification') {
      securityScore -= 18;
      checks.push({
        checkId: 'DESERIALIZATION_SAFETY',
        label: 'Safe Artifact Format & Deserialization Boundary',
        status: 'WARN',
        detail: `Format "${params.artifactFormat}" requires weights_only/sandbox verification before loading in external runtimes.`,
      });
    } else {
      checks.push({
        checkId: 'DESERIALIZATION_SAFETY',
        label: 'Safe Artifact Format & Deserialization Boundary',
        status: 'PASS',
        detail: `Static format "${params.artifactFormat}" does not execute arbitrary code during inspection.`,
      });
    }

    // 2. Provenance verification
    const provenanceVerified =
      params.provenanceStatus === 'verified_internal' || params.provenanceStatus === 'verified_vendor';
    if (params.provenanceStatus === 'unverified_external') {
      securityScore -= 24;
      checks.push({
        checkId: 'PROVENANCE_VERIFICATION',
        label: 'Model Origin & License Provenance',
        status: 'FAIL',
        detail: `External origin "${params.sourceOrigin}" lacks verified publisher signature or internal attestation.`,
      });
    } else {
      checks.push({
        checkId: 'PROVENANCE_VERIFICATION',
        label: 'Model Origin & License Provenance',
        status: 'PASS',
        detail: `Provenance marked "${params.provenanceStatus}" (${params.license}).`,
      });
    }

    // 3. Input/output validation assessment
    const inputOutputValidationStatus: MlModelAssessmentRecord['inputOutputValidationStatus'] =
      params.inputValidationConfigured === false || !params.inputSchemaSummary.trim() || !params.outputSchemaSummary.trim()
        ? 'missing'
        : params.inputValidationConfigured === true
          ? 'validated'
          : 'partial';
    if (inputOutputValidationStatus === 'missing') {
      securityScore -= 16;
      checks.push({
        checkId: 'IO_SCHEMA_VALIDATION',
        label: 'Input/Output Schema & Bound Enforcement',
        status: 'FAIL',
        detail: 'Input or output validation schema is missing or explicitly unconfigured.',
      });
    } else if (inputOutputValidationStatus === 'partial') {
      securityScore -= 6;
      checks.push({
        checkId: 'IO_SCHEMA_VALIDATION',
        label: 'Input/Output Schema & Bound Enforcement',
        status: 'WARN',
        detail: 'Schema summary declared, but strict runtime input sanitization was not explicitly confirmed.',
      });
    } else {
      checks.push({
        checkId: 'IO_SCHEMA_VALIDATION',
        label: 'Input/Output Schema & Bound Enforcement',
        status: 'PASS',
        detail: `Input (${params.inputSchemaSummary}) and output (${params.outputSchemaSummary}) bounds declared.`,
      });
    }

    // 4. Resource control assessment
    const resourceControlStatus: MlModelAssessmentRecord['resourceControlStatus'] =
      params.resourceLimitsConfigured === true
        ? 'bounded'
        : params.resourceLimitsConfigured === false
          ? 'unbounded'
          : 'unknown';
    if (resourceControlStatus === 'unbounded') {
      securityScore -= 12;
      checks.push({
        checkId: 'RESOURCE_CONTROLS',
        label: 'Inference Memory & Timeout Controls',
        status: 'WARN',
        detail: 'Inference resource limits are disabled; susceptible to algorithmic DoS on oversized inputs.',
      });
    } else if (resourceControlStatus === 'bounded') {
      checks.push({
        checkId: 'RESOURCE_CONTROLS',
        label: 'Inference Memory & Timeout Controls',
        status: 'PASS',
        detail: 'Bounded inference payload size and execution limits configured.',
      });
    } else {
      securityScore -= 4;
      checks.push({
        checkId: 'RESOURCE_CONTROLS',
        label: 'Inference Memory & Timeout Controls',
        status: 'UNAVAILABLE',
        detail: 'Inference runtime resource bounds not verified for metadata-only model.',
      });
    }

    // 5. Dependency inspection
    const depRecords: MlModelDependencyObservation[] = [];
    for (const dep of params.dependencies || []) {
      const lowerPkg = dep.packageName.toLowerCase();
      let riskLevel: SeverityLevel = 'INFORMATIONAL';
      let note = 'Declared runtime dependency reviewed against static risk heuristics.';
      if (lowerPkg === 'pickle' || lowerPkg === 'dill' || lowerPkg === 'cloudpickle' || lowerPkg === 'joblib') {
        riskLevel = 'HIGH';
        note = 'Serialization package capable of executing arbitrary objects if untrusted payloads are loaded.';
        securityScore -= 8;
      } else if (lowerPkg === 'torch' && /^([01]\.|2\.[0-4]\.)/.test(dep.declaredVersion)) {
        riskLevel = 'MEDIUM';
        note = 'Legacy PyTorch version (<2.6) defaults weights_only=False on torch.load unless explicitly hardened.';
        securityScore -= 5;
      }
      depRecords.push({
        id: `MDEP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
        modelId,
        packageName: redactText(dep.packageName),
        declaredVersion: redactText(dep.declaredVersion),
        ecosystem: dep.ecosystem,
        riskLevel,
        observationNote: note,
        observedAt: now,
      });
    }

    securityScore = Math.max(0, Math.min(100, Math.round(securityScore)));
    const riskTier: MlModelRiskTier =
      securityScore < 45 ? 'CRITICAL' : securityScore < 65 ? 'HIGH' : securityScore < 82 ? 'MEDIUM' : 'LOW';
    const lifecycleStatus: MlModelInventoryRecord['lifecycleStatus'] =
      staticCheck.deserializationSafety === 'unsafe_deserialization_risk' ? 'quarantined' : 'assessed';

    const assessmentId = this.ensurePhase8ScopeAndAssessment({
      target: `model:${params.modelName}@${params.currentVersion}`,
      divisionId: 35,
      divisionName: 'AI and Machine Learning Security',
      actor: params.actor,
      summary: {
        modelId,
        artifactFormat: params.artifactFormat,
        inspectionMode: staticCheck.inspectionMode,
        deserializationSafety: staticCheck.deserializationSafety,
        securityScore,
        riskTier,
      },
      limitations,
    });

    this.db
      .prepare(
        `INSERT INTO ml_model_inventory
         (id, asset_id, model_name, model_family, architecture, artifact_format, framework, purpose, source_origin, provenance_status, license, inspection_mode, lifecycle_status, current_version, sha256_hash, file_size_bytes, input_schema_summary, output_schema_summary, risk_tier, security_score, limitations_json, registered_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        modelId,
        params.assetId || null,
        redactText(params.modelName),
        redactText(params.modelFamily),
        redactText(params.architecture),
        params.artifactFormat,
        redactText(params.framework),
        redactText(params.purpose),
        redactText(params.sourceOrigin),
        params.provenanceStatus,
        redactText(params.license),
        staticCheck.inspectionMode,
        lifecycleStatus,
        redactText(params.currentVersion),
        staticCheck.sha256Hash,
        staticCheck.fileSizeBytes,
        redactText(params.inputSchemaSummary),
        redactText(params.outputSchemaSummary),
        riskTier,
        securityScore,
        JSON.stringify(limitations),
        params.actor,
        now,
        now,
      );

    const versionId = `MVER-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const trainingClaimStatus: MlModelVersionRecord['trainingClaimStatus'] =
      params.artifactFormat === 'statistical_ts' ? 'statistical_fitted_locally' : 'not_trained_locally';
    this.db
      .prepare(
        `INSERT INTO ml_model_versions
         (id, model_id, version_tag, sha256_hash, changelog, training_claim_status, parameter_summary_json, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        versionId,
        modelId,
        redactText(params.currentVersion),
        staticCheck.sha256Hash,
        'Initial registration & non-executing static security inspection.',
        trainingClaimStatus,
        JSON.stringify(staticCheck.parsedParameterSummary),
        params.actor,
        now,
      );

    for (const d of depRecords) {
      this.db
        .prepare(
          `INSERT INTO ml_model_dependency_observations
           (id, model_id, package_name, declared_version, ecosystem, risk_level, observation_note, observed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(d.id, d.modelId, d.packageName, d.declaredVersion, d.ecosystem, d.riskLevel, d.observationNote, d.observedAt);
    }

    let integrityRecord: MlModelIntegrityRecord | null = null;
    if (staticCheck.sha256Hash) {
      const intId = `MINT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      this.db
        .prepare(
          `INSERT INTO ml_model_integrity_records
           (id, model_id, version_tag, expected_sha256, computed_sha256, integrity_status, checked_by, notes, checked_at)
           VALUES (?, ?, ?, ?, ?, 'VERIFIED', ?, ?, ?)`,
        )
        .run(
          intId,
          modelId,
          redactText(params.currentVersion),
          staticCheck.sha256Hash,
          staticCheck.sha256Hash,
          params.actor,
          'Baseline SHA-256 digest captured from bounded artifact/manifest without code execution.',
          now,
        );
      integrityRecord = {
        id: intId,
        modelId,
        versionTag: redactText(params.currentVersion),
        expectedSha256: staticCheck.sha256Hash,
        computedSha256: staticCheck.sha256Hash,
        integrityStatus: 'VERIFIED',
        checkedBy: params.actor,
        notes: 'Baseline SHA-256 digest captured from bounded artifact/manifest without code execution.',
        checkedAt: now,
      };
    }

    const modelAsmId = `MASM-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const summaryText = `Model ${params.modelName} (${params.artifactFormat}) inspected in mode "${staticCheck.inspectionMode}". Security score ${securityScore}/100 (${riskTier}).`;
    this.db
      .prepare(
        `INSERT INTO ml_model_assessments
         (id, model_id, assessment_id, inspection_mode, deserialization_safety, provenance_verified, input_output_validation_status, resource_control_status, security_score, risk_tier, summary, checks_json, limitations_json, assessed_by, assessed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        modelAsmId,
        modelId,
        assessmentId,
        staticCheck.inspectionMode,
        staticCheck.deserializationSafety,
        provenanceVerified ? 1 : 0,
        inputOutputValidationStatus,
        resourceControlStatus,
        securityScore,
        riskTier,
        summaryText,
        JSON.stringify(checks),
        JSON.stringify(limitations),
        params.actor,
        now,
      );

    // Emit honest findings where actual security issues exist
    if (staticCheck.deserializationSafety === 'unsafe_deserialization_risk') {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 35,
          divisionName: 'AI and Machine Learning Security',
          targetType: 'model',
          targetId: modelId,
          targetName: params.modelName,
          category: 'unsafe_deserialization',
          title: `Unsafe Model Deserialization Format Detected (${params.artifactFormat})`,
          technicalDescription: `Model artifact "${params.modelName}" uses ${params.artifactFormat} or pickle serialization opcodes capable of arbitrary code execution if loaded via pickle/torch.load. EM-SENTINEL quarantined execution and inspected headers statically.`,
          evidenceSummary: {
            artifactFormat: params.artifactFormat,
            sha256Hash: staticCheck.sha256Hash,
            staticSignals: staticCheck.staticSignals,
          },
          severity: 'CRITICAL',
          confidenceScore: 0.96,
          baseImpact: 92,
          remediation: 'Convert weights to SafeTensors or verified ONNX format; never deserialize untrusted pickle/marshal model files.',
          limitations: 'Static header/extension assessment only; artifact was never loaded or executed.',
        }),
      );
      this.defensiveEngine.proposeAction({
        title: `Quarantine & Convert Unsafe Pickle Model ${params.modelName}`,
        actionType: 'quarantine_recommendation',
        commandOrGuidance: `Block deserialization of ${params.modelName} (${modelId}) and migrate weights to SafeTensors/ONNX.`,
        riskLevel: 'high',
      });
    }

    if (params.provenanceStatus === 'unverified_external') {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 35,
          divisionName: 'AI and Machine Learning Security',
          targetType: 'model',
          targetId: modelId,
          targetName: params.modelName,
          category: 'unverified_provenance',
          title: `Unverified External Model Provenance (${params.modelName})`,
          technicalDescription: `Model originates from "${params.sourceOrigin}" with unverified provenance status, increasing supply-chain tampering or backdoor risk.`,
          evidenceSummary: { sourceOrigin: params.sourceOrigin, license: params.license, sha256Hash: staticCheck.sha256Hash },
          severity: 'HIGH',
          confidenceScore: 0.88,
          baseImpact: 76,
          remediation: 'Obtain cryptographic publisher attestation, verify SHA-256 digest against official release manifest, and review model card license.',
          limitations: 'Metadata provenance verification relies on operator-supplied attestation status.',
        }),
      );
    }

    if (inputOutputValidationStatus === 'missing') {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 35,
          divisionName: 'AI and Machine Learning Security',
          targetType: 'model',
          targetId: modelId,
          targetName: params.modelName,
          category: 'input_output_validation',
          title: `Missing Model Input/Output Validation Controls (${params.modelName})`,
          technicalDescription: `Model registration indicates missing input/output schema validation or unconfigured sanitization rules.`,
          evidenceSummary: { inputSchemaSummary: params.inputSchemaSummary, outputSchemaSummary: params.outputSchemaSummary },
          severity: 'MEDIUM',
          confidenceScore: 0.84,
          baseImpact: 62,
          remediation: 'Enforce strict schema validation, range/bounds checks, and output filtering before accepting inference inputs.',
          limitations: 'Configuration review only.',
        }),
      );
    }

    for (const dep of depRecords.filter((d) => d.riskLevel === 'HIGH' || d.riskLevel === 'MEDIUM')) {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 35,
          divisionName: 'AI and Machine Learning Security',
          targetType: 'model',
          targetId: modelId,
          targetName: params.modelName,
          category: 'dependency_risk',
          title: `High-Risk ML Dependency Observed: ${dep.packageName}@${dep.declaredVersion}`,
          technicalDescription: dep.observationNote,
          evidenceSummary: { packageName: dep.packageName, declaredVersion: dep.declaredVersion, ecosystem: dep.ecosystem },
          severity: dep.riskLevel,
          confidenceScore: 0.85,
          baseImpact: dep.riskLevel === 'HIGH' ? 75 : 55,
          remediation: `Upgrade or replace ${dep.packageName} with hardened non-executing serialization alternatives.`,
          limitations: 'Matched against declared dependency metadata without live host site-packages introspection.',
        }),
      );
    }

    const evidenceRec = this.evidenceEngine.collectArtifact({
      assessmentId,
      artifactType: 'ml_model_security_assessment',
      source: `model:${modelId}`,
      payload: sanitizeObject({
        modelId,
        modelName: params.modelName,
        inspectionMode: staticCheck.inspectionMode,
        deserializationSafety: staticCheck.deserializationSafety,
        sha256Hash: staticCheck.sha256Hash,
        securityScore,
        riskTier,
        findingsCount: findings.length,
        parserNotes: `Phase 8 non-executing model inspection (${staticCheck.inspectionMode})`,
      }),
    });

    this.permissions.logAudit({
      actor: params.actor,
      action: 'ai_ml.model_assessed',
      resourceType: 'ml_model',
      resourceId: modelId,
      scopeId: 'SCP-P8-LOCAL',
      outcome: 'completed',
      details: {
        modelName: params.modelName,
        inspectionMode: staticCheck.inspectionMode,
        riskTier,
        securityScore,
      },
    });

    return {
      model: {
        id: modelId,
        assetId: params.assetId || null,
        modelName: redactText(params.modelName),
        modelFamily: redactText(params.modelFamily),
        architecture: redactText(params.architecture),
        artifactFormat: params.artifactFormat,
        framework: redactText(params.framework),
        purpose: redactText(params.purpose),
        sourceOrigin: redactText(params.sourceOrigin),
        provenanceStatus: params.provenanceStatus,
        license: redactText(params.license),
        inspectionMode: staticCheck.inspectionMode,
        lifecycleStatus,
        currentVersion: redactText(params.currentVersion),
        sha256Hash: staticCheck.sha256Hash,
        fileSizeBytes: staticCheck.fileSizeBytes,
        inputSchemaSummary: redactText(params.inputSchemaSummary),
        outputSchemaSummary: redactText(params.outputSchemaSummary),
        riskTier,
        securityScore,
        limitations,
        registeredBy: params.actor,
        createdAt: now,
        updatedAt: now,
      },
      versionRecord: {
        id: versionId,
        modelId,
        versionTag: redactText(params.currentVersion),
        sha256Hash: staticCheck.sha256Hash,
        changelog: 'Initial registration & non-executing static security inspection.',
        trainingClaimStatus,
        parameterSummary: staticCheck.parsedParameterSummary,
        createdBy: params.actor,
        createdAt: now,
      },
      assessment: {
        id: modelAsmId,
        modelId,
        assessmentId,
        inspectionMode: staticCheck.inspectionMode,
        deserializationSafety: staticCheck.deserializationSafety,
        provenanceVerified,
        inputOutputValidationStatus,
        resourceControlStatus,
        securityScore,
        riskTier,
        summary: summaryText,
        checks,
        limitations,
        assessedBy: params.actor,
        assessedAt: now,
      },
      integrityRecord,
      dependencies: depRecords,
      findings,
      evidenceId: evidenceRec.id,
    };
  }

  verifyModelIntegrity(
    modelId: string,
    payload: { artifactBase64?: string; submittedSha256?: string; notes?: string },
    actor: string,
  ): {
    model: MlModelInventoryRecord;
    integrityRecord: MlModelIntegrityRecord;
    finding: AiMlSecurityFindingRecord | null;
  } | null {
    const model = this.listModels().find((m) => m.id === modelId);
    if (!model) return null;

    let computedSha256 = '';
    if (payload.artifactBase64) {
      const buf = Buffer.from(payload.artifactBase64, 'base64');
      if (buf.length > MAX_BOUNDED_BYTES) {
        throw new Error(`Model verification payload exceeds ${MAX_BOUNDED_BYTES} bytes.`);
      }
      computedSha256 = crypto.createHash('sha256').update(buf).digest('hex');
    } else if (payload.submittedSha256 && /^[a-fA-F0-9]{64}$/.test(payload.submittedSha256.trim())) {
      computedSha256 = payload.submittedSha256.trim().toLowerCase();
    } else {
      throw new Error('Provide artifactBase64 or a valid 64-hex submittedSha256 digest.');
    }

    const expectedSha256 = model.sha256Hash;
    const integrityStatus: MlModelIntegrityRecord['integrityStatus'] = !expectedSha256
      ? 'MISSING_BASELINE'
      : expectedSha256.toLowerCase() === computedSha256.toLowerCase()
        ? 'VERIFIED'
        : 'MISMATCH';

    const intId = `MINT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const notes =
      payload.notes ||
      (integrityStatus === 'VERIFIED'
        ? 'SHA-256 matches baseline model artifact digest.'
        : integrityStatus === 'MISMATCH'
          ? 'SHA-256 mismatch detected against registered model baseline.'
          : 'No prior SHA-256 baseline registered; recorded supplied hash.');

    this.db
      .prepare(
        `INSERT INTO ml_model_integrity_records
         (id, model_id, version_tag, expected_sha256, computed_sha256, integrity_status, checked_by, notes, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(intId, modelId, model.currentVersion, expectedSha256, computedSha256, integrityStatus, actor, redactText(notes), now);

    let finding: AiMlSecurityFindingRecord | null = null;
    if (integrityStatus === 'MISMATCH') {
      this.db
        .prepare("UPDATE ml_model_inventory SET lifecycle_status = 'quarantined', risk_tier = 'CRITICAL', updated_at = ? WHERE id = ?")
        .run(now, modelId);

      const assessmentId = this.ensurePhase8ScopeAndAssessment({
        target: `model-integrity:${modelId}`,
        divisionId: 35,
        divisionName: 'AI and Machine Learning Security',
        actor,
        summary: { modelId, expectedSha256, computedSha256, integrityStatus },
        limitations: ['Verification compared deterministic SHA-256 digest without loading model artifact.'],
      });
      finding = this.recordFinding({
        assessmentId,
        divisionId: 35,
        divisionName: 'AI and Machine Learning Security',
        targetType: 'model',
        targetId: modelId,
        targetName: model.modelName,
        category: 'integrity_mismatch',
        title: `Model SHA-256 Integrity Mismatch (${model.modelName})`,
        technicalDescription: `Computed SHA-256 (${computedSha256}) does not match baseline (${expectedSha256}). Artifact may have been modified or corrupted.`,
        evidenceSummary: { expectedSha256, computedSha256 },
        severity: 'CRITICAL',
        confidenceScore: 0.99,
        baseImpact: 95,
        remediation: 'Quarantine the mismatched artifact immediately and re-fetch from an authenticated immutable registry.',
        limitations: 'Cryptographic hash comparison only.',
      });
    }

    this.permissions.logAudit({
      actor,
      action: 'ai_ml.model_integrity_checked',
      resourceType: 'ml_model',
      resourceId: modelId,
      scopeId: 'SCP-P8-LOCAL',
      outcome: integrityStatus === 'MISMATCH' ? 'failed' : 'completed',
      details: { integrityStatus, computedSha256 },
    });

    return {
      model: this.listModels().find((m) => m.id === modelId)!,
      integrityRecord: {
        id: intId,
        modelId,
        versionTag: model.currentVersion,
        expectedSha256,
        computedSha256,
        integrityStatus,
        checkedBy: actor,
        notes: redactText(notes),
        checkedAt: now,
      },
      finding,
    };
  }

  scanPromptOrInputSafety(params: {
    modelId?: string | null;
    sampleInputs: string[];
    actor: string;
  }): {
    scannedCount: number;
    flaggedCount: number;
    results: Array<{
      index: number;
      preview: string;
      flagged: boolean;
      matchedPatterns: string[];
      severity: SeverityLevel;
    }>;
    note: string;
  } {
    const patterns: Array<{ label: string; regex: RegExp; sev: SeverityLevel }> = [
      { label: 'prompt_override_instruction', regex: /ignore (all )?(previous|prior|system) instructions/i, sev: 'HIGH' },
      { label: 'system_prompt_exfiltration', regex: /(reveal|print|dump) (your )?(system prompt|hidden rules)/i, sev: 'HIGH' },
      { label: 'pickle_or_code_payload', regex: /(__reduce__|c__builtin__|os\.system|subprocess\.Popen)/i, sev: 'CRITICAL' },
      { label: 'embedded_secret_material', regex: /(sk-[a-zA-Z0-9_-]{16,}|BEGIN [A-Z ]*PRIVATE KEY)/i, sev: 'HIGH' },
      { label: 'script_injection_marker', regex: /(<script\b|javascript:|eval\()/i, sev: 'MEDIUM' },
    ];

    const results = params.sampleInputs.slice(0, 100).map((raw, index) => {
      const text = redactText(raw);
      const matchedPatterns: string[] = [];
      let severity: SeverityLevel = 'INFORMATIONAL';
      for (const p of patterns) {
        if (p.regex.test(raw)) {
          matchedPatterns.push(p.label);
          if (p.sev === 'CRITICAL') severity = 'CRITICAL';
          else if (p.sev === 'HIGH' && severity !== 'CRITICAL') severity = 'HIGH';
          else if (p.sev === 'MEDIUM' && severity === 'INFORMATIONAL') severity = 'MEDIUM';
        }
      }
      return {
        index,
        preview: text.slice(0, 140),
        flagged: matchedPatterns.length > 0,
        matchedPatterns,
        severity,
      };
    });

    this.permissions.logAudit({
      actor: params.actor,
      action: 'ai_ml.input_safety_scanned',
      resourceType: 'ml_input_validation',
      resourceId: params.modelId || 'standalone',
      scopeId: 'SCP-P8-LOCAL',
      outcome: 'completed',
      details: { scannedCount: results.length, flaggedCount: results.filter((r) => r.flagged).length },
    });

    return {
      scannedCount: results.length,
      flaggedCount: results.filter((r) => r.flagged).length,
      results,
      note: 'Deterministic local pattern scan only; inputs were never forwarded to any external LLM or executed.',
    };
  }

  registerAndAssessDataset(params: {
    datasetName: string;
    domain: string;
    sourceProvenance: string;
    provenanceType: MlDatasetInventoryRecord['provenanceType'];
    license: string;
    format: MlDatasetInventoryRecord['format'];
    versionTag: string;
    trainRatio: number;
    validationRatio: number;
    testRatio: number;
    labelColumn?: string;
    splitColumn?: string;
    rows?: Array<Record<string, unknown>>;
    csvContent?: string;
    actor: string;
  }): {
    dataset: MlDatasetInventoryRecord;
    version: MlDatasetVersionRecord;
    qualityAssessment: MlDatasetQualityAssessmentRecord;
    findings: AiMlSecurityFindingRecord[];
    evidenceId: string;
  } {
    let parsedRows: Array<Record<string, unknown>> = [];
    let rawForHash = '';
    if (params.format === 'csv' && params.csvContent) {
      if (Buffer.byteLength(params.csvContent, 'utf8') > MAX_BOUNDED_BYTES) {
        throw new Error(`CSV content exceeds bounded limit of ${MAX_BOUNDED_BYTES} bytes.`);
      }
      parsedRows = parseCsvRows(params.csvContent);
      rawForHash = params.csvContent;
    } else if (Array.isArray(params.rows)) {
      if (params.rows.length > MAX_DATASET_ROWS) {
        throw new Error(`Dataset rows exceed bounded limit of ${MAX_DATASET_ROWS} rows.`);
      }
      parsedRows = params.rows.map((r) => sanitizeObject(r));
      rawForHash = JSON.stringify(parsedRows);
    } else {
      rawForHash = JSON.stringify({
        datasetName: params.datasetName,
        domain: params.domain,
        sourceProvenance: params.sourceProvenance,
        versionTag: params.versionTag,
      });
    }

    const sha256Hash = crypto.createHash('sha256').update(rawForHash).digest('hex');
    const datasetId = `MDS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();

    const ratioSum = params.trainRatio + params.validationRatio + params.testRatio;
    const splitValid = Math.abs(ratioSum - 1) <= 0.02 && params.trainRatio > 0;

    // Infer columns and statistics
    const allCols = Array.from(new Set(parsedRows.flatMap((r) => Object.keys(r)))).slice(0, 80);
    let totalCells = parsedRows.length * allCols.length;
    let missingCells = 0;

    const schemaFields: MlDatasetVersionRecord['schemaFields'] = [];
    const columnStats: MlDatasetQualityAssessmentRecord['columnStats'] = [];

    for (const col of allCols) {
      const types = new Set<string>();
      const nonMissing: unknown[] = [];
      const numericVals: number[] = [];
      let miss = 0;

      for (const row of parsedRows) {
        const val = row[col];
        if (val === undefined || val === null || val === '') {
          miss++;
          missingCells++;
        } else {
          nonMissing.push(val);
          if (typeof val === 'number' && Number.isFinite(val)) {
            types.add('number');
            numericVals.push(val);
          } else if (typeof val === 'boolean') {
            types.add('boolean');
          } else {
            types.add('string');
          }
        }
      }

      const inferredType: MlDatasetVersionRecord['schemaFields'][number]['inferredType'] =
        types.size === 0 ? 'null' : types.size === 1 ? (Array.from(types)[0] as 'number' | 'string' | 'boolean') : 'mixed';
      schemaFields.push({ name: col, inferredType });

      let mean: number | null = null;
      let stdDev: number | null = null;
      let min: number | null = null;
      let max: number | null = null;
      if (numericVals.length > 0 && inferredType === 'number') {
        mean = Number((numericVals.reduce((a, b) => a + b, 0) / numericVals.length).toFixed(4));
        stdDev = Number(
          Math.sqrt(numericVals.reduce((a, v) => a + (v - mean!) ** 2, 0) / numericVals.length).toFixed(4),
        );
        min = Math.min(...numericVals);
        max = Math.max(...numericVals);
      }

      columnStats.push({
        column: col,
        type: inferredType,
        missingCount: miss,
        uniqueCount: new Set(nonMissing.map((v) => String(v))).size,
        mean,
        stdDev,
        min,
        max,
      });
    }

    const missingValueRate = totalCells > 0 ? Number((missingCells / totalCells).toFixed(4)) : 0;

    // Duplicate detection & train/val overlap leakage detection
    const rowFingerprints = new Map<string, number>();
    let duplicateRowCount = 0;
    const trainSignatures = new Set<string>();
    const valSignatures = new Set<string>();
    const splitCol = params.splitColumn && allCols.includes(params.splitColumn) ? params.splitColumn : undefined;

    for (const row of parsedRows) {
      const canonical = JSON.stringify(allCols.map((c) => row[c] ?? null));
      const seen = rowFingerprints.get(canonical) ?? 0;
      if (seen > 0) duplicateRowCount++;
      rowFingerprints.set(canonical, seen + 1);

      if (splitCol) {
        const splitVal = String(row[splitCol] ?? '').toLowerCase();
        const featureCols = allCols.filter((c) => c !== splitCol);
        const featSig = JSON.stringify(featureCols.map((c) => row[c] ?? null));
        if (splitVal === 'train') trainSignatures.add(featSig);
        else if (splitVal === 'val' || splitVal === 'validation' || splitVal === 'test') valSignatures.add(featSig);
      }
    }

    let trainValidationOverlapCount = 0;
    for (const sig of valSignatures) {
      if (trainSignatures.has(sig)) trainValidationOverlapCount++;
    }

    const leakageRisk: MlDatasetQualityAssessmentRecord['leakageRisk'] = splitCol
      ? trainValidationOverlapCount > 0
        ? 'POTENTIAL_LEAKAGE'
        : 'NONE_OBSERVED'
      : 'UNVERIFIED_SPLIT';

    // Class balance calculation if labelColumn supplied
    const classBalanceSummary: Record<string, number> = {};
    let imbalanceRatio: number | null = null;
    if (params.labelColumn && allCols.includes(params.labelColumn)) {
      for (const row of parsedRows) {
        const lbl = String(row[params.labelColumn] ?? 'missing');
        classBalanceSummary[lbl] = (classBalanceSummary[lbl] ?? 0) + 1;
      }
      const counts = Object.values(classBalanceSummary).filter((c) => c > 0);
      if (counts.length >= 2) {
        imbalanceRatio = Number((Math.max(...counts) / Math.min(...counts)).toFixed(2));
      }
    }

    const warnings: string[] = [];
    let qualityScore = parsedRows.length > 0 ? 96 : 65;
    if (!splitValid) {
      warnings.push('Train/validation/test ratios do not sum cleanly to 1.0.');
      qualityScore -= 10;
    }
    if (missingValueRate > 0.05) {
      warnings.push(`Elevated missing value rate (${(missingValueRate * 100).toFixed(1)}%).`);
      qualityScore -= Math.min(25, Math.round(missingValueRate * 100));
    }
    if (duplicateRowCount > 0) {
      warnings.push(`${duplicateRowCount} exact duplicate row(s) detected.`);
      qualityScore -= Math.min(20, duplicateRowCount * 2);
    }
    if (trainValidationOverlapCount > 0) {
      warnings.push(`CRITICAL LEAKAGE: ${trainValidationOverlapCount} overlapping sample(s) found between train and validation/test splits.`);
      qualityScore -= 30;
    }
    if (imbalanceRatio !== null && imbalanceRatio >= 4) {
      warnings.push(`Class imbalance ratio ${imbalanceRatio}:1 detected on "${params.labelColumn}".`);
      qualityScore -= 8;
    }
    if (params.provenanceType === 'unverified_external') {
      warnings.push('External dataset provenance is unverified.');
      qualityScore -= 15;
    }
    if (parsedRows.length === 0) {
      warnings.push('Manifest-only dataset registration; no sample rows supplied for quality profiling.');
    }

    qualityScore = Math.max(0, Math.min(100, Math.round(qualityScore)));
    const status: MlDatasetInventoryRecord['status'] =
      trainValidationOverlapCount > 0 ? 'quarantined' : parsedRows.length > 0 ? 'validated' : 'registered';
    const limitations = [
      parsedRows.length > 0
        ? `Bounded static inspection executed over ${parsedRows.length} rows and ${allCols.length} columns.`
        : 'Metadata-only dataset manifest; row-level quality metrics unavailable without sample payload.',
      'Dataset quality scoring does not infer semantic ground-truth accuracy of human labels.',
    ];

    const assessmentId = this.ensurePhase8ScopeAndAssessment({
      target: `dataset:${params.datasetName}@${params.versionTag}`,
      divisionId: 35,
      divisionName: 'AI and Machine Learning Security',
      actor: params.actor,
      summary: {
        datasetId,
        recordCount: parsedRows.length,
        qualityScore,
        leakageRisk,
        duplicateRowCount,
        missingValueRate,
      },
      limitations,
    });

    const splitPolicy = {
      trainRatio: params.trainRatio,
      validationRatio: params.validationRatio,
      testRatio: params.testRatio,
      splitEnforced: splitValid,
      overlapDetected: trainValidationOverlapCount > 0,
    };

    this.db
      .prepare(
        `INSERT INTO ml_dataset_inventory
         (id, dataset_name, domain, source_provenance, provenance_type, license, format, current_version, record_count, feature_count, sha256_hash, split_policy_json, quality_score, status, limitations_json, registered_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        datasetId,
        redactText(params.datasetName),
        redactText(params.domain),
        redactText(params.sourceProvenance),
        params.provenanceType,
        redactText(params.license),
        params.format,
        redactText(params.versionTag),
        parsedRows.length,
        allCols.length,
        sha256Hash,
        JSON.stringify(splitPolicy),
        qualityScore,
        status,
        JSON.stringify(limitations),
        params.actor,
        now,
        now,
      );

    const verId = `DVER-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO ml_dataset_versions
         (id, dataset_id, version_tag, record_count, sha256_hash, schema_fields_json, notes, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        verId,
        datasetId,
        redactText(params.versionTag),
        parsedRows.length,
        sha256Hash,
        JSON.stringify(schemaFields),
        'Initial dataset version & static schema profiling.',
        params.actor,
        now,
      );

    const qaId = `DSQA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO ml_dataset_quality_assessments
         (id, dataset_id, version_tag, assessment_id, total_rows, total_columns, missing_value_rate, duplicate_row_count, schema_valid, class_balance_json, imbalance_ratio, train_validation_overlap_count, leakage_risk, quality_score, column_stats_json, warnings_json, limitations_json, assessed_by, assessed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        qaId,
        datasetId,
        redactText(params.versionTag),
        assessmentId,
        parsedRows.length,
        allCols.length,
        missingValueRate,
        duplicateRowCount,
        1,
        JSON.stringify(classBalanceSummary),
        imbalanceRatio,
        trainValidationOverlapCount,
        leakageRisk,
        qualityScore,
        JSON.stringify(columnStats),
        JSON.stringify(warnings),
        JSON.stringify(limitations),
        params.actor,
        now,
      );

    const findings: AiMlSecurityFindingRecord[] = [];
    if (trainValidationOverlapCount > 0) {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 35,
          divisionName: 'AI and Machine Learning Security',
          targetType: 'dataset',
          targetId: datasetId,
          targetName: params.datasetName,
          category: 'data_leakage_risk',
          title: `Train/Validation Data Leakage Detected (${params.datasetName})`,
          technicalDescription: `${trainValidationOverlapCount} identical feature records appear in both training and validation/test partitions, invalidating generalization metrics.`,
          evidenceSummary: { trainValidationOverlapCount, splitColumn: splitCol },
          severity: 'HIGH',
          confidenceScore: 0.97,
          baseImpact: 82,
          remediation: 'Deduplicate samples before partitioning and enforce strict group/entity-disjoint train/validation/test splits.',
          limitations: 'Detected via exact normalized feature-vector comparison across declared split labels.',
        }),
      );
    }

    if (params.provenanceType === 'unverified_external') {
      findings.push(
        this.recordFinding({
          assessmentId,
          divisionId: 35,
          divisionName: 'AI and Machine Learning Security',
          targetType: 'dataset',
          targetId: datasetId,
          targetName: params.datasetName,
          category: 'unverified_provenance',
          title: `Unverified External Dataset Provenance (${params.datasetName})`,
          technicalDescription: `Dataset sourced from "${params.sourceProvenance}" lacks verified internal ownership or trusted license attestation.`,
          evidenceSummary: { sourceProvenance: params.sourceProvenance, license: params.license, sha256Hash },
          severity: 'MEDIUM',
          confidenceScore: 0.86,
          baseImpact: 64,
          remediation: 'Validate dataset origin, confirm redistribution license, and inspect for poisoning/label manipulation.',
          limitations: 'Provenance classification relies on declared source metadata.',
        }),
      );
    }

    const evidenceRec = this.evidenceEngine.collectArtifact({
      assessmentId,
      artifactType: 'ml_dataset_quality_assessment',
      source: `dataset:${datasetId}`,
      payload: sanitizeObject({
        datasetId,
        datasetName: params.datasetName,
        sha256Hash,
        totalRows: parsedRows.length,
        qualityScore,
        leakageRisk,
      }),
    });

    this.permissions.logAudit({
      actor: params.actor,
      action: 'ai_ml.dataset_assessed',
      resourceType: 'ml_dataset',
      resourceId: datasetId,
      scopeId: 'SCP-P8-LOCAL',
      outcome: 'completed',
      details: { datasetName: params.datasetName, qualityScore, leakageRisk, recordCount: parsedRows.length },
    });

    return {
      dataset: {
        id: datasetId,
        datasetName: redactText(params.datasetName),
        domain: redactText(params.domain),
        sourceProvenance: redactText(params.sourceProvenance),
        provenanceType: params.provenanceType,
        license: redactText(params.license),
        format: params.format,
        currentVersion: redactText(params.versionTag),
        recordCount: parsedRows.length,
        featureCount: allCols.length,
        sha256Hash,
        splitPolicy,
        qualityScore,
        status,
        limitations,
        registeredBy: params.actor,
        createdAt: now,
        updatedAt: now,
      },
      version: {
        id: verId,
        datasetId,
        versionTag: redactText(params.versionTag),
        recordCount: parsedRows.length,
        sha256Hash,
        schemaFields,
        notes: 'Initial dataset version & static schema profiling.',
        createdBy: params.actor,
        createdAt: now,
      },
      qualityAssessment: {
        id: qaId,
        datasetId,
        versionTag: redactText(params.versionTag),
        assessmentId,
        totalRows: parsedRows.length,
        totalColumns: allCols.length,
        missingValueRate,
        duplicateRowCount,
        schemaValid: true,
        classBalanceSummary,
        imbalanceRatio,
        trainValidationOverlapCount,
        leakageRisk,
        qualityScore,
        columnStats,
        warnings,
        limitations,
        assessedBy: params.actor,
        assessedAt: now,
      },
      findings,
      evidenceId: evidenceRec.id,
    };
  }

  runModelEvaluation(params: {
    modelId: string;
    datasetId?: string | null;
    algorithm: MlEvaluationAlgorithm;
    rows?: Array<Record<string, number>>;
    featureNames?: string[];
    numericSeries?: number[];
    yTrue?: number[];
    yPred?: number[];
    anomalyThreshold?: number;
    actor: string;
  }): {
    evaluationRun: MlEvaluationRunRecord;
    metrics: MlEvaluationMetricRecord[];
    prediction: MlPredictionRecord;
    anomalyResult: Record<string, unknown> | null;
    evidenceId: string;
  } {
    const model = this.listModels().find((m) => m.id === params.modelId);
    if (!model) throw new Error(`Model "${params.modelId}" not found.`);
    if (params.datasetId) {
      const ds = this.listDatasets().find((d) => d.id === params.datasetId);
      if (!ds) throw new Error(`Dataset "${params.datasetId}" not found.`);
    }

    const startMs = performance.now();
    const runId = `MEVL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();

    let taskType: MlEvaluationRunRecord['taskType'] = 'anomaly_detection';
    let sampleCount = 0;
    let status: MlEvaluationRunRecord['status'] = 'COMPLETED';
    let anomalyResult: Record<string, unknown> | null = null;
    const rawMetrics: Array<{ name: string; value: number | null; status: 'COMPUTED' | 'UNAVAILABLE'; unit: string; note: string }> = [];
    let outputPrediction = 'No anomalies evaluated';
    let numericScore = 0;
    let confidenceScore = 0.72;
    let uncertaintyInterval: MlPredictionRecord['uncertaintyInterval'] = null;
    let importantFeatures: MlPredictionRecord['importantFeatures'] = [];
    let explanationSummary = '';
    const limitations: string[] = [
      'Evaluated deterministically in local TypeScript; does not represent external deep-learning model training.',
    ];

    if (params.algorithm === 'isolation_forest') {
      taskType = 'anomaly_detection';
      const rows = params.rows || [];
      const features =
        params.featureNames && params.featureNames.length > 0
          ? params.featureNames
          : rows.length > 0
            ? Object.keys(rows[0]).filter((k) => typeof rows[0][k] === 'number')
            : [];
      const res = this.localAi.scoreIsolationForest(rows, features, {
        threshold: params.anomalyThreshold ?? 0.6,
      });
      sampleCount = res.sampleCount;
      status = res.status;
      anomalyResult = res;
      if (res.status === 'COMPLETED') {
        const flagged = res.scores.filter((s) => s.isAnomaly);
        const maxScore = Math.max(...res.scores.map((s) => s.anomalyScore));
        const maxRow = res.scores.find((s) => s.anomalyScore === maxScore) ?? res.scores[0];
        numericScore = maxScore;
        outputPrediction = `${flagged.length}/${res.sampleCount} anomalous sample(s) flagged (rate=${((res.anomalyRate ?? 0) * 100).toFixed(1)}%)`;
        confidenceScore = res.sampleCount >= 16 ? 0.86 : 0.68;
        uncertaintyInterval = {
          lower: maxRow.confidenceInterval.lower,
          upper: maxRow.confidenceInterval.upper,
          unit: 'isolation_score',
        };
        importantFeatures = maxRow.topFeatures;
        explanationSummary = `${res.note} Highest anomaly sample #${maxRow.index} scored ${maxScore} [${uncertaintyInterval.lower}, ${uncertaintyInterval.upper}].`;
        rawMetrics.push(
          { name: 'anomaly_rate', value: res.anomalyRate, status: 'COMPUTED', unit: 'ratio', note: 'Fraction of samples exceeding anomaly threshold.' },
          { name: 'max_anomaly_score', value: maxScore, status: 'COMPUTED', unit: 'score', note: 'Peak Isolation Forest score across input batch.' },
          { name: 'inference_latency_ms', value: res.latencyMs, status: 'COMPUTED', unit: 'ms', note: 'Measured wall-clock inference duration.' },
        );
      } else {
        confidenceScore = 0.35;
        explanationSummary = res.note;
        rawMetrics.push({ name: 'anomaly_rate', value: null, status: 'UNAVAILABLE', unit: 'ratio', note: res.note });
      }
    } else if (params.algorithm === 'zscore_mad_anomaly') {
      taskType = 'anomaly_detection';
      const values = params.numericSeries || [];
      const res = this.localAi.detectModifiedMadOutliers(values, params.anomalyThreshold ?? 3.5);
      sampleCount = values.length;
      status = res.status;
      anomalyResult = res;
      if (res.status === 'COMPLETED') {
        const flagged = res.outliers.filter((o) => o.isAnomaly);
        const peakZ = Math.max(...res.outliers.map((o) => Math.abs(o.modifiedZ)));
        numericScore = Number(Math.min(1, peakZ / 10).toFixed(4));
        outputPrediction = `${flagged.length}/${values.length} statistical MAD outlier(s) detected`;
        confidenceScore = values.length >= 12 ? 0.84 : 0.64;
        importantFeatures = [
          {
            featureName: 'numeric_series',
            valueSummary: `median=${res.median}, mad=${res.mad}, peak|z|=${peakZ}`,
            contributionWeight: 1.0,
            direction: flagged.length > 0 ? 'increases_risk' : 'neutral',
          },
        ];
        explanationSummary = res.note;
        rawMetrics.push(
          { name: 'anomaly_rate', value: res.anomalyRate, status: 'COMPUTED', unit: 'ratio', note: 'Fraction of samples with |Modified Z| >= threshold.' },
          { name: 'peak_modified_z', value: Number(peakZ.toFixed(4)), status: 'COMPUTED', unit: 'z_score', note: 'Peak robust deviation magnitude.' },
        );
      } else {
        confidenceScore = 0.35;
        explanationSummary = res.note;
        rawMetrics.push({ name: 'anomaly_rate', value: null, status: 'UNAVAILABLE', unit: 'ratio', note: res.note });
      }
    } else if (params.algorithm === 'classification_baseline') {
      taskType = 'classification';
      const res = this.localAi.evaluateClassificationBaseline(params.yTrue || [], params.yPred || []);
      sampleCount = res.sampleCount;
      status = res.status;
      anomalyResult = res;
      for (const m of res.metrics) {
        rawMetrics.push({ name: m.name, value: m.value, status: m.status, unit: 'ratio', note: m.note });
      }
      const acc = res.metrics.find((m) => m.name === 'accuracy')?.value ?? 0;
      const f1 = res.metrics.find((m) => m.name === 'f1_score')?.value;
      numericScore = acc;
      outputPrediction =
        status === 'COMPLETED'
          ? `Accuracy=${acc}${f1 !== null && f1 !== undefined ? `, F1=${f1}` : ' (F1 unavailable)'}`
          : 'Insufficient evaluation samples';
      confidenceScore = status === 'COMPLETED' && sampleCount >= 10 ? 0.85 : 0.45;
      explanationSummary = `Evaluated binary classification ground-truth vs predictions over ${sampleCount} paired samples.`;
    } else if (params.algorithm === 'regression_baseline') {
      taskType = 'regression';
      const res = this.localAi.evaluateRegressionBaseline(params.yTrue || [], params.yPred || []);
      sampleCount = res.sampleCount;
      status = res.status;
      anomalyResult = res;
      for (const m of res.metrics) {
        rawMetrics.push({ name: m.name, value: m.value, status: m.status, unit: m.name === 'r2' ? 'ratio' : 'error', note: m.note });
      }
      const rmse = res.metrics.find((m) => m.name === 'rmse')?.value ?? 0;
      numericScore = rmse;
      outputPrediction = status === 'COMPLETED' ? `RMSE=${rmse}` : 'Insufficient regression evaluation samples';
      confidenceScore = status === 'COMPLETED' && sampleCount >= 10 ? 0.82 : 0.45;
      explanationSummary = `Evaluated regression residuals over ${sampleCount} paired observations.`;
    } else {
      taskType = 'time_series_forecast';
      const series = (params.numericSeries || []).map((score, i) => ({
        timestamp: new Date(Date.now() - (params.numericSeries!.length - i) * 86400_000).toISOString(),
        score,
      }));
      sampleCount = series.length;
      const fc = this.localAi.forecastTimeSeriesRisk(series, 14);
      status = fc.trendDirection === 'INSUFFICIENT_HISTORY' ? 'INSUFFICIENT_DATA' : 'COMPLETED';
      anomalyResult = fc;
      numericScore = fc.predictedScore;
      outputPrediction = `Projected=${fc.predictedScore} [${fc.confidenceLower}, ${fc.confidenceUpper}] (${fc.trendDirection})`;
      confidenceScore = fc.confidenceLevel === 'HIGH' ? 0.85 : fc.confidenceLevel === 'MEDIUM' ? 0.65 : 0.4;
      uncertaintyInterval = { lower: fc.confidenceLower, upper: fc.confidenceUpper, unit: 'score_0_100' };
      explanationSummary = fc.methodology;
      rawMetrics.push(
        { name: 'projected_score', value: fc.predictedScore, status: 'COMPUTED', unit: 'score', note: fc.methodology },
        { name: 'residual_std_dev', value: fc.residualStdDev, status: 'COMPUTED', unit: 'score', note: 'In-sample regression residual spread.' },
      );
    }

    const inferenceLatencyMs = Number(Math.max(0.01, performance.now() - startMs).toFixed(3));
    const trainingStatusNote =
      'Local inference/evaluation executed deterministically; no external cloud AI API used and no deep-learning weight training claimed.';

    // Performance comparison vs prior run for degradation alerts
    let degradationFlag = false;
    let degradationReason: string | null = null;
    const prevRun = this.db
      .prepare(
        `SELECT r.id FROM ml_model_evaluation_runs r
         WHERE r.model_id = ? AND r.algorithm = ? AND r.status = 'COMPLETED'
         ORDER BY r.executed_at DESC LIMIT 1`,
      )
      .get(params.modelId, params.algorithm) as { id: string } | undefined;

    if (prevRun && status === 'COMPLETED') {
      const prevMetrics = this.db
        .prepare('SELECT metric_name, metric_value FROM ml_evaluation_metrics WHERE evaluation_run_id = ? AND metric_value IS NOT NULL')
        .all(prevRun.id) as Array<{ metric_name: string; metric_value: number }>;
      const prevMap = new Map(prevMetrics.map((m) => [m.metric_name, m.metric_value]));
      const currAcc = rawMetrics.find((m) => m.name === 'accuracy')?.value;
      const prevAcc = prevMap.get('accuracy');
      if (currAcc !== null && currAcc !== undefined && prevAcc !== undefined && prevAcc - currAcc >= 0.05) {
        degradationFlag = true;
        degradationReason = `Accuracy dropped from ${prevAcc.toFixed(4)} to ${currAcc.toFixed(4)} (-${((prevAcc - currAcc) * 100).toFixed(1)}%).`;
      }
      const currRmse = rawMetrics.find((m) => m.name === 'rmse')?.value;
      const prevRmse = prevMap.get('rmse');
      if (currRmse !== null && currRmse !== undefined && prevRmse !== undefined && prevRmse > 0 && currRmse > prevRmse * 1.2) {
        degradationFlag = true;
        degradationReason = `RMSE degraded from ${prevRmse.toFixed(4)} to ${currRmse.toFixed(4)}.`;
      }
    }

    const assessmentId = this.ensurePhase8ScopeAndAssessment({
      target: `eval:${model.modelName}:${params.algorithm}`,
      divisionId: 35,
      divisionName: 'AI and Machine Learning Security',
      actor: params.actor,
      summary: {
        evaluationRunId: runId,
        modelId: params.modelId,
        algorithm: params.algorithm,
        sampleCount,
        status,
        degradationFlag,
      },
      limitations,
    });

    this.db
      .prepare(
        `INSERT INTO ml_model_evaluation_runs
         (id, model_id, dataset_id, assessment_id, algorithm, task_type, sample_count, inference_latency_ms, training_status_note, status, degradation_flag, degradation_reason, limitations_json, executed_by, executed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        runId,
        params.modelId,
        params.datasetId || null,
        assessmentId,
        params.algorithm,
        taskType,
        sampleCount,
        inferenceLatencyMs,
        trainingStatusNote,
        status,
        degradationFlag ? 1 : 0,
        degradationReason,
        JSON.stringify(limitations),
        params.actor,
        now,
      );

    const metricRecords: MlEvaluationMetricRecord[] = rawMetrics.map((m) => {
      const mid = `MMET-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      this.db
        .prepare(
          `INSERT INTO ml_evaluation_metrics
           (id, evaluation_run_id, metric_name, metric_value, status, unit, note)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(mid, runId, m.name, m.value, m.status, m.unit, m.note);
      return {
        id: mid,
        evaluationRunId: runId,
        metricName: m.name,
        metricValue: m.value,
        status: m.status,
        unit: m.unit,
        note: m.note,
      };
    });

    const predId = `MPRD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const confidenceLabel = this.localAi.evaluateConfidenceLabel(confidenceScore);
    const inputSummary = sanitizeObject({
      sampleCount,
      featureNames: params.featureNames || (params.rows?.[0] ? Object.keys(params.rows[0]) : []),
      datasetId: params.datasetId || null,
    });

    this.db
      .prepare(
        `INSERT INTO ml_prediction_records
         (id, model_id, model_version, dataset_id, assessment_id, algorithm_used, input_summary_json, output_prediction, numeric_score, confidence_score, confidence_label, uncertainty_interval_json, explanation_summary, important_features_json, limitations_json, generated_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        predId,
        params.modelId,
        model.currentVersion,
        params.datasetId || null,
        assessmentId,
        params.algorithm,
        JSON.stringify(inputSummary),
        outputPrediction,
        numericScore,
        confidenceScore,
        confidenceLabel,
        uncertaintyInterval ? JSON.stringify(uncertaintyInterval) : null,
        explanationSummary,
        JSON.stringify(importantFeatures),
        JSON.stringify(limitations),
        params.actor,
        now,
      );

    for (const feat of importantFeatures) {
      this.db
        .prepare(
          `INSERT INTO ml_feature_contribution_records
           (id, prediction_id, predictive_risk_id, feature_name, feature_value_summary, contribution_weight, direction, rationale)
           VALUES (?, ?, NULL, ?, ?, ?, ?, ?)`,
        )
        .run(
          `MFTR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
          predId,
          feat.featureName,
          feat.valueSummary,
          feat.contributionWeight,
          feat.direction,
          `Feature attribution computed from ${params.algorithm}.`,
        );
    }

    if (degradationFlag && degradationReason) {
      this.recordFinding({
        assessmentId,
        divisionId: 35,
        divisionName: 'AI and Machine Learning Security',
        targetType: 'model',
        targetId: params.modelId,
        targetName: model.modelName,
        category: 'drift_degradation',
        title: `Model Performance Degradation Alert (${model.modelName})`,
        technicalDescription: degradationReason,
        evidenceSummary: { evaluationRunId: runId, algorithm: params.algorithm },
        severity: 'HIGH',
        confidenceScore: 0.9,
        baseImpact: 72,
        remediation: 'Inspect recent dataset drift and quality shifts before continuing operational reliance.',
        limitations: 'Comparison against immediate prior evaluation run for matching model & algorithm.',
      });
    }

    const evidenceRec = this.evidenceEngine.collectArtifact({
      assessmentId,
      artifactType: 'ml_local_evaluation',
      source: `evaluation:${runId}`,
      payload: sanitizeObject({
        evaluationRunId: runId,
        predictionId: predId,
        modelId: params.modelId,
        algorithm: params.algorithm,
        metrics: metricRecords,
        inferenceLatencyMs,
      }),
    });

    this.permissions.logAudit({
      actor: params.actor,
      action: 'ai_ml.evaluation_executed',
      resourceType: 'ml_evaluation_run',
      resourceId: runId,
      scopeId: 'SCP-P8-LOCAL',
      outcome: 'completed',
      details: { modelId: params.modelId, algorithm: params.algorithm, status, inferenceLatencyMs },
    });

    return {
      evaluationRun: {
        id: runId,
        modelId: params.modelId,
        datasetId: params.datasetId || null,
        assessmentId,
        algorithm: params.algorithm,
        taskType,
        sampleCount,
        inferenceLatencyMs,
        trainingStatusNote,
        status,
        degradationFlag,
        degradationReason,
        limitations,
        executedBy: params.actor,
        executedAt: now,
      },
      metrics: metricRecords,
      prediction: {
        id: predId,
        modelId: params.modelId,
        modelVersion: model.currentVersion,
        datasetId: params.datasetId || null,
        assessmentId,
        algorithmUsed: params.algorithm,
        inputSummary,
        outputPrediction,
        numericScore,
        confidenceScore,
        confidenceLabel,
        uncertaintyInterval,
        explanationSummary,
        importantFeatures,
        limitations,
        generatedBy: params.actor,
        createdAt: now,
      },
      anomalyResult,
      evidenceId: evidenceRec.id,
    };
  }

  analyzeDrift(params: {
    modelId?: string | null;
    datasetId?: string | null;
    driftType: MlDriftObservationRecord['driftType'];
    featureName: string;
    baselineValues: number[];
    currentValues: number[];
    actor: string;
  }): {
    observation: MlDriftObservationRecord;
    finding: AiMlSecurityFindingRecord | null;
    evidenceId: string;
  } {
    const metrics = this.localAi.computeDriftMetrics(
      params.baselineValues,
      params.currentValues,
      params.featureName,
    );
    const id = `MDRF-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const limitations = [
      'Univariate distribution drift measured via 10-bin PSI, two-sample KS statistic, and normalized mean shift Z-score.',
      'Distribution shift signals input/output regime change and does not automatically prove semantic concept failure without labeled ground truth.',
    ];

    const assessmentId = this.ensurePhase8ScopeAndAssessment({
      target: `drift:${params.featureName}`,
      divisionId: 35,
      divisionName: 'AI and Machine Learning Security',
      actor: params.actor,
      summary: {
        driftId: id,
        featureName: params.featureName,
        psiScore: metrics.psiScore,
        ksStatistic: metrics.ksStatistic,
        driftSeverity: metrics.driftSeverity,
      },
      limitations,
    });

    this.db
      .prepare(
        `INSERT INTO ml_drift_observations
         (id, model_id, dataset_id, assessment_id, drift_type, feature_name, baseline_sample_count, current_sample_count, psi_score, mean_shift_z, ks_statistic, drift_severity, drift_detected, explanation, limitations_json, observed_by, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.modelId || null,
        params.datasetId || null,
        assessmentId,
        params.driftType,
        redactText(params.featureName),
        params.baselineValues.length,
        params.currentValues.length,
        metrics.psiScore,
        metrics.meanShiftZ,
        metrics.ksStatistic,
        metrics.driftSeverity,
        metrics.driftDetected ? 1 : 0,
        metrics.explanation,
        JSON.stringify(limitations),
        params.actor,
        now,
      );

    let finding: AiMlSecurityFindingRecord | null = null;
    if (metrics.driftSeverity === 'SIGNIFICANT_DRIFT') {
      finding = this.recordFinding({
        assessmentId,
        divisionId: 35,
        divisionName: 'AI and Machine Learning Security',
        targetType: params.modelId ? 'model' : 'dataset',
        targetId: params.modelId || params.datasetId || id,
        targetName: params.featureName,
        category: 'drift_degradation',
        title: `Significant ${params.driftType} Detected on "${params.featureName}"`,
        technicalDescription: metrics.explanation,
        evidenceSummary: {
          psiScore: metrics.psiScore,
          ksStatistic: metrics.ksStatistic,
          meanShiftZ: metrics.meanShiftZ,
        },
        severity: 'HIGH',
        confidenceScore: 0.91,
        baseImpact: 74,
        remediation: 'Audit upstream telemetry/feature pipelines for distribution shifts and re-validate model threshold calibration.',
        limitations: limitations[0],
      });
    }

    const evidenceRec = this.evidenceEngine.collectArtifact({
      assessmentId,
      artifactType: 'ml_drift_observation',
      source: `drift:${id}`,
      payload: sanitizeObject({
        id,
        featureName: params.featureName,
        psiScore: metrics.psiScore,
        ksStatistic: metrics.ksStatistic,
        meanShiftZ: metrics.meanShiftZ,
        driftSeverity: metrics.driftSeverity,
      }),
    });

    this.permissions.logAudit({
      actor: params.actor,
      action: 'ai_ml.drift_analyzed',
      resourceType: 'ml_drift_observation',
      resourceId: id,
      scopeId: 'SCP-P8-LOCAL',
      outcome: metrics.driftDetected ? 'failed' : 'completed',
      details: { featureName: params.featureName, driftSeverity: metrics.driftSeverity, psiScore: metrics.psiScore },
    });

    return {
      observation: {
        id,
        modelId: params.modelId || null,
        datasetId: params.datasetId || null,
        assessmentId,
        driftType: params.driftType,
        featureName: redactText(params.featureName),
        baselineSampleCount: params.baselineValues.length,
        currentSampleCount: params.currentValues.length,
        psiScore: metrics.psiScore,
        meanShiftZ: metrics.meanShiftZ,
        ksStatistic: metrics.ksStatistic,
        driftSeverity: metrics.driftSeverity,
        driftDetected: metrics.driftDetected,
        explanation: metrics.explanation,
        limitations,
        observedBy: params.actor,
        observedAt: now,
      },
      finding,
      evidenceId: evidenceRec.id,
    };
  }

  runPredictiveRiskAssessment(params: {
    targetScope?: string;
    horizonDays?: number;
    historicalRiskSeries?: number[];
    actor: string;
  }): {
    predictiveRisk: PredictiveRiskAssessmentRecord;
    evidenceId: string;
    proposedActionsCount: number;
  } {
    const targetScope = redactText(params.targetScope?.trim() || 'organization-wide');
    const horizonDays = Math.min(Math.max(params.horizonDays ?? 14, 1), 90);
    const now = new Date().toISOString();

    // Gather genuine cross-division signals from Phases 2-8 SQLite tables
    const countOpen = (table: string, extraWhere = ''): { openCount: number; maxRisk: number } => {
      try {
        const row = this.db
          .prepare(
            `SELECT COUNT(*) as c, COALESCE(MAX(risk_score), 0) as m
             FROM ${table}
             WHERE verification_status IN ('unverified', 'verified_present') ${extraWhere}`,
          )
          .get() as { c: number; m: number };
        return { openCount: Number(row.c || 0), maxRisk: Number(row.m || 0) };
      } catch {
        return { openCount: 0, maxRisk: 0 };
      }
    };

    const webOrCore = countOpen('findings', 'AND division_id IN (1, 2, 3, 4, 5)');
    const netSignals = countOpen('findings', 'AND division_id IN (6, 7, 8, 9, 10, 11)');
    const deviceSignals = countOpen('device_security_findings');
    const identitySignals = countOpen('identity_privacy_findings');
    const aiMlSignals = countOpen('ai_ml_security_findings');

    let openIncidents = 0;
    try {
      openIncidents = Number(
        (
          this.db
            .prepare("SELECT COUNT(*) as c FROM incident_records WHERE lifecycle_status NOT IN ('RESOLVED', 'CLOSED')")
            .get() as { c: number }
        ).c || 0,
      );
    } catch {
      openIncidents = 0;
    }

    const totalEvidenceCount = Number(
      (this.db.prepare('SELECT COUNT(*) as c FROM evidence_items').get() as { c: number }).c || 0,
    );
    const driftAlertsCount = Number(
      (this.db.prepare('SELECT COUNT(*) as c FROM ml_drift_observations WHERE drift_detected = 1').get() as { c: number }).c || 0,
    );
    const highRiskModelsCount = Number(
      (this.db.prepare("SELECT COUNT(*) as c FROM ml_model_inventory WHERE risk_tier IN ('CRITICAL', 'HIGH')").get() as { c: number }).c || 0,
    );

    const crossPhaseSignals = [
      { phase: 'Phase 2 Web & Core', source: 'findings (DIV 1-5)', openCount: webOrCore.openCount, maxRiskScore: webOrCore.maxRisk, evidenceCount: totalEvidenceCount },
      { phase: 'Phase 3 Network', source: 'findings (DIV 6-11)', openCount: netSignals.openCount, maxRiskScore: netSignals.maxRisk, evidenceCount: netSignals.openCount },
      { phase: 'Phase 4 Device/Endpoint', source: 'device_security_findings', openCount: deviceSignals.openCount, maxRiskScore: deviceSignals.maxRisk, evidenceCount: deviceSignals.openCount },
      { phase: 'Phase 6 Identity/Crypto', source: 'identity_privacy_findings', openCount: identitySignals.openCount, maxRiskScore: identitySignals.maxRisk, evidenceCount: identitySignals.openCount },
      { phase: 'Phase 7 Incidents', source: 'incident_records', openCount: openIncidents, maxRiskScore: openIncidents > 0 ? 75 : 0, evidenceCount: openIncidents },
      { phase: 'Phase 8 AI/ML Security', source: 'ai_ml_security_findings', openCount: aiMlSignals.openCount, maxRiskScore: aiMlSignals.maxRisk, evidenceCount: aiMlSignals.openCount + driftAlertsCount },
    ];

    const correlationBundle = this.reasoningEngine.correlateAiMlPredictiveSignals({
      crossPhaseSignals,
      driftAlertsCount,
      highRiskModelsCount,
      openMlFindingsCount: aiMlSignals.openCount,
    });

    const maxCrossRisk = Math.max(
      webOrCore.maxRisk,
      netSignals.maxRisk,
      deviceSignals.maxRisk,
      identitySignals.maxRisk,
      aiMlSignals.maxRisk,
      openIncidents > 0 ? 65 : 0,
    );
    const openTotal =
      webOrCore.openCount +
      netSignals.openCount +
      deviceSignals.openCount +
      identitySignals.openCount +
      aiMlSignals.openCount +
      openIncidents;

    const currentCompositeRisk = Number(
      Math.min(100, maxCrossRisk * 0.55 + Math.min(45, openTotal * 4.5 + driftAlertsCount * 4 + highRiskModelsCount * 6)).toFixed(2),
    );

    // Build historical time-series from DB predictive_risk_assessments + historical findings OR explicit caller series
    let timePoints: Array<{ timestamp: string; score: number }> = [];
    if (params.historicalRiskSeries && params.historicalRiskSeries.length > 0) {
      timePoints = params.historicalRiskSeries.map((score, i) => ({
        timestamp: new Date(Date.now() - (params.historicalRiskSeries!.length - i) * 86400_000).toISOString(),
        score,
      }));
    } else {
      const pastRiskRows = this.db
        .prepare('SELECT assessed_at, current_composite_risk FROM predictive_risk_assessments ORDER BY assessed_at ASC LIMIT 30')
        .all() as Array<{ assessed_at: string; current_composite_risk: number }>;
      timePoints = pastRiskRows.map((r) => ({ timestamp: r.assessed_at, score: Number(r.current_composite_risk) }));
      if (timePoints.length < 3) {
        const findingRows = this.db
          .prepare('SELECT created_at, risk_score FROM findings ORDER BY created_at ASC LIMIT 25')
          .all() as Array<{ created_at: string; risk_score: number }>;
        for (const f of findingRows) {
          timePoints.push({ timestamp: f.created_at, score: Number(f.risk_score) });
        }
      }
      timePoints.push({ timestamp: now, score: currentCompositeRisk });
    }

    const forecast = this.localAi.forecastTimeSeriesRisk(timePoints, horizonDays);

    const contributingFactors: PredictiveRiskAssessmentRecord['contributingFactors'] = [
      {
        factor: 'Open Security Findings Across Divisions',
        weight: Number(Math.min(0.45, 0.15 + openTotal * 0.03).toFixed(2)),
        direction: openTotal > 0 ? 'increases_risk' : 'neutral',
        evidenceBacked: true,
        detail: `${openTotal} open/verified finding(s) & incident(s) with peak observed risk ${maxCrossRisk}/100.`,
      },
      {
        factor: 'High-Risk / Unsafely Serialized ML Models',
        weight: highRiskModelsCount > 0 ? 0.25 : 0.05,
        direction: highRiskModelsCount > 0 ? 'increases_risk' : 'decreases_risk',
        evidenceBacked: true,
        detail: `${highRiskModelsCount} CRITICAL/HIGH-risk ML model(s) currently tracked in inventory.`,
      },
      {
        factor: 'Observed Data & Prediction Drift Alerts',
        weight: driftAlertsCount > 0 ? 0.2 : 0.05,
        direction: driftAlertsCount > 0 ? 'increases_risk' : 'neutral',
        evidenceBacked: true,
        detail: `${driftAlertsCount} statistical drift observation(s) flagged above stability threshold.`,
      },
      {
        factor: 'Historical Trajectory Slope',
        weight: 0.15,
        direction: forecast.trendDirection === 'RISING' ? 'increases_risk' : forecast.trendDirection === 'DECLINING' ? 'decreases_risk' : 'neutral',
        evidenceBacked: timePoints.length >= 3,
        detail: `OLS time-series slope=${forecast.slopePerStep} per step over ${timePoints.length} point(s).`,
      },
    ];

    const scenarioComparisons: PredictiveRiskAssessmentRecord['scenarioComparisons'] = [
      {
        scenarioName: 'Synthetic Scenario A: Baseline Trajectory (No Intervention)',
        syntheticScenario: true,
        projectedRiskScore: forecast.predictedScore,
        deltaFromBaseline: 0,
        assumptions: 'Synthetic simulation assuming existing finding exposure and drift patterns remain unchanged.',
      },
      {
        scenarioName: 'Synthetic Scenario B: Remediate Critical/High Findings & Quarantine Unsafe Models',
        syntheticScenario: true,
        projectedRiskScore: Number(Math.max(0, forecast.predictedScore * 0.58).toFixed(2)),
        deltaFromBaseline: Number((-(forecast.predictedScore * 0.42)).toFixed(2)),
        assumptions: 'Synthetic projection modeling ~42% exposure reduction if CRITICAL/HIGH findings and unsafe pickle artifacts are remediated.',
      },
      {
        scenarioName: 'Synthetic Scenario C: Unaddressed Drift + Unverified Model Deployment',
        syntheticScenario: true,
        projectedRiskScore: Number(Math.min(100, forecast.predictedScore + 16).toFixed(2)),
        deltaFromBaseline: Number(Math.min(100 - forecast.predictedScore, 16).toFixed(2)),
        assumptions: 'Synthetic stress scenario modeling continued distribution drift without threshold recalibration.',
      },
    ];

    const recommendations: PredictiveRiskAssessmentRecord['recommendations'] = [];
    let proposedActionsCount = 0;

    if (highRiskModelsCount > 0 || forecast.predictedScore >= 60) {
      const action = this.defensiveEngine.proposeAction({
        title: `Predictive Risk Mitigation Review for ${targetScope}`,
        actionType: 'predictive_mitigation_review',
        commandOrGuidance: `Projected ${horizonDays}-day risk score ${forecast.predictedScore}/100 [${forecast.confidenceLower}, ${forecast.confidenceUpper}] (${forecast.trendDirection}). Review open findings, quarantine unsafe model artifacts, and verify drift controls.`,
        riskLevel: forecast.predictedScore >= 75 ? 'high' : 'medium',
      });
      proposedActionsCount++;
      recommendations.push({
        title: action.title,
        rationale: `Predicted risk ${forecast.predictedScore}/100 (${forecast.trendDirection}); queued in Engine 6 pending explicit operator approval.`,
        requiresApproval: true,
        defensiveActionId: action.id,
      });
    } else {
      recommendations.push({
        title: 'Maintain Periodic Drift & Integrity Verification Cadence',
        rationale: `Current projected risk ${forecast.predictedScore}/100 remains controlled; continue SHA-256 checks and PSI monitoring.`,
        requiresApproval: false,
        defensiveActionId: null,
      });
    }

    const limitations = [
      correlationBundle.causationBoundaryNote,
      forecast.methodology,
      'Scenario comparisons are synthetic counterfactual illustrations and do not trigger automated remediation.',
    ];

    const assessmentId = this.ensurePhase8ScopeAndAssessment({
      target: `predictive-risk:${targetScope}`,
      divisionId: 36,
      divisionName: 'Predictive Risk and Causal Intelligence',
      actor: params.actor,
      summary: {
        targetScope,
        horizonDays,
        currentCompositeRisk,
        predictedRiskScore: forecast.predictedScore,
        trendDirection: forecast.trendDirection,
      },
      limitations,
    });

    const priskId = `PRSK-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO predictive_risk_assessments
         (id, target_scope, assessment_id, horizon_days, current_composite_risk, predicted_risk_score, confidence_lower, confidence_upper, confidence_level, trend_direction, methodology, causation_boundary_note, correlated_signals_json, contributing_factors_json, recommendations_json, scenario_comparisons_json, limitations_json, assessed_by, assessed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        priskId,
        targetScope,
        assessmentId,
        horizonDays,
        currentCompositeRisk,
        forecast.predictedScore,
        forecast.confidenceLower,
        forecast.confidenceUpper,
        forecast.confidenceLevel,
        forecast.trendDirection,
        forecast.methodology,
        correlationBundle.causationBoundaryNote,
        JSON.stringify(correlationBundle.correlatedSignals),
        JSON.stringify(contributingFactors),
        JSON.stringify(recommendations),
        JSON.stringify(scenarioComparisons),
        JSON.stringify(limitations),
        params.actor,
        now,
      );

    for (const f of contributingFactors) {
      this.db
        .prepare(
          `INSERT INTO ml_feature_contribution_records
           (id, prediction_id, predictive_risk_id, feature_name, feature_value_summary, contribution_weight, direction, rationale)
           VALUES (?, NULL, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          `MFTR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
          priskId,
          f.factor,
          f.detail,
          f.weight,
          f.direction,
          'Deterministic factor contribution to composite predictive risk assessment.',
        );
    }

    if (forecast.predictedScore >= 75) {
      this.recordFinding({
        assessmentId,
        divisionId: 36,
        divisionName: 'Predictive Risk and Causal Intelligence',
        targetType: 'predictive_risk',
        targetId: priskId,
        targetName: targetScope,
        category: 'predictive_risk_elevation',
        title: `Elevated ${horizonDays}-Day Predictive Risk Forecast (${forecast.predictedScore}/100)`,
        technicalDescription: `Composite predictive risk forecast for "${targetScope}" reached ${forecast.predictedScore}/100 [${forecast.confidenceLower}, ${forecast.confidenceUpper}] (${forecast.trendDirection}).`,
        evidenceSummary: {
          currentCompositeRisk,
          predictedRiskScore: forecast.predictedScore,
          correlatedSignalsCount: correlationBundle.correlatedSignals.length,
        },
        severity: 'HIGH',
        confidenceScore: forecast.confidenceLevel === 'HIGH' ? 0.86 : 0.68,
        baseImpact: forecast.predictedScore,
        remediation: 'Review correlated cross-division findings and approve Engine 6 defensive mitigations.',
        limitations: correlationBundle.causationBoundaryNote,
      });
    }

    const evidenceRec = this.evidenceEngine.collectArtifact({
      assessmentId,
      artifactType: 'predictive_risk_assessment',
      source: `predictive-risk:${priskId}`,
      payload: sanitizeObject({
        predictiveRiskId: priskId,
        targetScope,
        horizonDays,
        currentCompositeRisk,
        predictedRiskScore: forecast.predictedScore,
        confidenceBounds: [forecast.confidenceLower, forecast.confidenceUpper],
        causationBoundaryNote: correlationBundle.causationBoundaryNote,
      }),
    });

    this.permissions.logAudit({
      actor: params.actor,
      action: 'ai_ml.predictive_risk_assessed',
      resourceType: 'predictive_risk_assessment',
      resourceId: priskId,
      scopeId: 'SCP-P8-LOCAL',
      outcome: 'completed',
      details: {
        targetScope,
        horizonDays,
        predictedRiskScore: forecast.predictedScore,
        trendDirection: forecast.trendDirection,
      },
    });

    return {
      predictiveRisk: {
        id: priskId,
        targetScope,
        assessmentId,
        horizonDays,
        currentCompositeRisk,
        predictedRiskScore: forecast.predictedScore,
        confidenceLower: forecast.confidenceLower,
        confidenceUpper: forecast.confidenceUpper,
        confidenceLevel: forecast.confidenceLevel,
        trendDirection: forecast.trendDirection,
        methodology: forecast.methodology,
        causationBoundaryNote: correlationBundle.causationBoundaryNote,
        correlatedSignals: correlationBundle.correlatedSignals,
        contributingFactors,
        recommendations,
        scenarioComparisons,
        limitations,
        assessedBy: params.actor,
        assessedAt: now,
      },
      evidenceId: evidenceRec.id,
      proposedActionsCount,
    };
  }

  listModels(): MlModelInventoryRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ml_model_inventory ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      modelName: String(r.model_name),
      modelFamily: String(r.model_family),
      architecture: String(r.architecture),
      artifactFormat: r.artifact_format as MlArtifactFormat,
      framework: String(r.framework),
      purpose: String(r.purpose),
      sourceOrigin: String(r.source_origin),
      provenanceStatus: r.provenance_status as MlModelInventoryRecord['provenanceStatus'],
      license: String(r.license),
      inspectionMode: r.inspection_mode as MlModelInspectionMode,
      lifecycleStatus: r.lifecycle_status as MlModelInventoryRecord['lifecycleStatus'],
      currentVersion: String(r.current_version),
      sha256Hash: r.sha256_hash ? String(r.sha256_hash) : null,
      fileSizeBytes: Number(r.file_size_bytes),
      inputSchemaSummary: String(r.input_schema_summary),
      outputSchemaSummary: String(r.output_schema_summary),
      riskTier: r.risk_tier as MlModelRiskTier,
      securityScore: Number(r.security_score),
      limitations: safeJsonParse(String(r.limitations_json), []),
      registeredBy: String(r.registered_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  listModelAssessments(modelId?: string): MlModelAssessmentRecord[] {
    const rows = (
      modelId
        ? this.db.prepare('SELECT * FROM ml_model_assessments WHERE model_id = ? ORDER BY assessed_at DESC').all(modelId)
        : this.db.prepare('SELECT * FROM ml_model_assessments ORDER BY assessed_at DESC').all()
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      modelId: String(r.model_id),
      assessmentId: String(r.assessment_id),
      inspectionMode: r.inspection_mode as MlModelInspectionMode,
      deserializationSafety: r.deserialization_safety as MlModelAssessmentRecord['deserializationSafety'],
      provenanceVerified: Number(r.provenance_verified) === 1,
      inputOutputValidationStatus: r.input_output_validation_status as MlModelAssessmentRecord['inputOutputValidationStatus'],
      resourceControlStatus: r.resource_control_status as MlModelAssessmentRecord['resourceControlStatus'],
      securityScore: Number(r.security_score),
      riskTier: r.risk_tier as MlModelRiskTier,
      summary: String(r.summary),
      checks: safeJsonParse(String(r.checks_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      assessedBy: String(r.assessed_by),
      assessedAt: String(r.assessed_at),
    }));
  }

  listModelIntegrityRecords(modelId?: string): MlModelIntegrityRecord[] {
    const rows = (
      modelId
        ? this.db.prepare('SELECT * FROM ml_model_integrity_records WHERE model_id = ? ORDER BY checked_at DESC').all(modelId)
        : this.db.prepare('SELECT * FROM ml_model_integrity_records ORDER BY checked_at DESC').all()
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      modelId: String(r.model_id),
      versionTag: String(r.version_tag),
      expectedSha256: r.expected_sha256 ? String(r.expected_sha256) : null,
      computedSha256: String(r.computed_sha256),
      integrityStatus: r.integrity_status as MlModelIntegrityRecord['integrityStatus'],
      checkedBy: String(r.checked_by),
      notes: String(r.notes),
      checkedAt: String(r.checked_at),
    }));
  }

  listModelVersions(): MlModelVersionRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ml_model_versions ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      modelId: String(r.model_id),
      versionTag: String(r.version_tag),
      sha256Hash: r.sha256_hash ? String(r.sha256_hash) : null,
      changelog: String(r.changelog),
      trainingClaimStatus: r.training_claim_status as MlModelVersionRecord['trainingClaimStatus'],
      parameterSummary: safeJsonParse(String(r.parameter_summary_json), {}),
      createdBy: String(r.created_by),
      createdAt: String(r.created_at),
    }));
  }

  listModelDependencies(modelId?: string): MlModelDependencyObservation[] {
    const rows = (
      modelId
        ? this.db.prepare('SELECT * FROM ml_model_dependency_observations WHERE model_id = ? ORDER BY observed_at DESC').all(modelId)
        : this.db.prepare('SELECT * FROM ml_model_dependency_observations ORDER BY observed_at DESC').all()
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      modelId: String(r.model_id),
      packageName: String(r.package_name),
      declaredVersion: String(r.declared_version),
      ecosystem: r.ecosystem as MlModelDependencyObservation['ecosystem'],
      riskLevel: r.risk_level as SeverityLevel,
      observationNote: String(r.observation_note),
      observedAt: String(r.observed_at),
    }));
  }

  listDatasets(): MlDatasetInventoryRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ml_dataset_inventory ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      datasetName: String(r.dataset_name),
      domain: String(r.domain),
      sourceProvenance: String(r.source_provenance),
      provenanceType: r.provenance_type as MlDatasetInventoryRecord['provenanceType'],
      license: String(r.license),
      format: r.format as MlDatasetInventoryRecord['format'],
      currentVersion: String(r.current_version),
      recordCount: Number(r.record_count),
      featureCount: Number(r.feature_count),
      sha256Hash: r.sha256_hash ? String(r.sha256_hash) : null,
      splitPolicy: safeJsonParse(String(r.split_policy_json), {
        trainRatio: 0.7,
        validationRatio: 0.15,
        testRatio: 0.15,
        splitEnforced: false,
        overlapDetected: false,
      }),
      qualityScore: r.quality_score !== null && r.quality_score !== undefined ? Number(r.quality_score) : null,
      status: r.status as MlDatasetInventoryRecord['status'],
      limitations: safeJsonParse(String(r.limitations_json), []),
      registeredBy: String(r.registered_by),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    }));
  }

  listDatasetQualityAssessments(datasetId?: string): MlDatasetQualityAssessmentRecord[] {
    const rows = (
      datasetId
        ? this.db.prepare('SELECT * FROM ml_dataset_quality_assessments WHERE dataset_id = ? ORDER BY assessed_at DESC').all(datasetId)
        : this.db.prepare('SELECT * FROM ml_dataset_quality_assessments ORDER BY assessed_at DESC').all()
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      datasetId: String(r.dataset_id),
      versionTag: String(r.version_tag),
      assessmentId: String(r.assessment_id),
      totalRows: Number(r.total_rows),
      totalColumns: Number(r.total_columns),
      missingValueRate: Number(r.missing_value_rate),
      duplicateRowCount: Number(r.duplicate_row_count),
      schemaValid: Number(r.schema_valid) === 1,
      classBalanceSummary: safeJsonParse(String(r.class_balance_json), {}),
      imbalanceRatio: r.imbalance_ratio !== null && r.imbalance_ratio !== undefined ? Number(r.imbalance_ratio) : null,
      trainValidationOverlapCount: Number(r.train_validation_overlap_count),
      leakageRisk: r.leakage_risk as MlDatasetQualityAssessmentRecord['leakageRisk'],
      qualityScore: Number(r.quality_score),
      columnStats: safeJsonParse(String(r.column_stats_json), []),
      warnings: safeJsonParse(String(r.warnings_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      assessedBy: String(r.assessed_by),
      assessedAt: String(r.assessed_at),
    }));
  }

  listEvaluationRuns(): MlEvaluationRunRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ml_model_evaluation_runs ORDER BY executed_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      modelId: String(r.model_id),
      datasetId: r.dataset_id ? String(r.dataset_id) : null,
      assessmentId: String(r.assessment_id),
      algorithm: r.algorithm as MlEvaluationAlgorithm,
      taskType: r.task_type as MlEvaluationRunRecord['taskType'],
      sampleCount: Number(r.sample_count),
      inferenceLatencyMs: Number(r.inference_latency_ms),
      trainingStatusNote: String(r.training_status_note),
      status: r.status as MlEvaluationRunRecord['status'],
      degradationFlag: Number(r.degradation_flag) === 1,
      degradationReason: r.degradation_reason ? String(r.degradation_reason) : null,
      limitations: safeJsonParse(String(r.limitations_json), []),
      executedBy: String(r.executed_by),
      executedAt: String(r.executed_at),
    }));
  }

  listEvaluationMetrics(): MlEvaluationMetricRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ml_evaluation_metrics')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      evaluationRunId: String(r.evaluation_run_id),
      metricName: String(r.metric_name),
      metricValue: r.metric_value !== null && r.metric_value !== undefined ? Number(r.metric_value) : null,
      status: r.status as MlEvaluationMetricRecord['status'],
      unit: String(r.unit),
      note: String(r.note),
    }));
  }

  listDriftObservations(): MlDriftObservationRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ml_drift_observations ORDER BY observed_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      modelId: r.model_id ? String(r.model_id) : null,
      datasetId: r.dataset_id ? String(r.dataset_id) : null,
      assessmentId: String(r.assessment_id),
      driftType: r.drift_type as MlDriftObservationRecord['driftType'],
      featureName: String(r.feature_name),
      baselineSampleCount: Number(r.baseline_sample_count),
      currentSampleCount: Number(r.current_sample_count),
      psiScore: r.psi_score !== null && r.psi_score !== undefined ? Number(r.psi_score) : null,
      meanShiftZ: r.mean_shift_z !== null && r.mean_shift_z !== undefined ? Number(r.mean_shift_z) : null,
      ksStatistic: r.ks_statistic !== null && r.ks_statistic !== undefined ? Number(r.ks_statistic) : null,
      driftSeverity: r.drift_severity as MlDriftObservationRecord['driftSeverity'],
      driftDetected: Number(r.drift_detected) === 1,
      explanation: String(r.explanation),
      limitations: safeJsonParse(String(r.limitations_json), []),
      observedBy: String(r.observed_by),
      observedAt: String(r.observed_at),
    }));
  }

  listPredictions(): MlPredictionRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM ml_prediction_records ORDER BY created_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      modelId: String(r.model_id),
      modelVersion: String(r.model_version),
      datasetId: r.dataset_id ? String(r.dataset_id) : null,
      assessmentId: String(r.assessment_id),
      algorithmUsed: String(r.algorithm_used),
      inputSummary: safeJsonParse(String(r.input_summary_json), {}),
      outputPrediction: String(r.output_prediction),
      numericScore: Number(r.numeric_score),
      confidenceScore: Number(r.confidence_score),
      confidenceLabel: r.confidence_label as ConfidenceLevel,
      uncertaintyInterval: r.uncertainty_interval_json ? safeJsonParse(String(r.uncertainty_interval_json), null) : null,
      explanationSummary: String(r.explanation_summary),
      importantFeatures: safeJsonParse(String(r.important_features_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      generatedBy: String(r.generated_by),
      createdAt: String(r.created_at),
    }));
  }

  listPredictiveRiskAssessments(): PredictiveRiskAssessmentRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM predictive_risk_assessments ORDER BY assessed_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      targetScope: String(r.target_scope),
      assessmentId: String(r.assessment_id),
      horizonDays: Number(r.horizon_days),
      currentCompositeRisk: Number(r.current_composite_risk),
      predictedRiskScore: Number(r.predicted_risk_score),
      confidenceLower: Number(r.confidence_lower),
      confidenceUpper: Number(r.confidence_upper),
      confidenceLevel: r.confidence_level as ConfidenceLevel,
      trendDirection: r.trend_direction as PredictiveRiskAssessmentRecord['trendDirection'],
      methodology: String(r.methodology),
      causationBoundaryNote: String(r.causation_boundary_note),
      correlatedSignals: safeJsonParse(String(r.correlated_signals_json), []),
      contributingFactors: safeJsonParse(String(r.contributing_factors_json), []),
      recommendations: safeJsonParse(String(r.recommendations_json), []),
      scenarioComparisons: safeJsonParse(String(r.scenario_comparisons_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      assessedBy: String(r.assessed_by),
      assessedAt: String(r.assessed_at),
    }));
  }

  listFindings(filters?: { divisionId?: number; severity?: string }): AiMlSecurityFindingRecord[] {
    const all = (
      this.db.prepare('SELECT * FROM ai_ml_security_findings ORDER BY created_at DESC').all() as Array<Record<string, unknown>>
    ).map((r) => ({
      id: String(r.id),
      assessmentId: String(r.assessment_id),
      divisionId: Number(r.division_id),
      divisionName: String(r.division_name),
      targetType: r.target_type as AiMlSecurityFindingRecord['targetType'],
      targetId: String(r.target_id),
      targetName: String(r.target_name),
      category: r.category as AiMlSecurityFindingRecord['category'],
      title: String(r.title),
      technicalDescription: String(r.technical_description),
      evidenceSummary: safeJsonParse(String(r.evidence_summary_json), {}),
      severity: r.severity as SeverityLevel,
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      riskScore: Number(r.risk_score),
      remediation: String(r.remediation),
      verificationStatus: r.verification_status as VerificationStatus,
      limitations: String(r.limitations),
      createdAt: String(r.created_at),
    }));

    return all.filter((f) => {
      if (filters?.divisionId && f.divisionId !== filters.divisionId) return false;
      if (filters?.severity && filters.severity !== 'ALL' && f.severity !== filters.severity) return false;
      return true;
    });
  }

  updateFindingStatus(id: string, verificationStatus: VerificationStatus, actor: string): boolean {
    const existing = this.db.prepare('SELECT id FROM ai_ml_security_findings WHERE id = ?').get(id) as { id: string } | undefined;
    if (!existing) return false;
    this.db
      .prepare('UPDATE ai_ml_security_findings SET verification_status = ? WHERE id = ?')
      .run(verificationStatus, id);
    this.permissions.logAudit({
      actor,
      action: 'ai_ml.finding_status_updated',
      resourceType: 'ai_ml_security_finding',
      resourceId: id,
      scopeId: 'SCP-P8-LOCAL',
      outcome: 'completed',
      details: { verificationStatus },
    });
    return true;
  }

  listHistory(limit = 60) {
    const models = this.listModels().slice(0, limit);
    const modelAssessments = this.listModelAssessments().slice(0, limit);
    const evaluationRuns = this.listEvaluationRuns().slice(0, limit);
    const driftObservations = this.listDriftObservations().slice(0, limit);
    const predictiveRisks = this.listPredictiveRiskAssessments().slice(0, limit);
    const evidence = (
      this.db
        .prepare(
          `SELECT id, assessment_id, artifact_type, source, sha256_hash, captured_at
           FROM evidence_items
           WHERE artifact_type IN ('ml_model_security_assessment', 'ml_dataset_quality_assessment', 'ml_local_evaluation', 'ml_drift_observation', 'predictive_risk_assessment')
           ORDER BY captured_at DESC
           LIMIT ?`,
        )
        .all(limit) as Array<Record<string, unknown>>
    ).map((r) => ({
      id: String(r.id),
      assessmentId: String(r.assessment_id),
      artifactType: String(r.artifact_type),
      source: String(r.source),
      sha256Hash: String(r.sha256_hash),
      capturedAt: String(r.captured_at),
    }));

    return { models, modelAssessments, evaluationRuns, driftObservations, predictiveRisks, evidence };
  }

  getOverview(): AiMlPredictiveOverview {
    const models = this.listModels();
    const datasets = this.listDatasets();
    const evals = this.listEvaluationRuns();
    const drifts = this.listDriftObservations();
    const preds = this.listPredictions();
    const prisks = this.listPredictiveRiskAssessments();
    const findings = this.listFindings();
    const openFindings = findings.filter(
      (f) => f.verificationStatus === 'unverified' || f.verificationStatus === 'verified_present',
    );

    return {
      counts: {
        models: models.length,
        highRiskModels: models.filter((m) => m.riskTier === 'CRITICAL' || m.riskTier === 'HIGH').length,
        datasets: datasets.length,
        qualityValidatedDatasets: datasets.filter((d) => d.status === 'validated').length,
        evaluationRuns: evals.length,
        driftAlerts: drifts.filter((d) => d.driftDetected).length,
        predictions: preds.length,
        predictiveRiskAssessments: prisks.length,
        openFindings: openFindings.length,
        criticalAndHighFindings: openFindings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length,
      },
      externalAiDependency: false,
      capabilitySummary: [
        { id: 'D35-C1', name: 'Model Inventory, Provenance & Deserialization Security', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D35-C2', name: 'Dataset Intelligence, Quality & Leakage Assessment', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D35-C3', name: 'Reproducible Local ML Evaluator & Drift Monitor', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D35-C4', name: 'Explainable Predictions & Input Safety Checks', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D35-C5', name: 'Sandboxed Neural Runtime Execution & Perturbation', status: 'REQUIRES_AGENT', mode: 'local_agent' },
        { id: 'D36-C1', name: 'Time-Series Risk Forecasting & Uncertainty Intervals', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D36-C2', name: 'Cross-Division Signal Correlation & Exposure Modeling', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D36-C3', name: 'Explainable Risk Factor & Scenario Comparison Engine', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D36-C4', name: 'Approval-Gated Predictive Defensive Recommendations', status: 'IMPLEMENTED', mode: 'local_static_analysis' },
        { id: 'D36-C5', name: 'Longitudinal Experimental Causal Graph Discovery', status: 'PARTIAL', mode: 'local_static_analysis' },
      ],
      recentModels: models.slice(0, 8),
      recentDatasets: datasets.slice(0, 8),
      recentPredictions: preds.slice(0, 8),
      latestPredictiveRisk: prisks[0] ?? null,
      recentFindings: findings.slice(0, 10),
      capabilityBoundaries: [
        'Offline-first architecture: zero external AI APIs (no Gemini, OpenAI, or Claude runtime calls required).',
        'Static non-executing model inspection: binary artifacts and unsafe formats (.pkl/pickle/marshal) are never deserialized or executed.',
        'Statistical correlation vs validated causation: cross-division risk links never claim causal proof without controlled evidence.',
        'Approval-gated remediation: predictive risk outputs never automatically trigger destructive or containment actions.',
      ],
    };
  }

  buildReport(): AiMlPredictiveReport {
    const models = this.listModels();
    const modelAssessments = this.listModelAssessments();
    const modelIntegrityRecords = this.listModelIntegrityRecords();
    const dependencies = this.listModelDependencies();
    const datasets = this.listDatasets();
    const datasetQualityAssessments = this.listDatasetQualityAssessments();
    const evaluationRuns = this.listEvaluationRuns();
    const evaluationMetrics = this.listEvaluationMetrics();
    const driftObservations = this.listDriftObservations();
    const predictions = this.listPredictions();
    const predictiveRiskAssessments = this.listPredictiveRiskAssessments();
    const findings = this.listFindings();

    const severityDistribution: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFORMATIONAL: 0,
    };
    for (const f of findings) {
      severityDistribution[f.severity] = (severityDistribution[f.severity] || 0) + 1;
    }

    return {
      reportId: `P8-RPT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      generatedAt: new Date().toISOString(),
      scopeSummary: {
        divisionsCovered: [35, 36],
        externalAiRequired: false,
        totalModels: models.length,
        totalDatasets: datasets.length,
        totalEvaluations: evaluationRuns.length,
        totalDriftObservations: driftObservations.length,
        totalPredictions: predictions.length,
        totalPredictiveRiskAssessments: predictiveRiskAssessments.length,
        totalFindings: findings.length,
        secretExclusionVerified: true,
      },
      summary: `Phase 8 AI/ML Security & Predictive Intelligence Report: ${models.length} model(s), ${datasets.length} dataset(s), ${evaluationRuns.length} local evaluation run(s), ${driftObservations.length} drift observation(s), ${predictiveRiskAssessments.length} predictive risk forecast(s), and ${findings.length} security finding(s).`,
      severityDistribution,
      models,
      modelAssessments,
      modelIntegrityRecords,
      dependencies,
      datasets,
      datasetQualityAssessments,
      evaluationRuns,
      evaluationMetrics,
      driftObservations,
      predictions,
      predictiveRiskAssessments,
      findings,
      provenanceAndLimitations: [
        'Offline-first local execution with zero external AI API calls.',
        'Non-executing static inspection applied to binary/serialized model files (.pkl, .pt, .h5, .onnx).',
        'Correlation across divisions never implies validated causation; synthetic scenarios are explicitly labeled.',
        'All secret fields (tokens, passwords, private keys, API keys) are redacted prior to storage and export.',
      ],
    };
  }

  exportReportAsCsv(report: AiMlPredictiveReport): string {
    const lines: string[] = [
      'RecordType,ID,Division,TitleOrName,StatusOrSeverity,ScoreOrMetric,SummaryOrDetails,Timestamp',
    ];
    for (const m of report.models) {
      lines.push(
        [
          'MODEL',
          m.id,
          'DIV-35',
          m.modelName,
          `${m.riskTier}/${m.lifecycleStatus}`,
          String(m.securityScore),
          `${m.artifactFormat} | ${m.inspectionMode} | ${m.provenanceStatus}`,
          m.updatedAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }
    for (const d of report.datasets) {
      lines.push(
        [
          'DATASET',
          d.id,
          'DIV-35',
          d.datasetName,
          d.status,
          String(d.qualityScore ?? 'N/A'),
          `${d.format} | rows=${d.recordCount} | ${d.provenanceType}`,
          d.updatedAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }
    for (const dr of report.driftObservations) {
      lines.push(
        [
          'DRIFT',
          dr.id,
          'DIV-35',
          dr.featureName,
          dr.driftSeverity,
          dr.psiScore !== null ? `PSI=${dr.psiScore}` : 'INSUFFICIENT_DATA',
          dr.explanation,
          dr.observedAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }
    for (const p of report.predictiveRiskAssessments) {
      lines.push(
        [
          'PREDICTIVE_RISK',
          p.id,
          'DIV-36',
          p.targetScope,
          `${p.trendDirection}/${p.confidenceLevel}`,
          `${p.predictedRiskScore} [${p.confidenceLower}-${p.confidenceUpper}]`,
          p.causationBoundaryNote,
          p.assessedAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }
    for (const f of report.findings) {
      lines.push(
        [
          'FINDING',
          f.id,
          `DIV-${f.divisionId}`,
          f.title,
          `${f.severity}/${f.verificationStatus}`,
          String(f.riskScore),
          f.technicalDescription,
          f.createdAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }
    return lines.join('\n');
  }
}
