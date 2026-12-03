import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AccessReviewRecord,
  AccountStatusType,
  AuthObservationRecord,
  AuthPolicyRecord,
  CertificateAssessmentRecord,
  ConfidenceLevel,
  CryptoInventoryRecord,
  DataAssetRecord,
  DataProtectionPolicyRecord,
  EncryptionObservationRecord,
  IdentityAccountRecord,
  IdentityPrivacyCryptoOverview,
  IdentityPrivacyCryptoReport,
  IdentityPrivacyFindingRecord,
  Phase6AssessmentRecord,
  PrivacyAssessmentRecord,
  PrivilegeLevel,
  RolePermissionRecord,
  SessionSecurityObservationRecord,
  SeverityLevel,
  VerificationStatus,
} from '../../shared/types.js';
import { DefensiveActionEngine } from '../engines/defensiveActionEngine.js';
import { DigitalRealityEngine } from '../engines/digitalRealityEngine.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import { LocalAiEngine } from '../engines/localAiEngine.js';
import {
  PermissionAndTrustEngine,
  safeJsonParse,
  validateSafeExternalTarget,
} from '../engines/permissionEngine.js';
import { ReasoningEngine } from '../engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';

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
  'cookievalue',
  'rawcookie',
]);

const RAW_SECRET_PATTERNS: Array<{ name: string; regex: RegExp; replacement: string }> = [
  { name: 'Private Key PEM', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  { name: 'OpenAI/Service Key', regex: /\bsk-[a-zA-Z0-9_-]{16,}\b/g, replacement: '[REDACTED_API_KEY]' },
  { name: 'GitHub PAT', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, replacement: '[REDACTED_GH_TOKEN]' },
  { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{20,}\b/g, replacement: '[REDACTED_GOOGLE_KEY]' },
  { name: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { name: 'Bearer Token', regex: /\bBearer\s+[A-Za-z0-9._-]{16,}\b/gi, replacement: 'Bearer [REDACTED_TOKEN]' },
  { name: 'Password Assignment', regex: /\b(password|passwd|pwd|secret|token)\s*[:=]\s*(['"]?)[^\s'",;]{4,}\2/gi, replacement: '$1=[REDACTED_SECRET]' },
];

const PII_SAMPLE_PATTERNS: Array<{ label: string; regex: RegExp; replacement: string }> = [
  { label: 'email', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: '[REDACTED_EMAIL]' },
  { label: 'ssn_like', regex: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: '[REDACTED_SSN]' },
  { label: 'phone', regex: /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/g, replacement: '[REDACTED_PHONE]' },
  { label: 'payment_card_like', regex: /\b(?:\d[ -]*?){13,16}\b/g, replacement: '[REDACTED_CARD]' },
];

const METADATA_PII_KEYWORDS = [
  'ssn',
  'passport',
  'customer',
  'employee',
  'payroll',
  'tax',
  'medical',
  'patient',
  'credit_card',
  'cardholder',
  'pii',
  'users_export',
  'contacts',
  'salary',
  'dob',
  'birth',
];

function redactSensitiveText(raw: string): string {
  let out = raw || '';
  for (const p of RAW_SECRET_PATTERNS) {
    out = out.replace(p.regex, p.replacement);
  }
  for (const p of PII_SAMPLE_PATTERNS) {
    out = out.replace(p.regex, p.replacement);
  }
  return out;
}

export function sanitizeMetadataObject(obj: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!obj || typeof obj !== 'object') return {};
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    const normalizedKey = k.toLowerCase().replace(/[^a-z0-9_]/g, '');
    if (FORBIDDEN_SECRET_KEYS.has(normalizedKey)) {
      continue; // strictly omit secret keys
    }
    if (typeof v === 'string') {
      clean[k] = redactSensitiveText(v).slice(0, 500);
    } else if (Array.isArray(v)) {
      clean[k] = v.slice(0, 50).map((item) =>
        typeof item === 'string'
          ? redactSensitiveText(item).slice(0, 300)
          : item && typeof item === 'object'
            ? sanitizeMetadataObject(item as Record<string, unknown>)
            : item,
      );
    } else if (v && typeof v === 'object') {
      clean[k] = sanitizeMetadataObject(v as Record<string, unknown>);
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

function divisionNameForId(divisionId: 29 | 30 | 31 | 32): string {
  switch (divisionId) {
    case 29:
      return 'Identity and Access Security';
    case 30:
      return 'Authentication and Account Security';
    case 31:
      return 'Data Protection and Privacy Intelligence';
    case 32:
      return 'Cryptography and Encryption Assessment';
  }
}

function categoryForDivision(divisionId: 29 | 30 | 31 | 32): IdentityPrivacyFindingRecord['category'] {
  switch (divisionId) {
    case 29:
      return 'identity_access';
    case 30:
      return 'authentication';
    case 31:
      return 'privacy_data';
    case 32:
      return 'cryptography';
  }
}

export class IdentityPrivacyCryptoModule {
  private readonly reality: DigitalRealityEngine;
  private readonly localAi: LocalAiEngine;
  private readonly evidence: EvidenceIntelligenceEngine;
  private readonly reasoning: ReasoningEngine;
  private readonly risk: RiskIntelligenceEngine;
  private readonly actions: DefensiveActionEngine;

  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {
    this.reality = new DigitalRealityEngine(db);
    this.localAi = new LocalAiEngine();
    this.evidence = new EvidenceIntelligenceEngine(db);
    this.reasoning = new ReasoningEngine();
    this.risk = new RiskIntelligenceEngine();
    this.actions = new DefensiveActionEngine(db, permissions);
  }

  // ---------------------------------------------------------------------------
  // DIVISION 29: Identity & Access Security
  // ---------------------------------------------------------------------------

  syncLocalOperatorAccounts(): IdentityAccountRecord[] {
    // Strictly project ONLY non-secret operator columns; NEVER read password_hash or sessions.token_hash.
    const localUsers = this.db
      .prepare('SELECT id, username, email, role, created_at, last_login_at FROM users ORDER BY created_at ASC')
      .all() as Array<{
      id: string;
      username: string;
      email: string;
      role: string;
      created_at: string;
      last_login_at: string | null;
    }>;

    const now = new Date().toISOString();
    const upsert = this.db.prepare(
      `INSERT INTO identity_accounts (
         id, account_identifier, display_name, account_type, source_provenance, role_name,
         mfa_enrolled, status, last_activity_at, activity_evidence_reliable, privilege_level,
         risk_score, metadata_json, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(account_identifier) DO UPDATE SET
         display_name = excluded.display_name,
         role_name = excluded.role_name,
         last_activity_at = COALESCE(excluded.last_activity_at, identity_accounts.last_activity_at),
         activity_evidence_reliable = CASE
           WHEN excluded.last_activity_at IS NOT NULL THEN 1
           ELSE identity_accounts.activity_evidence_reliable
         END,
         privilege_level = excluded.privilege_level,
         updated_at = excluded.updated_at`,
    );

    for (const u of localUsers) {
      const priv: PrivilegeLevel =
        u.role === 'admin' ? 'privileged' : u.role === 'analyst' ? 'elevated' : 'standard';
      const accType = u.role === 'admin' ? 'admin' : 'operator';
      const reliable = u.last_login_at ? 1 : 0;
      const riskScore = this.computeAccountRiskScore(priv, null, reliable === 1, u.last_login_at, 'active');

      upsert.run(
        `IDACC-${u.id}`,
        `local:${u.username}`,
        `${u.username} (${u.role})`,
        accType,
        'local_sqlite_operator_users',
        u.role,
        null, // local platform uses password+scrypt; MFA state is null/not configured locally
        'active',
        u.last_login_at,
        reliable,
        priv,
        riskScore,
        JSON.stringify({ emailDomain: u.email.includes('@') ? u.email.split('@')[1] : 'local', syncedFromLocalAuth: true }),
        u.created_at,
        now,
      );
    }

    return this.listAccounts();
  }

  listAccounts(): IdentityAccountRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM identity_accounts ORDER BY risk_score DESC, updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapAccountRow(r));
  }

  registerAccount(
    input: {
      accountIdentifier: string;
      displayName: string;
      accountType: IdentityAccountRecord['accountType'];
      sourceProvenance: string;
      roleName: string;
      mfaEnrolled: boolean | null;
      status: AccountStatusType;
      lastActivityAt?: string | null;
      activityEvidenceReliable: boolean;
      privilegeLevel: PrivilegeLevel;
      metadata?: Record<string, unknown>;
    },
    actor: string,
  ): IdentityAccountRecord {
    const now = new Date().toISOString();
    const id = `IDACC-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const lastActivityAt = input.lastActivityAt?.trim() ? input.lastActivityAt.trim() : null;
    const reliable = Boolean(input.activityEvidenceReliable && lastActivityAt);
    const effectiveStatus: AccountStatusType =
      !reliable && input.status === 'inactive' ? 'unknown' : input.status;
    const riskScore = this.computeAccountRiskScore(
      input.privilegeLevel,
      input.mfaEnrolled,
      reliable,
      lastActivityAt,
      effectiveStatus,
    );
    const safeMeta = sanitizeMetadataObject(input.metadata);

    this.db
      .prepare(
        `INSERT INTO identity_accounts (
           id, account_identifier, display_name, account_type, source_provenance, role_name,
           mfa_enrolled, status, last_activity_at, activity_evidence_reliable, privilege_level,
           risk_score, metadata_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(account_identifier) DO UPDATE SET
           display_name = excluded.display_name,
           account_type = excluded.account_type,
           source_provenance = excluded.source_provenance,
           role_name = excluded.role_name,
           mfa_enrolled = excluded.mfa_enrolled,
           status = excluded.status,
           last_activity_at = excluded.last_activity_at,
           activity_evidence_reliable = excluded.activity_evidence_reliable,
           privilege_level = excluded.privilege_level,
           risk_score = excluded.risk_score,
           metadata_json = excluded.metadata_json,
           updated_at = excluded.updated_at`,
      )
      .run(
        id,
        input.accountIdentifier.trim(),
        redactSensitiveText(input.displayName.trim()),
        input.accountType,
        input.sourceProvenance.trim(),
        input.roleName.trim(),
        input.mfaEnrolled === null ? null : input.mfaEnrolled ? 1 : 0,
        effectiveStatus,
        lastActivityAt,
        reliable ? 1 : 0,
        input.privilegeLevel,
        riskScore,
        JSON.stringify(safeMeta),
        now,
        now,
      );

    this.permissions.logAudit({
      actor,
      action: 'identity.account_registered',
      resourceType: 'identity_account',
      resourceId: input.accountIdentifier.trim(),
      scopeId: null,
      outcome: 'completed',
      details: { privilegeLevel: input.privilegeLevel, mfaEnrolled: input.mfaEnrolled, reliable },
    });

    const row = this.db
      .prepare('SELECT * FROM identity_accounts WHERE account_identifier = ?')
      .get(input.accountIdentifier.trim()) as Record<string, unknown>;
    return this.mapAccountRow(row);
  }

  listRolesPermissions(): RolePermissionRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM identity_roles_permissions ORDER BY privilege_tier DESC, role_name ASC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRolePermissionRow(r));
  }

  listPermissionReviews(): AccessReviewRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM identity_access_reviews ORDER BY reviewed_at DESC LIMIT 100')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapAccessReviewRow(r));
  }

  recordPermissionReview(
    input: {
      roleName: string;
      permissionScope: string;
      resourcePattern: string;
      privilegeTier: PrivilegeLevel;
      provenance: string;
      notes?: string;
    },
    actor: string,
  ): { rolePermission: RolePermissionRecord; review: AccessReviewRecord } {
    const now = new Date().toISOString();
    const roleId = `RP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const scopes = input.permissionScope
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    const hasWildcard = scopes.some((s) => s === '*' || s.endsWith(':*')) || input.resourcePattern.trim() === '*';
    const hasWriteOrAdmin = scopes.some((s) => /admin|manage|delete|write|approve/.test(s));
    const hasAuditRead = scopes.some((s) => /audit|compliance|reviewer/.test(s));
    const conflictingWith = hasWriteOrAdmin && hasAuditRead ? 'Separation-of-Duty: execution/admin combined with audit approval' : null;

    let leastPrivilegeStatus: RolePermissionRecord['leastPrivilegeStatus'] = 'compliant';
    if (conflictingWith) {
      leastPrivilegeStatus = 'conflicting';
    } else if (hasWildcard && input.privilegeTier !== 'privileged') {
      leastPrivilegeStatus = 'excessive';
    } else if (hasWildcard || scopes.length >= 6) {
      leastPrivilegeStatus = 'needs_review';
    }

    this.db
      .prepare(
        `INSERT INTO identity_roles_permissions
         (id, role_name, permission_scope, resource_pattern, privilege_tier, least_privilege_status, conflicting_with, provenance, notes, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        roleId,
        input.roleName.trim(),
        input.permissionScope.trim(),
        input.resourcePattern.trim(),
        input.privilegeTier,
        leastPrivilegeStatus,
        conflictingWith,
        input.provenance.trim(),
        redactSensitiveText(input.notes?.trim() || 'Reviewed via EM-SENTINEL Role & Permission Analyzer'),
        now,
        now,
      );

    const reviewId = `REV-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const findingsCount = leastPrivilegeStatus === 'compliant' ? 0 : 1;
    const status = findingsCount > 0 ? 'requires_action' : 'completed';
    const reviewType: AccessReviewRecord['reviewType'] = conflictingWith
      ? 'conflict_check'
      : leastPrivilegeStatus === 'excessive'
        ? 'excessive_permission'
        : 'least_privilege';

    const summary =
      leastPrivilegeStatus === 'compliant'
        ? `Role "${input.roleName}" permission scope passed least-privilege and conflict checks.`
        : `Role "${input.roleName}" flagged as ${leastPrivilegeStatus}${conflictingWith ? ` (${conflictingWith})` : ''}.`;

    this.db
      .prepare(
        `INSERT INTO identity_access_reviews (id, target_scope, reviewer, review_type, summary, findings_count, status, provenance, details_json, reviewed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        reviewId,
        input.roleName.trim(),
        actor,
        reviewType,
        summary,
        findingsCount,
        status,
        input.provenance.trim(),
        JSON.stringify({ roleId, scopes, resourcePattern: input.resourcePattern, leastPrivilegeStatus }),
        now,
      );

    this.permissions.logAudit({
      actor,
      action: 'identity.permission_reviewed',
      resourceType: 'identity_roles_permissions',
      resourceId: roleId,
      scopeId: null,
      outcome: 'completed',
      details: { roleName: input.roleName, leastPrivilegeStatus },
    });

    return {
      rolePermission: this.mapRolePermissionRow(
        this.db.prepare('SELECT * FROM identity_roles_permissions WHERE id = ?').get(roleId) as Record<string, unknown>,
      ),
      review: this.mapAccessReviewRow(
        this.db.prepare('SELECT * FROM identity_access_reviews WHERE id = ?').get(reviewId) as Record<string, unknown>,
      ),
    };
  }

  assessAccessControl(
    input: {
      targetScope: string;
      iamPolicyJson?: string;
      staleThresholdDays?: number;
      actor: string;
    },
  ): {
    assessment: Phase6AssessmentRecord;
    review: AccessReviewRecord;
    findings: IdentityPrivacyFindingRecord[];
    evidenceId: string;
  } {
    const accounts = this.syncLocalOperatorAccounts();
    const roles = this.listRolesPermissions();
    const staleThreshold = Math.min(Math.max(input.staleThresholdDays ?? 90, 7), 730);
    const now = new Date().toISOString();
    const assessmentId = this.createAssessmentRow({
      assessmentType: 'identity_access_review',
      targetScope: input.targetScope,
      divisionIds: [29],
      permissionId: null,
      actor: input.actor,
      provenance: 'local_rbac_and_iam_analyzer',
      limitations: [
        'Stale-account identification evaluates only accounts with reliable last_activity_at timestamps; accounts without reliable telemetry remain classified as unknown.',
        'External cloud/enterprise directory federation (AD/Okta/AWS IAM live API) requires an authorised connector.',
      ],
    });

    const findings: IdentityPrivacyFindingRecord[] = [];

    // 1. Privileged accounts without verified MFA
    const privNoMfa = accounts.filter(
      (a) => (a.privilegeLevel === 'privileged' || a.privilegeLevel === 'elevated') && a.mfaEnrolled !== true,
    );
    if (privNoMfa.length > 0) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 29,
          title: `Privileged or elevated accounts without verified MFA (${privNoMfa.length})`,
          baseImpact: 78,
          confidenceScore: 0.9,
          detectionMethod: 'Deterministic account privilege & MFA inventory audit',
          supportingEvidence: {
            accounts: privNoMfa.map((a) => ({ id: a.id, identifier: a.accountIdentifier, role: a.roleName, mfaEnrolled: a.mfaEnrolled })),
          },
          explanation: `${privNoMfa.length} privileged/elevated account(s) lack confirmed multi-factor authentication enrollment.`,
          recommendedAction: 'Require hardware-backed or TOTP MFA on all admin, operator, and elevated service-management accounts.',
          sourceProvenance: 'identity_accounts_inventory',
          limitations: 'Local sqlite operator accounts do not currently include built-in TOTP MFA unless fronted by an enterprise IdP.',
          proposeDefensiveAction: true,
        }),
      );
    }

    // 2. Stale accounts ONLY when activityEvidenceReliable === true
    const cutoffMs = Date.now() - staleThreshold * 86_400_000;
    const staleReliable = accounts.filter((a) => {
      if (!a.activityEvidenceReliable || !a.lastActivityAt || a.status === 'disabled') return false;
      const ts = Date.parse(a.lastActivityAt);
      return Number.isFinite(ts) && ts < cutoffMs;
    });
    const unverifiedActivityCount = accounts.filter((a) => !a.activityEvidenceReliable).length;

    if (staleReliable.length > 0) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 29,
          title: `Dormant accounts exceeding ${staleThreshold}-day activity threshold (${staleReliable.length})`,
          baseImpact: 64,
          confidenceScore: 0.92,
          detectionMethod: 'Reliable last-activity timestamp threshold evaluation',
          supportingEvidence: {
            staleThresholdDays: staleThreshold,
            accounts: staleReliable.map((a) => ({
              id: a.id,
              identifier: a.accountIdentifier,
              lastActivityAt: a.lastActivityAt,
              privilegeLevel: a.privilegeLevel,
            })),
          },
          explanation: `${staleReliable.length} account(s) with verified activity timestamps have not recorded activity within ${staleThreshold} days.`,
          recommendedAction: 'Review business need with account owners and disable or downgrade dormant credentials.',
          sourceProvenance: 'identity_accounts_activity_audit',
          limitations: `${unverifiedActivityCount} account(s) without reliable activity telemetry were intentionally excluded from stale flagging.`,
        }),
      );
    }

    // 3. Role least-privilege & conflicting duties check
    const riskyRoles = roles.filter(
      (r) => r.leastPrivilegeStatus === 'excessive' || r.leastPrivilegeStatus === 'conflicting',
    );
    if (riskyRoles.length > 0) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 29,
          title: `Roles with excessive wildcards or separation-of-duty conflicts (${riskyRoles.length})`,
          baseImpact: 72,
          confidenceScore: 0.91,
          detectionMethod: 'RBAC scope & separation-of-duty conflict matrix',
          supportingEvidence: {
            roles: riskyRoles.map((r) => ({
              id: r.id,
              roleName: r.roleName,
              status: r.leastPrivilegeStatus,
              conflictingWith: r.conflictingWith,
              resourcePattern: r.resourcePattern,
            })),
          },
          explanation: 'One or more role permission definitions combine administrative/write capabilities with audit functions or wildcard resources.',
          recommendedAction: 'Split incompatible duties into separate least-privilege roles and narrow wildcard resource patterns.',
          sourceProvenance: 'identity_roles_permissions',
          limitations: 'Evaluated against declared EM-SENTINEL role-permission matrix.',
        }),
      );
    }

    // 4. Optional IAM Policy JSON static check
    if (input.iamPolicyJson && input.iamPolicyJson.trim().length > 0) {
      const iamFindings = this.analyzeIamPolicyJson(input.iamPolicyJson);
      for (const f of iamFindings) {
        findings.push(
          this.createFinding({
            assessmentId,
            divisionId: 29,
            title: f.title,
            baseImpact: f.baseImpact,
            confidenceScore: 0.95,
            detectionMethod: 'Deterministic IAM JSON statement parser',
            supportingEvidence: f.evidence,
            explanation: f.explanation,
            recommendedAction: f.remediation,
            sourceProvenance: 'submitted_iam_policy_json',
            limitations: 'Static policy document inspection only; effective access also depends on permission boundaries and SCPs.',
            proposeDefensiveAction: f.baseImpact >= 75,
          }),
        );
      }
    }

    const reviewId = `REV-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const reviewSummary = `Access review completed for ${input.targetScope}: ${accounts.length} accounts (${unverifiedActivityCount} lacking reliable activity timestamps excluded from stale check), ${roles.length} role definitions, ${findings.length} finding(s).`;
    this.db
      .prepare(
        `INSERT INTO identity_access_reviews (id, target_scope, reviewer, review_type, summary, findings_count, status, provenance, details_json, reviewed_at)
         VALUES (?, ?, ?, 'least_privilege', ?, ?, ?, 'identity_access_assessment', ?, ?)`,
      )
      .run(
        reviewId,
        input.targetScope,
        input.actor,
        reviewSummary,
        findings.length,
        findings.length > 0 ? 'requires_action' : 'completed',
        JSON.stringify({
          accountsEvaluated: accounts.length,
          unverifiedActivityCount,
          staleReliableCount: staleReliable.length,
          riskyRolesCount: riskyRoles.length,
        }),
        now,
      );

    const maxRisk = findings.length > 0 ? Math.max(...findings.map((f) => f.riskScore)) : 12;
    this.finalizeAssessmentRow(assessmentId, maxRisk, findings.length, reviewSummary);

    const ev = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'identity_access_review',
      source: input.targetScope,
      payload: {
        assessmentId,
        reviewId,
        accountsCount: accounts.length,
        unverifiedActivityCount,
        staleReliableIds: staleReliable.map((a) => a.id),
        findingsCount: findings.length,
      },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'identity.access_assessment_completed',
      resourceType: 'phase6_assessment',
      resourceId: assessmentId,
      scopeId: null,
      outcome: 'completed',
      details: { targetScope: input.targetScope, findingsCount: findings.length },
    });

    return {
      assessment: this.getAssessmentById(assessmentId)!,
      review: this.mapAccessReviewRow(
        this.db.prepare('SELECT * FROM identity_access_reviews WHERE id = ?').get(reviewId) as Record<string, unknown>,
      ),
      findings,
      evidenceId: ev.id,
    };
  }

  // ---------------------------------------------------------------------------
  // DIVISION 30: Authentication & Account Security
  // ---------------------------------------------------------------------------

  getAuthSecuritySummary(): {
    policies: AuthPolicyRecord[];
    observations: AuthObservationRecord[];
    sessionObservations: SessionSecurityObservationRecord[];
    localPlatformAuthPosture: {
      passwordHashing: string;
      sessionTokenHashing: string;
      sessionExpirationEnforced: boolean;
      sessionRevocationSupported: boolean;
      secretExposurePrevention: string;
    };
  } {
    const policies = (
      this.db.prepare('SELECT * FROM auth_policies ORDER BY assessed_at DESC LIMIT 40').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapAuthPolicyRow(r));
    const observations = (
      this.db.prepare('SELECT * FROM auth_observations ORDER BY observed_at DESC LIMIT 100').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapAuthObservationRow(r));
    const sessionObservations = (
      this.db.prepare('SELECT * FROM session_security_observations ORDER BY observed_at DESC LIMIT 60').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapSessionRow(r));

    return {
      policies,
      observations,
      sessionObservations,
      localPlatformAuthPosture: {
        passwordHashing: 'scrypt (16-byte random salt, 64-byte derived key, timingSafeEqual)',
        sessionTokenHashing: 'SHA-256 digest stored in SQLite sessions table (raw token never persisted)',
        sessionExpirationEnforced: true,
        sessionRevocationSupported: true,
        secretExposurePrevention: 'Password hashes and token hashes are strictly excluded from all Phase 6 tables and APIs',
      },
    };
  }

  assessAuthPolicy(
    input: {
      policyName: string;
      minPasswordLength: number;
      requiresComplexity: boolean;
      mfaRequiredAll: boolean;
      mfaRequiredAdmins: boolean;
      maxSessionTtlMinutes: number;
      idleTimeoutMinutes: number;
      lockoutThreshold: number;
      lockoutDurationMinutes: number;
      recoveryPolicyMode: string;
      tokenHashingAlgorithm: string;
      provenance: string;
      actor: string;
    },
  ): {
    policy: AuthPolicyRecord;
    assessment: Phase6AssessmentRecord;
    findings: IdentityPrivacyFindingRecord[];
    evidenceId: string;
  } {
    const now = new Date().toISOString();
    const assessmentId = this.createAssessmentRow({
      assessmentType: 'auth_policy_assessment',
      targetScope: input.policyName,
      divisionIds: [30],
      permissionId: null,
      actor: input.actor,
      provenance: input.provenance,
      limitations: [
        'Policy evaluation assesses declared/configured rules; runtime enforcement must be verified at the identity provider or middleware.',
      ],
    });

    const findings: IdentityPrivacyFindingRecord[] = [];
    let accumulatedRisk = 0;

    if (input.minPasswordLength < 10) {
      const impact = input.minPasswordLength < 8 ? 78 : 52;
      accumulatedRisk += 22;
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title: `Minimum password length (${input.minPasswordLength}) below NIST SP 800-63B / modern baseline`,
          baseImpact: impact,
          confidenceScore: 0.96,
          detectionMethod: 'Deterministic password policy threshold check',
          supportingEvidence: { minPasswordLength: input.minPasswordLength, recommendedMinimum: 12 },
          explanation: `Password minimum length of ${input.minPasswordLength} characters reduces entropy against offline or sprayed guessing.`,
          recommendedAction: 'Increase minimum password length to at least 12 characters with breached-password screening.',
          sourceProvenance: input.provenance,
          limitations: 'Does not measure actual user password entropy.',
        }),
      );
    }

    if (!input.mfaRequiredAdmins || !input.mfaRequiredAll) {
      accumulatedRisk += input.mfaRequiredAdmins ? 16 : 30;
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title: !input.mfaRequiredAdmins
            ? 'MFA is not mandatory for administrative accounts'
            : 'MFA is not enforced across all standard accounts',
          baseImpact: !input.mfaRequiredAdmins ? 84 : 58,
          confidenceScore: 0.95,
          detectionMethod: 'Authentication policy MFA enforcement check',
          supportingEvidence: {
            mfaRequiredAdmins: input.mfaRequiredAdmins,
            mfaRequiredAll: input.mfaRequiredAll,
          },
          explanation: 'Single-factor authentication exposes accounts to credential stuffing and phishing replay.',
          recommendedAction: 'Mandate phishing-resistant MFA (WebAuthn/FIDO2 or TOTP) for admins first and enforce universally.',
          sourceProvenance: input.provenance,
          limitations: 'Assumes no external network-level MFA proxy is omitted from policy input.',
          proposeDefensiveAction: !input.mfaRequiredAdmins,
        }),
      );
    }

    if (input.lockoutThreshold <= 0 || input.lockoutThreshold > 10) {
      accumulatedRisk += 20;
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title:
            input.lockoutThreshold <= 0
              ? 'Account lockout / brute-force throttling disabled'
              : `Permissive lockout threshold (${input.lockoutThreshold} attempts)`,
          baseImpact: input.lockoutThreshold <= 0 ? 74 : 50,
          confidenceScore: 0.93,
          detectionMethod: 'Lockout & rate-limiting policy evaluation',
          supportingEvidence: {
            lockoutThreshold: input.lockoutThreshold,
            lockoutDurationMinutes: input.lockoutDurationMinutes,
          },
          explanation: 'Without strict failed-attempt throttling or lockout, automated password-guessing attempts remain unthrottled.',
          recommendedAction: 'Enforce progressive rate limiting and lockout threshold of 5–8 failed attempts with short cooldowns.',
          sourceProvenance: input.provenance,
          limitations: 'Does not capture WAF or reverse-proxy IP rate limiting configured outside the auth policy.',
        }),
      );
    }

    if (input.maxSessionTtlMinutes > 1440 || input.idleTimeoutMinutes > 240) {
      accumulatedRisk += 14;
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title: `Extended session lifetime (TTL ${input.maxSessionTtlMinutes}m / idle ${input.idleTimeoutMinutes}m)`,
          baseImpact: 55,
          confidenceScore: 0.9,
          detectionMethod: 'Session TTL & idle-timeout boundary check',
          supportingEvidence: {
            maxSessionTtlMinutes: input.maxSessionTtlMinutes,
            idleTimeoutMinutes: input.idleTimeoutMinutes,
          },
          explanation: 'Long-lived or non-expiring sessions expand the window of exposure if a token or workstation is compromised.',
          recommendedAction: 'Limit privileged/operational session TTL to <= 8–24h and enforce idle timeout <= 60–120m.',
          sourceProvenance: input.provenance,
          limitations: 'Refresh-token rotation policies may shorten effective exposure.',
        }),
      );
    }

    const algoLower = input.tokenHashingAlgorithm.toLowerCase();
    if (/plaintext|none|md5|sha1|sha-1/.test(algoLower)) {
      accumulatedRisk += 35;
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title: `Weak password/token hashing algorithm declared: ${input.tokenHashingAlgorithm}`,
          baseImpact: 90,
          confidenceScore: 0.98,
          detectionMethod: 'Credential & token hashing algorithm classifier',
          supportingEvidence: { tokenHashingAlgorithm: input.tokenHashingAlgorithm },
          explanation: 'Unsalted or legacy fast hashes (MD5, SHA-1, plaintext) allow rapid offline recovery if database records leak.',
          recommendedAction: 'Migrate immediately to Argon2id or scrypt for passwords and SHA-256/HMAC-SHA256 for high-entropy session tokens.',
          sourceProvenance: input.provenance,
          limitations: 'Applies to declared hashing algorithm parameter.',
          proposeDefensiveAction: true,
        }),
      );
    }

    if (/security_questions|email_only|unverified/.test(input.recoveryPolicyMode.toLowerCase())) {
      accumulatedRisk += 18;
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title: `Weak account recovery mechanism (${input.recoveryPolicyMode})`,
          baseImpact: 68,
          confidenceScore: 0.88,
          detectionMethod: 'Account recovery flow security review',
          supportingEvidence: { recoveryPolicyMode: input.recoveryPolicyMode },
          explanation: 'Knowledge-based security questions or unverified recovery paths bypass MFA protections.',
          recommendedAction: 'Use time-limited signed recovery links with secondary MFA re-verification or admin-gated resets.',
          sourceProvenance: input.provenance,
          limitations: 'Based on declared recovery mode metadata.',
        }),
      );
    }

    const policyRiskScore = Number(Math.min(100, Math.max(5, accumulatedRisk)).toFixed(1));
    const policyId = `AUTHPOL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

    this.db
      .prepare(
        `INSERT INTO auth_policies (
           id, policy_name, min_password_length, requires_complexity, mfa_required_all,
           mfa_required_admins, max_session_ttl_minutes, idle_timeout_minutes,
           lockout_threshold, lockout_duration_minutes, recovery_policy_mode,
           token_hashing_algorithm, provenance, risk_score, assessed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        policyId,
        input.policyName,
        input.minPasswordLength,
        input.requiresComplexity ? 1 : 0,
        input.mfaRequiredAll ? 1 : 0,
        input.mfaRequiredAdmins ? 1 : 0,
        input.maxSessionTtlMinutes,
        input.idleTimeoutMinutes,
        input.lockoutThreshold,
        input.lockoutDurationMinutes,
        input.recoveryPolicyMode,
        input.tokenHashingAlgorithm,
        input.provenance,
        policyRiskScore,
        now,
      );

    this.finalizeAssessmentRow(
      assessmentId,
      policyRiskScore,
      findings.length,
      `Authentication policy "${input.policyName}" scored ${policyRiskScore}/100 risk with ${findings.length} finding(s).`,
    );

    const ev = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'auth_policy_assessment',
      source: input.policyName,
      payload: {
        policyId,
        policyRiskScore,
        mfaRequiredAdmins: input.mfaRequiredAdmins,
        mfaRequiredAll: input.mfaRequiredAll,
        minPasswordLength: input.minPasswordLength,
        lockoutThreshold: input.lockoutThreshold,
        tokenHashingAlgorithm: input.tokenHashingAlgorithm,
      },
    });

    return {
      policy: this.mapAuthPolicyRow(
        this.db.prepare('SELECT * FROM auth_policies WHERE id = ?').get(policyId) as Record<string, unknown>,
      ),
      assessment: this.getAssessmentById(assessmentId)!,
      findings,
      evidenceId: ev.id,
    };
  }

  analyzeAuthEvents(
    events: Array<{
      eventCategory: AuthObservationRecord['eventCategory'];
      actorLabel: string;
      sourceContext: string;
      observedAt?: string;
    }>,
    provenance: string,
    actor: string,
  ): {
    assessment: Phase6AssessmentRecord;
    observations: AuthObservationRecord[];
    findings: IdentityPrivacyFindingRecord[];
    outlierStats: ReturnType<LocalAiEngine['detectOutliers']>;
    evidenceId: string;
  } {
    const now = new Date().toISOString();
    const assessmentId = this.createAssessmentRow({
      assessmentType: 'auth_event_baseline_analysis',
      targetScope: provenance,
      divisionIds: [30],
      permissionId: null,
      actor,
      provenance,
      limitations: [
        'Analyses sanitized authentication event categories only; raw credentials, passwords, and tokens are stripped/excluded.',
        'Statistical Z-score outlier detection requires >= 3 buckets and establishes baseline deviations rather than proof of compromise.',
      ],
    });

    // Count failures per actorLabel for rule & Z-score baseline
    const failureCountsByActor = new Map<string, number>();
    for (const ev of events) {
      const safeActor = redactSensitiveText(ev.actorLabel.trim() || 'unknown');
      if (ev.eventCategory === 'login_failure' || ev.eventCategory === 'lockout_triggered') {
        failureCountsByActor.set(safeActor, (failureCountsByActor.get(safeActor) ?? 0) + 1);
      }
    }

    const actorSeries = Array.from(failureCountsByActor.entries());
    const outlierStats = this.localAi.detectOutliers(
      actorSeries.map(([, c]) => c),
      1.8,
    );
    const zOutlierActors = new Set(outlierSeriesActors(actorSeries, outlierStats.outliers));

    const insertObs = this.db.prepare(
      `INSERT INTO auth_observations (
         id, assessment_id, event_category, actor_label, source_context, anomaly_flag,
         rule_triggered, severity, confidence, explanation, observed_at, provenance
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const observations: AuthObservationRecord[] = [];
    for (const ev of events.slice(0, 200)) {
      const id = `AUTHOBS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const safeActor = redactSensitiveText(ev.actorLabel.trim() || 'unknown').slice(0, 120);
      const safeSource = redactSensitiveText(ev.sourceContext.trim() || 'internal').slice(0, 180);
      const failCount = failureCountsByActor.get(safeActor) ?? 0;

      let anomalyFlag = false;
      let ruleTriggered: string | null = null;
      let severity: SeverityLevel = 'INFORMATIONAL';
      let confidence: ConfidenceLevel = 'HIGH';
      let explanation = `Recorded sanitized ${ev.eventCategory} event for ${safeActor}.`;

      if ((ev.eventCategory === 'login_failure' || ev.eventCategory === 'lockout_triggered') && failCount >= 5) {
        anomalyFlag = true;
        ruleTriggered = zOutlierActors.has(safeActor)
          ? 'failed_login_burst_and_zscore_outlier'
          : 'failed_login_threshold_exceeded';
        severity = failCount >= 10 ? 'HIGH' : 'MEDIUM';
        confidence = 'HIGH';
        explanation = `Actor "${safeActor}" recorded ${failCount} failed/lockout authentication events in analyzed window.`;
      } else if (ev.eventCategory === 'policy_change') {
        anomalyFlag = true;
        ruleTriggered = 'authentication_policy_modification_observed';
        severity = 'LOW';
        confidence = 'HIGH';
        explanation = `Authentication policy change event triggered by ${safeActor}; verify change approval.`;
      }

      const observedAt = ev.observedAt?.trim() || now;
      insertObs.run(
        id,
        assessmentId,
        ev.eventCategory,
        safeActor,
        safeSource,
        anomalyFlag ? 1 : 0,
        ruleTriggered,
        severity,
        confidence,
        explanation,
        observedAt,
        provenance,
      );

      observations.push({
        id,
        assessmentId,
        eventCategory: ev.eventCategory,
        actorLabel: safeActor,
        sourceContext: safeSource,
        anomalyFlag,
        ruleTriggered,
        severity,
        confidence,
        explanation,
        observedAt,
        provenance,
      });
    }

    const findings: IdentityPrivacyFindingRecord[] = [];
    const anomalousCount = observations.filter((o) => o.anomalyFlag).length;
    if (anomalousCount > 0) {
      const burstActors = Array.from(failureCountsByActor.entries())
        .filter(([, count]) => count >= 5)
        .map(([name, count]) => ({ actorLabel: name, failureCount: count }));

      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title: `Anomalous authentication event bursts detected (${anomalousCount} event(s))`,
          baseImpact: burstActors.some((b) => b.failureCount >= 10) ? 74 : 58,
          confidenceScore: 0.85,
          detectionMethod: 'Deterministic failure-burst rule + Engine 2 Z-score outlier detector',
          supportingEvidence: {
            totalAnalyzed: observations.length,
            anomalousCount,
            burstActors,
            outlierStats,
          },
          explanation: `Detected ${anomalousCount} anomalous sanitized authentication event(s) across ${observations.length} reviewed logs.`,
          recommendedAction: 'Confirm whether flagged actors experienced misconfigured automation or unauthorized guessing, and enforce MFA/lockouts.',
          sourceProvenance: provenance,
          limitations: 'Does not correlate external geo-IP reputation in offline mode.',
          proposeDefensiveAction: burstActors.some((b) => b.failureCount >= 10),
        }),
      );
    }

    const maxRisk = findings.length > 0 ? Math.max(...findings.map((f) => f.riskScore)) : 10;
    this.finalizeAssessmentRow(
      assessmentId,
      maxRisk,
      findings.length,
      `Analyzed ${observations.length} sanitized auth events: ${anomalousCount} anomaly event(s) flagged.`,
    );

    const evidenceItem = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'auth_event_analysis',
      source: provenance,
      payload: {
        totalAnalyzed: observations.length,
        anomalousCount,
        outlierStats,
        secretExclusionApplied: true,
      },
    });

    return {
      assessment: this.getAssessmentById(assessmentId)!,
      observations,
      findings,
      outlierStats,
      evidenceId: evidenceItem.id,
    };
  }

  async assessSessionSecurity(
    input: {
      targetSurface: string;
      sessionMechanism: string;
      httpOnly?: boolean | null;
      secureFlag?: boolean | null;
      sameSite?: string | null;
      maxAgeSeconds?: number | null;
      revocationSupported: boolean;
      expirationEnforced: boolean;
      permissionId?: string;
      probeUrl?: string;
      provenance: string;
      actor: string;
    },
  ): Promise<{
    observation: SessionSecurityObservationRecord;
    assessment: Phase6AssessmentRecord;
    findings: IdentityPrivacyFindingRecord[];
    evidenceId: string;
  }> {
    let httpOnly = input.httpOnly ?? null;
    let secureFlag = input.secureFlag ?? null;
    let sameSite = input.sameSite ?? null;
    let maxAgeSeconds = input.maxAgeSeconds ?? null;
    let probedCookieNames: string[] = [];

    if (input.probeUrl && input.probeUrl.trim()) {
      if (!input.permissionId) {
        throw new Error('Explicit permission scope ID is required before probing an external target session surface.');
      }
      const scopeCheck = this.permissions.verifyScopeForTarget(
        input.permissionId,
        input.probeUrl.trim(),
        'passive',
        input.actor,
      );
      if (!scopeCheck.valid) {
        throw new Error(scopeCheck.reason);
      }
      const targetCheck = await validateSafeExternalTarget(input.probeUrl.trim());
      if (!targetCheck.allowed || !targetCheck.normalizedUrl) {
        this.permissions.logAudit({
          actor: input.actor,
          action: 'identity.session_probe_ssrf_blocked',
          resourceType: 'session_probe',
          resourceId: input.probeUrl.trim(),
          scopeId: input.permissionId,
          outcome: 'denied',
          details: { reason: targetCheck.reason },
        });
        throw new Error(targetCheck.reason);
      }

      const probed = await this.probeSessionCookiesSafely(targetCheck.normalizedUrl);
      probedCookieNames = probed.cookieNames;
      if (probed.cookieCount > 0) {
        httpOnly = probed.allHttpOnly;
        secureFlag = probed.allSecure;
        sameSite = probed.sameSiteSummary;
        if (probed.maxAgeSeconds !== null) maxAgeSeconds = probed.maxAgeSeconds;
      }
    }

    const now = new Date().toISOString();
    const assessmentId = this.createAssessmentRow({
      assessmentType: 'session_security_assessment',
      targetScope: input.targetSurface,
      divisionIds: [30],
      permissionId: input.permissionId ?? null,
      actor: input.actor,
      provenance: input.provenance,
      limitations: [
        'Raw cookie values and bearer tokens are never recorded; only cookie attribute flags and lifecycle properties are stored.',
      ],
    });

    const issues: string[] = [];
    let riskImpact = 10;

    if (httpOnly === false) {
      issues.push('HttpOnly flag missing (client-side script access possible if XSS occurs)');
      riskImpact += 24;
    }
    if (secureFlag === false) {
      issues.push('Secure flag missing (cookie may transmit over plaintext HTTP)');
      riskImpact += 26;
    }
    if (!sameSite || sameSite.toLowerCase() === 'none') {
      issues.push(`SameSite is ${sameSite || 'unset'} (weakens CSRF protection)`);
      riskImpact += 14;
    }
    if (!input.expirationEnforced) {
      issues.push('Server-side session expiration is not enforced');
      riskImpact += 22;
    }
    if (!input.revocationSupported) {
      issues.push('Explicit session revocation / logout invalidation is missing');
      riskImpact += 22;
    }
    if (maxAgeSeconds !== null && maxAgeSeconds > 86400 * 7) {
      issues.push(`Session Max-Age exceeds 7 days (${maxAgeSeconds}s)`);
      riskImpact += 12;
    }

    const riskResult = this.risk.calculateRisk({
      baseImpact: Math.min(95, riskImpact),
      confidenceScore: 0.92,
      assetCriticality: 'high',
    });

    const obsId = `SESS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const explanation =
      issues.length === 0
        ? `Session controls on "${input.targetSurface}" verified HttpOnly, Secure, SameSite, expiration, and revocation.`
        : `Session issues detected on "${input.targetSurface}": ${issues.join('; ')}.`;

    this.db
      .prepare(
        `INSERT INTO session_security_observations (
           id, assessment_id, target_surface, session_mechanism, http_only, secure_flag,
           same_site, max_age_seconds, revocation_supported, expiration_enforced,
           risk_score, severity, explanation, provenance, observed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        obsId,
        assessmentId,
        input.targetSurface,
        input.sessionMechanism,
        httpOnly === null ? null : httpOnly ? 1 : 0,
        secureFlag === null ? null : secureFlag ? 1 : 0,
        sameSite,
        maxAgeSeconds,
        input.revocationSupported ? 1 : 0,
        input.expirationEnforced ? 1 : 0,
        riskResult.riskScore,
        riskResult.severity,
        explanation,
        input.provenance,
        now,
      );

    const findings: IdentityPrivacyFindingRecord[] = [];
    if (issues.length > 0) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 30,
          title: `Session security hardening gaps on ${input.targetSurface}`,
          baseImpact: Math.min(90, riskImpact),
          confidenceScore: 0.92,
          detectionMethod: input.probeUrl
            ? 'Authorised HTTPS Set-Cookie header flag parser (values discarded)'
            : 'Session lifecycle & cookie attribute audit',
          supportingEvidence: {
            targetSurface: input.targetSurface,
            probedCookieNames,
            httpOnly,
            secureFlag,
            sameSite,
            maxAgeSeconds,
            revocationSupported: input.revocationSupported,
            expirationEnforced: input.expirationEnforced,
            issues,
          },
          explanation,
          recommendedAction: 'Set HttpOnly, Secure, SameSite=Lax/Strict on session cookies and enforce server-side TTL + revocation.',
          sourceProvenance: input.provenance,
          limitations: 'Evaluates cookie attributes and declared server lifecycle controls only; raw token entropy is not extracted.',
          proposeDefensiveAction: riskResult.severity === 'HIGH' || riskResult.severity === 'CRITICAL',
        }),
      );
    }

    this.finalizeAssessmentRow(assessmentId, riskResult.riskScore, findings.length, explanation);

    const ev = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'session_security_observation',
      source: input.targetSurface,
      payload: {
        obsId,
        cookieNamesOnly: probedCookieNames,
        httpOnly,
        secureFlag,
        sameSite,
        revocationSupported: input.revocationSupported,
        expirationEnforced: input.expirationEnforced,
        issues,
      },
    });

    return {
      observation: this.mapSessionRow(
        this.db.prepare('SELECT * FROM session_security_observations WHERE id = ?').get(obsId) as Record<string, unknown>,
      ),
      assessment: this.getAssessmentById(assessmentId)!,
      findings,
      evidenceId: ev.id,
    };
  }

  // ---------------------------------------------------------------------------
  // DIVISION 31: Data Protection & Privacy Intelligence
  // ---------------------------------------------------------------------------

  getPrivacyOverview(): {
    dataAssets: DataAssetRecord[];
    assessments: PrivacyAssessmentRecord[];
    policies: DataProtectionPolicyRecord[];
  } {
    const dataAssets = (
      this.db.prepare('SELECT * FROM data_asset_inventory ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapDataAssetRow(r));
    const assessments = (
      this.db.prepare('SELECT * FROM privacy_assessments ORDER BY assessed_at DESC LIMIT 80').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapPrivacyAssessmentRow(r));
    const policies = (
      this.db.prepare('SELECT * FROM data_protection_policies ORDER BY updated_at DESC').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapDataProtectionPolicyRow(r));

    return { dataAssets, assessments, policies };
  }

  registerDataAsset(
    input: {
      assetName: string;
      dataCategory: DataAssetRecord['dataCategory'];
      storageLocation: string;
      owner: string;
      classificationBasis: DataAssetRecord['classificationBasis'];
      retentionDays: number | null;
      encryptionAtRestState: DataAssetRecord['encryptionAtRestState'];
      backupPolicyState: DataAssetRecord['backupPolicyState'];
      sharingScope: DataAssetRecord['sharingScope'];
      metadata?: Record<string, unknown>;
    },
    actor: string,
  ): DataAssetRecord {
    const now = new Date().toISOString();
    const id = `DATA-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const safeMeta = sanitizeMetadataObject(input.metadata);

    this.db
      .prepare(
        `INSERT INTO data_asset_inventory (
           id, asset_name, data_category, storage_location, owner, classification_basis,
           retention_days, encryption_at_rest_state, backup_policy_state, sharing_scope,
           metadata_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        redactSensitiveText(input.assetName.trim()),
        input.dataCategory,
        redactSensitiveText(input.storageLocation.trim()),
        input.owner.trim(),
        input.classificationBasis,
        input.retentionDays,
        input.encryptionAtRestState,
        input.backupPolicyState,
        input.sharingScope,
        JSON.stringify(safeMeta),
        now,
        now,
      );

    this.permissions.logAudit({
      actor,
      action: 'privacy.data_asset_registered',
      resourceType: 'data_asset_inventory',
      resourceId: id,
      scopeId: null,
      outcome: 'completed',
      details: { dataCategory: input.dataCategory, encryptionAtRestState: input.encryptionAtRestState },
    });

    return this.mapDataAssetRow(
      this.db.prepare('SELECT * FROM data_asset_inventory WHERE id = ?').get(id) as Record<string, unknown>,
    );
  }

  upsertDataProtectionPolicy(
    input: {
      policyName: string;
      retentionLimitDays: number;
      minimizationEnforced: boolean;
      backupEncryptionRequired: boolean;
      backupFrequencyHours: number;
      accessAuditEnabled: boolean;
      sharingRestrictionLevel: DataProtectionPolicyRecord['sharingRestrictionLevel'];
      provenance: string;
    },
    actor: string,
  ): DataProtectionPolicyRecord {
    const now = new Date().toISOString();
    const id = `DATAPOL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

    this.db
      .prepare(
        `INSERT INTO data_protection_policies (
           id, policy_name, retention_limit_days, minimization_enforced,
           backup_encryption_required, backup_frequency_hours, access_audit_enabled,
           sharing_restriction_level, provenance, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.policyName.trim(),
        input.retentionLimitDays,
        input.minimizationEnforced ? 1 : 0,
        input.backupEncryptionRequired ? 1 : 0,
        input.backupFrequencyHours,
        input.accessAuditEnabled ? 1 : 0,
        input.sharingRestrictionLevel,
        input.provenance.trim(),
        now,
      );

    this.permissions.logAudit({
      actor,
      action: 'privacy.data_protection_policy_saved',
      resourceType: 'data_protection_policies',
      resourceId: id,
      scopeId: null,
      outcome: 'completed',
      details: { policyName: input.policyName, retentionLimitDays: input.retentionLimitDays },
    });

    return this.mapDataProtectionPolicyRow(
      this.db.prepare('SELECT * FROM data_protection_policies WHERE id = ?').get(id) as Record<string, unknown>,
    );
  }

  assessPrivacy(
    input: {
      assetId?: string | null;
      assessmentScope: string;
      metadataOrFilenames?: string[];
      authorizedSampleText?: string;
      unnecessaryFieldsCollected?: string[];
      provenance: string;
      actor: string;
    },
  ): {
    privacyAssessment: PrivacyAssessmentRecord;
    assessment: Phase6AssessmentRecord;
    findings: IdentityPrivacyFindingRecord[];
    redactedSamplePreview: string | null;
    evidenceId: string;
  } {
    const now = new Date().toISOString();
    const asset = input.assetId
      ? (this.db.prepare('SELECT * FROM data_asset_inventory WHERE id = ?').get(input.assetId) as
          | Record<string, unknown>
          | undefined)
      : undefined;
    const mappedAsset = asset ? this.mapDataAssetRow(asset) : null;
    const activePolicy = (
      this.db.prepare('SELECT * FROM data_protection_policies ORDER BY updated_at DESC LIMIT 1').get() as
        | Record<string, unknown>
        | undefined
    );
    const policy = activePolicy ? this.mapDataProtectionPolicyRow(activePolicy) : null;

    const assessmentId = this.createAssessmentRow({
      assessmentType: 'privacy_data_protection_assessment',
      targetScope: mappedAsset ? mappedAsset.assetName : input.assessmentScope,
      divisionIds: [31],
      permissionId: null,
      actor: input.actor,
      provenance: input.provenance,
      limitations: [
        'Filename and metadata indicators yield possible_indicators_count only and are NEVER classified as confirmed sensitive-data exposure.',
        'Authorised sample inspection redacts all detected PII/secret values before persistence so raw sensitive strings are never stored.',
      ],
    });

    let possibleIndicatorsCount = 0;
    const possibleMatches: string[] = [];
    for (const label of input.metadataOrFilenames || []) {
      const lower = label.toLowerCase();
      if (METADATA_PII_KEYWORDS.some((kw) => lower.includes(kw))) {
        possibleIndicatorsCount++;
        possibleMatches.push(redactSensitiveText(label).slice(0, 120));
      }
    }

    let confirmedIndicatorsCount = 0;
    const confirmedCategories: Record<string, number> = {};
    let redactedSamplePreview: string | null = null;
    if (input.authorizedSampleText && input.authorizedSampleText.trim()) {
      const sample = input.authorizedSampleText;
      for (const p of [...PII_SAMPLE_PATTERNS, ...RAW_SECRET_PATTERNS]) {
        const matches = sample.match(p.regex);
        if (matches && matches.length > 0) {
          confirmedIndicatorsCount += matches.length;
          const key = 'label' in p ? p.label : p.name;
          confirmedCategories[key] = (confirmedCategories[key] ?? 0) + matches.length;
        }
      }
      redactedSamplePreview = redactSensitiveText(sample).slice(0, 400);
    }

    const retentionCompliant =
      mappedAsset && policy && mappedAsset.retentionDays !== null
        ? mappedAsset.retentionDays <= policy.retentionLimitDays
        : null;

    const unnecessaryCount = (input.unnecessaryFieldsCollected || []).filter((s) => s.trim().length > 0).length;
    const minimizationCompliant =
      unnecessaryCount > 0 ? false : policy ? policy.minimizationEnforced : null;

    const findings: IdentityPrivacyFindingRecord[] = [];
    let exposureScore = 10;

    if (confirmedIndicatorsCount > 0) {
      exposureScore += Math.min(55, 25 + confirmedIndicatorsCount * 5);
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 31,
          title: `Confirmed PII or credential patterns detected in authorised sample (${confirmedIndicatorsCount} match(es))`,
          baseImpact: 78,
          confidenceScore: 0.94,
          detectionMethod: 'Deterministic pattern classification over authorised sample (strictly redacted)',
          supportingEvidence: {
            confirmedIndicatorsCount,
            confirmedCategories,
            redactedSamplePreview,
          },
          explanation: `Authorised sample inspection confirmed ${confirmedIndicatorsCount} sensitive pattern match(es); values were redacted prior to storage.`,
          recommendedAction: 'Remove unnecessary raw PII/secrets from logs or exports and enforce masking/tokenization at ingestion.',
          sourceProvenance: input.provenance,
          limitations: 'Regex pattern matching can occasionally flag synthetic test identifiers shaped like SSNs or phone numbers.',
          proposeDefensiveAction: true,
        }),
      );
    }

    if (possibleIndicatorsCount > 0) {
      exposureScore += Math.min(20, possibleIndicatorsCount * 5);
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 31,
          title: `Possible sensitive-data indicators in filenames/metadata (${possibleIndicatorsCount})`,
          baseImpact: 36,
          confidenceScore: 0.62,
          detectionMethod: 'Filename & metadata keyword heuristic (unconfirmed indicator)',
          supportingEvidence: {
            possibleIndicatorsCount,
            matchedLabels: possibleMatches,
            classificationBasis: 'metadata_only',
          },
          explanation: `Metadata labels matched sensitive naming conventions (${possibleMatches.join(', ')}), indicating possible sensitive storage that requires authorised content review.`,
          recommendedAction: 'Verify content sensitivity with asset owner and apply encryption-at-rest and access restrictions.',
          sourceProvenance: input.provenance,
          limitations: 'Metadata/filenames alone never prove sensitive data is present inside the asset.',
        }),
      );
    }

    if (
      mappedAsset &&
      (mappedAsset.dataCategory === 'pii' ||
        mappedAsset.dataCategory === 'financial' ||
        mappedAsset.dataCategory === 'health' ||
        mappedAsset.dataCategory === 'credentials_metadata')
    ) {
      if (mappedAsset.encryptionAtRestState !== 'enabled') {
        exposureScore += 28;
        findings.push(
          this.createFinding({
            assessmentId,
            divisionId: 31,
            title: `Sensitive data asset "${mappedAsset.assetName}" encryption-at-rest is ${mappedAsset.encryptionAtRestState}`,
            baseImpact: mappedAsset.encryptionAtRestState === 'disabled' ? 80 : 54,
            confidenceScore: mappedAsset.encryptionAtRestState === 'disabled' ? 0.95 : 0.72,
            detectionMethod: 'Data asset encryption-at-rest posture check',
            supportingEvidence: {
              assetId: mappedAsset.id,
              dataCategory: mappedAsset.dataCategory,
              encryptionAtRestState: mappedAsset.encryptionAtRestState,
            },
            explanation: `Sensitive ${mappedAsset.dataCategory} asset lacks confirmed at-rest encryption.`,
            recommendedAction: 'Enable AES-256 volume/column encryption with managed key rotation.',
            sourceProvenance: input.provenance,
            limitations: 'Host/cloud block-level encryption must be confirmed by asset owner if not declared in asset metadata.',
            proposeDefensiveAction: mappedAsset.encryptionAtRestState === 'disabled',
          }),
        );
      }

      if (mappedAsset.sharingScope === 'public') {
        exposureScore += 32;
        findings.push(
          this.createFinding({
            assessmentId,
            divisionId: 31,
            title: `Sensitive data asset "${mappedAsset.assetName}" has public sharing scope`,
            baseImpact: 88,
            confidenceScore: 0.96,
            detectionMethod: 'Data sharing & access scope audit',
            supportingEvidence: { assetId: mappedAsset.id, sharingScope: mappedAsset.sharingScope },
            explanation: `Asset storing ${mappedAsset.dataCategory} data is marked with public sharing scope.`,
            recommendedAction: 'Restrict sharing scope to least-privilege internal groups immediately.',
            sourceProvenance: input.provenance,
            limitations: 'Based on declared sharing scope metadata.',
            proposeDefensiveAction: true,
          }),
        );
      }

      if (mappedAsset.backupPolicyState !== 'configured') {
        exposureScore += 12;
        findings.push(
          this.createFinding({
            assessmentId,
            divisionId: 31,
            title: `Backup policy ${mappedAsset.backupPolicyState} for "${mappedAsset.assetName}"`,
            baseImpact: 46,
            confidenceScore: 0.85,
            detectionMethod: 'Data backup & resilience check',
            supportingEvidence: { assetId: mappedAsset.id, backupPolicyState: mappedAsset.backupPolicyState },
            explanation: 'Sensitive data asset lacks a verified encrypted backup schedule.',
            recommendedAction: 'Configure automated encrypted backups aligned with RPO/RTO requirements.',
            sourceProvenance: input.provenance,
            limitations: 'Backup verification requires storage platform confirmation.',
          }),
        );
      }
    }

    if (retentionCompliant === false || minimizationCompliant === false) {
      exposureScore += 18;
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 31,
          title: 'Data retention or minimization policy non-compliance detected',
          baseImpact: 56,
          confidenceScore: 0.88,
          detectionMethod: 'Retention limit & data minimization comparator',
          supportingEvidence: {
            retentionDays: mappedAsset?.retentionDays ?? null,
            policyLimitDays: policy?.retentionLimitDays ?? null,
            retentionCompliant,
            minimizationCompliant,
            unnecessaryFieldsCount: unnecessaryCount,
          },
          explanation: 'Stored retention period exceeds policy limit or unnecessary sensitive fields were declared.',
          recommendedAction: 'Enforce automated retention purging and drop unnecessary personal fields at collection.',
          sourceProvenance: input.provenance,
          limitations: 'Evaluated against configured EM-SENTINEL Data Protection Policy.',
        }),
      );
    }

    const clampedExposure = Number(Math.min(100, exposureScore).toFixed(1));
    const privId = `PRIV-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const explanation = `Privacy review recorded ${confirmedIndicatorsCount} confirmed indicator(s) from authorised samples and ${possibleIndicatorsCount} unconfirmed metadata indicator(s); exposure score ${clampedExposure}/100.`;

    this.db
      .prepare(
        `INSERT INTO privacy_assessments (
           id, asset_id, assessment_scope, exposure_score, confirmed_indicators_count,
           possible_indicators_count, retention_compliant, minimization_compliant,
           explanation, limitations, provenance, assessed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        privId,
        mappedAsset?.id ?? null,
        input.assessmentScope,
        clampedExposure,
        confirmedIndicatorsCount,
        possibleIndicatorsCount,
        retentionCompliant === null ? null : retentionCompliant ? 1 : 0,
        minimizationCompliant === null ? null : minimizationCompliant ? 1 : 0,
        explanation,
        'Metadata indicators do not prove sensitive exposure; raw PII/secrets are never persisted.',
        input.provenance,
        now,
      );

    this.finalizeAssessmentRow(assessmentId, clampedExposure, findings.length, explanation);

    const ev = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'privacy_assessment',
      source: mappedAsset?.assetName || input.assessmentScope,
      payload: {
        privId,
        exposureScore: clampedExposure,
        confirmedIndicatorsCount,
        possibleIndicatorsCount,
        retentionCompliant,
        minimizationCompliant,
        redactedSamplePreview,
      },
    });

    return {
      privacyAssessment: this.mapPrivacyAssessmentRow(
        this.db.prepare('SELECT * FROM privacy_assessments WHERE id = ?').get(privId) as Record<string, unknown>,
      ),
      assessment: this.getAssessmentById(assessmentId)!,
      findings,
      redactedSamplePreview,
      evidenceId: ev.id,
    };
  }

  // ---------------------------------------------------------------------------
  // DIVISION 32: Cryptography & Encryption Assessment
  // ---------------------------------------------------------------------------

  getCryptographyOverview(): {
    inventories: CryptoInventoryRecord[];
    certificates: CertificateAssessmentRecord[];
    observations: EncryptionObservationRecord[];
  } {
    const inventories = (
      this.db.prepare('SELECT * FROM crypto_inventories ORDER BY assessed_at DESC LIMIT 80').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapCryptoInventoryRow(r));
    const certificates = (
      this.db.prepare('SELECT * FROM certificate_assessments ORDER BY assessed_at DESC LIMIT 80').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapCertificateRow(r));
    const observations = (
      this.db.prepare('SELECT * FROM encryption_observations ORDER BY observed_at DESC LIMIT 100').all() as Array<Record<string, unknown>>
    ).map((r) => this.mapEncryptionObservationRow(r));

    return { inventories, certificates, observations };
  }

  async assessCryptography(
    input: {
      targetName: string;
      componentType: CryptoInventoryRecord['componentType'];
      protocolOrAlgorithm: string;
      keySizeBits?: number | null;
      encryptionInTransit: CryptoInventoryRecord['encryptionInTransit'];
      encryptionAtRest: CryptoInventoryRecord['encryptionAtRest'];
      keyRotationDays?: number | null;
      configSnippet?: string;
      tlsProbeUrl?: string;
      permissionId?: string;
      provenance: string;
      actor: string;
    },
  ): Promise<{
    inventory: CryptoInventoryRecord;
    observation: EncryptionObservationRecord;
    certificateAssessment: CertificateAssessmentRecord | null;
    assessment: Phase6AssessmentRecord;
    findings: IdentityPrivacyFindingRecord[];
    evidenceId: string;
  }> {
    let protocolOrAlgorithm = input.protocolOrAlgorithm.trim();
    let keySizeBits = input.keySizeBits ?? null;
    let encryptionInTransit = input.encryptionInTransit;
    let certRecord: CertificateAssessmentRecord | null = null;

    if (input.configSnippet && /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(input.configSnippet)) {
      throw new Error('Private keys must never be submitted for cryptographic assessment. Submit algorithms or public configurations only.');
    }

    if (input.tlsProbeUrl && input.tlsProbeUrl.trim()) {
      if (!input.permissionId) {
        throw new Error('Explicit permission scope ID is required before inspecting an external TLS endpoint.');
      }
      const scopeCheck = this.permissions.verifyScopeForTarget(
        input.permissionId,
        input.tlsProbeUrl.trim(),
        'passive',
        input.actor,
      );
      if (!scopeCheck.valid) {
        throw new Error(scopeCheck.reason);
      }
      const targetCheck = await validateSafeExternalTarget(input.tlsProbeUrl.trim());
      if (!targetCheck.allowed || !targetCheck.hostname) {
        throw new Error(targetCheck.reason);
      }

      const tlsInfo = await this.inspectLiveTlsSafely(targetCheck.hostname, targetCheck.port ?? 443);
      if (tlsInfo.connected) {
        protocolOrAlgorithm = `${tlsInfo.protocol || 'TLS'} / ${tlsInfo.cipherName || 'unknown'}`;
        encryptionInTransit = 'enforced';
        keySizeBits = tlsInfo.keySizeBits ?? keySizeBits;
        if (tlsInfo.certAssessment) {
          certRecord = tlsInfo.certAssessment;
        }
      } else {
        encryptionInTransit = 'absent';
      }
    }

    const combinedText = `${protocolOrAlgorithm}\n${input.configSnippet || ''}`;
    const classification = this.classifyCryptoStrength(combinedText, keySizeBits);
    const invStatus: CryptoInventoryRecord['status'] =
      classification.classification === 'recommended'
        ? 'strong'
        : classification.classification === 'legacy'
          ? 'acceptable'
          : classification.classification === 'weak'
            ? 'weak'
            : 'deprecated';

    const now = new Date().toISOString();
    const assessmentId = this.createAssessmentRow({
      assessmentType: 'cryptographic_posture_assessment',
      targetScope: input.targetName,
      divisionIds: [32],
      permissionId: input.permissionId ?? null,
      actor: input.actor,
      provenance: input.provenance,
      limitations: [
        'Defensive assessment classifies configured protocols, ciphers, key sizes, and public certificates; never performs decryption or key recovery.',
      ],
    });

    const invId = `CRYPTO-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO crypto_inventories (
           id, target_name, component_type, protocol_or_algorithm, key_size_bits,
           encryption_in_transit, encryption_at_rest, key_rotation_days, status, provenance, assessed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        invId,
        input.targetName.trim(),
        input.componentType,
        protocolOrAlgorithm,
        keySizeBits,
        encryptionInTransit,
        input.encryptionAtRest,
        input.keyRotationDays ?? null,
        invStatus,
        input.provenance,
        now,
      );

    const obsId = `ENCOBS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO encryption_observations (
           id, inventory_id, assessment_id, observation_title, algorithm_classification,
           severity, confidence, explanation, recommendation, provenance, observed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        obsId,
        invId,
        assessmentId,
        classification.title,
        classification.classification,
        classification.severity,
        'HIGH',
        classification.explanation,
        classification.recommendation,
        input.provenance,
        now,
      );

    const findings: IdentityPrivacyFindingRecord[] = [];
    if (classification.classification === 'broken' || classification.classification === 'weak') {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: classification.title,
          baseImpact: classification.classification === 'broken' ? 88 : 68,
          confidenceScore: 0.95,
          detectionMethod: 'Deterministic cryptographic protocol, cipher & hash classifier',
          supportingEvidence: {
            inventoryId: invId,
            protocolOrAlgorithm,
            keySizeBits,
            matchedWeakPrimitives: classification.matchedIssues,
          },
          explanation: classification.explanation,
          recommendedAction: classification.recommendation,
          sourceProvenance: input.provenance,
          limitations: 'Based on declared or negotiated cryptographic parameters.',
          proposeDefensiveAction: classification.classification === 'broken',
        }),
      );
    }

    if (encryptionInTransit === 'absent' || input.encryptionAtRest === 'absent') {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: `Missing encryption protection on ${input.targetName} (transit: ${encryptionInTransit}, at-rest: ${input.encryptionAtRest})`,
          baseImpact: 76,
          confidenceScore: 0.92,
          detectionMethod: 'Encryption-in-transit and encryption-at-rest inventory check',
          supportingEvidence: { encryptionInTransit, encryptionAtRest: input.encryptionAtRest },
          explanation: 'Target component reports absent transport or at-rest encryption.',
          recommendedAction: 'Enforce TLS 1.2+/1.3 in transit and AES-256 encryption at rest.',
          sourceProvenance: input.provenance,
          limitations: 'Compensating network tunnels or disk-level encryption may mitigate risk if configured externally.',
        }),
      );
    }

    if (input.keyRotationDays !== undefined && input.keyRotationDays !== null && input.keyRotationDays > 365) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: `Infrequent cryptographic key rotation (${input.keyRotationDays} days)`,
          baseImpact: 48,
          confidenceScore: 0.88,
          detectionMethod: 'Key-management rotation cadence check',
          supportingEvidence: { keyRotationDays: input.keyRotationDays, recommendedMaxDays: 365 },
          explanation: `Key rotation cadence (${input.keyRotationDays} days) exceeds 365-day governance threshold.`,
          recommendedAction: 'Implement automated cryptographic key rotation at least annually (or every 90 days for TLS/API keys).',
          sourceProvenance: input.provenance,
          limitations: 'Evaluated against declared key rotation policy.',
        }),
      );
    }

    if (certRecord && (certRecord.renewalStatus === 'expired' || certRecord.renewalStatus === 'untrusted')) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: `TLS certificate ${certRecord.renewalStatus} for ${certRecord.subjectCn}`,
          baseImpact: 84,
          confidenceScore: 0.97,
          detectionMethod: 'Live TLS X.509 certificate inspection',
          supportingEvidence: { certId: certRecord.id, validTo: certRecord.validTo, daysRemaining: certRecord.daysRemaining },
          explanation: `Served certificate status is ${certRecord.renewalStatus}.`,
          recommendedAction: 'Renew and install a trusted CA-signed X.509 certificate immediately.',
          sourceProvenance: input.provenance,
          limitations: 'Chain trust evaluated against Node host trust store.',
          proposeDefensiveAction: true,
        }),
      );
    }

    const maxRisk = findings.length > 0 ? Math.max(...findings.map((f) => f.riskScore)) : 12;
    this.finalizeAssessmentRow(
      assessmentId,
      maxRisk,
      findings.length,
      `Cryptographic review of "${input.targetName}": ${classification.classification} (${invStatus}), ${findings.length} finding(s).`,
    );

    const ev = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'cryptographic_assessment',
      source: input.targetName,
      payload: {
        invId,
        obsId,
        protocolOrAlgorithm,
        keySizeBits,
        classification: classification.classification,
        findingsCount: findings.length,
      },
    });

    return {
      inventory: this.mapCryptoInventoryRow(
        this.db.prepare('SELECT * FROM crypto_inventories WHERE id = ?').get(invId) as Record<string, unknown>,
      ),
      observation: this.mapEncryptionObservationRow(
        this.db.prepare('SELECT * FROM encryption_observations WHERE id = ?').get(obsId) as Record<string, unknown>,
      ),
      certificateAssessment: certRecord,
      assessment: this.getAssessmentById(assessmentId)!,
      findings,
      evidenceId: ev.id,
    };
  }

  async reviewCertificate(
    input: {
      pemCertificate?: string;
      hostname?: string;
      permissionId?: string;
      provenance: string;
      actor: string;
    },
  ): Promise<{
    certificate: CertificateAssessmentRecord;
    assessment: Phase6AssessmentRecord;
    findings: IdentityPrivacyFindingRecord[];
    evidenceId: string;
  }> {
    const now = new Date().toISOString();
    if (input.pemCertificate && /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(input.pemCertificate)) {
      throw new Error('Private keys are strictly prohibited. Submit public X.509 certificate PEM only.');
    }

    let certAssessment: CertificateAssessmentRecord;
    let sigAlgoWeak = false;

    if (input.pemCertificate && input.pemCertificate.trim()) {
      let x509: crypto.X509Certificate;
      try {
        x509 = new crypto.X509Certificate(input.pemCertificate.trim());
      } catch {
        throw new Error('Invalid X.509 PEM certificate provided.');
      }
      const parsed = this.extractFromX509(x509, input.hostname || null, null, input.provenance);
      certAssessment = parsed.record;
      sigAlgoWeak = parsed.weakSigOrKey;
    } else if (input.hostname && input.hostname.trim()) {
      if (!input.permissionId) {
        throw new Error('Explicit permission scope ID is required to inspect a remote host TLS certificate.');
      }
      const scopeCheck = this.permissions.verifyScopeForTarget(
        input.permissionId,
        input.hostname.trim(),
        'passive',
        input.actor,
      );
      if (!scopeCheck.valid) {
        throw new Error(scopeCheck.reason);
      }
      const targetCheck = await validateSafeExternalTarget(input.hostname.trim());
      if (!targetCheck.allowed || !targetCheck.hostname) {
        throw new Error(targetCheck.reason);
      }
      const live = await this.inspectLiveTlsSafely(targetCheck.hostname, targetCheck.port ?? 443);
      if (!live.connected || !live.certAssessment) {
        throw new Error(live.error || 'Unable to retrieve peer X.509 certificate over TLS.');
      }
      certAssessment = live.certAssessment;
      sigAlgoWeak = (certAssessment.keySizeBits ?? 2048) < 2048 && certAssessment.keyType.toLowerCase() === 'rsa';
    } else {
      throw new Error('Provide either a public PEM certificate or an authorised hostname with permissionId.');
    }

    const assessmentId = this.createAssessmentRow({
      assessmentType: 'certificate_x509_review',
      targetScope: certAssessment.subjectCn,
      divisionIds: [32],
      permissionId: input.permissionId ?? null,
      actor: input.actor,
      provenance: input.provenance,
      limitations: [
        'Public X.509 certificate inspection only; OCSP/CRL revocation status requires external CA responder access.',
      ],
    });

    const findings: IdentityPrivacyFindingRecord[] = [];
    if (certAssessment.renewalStatus === 'expired') {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: `X.509 certificate expired for ${certAssessment.subjectCn}`,
          baseImpact: 88,
          confidenceScore: 0.99,
          detectionMethod: 'Node X509Certificate validity period evaluation',
          supportingEvidence: { validTo: certAssessment.validTo, daysRemaining: certAssessment.daysRemaining },
          explanation: `Certificate validity ended on ${certAssessment.validTo}.`,
          recommendedAction: 'Renew and deploy a valid X.509 certificate immediately.',
          sourceProvenance: input.provenance,
          limitations: 'Evaluated relative to host UTC clock.',
          proposeDefensiveAction: true,
        }),
      );
    } else if (certAssessment.renewalStatus === 'expiring_soon') {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: `X.509 certificate expiring within ${certAssessment.daysRemaining} day(s)`,
          baseImpact: 52,
          confidenceScore: 0.95,
          detectionMethod: 'Certificate expiry threshold check (<= 30 days)',
          supportingEvidence: { validTo: certAssessment.validTo, daysRemaining: certAssessment.daysRemaining },
          explanation: `Certificate expires in ${certAssessment.daysRemaining} day(s).`,
          recommendedAction: 'Verify automated ACME/Certbot renewal or schedule manual renewal.',
          sourceProvenance: input.provenance,
          limitations: 'Cannot observe internal certificate automation timers.',
        }),
      );
    }

    if (certAssessment.hostnameVerified === false || certAssessment.chainVerified === false) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: `Certificate trust or hostname mismatch on ${certAssessment.subjectCn}`,
          baseImpact: 82,
          confidenceScore: 0.96,
          detectionMethod: 'TLS chain trust and SAN hostname verification',
          supportingEvidence: {
            hostnameVerified: certAssessment.hostnameVerified,
            chainVerified: certAssessment.chainVerified,
            sanList: certAssessment.sanList,
          },
          explanation: 'Certificate failed hostname matching and/or trusted CA chain verification.',
          recommendedAction: 'Serve a CA-trusted certificate with matching Subject Alternative Names.',
          sourceProvenance: input.provenance,
          limitations: 'Evaluated against local host OpenSSL CA bundle.',
          proposeDefensiveAction: true,
        }),
      );
    }

    if (sigAlgoWeak) {
      findings.push(
        this.createFinding({
          assessmentId,
          divisionId: 32,
          title: `Weak public key size (${certAssessment.keyType} ${certAssessment.keySizeBits} bits)`,
          baseImpact: 72,
          confidenceScore: 0.96,
          detectionMethod: 'X.509 public key bit-strength inspection',
          supportingEvidence: { keyType: certAssessment.keyType, keySizeBits: certAssessment.keySizeBits },
          explanation: 'RSA keys under 2048 bits do not meet current cryptographic strength guidelines.',
          recommendedAction: 'Re-issue certificate using RSA >= 2048 bits or ECDSA P-256/P-384.',
          sourceProvenance: input.provenance,
          limitations: 'Metadata extracted from public X.509 key descriptor.',
        }),
      );
    }

    const maxRisk = findings.length > 0 ? Math.max(...findings.map((f) => f.riskScore)) : 10;
    this.finalizeAssessmentRow(
      assessmentId,
      maxRisk,
      findings.length,
      `Certificate "${certAssessment.subjectCn}" reviewed (${certAssessment.renewalStatus}, ${certAssessment.keyType} ${certAssessment.keySizeBits ?? '?'}b).`,
    );

    const ev = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'x509_certificate_review',
      source: certAssessment.subjectCn,
      payload: {
        certId: certAssessment.id,
        issuer: certAssessment.issuer,
        validFrom: certAssessment.validFrom,
        validTo: certAssessment.validTo,
        renewalStatus: certAssessment.renewalStatus,
      },
    });

    return {
      certificate: certAssessment,
      assessment: this.getAssessmentById(assessmentId)!,
      findings,
      evidenceId: ev.id,
    };
  }

  // ---------------------------------------------------------------------------
  // Findings, History, Overview, Reports & Exports
  // ---------------------------------------------------------------------------

  listFindings(filters?: { divisionId?: number; severity?: string }): IdentityPrivacyFindingRecord[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters?.divisionId && [29, 30, 31, 32].includes(filters.divisionId)) {
      clauses.push('division_id = ?');
      params.push(filters.divisionId);
    }
    if (filters?.severity && filters.severity !== 'ALL') {
      clauses.push('severity = ?');
      params.push(filters.severity);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM identity_privacy_findings ${where} ORDER BY risk_score DESC, created_at DESC LIMIT 200`)
      .all(...params) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapFindingRow(r));
  }

  updateFindingStatus(id: string, verificationStatus: VerificationStatus, actor: string): boolean {
    const existing = this.db.prepare('SELECT id, finding_title FROM identity_privacy_findings WHERE id = ?').get(id) as
      | { id: string; finding_title: string }
      | undefined;
    if (!existing) return false;

    this.db
      .prepare('UPDATE identity_privacy_findings SET verification_status = ?, updated_at = ? WHERE id = ?')
      .run(verificationStatus, new Date().toISOString(), id);

    this.permissions.logAudit({
      actor,
      action: 'identity_privacy_finding.status_updated',
      resourceType: 'identity_privacy_finding',
      resourceId: id,
      scopeId: null,
      outcome: 'completed',
      details: { verificationStatus, title: existing.finding_title },
    });
    return true;
  }

  listHistory(limit = 60): {
    assessments: Phase6AssessmentRecord[];
    evidence: Array<{ id: string; assessmentId: string; artifactType: string; source: string; sha256Hash: string; capturedAt: string }>;
  } {
    const assessments = (
      this.db.prepare('SELECT * FROM phase6_assessments ORDER BY completed_at DESC LIMIT ?').all(limit) as Array<
        Record<string, unknown>
      >
    ).map((r) => this.mapPhase6AssessmentRow(r));

    const evidenceRows = this.db
      .prepare(
        `SELECT id, assessment_id, artifact_type, source, sha256_hash, captured_at
         FROM evidence_items
         WHERE assessment_id LIKE 'P6-%'
         ORDER BY captured_at DESC LIMIT ?`,
      )
      .all(limit) as Array<Record<string, unknown>>;

    return {
      assessments,
      evidence: evidenceRows.map((r) => ({
        id: String(r.id),
        assessmentId: String(r.assessment_id),
        artifactType: String(r.artifact_type),
        source: String(r.source),
        sha256Hash: String(r.sha256_hash),
        capturedAt: String(r.captured_at),
      })),
    };
  }

  getOverview(): IdentityPrivacyCryptoOverview {
    const accounts = this.syncLocalOperatorAccounts();
    const roles = this.listRolesPermissions();
    const reviews = this.listPermissionReviews();
    const authSummary = this.getAuthSecuritySummary();
    const privacySummary = this.getPrivacyOverview();
    const cryptoSummary = this.getCryptographyOverview();
    const findings = this.listFindings();
    const assessments = this.listHistory(100).assessments;

    const privilegedAccounts = accounts.filter(
      (a) => a.privilegeLevel === 'privileged' || a.privilegeLevel === 'elevated',
    ).length;
    const accountsWithoutMfa = accounts.filter((a) => a.mfaEnrolled !== true).length;
    const privilegedWithoutMfa = accounts.filter(
      (a) => (a.privilegeLevel === 'privileged' || a.privilegeLevel === 'elevated') && a.mfaEnrolled !== true,
    ).length;
    const excessiveOrConflictingPermissions = roles.filter(
      (r) => r.leastPrivilegeStatus === 'excessive' || r.leastPrivilegeStatus === 'conflicting',
    ).length;
    const staleReliableAccounts = accounts.filter(
      (a) => a.activityEvidenceReliable && a.lastActivityAt && Date.now() - Date.parse(a.lastActivityAt) > 90 * 86_400_000,
    ).length;

    const authAnomalies = authSummary.observations.filter((o) => o.anomalyFlag).length;
    const weakAuthPolicies = authSummary.policies.filter((p) => p.riskScore >= 40).length;
    const insecureSessions = authSummary.sessionObservations.filter(
      (s) => s.severity === 'CRITICAL' || s.severity === 'HIGH' || s.severity === 'MEDIUM',
    ).length;
    const unencryptedSensitiveAssets = privacySummary.dataAssets.filter(
      (d) =>
        (d.dataCategory === 'pii' || d.dataCategory === 'financial' || d.dataCategory === 'health') &&
        d.encryptionAtRestState !== 'enabled',
    ).length;
    const confirmedPrivacy = privacySummary.assessments.reduce((acc, a) => acc + a.confirmedIndicatorsCount, 0);
    const possiblePrivacy = privacySummary.assessments.reduce((acc, a) => acc + a.possibleIndicatorsCount, 0);
    const weakCrypto = cryptoSummary.inventories.filter((c) => c.status === 'weak' || c.status === 'deprecated').length;
    const expiringOrWeakCerts = cryptoSummary.certificates.filter(
      (c) => c.renewalStatus === 'expired' || c.renewalStatus === 'expiring_soon' || c.renewalStatus === 'untrusted',
    ).length;

    const openFindings = findings.filter((f) => f.verificationStatus === 'unverified' || f.verificationStatus === 'verified_present');
    const severityBreakdown: Record<SeverityLevel, number> = {
      CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
      HIGH: findings.filter((f) => f.severity === 'HIGH').length,
      MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
      LOW: findings.filter((f) => f.severity === 'LOW').length,
      INFORMATIONAL: findings.filter((f) => f.severity === 'INFORMATIONAL').length,
    };

    const avg = (nums: number[]) =>
      nums.length === 0 ? 0 : Number((nums.reduce((a, b) => a + b, 0) / nums.length).toFixed(1));

    const correlations = this.reasoning.correlateIdentityPrivacyCryptoFindings({
      privilegedWithoutMfaCount: privilegedWithoutMfa,
      excessiveOrConflictingRolesCount: excessiveOrConflictingPermissions,
      staleAccountsWithReliableEvidenceCount: staleReliableAccounts,
      weakAuthPolicyCount: weakAuthPolicies,
      authAnomalyCount: authAnomalies,
      insecureSessionCount: insecureSessions,
      unencryptedSensitiveDataAssetsCount: unencryptedSensitiveAssets,
      confirmedPrivacyExposureCount: confirmedPrivacy,
      possiblePrivacyIndicatorsCount: possiblePrivacy,
      weakOrDeprecatedCryptoCount: weakCrypto,
      expiredOrUntrustedCertsCount: expiringOrWeakCerts,
    });

    const divisionCoverage = ([29, 30, 31, 32] as const).map((divId) => ({
      divisionId: divId,
      name: divisionNameForId(divId),
      status: 'OPERATIONAL',
      findingCount: findings.filter((f) => f.divisionId === divId).length,
    }));

    return {
      counts: {
        accounts: accounts.length,
        privilegedAccounts,
        accountsWithoutMfa,
        rolesPermissions: roles.length,
        excessiveOrConflictingPermissions,
        accessReviews: reviews.length,
        authPolicies: authSummary.policies.length,
        authAnomalies,
        sessionObservations: authSummary.sessionObservations.length,
        dataAssets: privacySummary.dataAssets.length,
        privacyAssessments: privacySummary.assessments.length,
        cryptoInventories: cryptoSummary.inventories.length,
        certificateAssessments: cryptoSummary.certificates.length,
        expiringOrWeakCerts,
        openFindings: openFindings.length,
        criticalAndHighFindings: severityBreakdown.CRITICAL + severityBreakdown.HIGH,
        phase6Assessments: assessments.length,
      },
      averageScores: {
        identityRisk: avg(accounts.map((a) => a.riskScore)),
        authPolicyRisk: avg(authSummary.policies.map((p) => p.riskScore)),
        privacyExposure: avg(privacySummary.assessments.map((p) => p.exposureScore)),
      },
      divisionCoverage,
      severityBreakdown,
      correlations,
    };
  }

  buildReport(): IdentityPrivacyCryptoReport {
    const overview = this.getOverview();
    const findings = this.listFindings();
    const reviews = this.listPermissionReviews();
    const authSummary = this.getAuthSecuritySummary();
    const privacySummary = this.getPrivacyOverview();
    const cryptoSummary = this.getCryptographyOverview();
    const history = this.listHistory(80);

    const provenanceSet = new Set<string>();
    for (const f of findings) provenanceSet.add(f.sourceProvenance);
    for (const p of authSummary.policies) provenanceSet.add(p.provenance);
    for (const c of cryptoSummary.inventories) provenanceSet.add(c.provenance);

    const recommendations = findings
      .filter((f) => f.verificationStatus !== 'remediated' && f.verificationStatus !== 'false_positive')
      .slice(0, 12)
      .map((f, idx) => ({
        priority: `P${Math.min(4, idx + 1)}`,
        severity: f.severity,
        division: f.divisionName,
        title: f.findingTitle,
        action: f.recommendedAction,
      }));

    return {
      reportId: `REP-P6-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      generatedAt: new Date().toISOString(),
      assessmentScope: {
        divisionsCovered: [29, 30, 31, 32],
        totalAssessments: overview.counts.phase6Assessments,
        totalAccounts: overview.counts.accounts,
        totalDataAssets: overview.counts.dataAssets,
        totalCryptoTargets: overview.counts.cryptoInventories + overview.counts.certificateAssessments,
        secretExclusionVerified: true,
      },
      summary: `Phase 6 Identity, Access, Privacy & Cryptographic Report covering ${overview.counts.accounts} accounts, ${overview.counts.authPolicies} auth policies, ${overview.counts.dataAssets} data assets, and ${overview.counts.cryptoInventories} cryptographic targets with ${findings.length} total findings (${overview.counts.criticalAndHighFindings} Critical/High).`,
      severityDistribution: overview.severityBreakdown,
      overviewMetrics: overview.counts,
      findings,
      accessReviews: reviews.slice(0, 30),
      authPolicies: authSummary.policies.slice(0, 20),
      sessionObservations: authSummary.sessionObservations.slice(0, 25),
      privacyAssessments: privacySummary.assessments.slice(0, 25),
      certificateAssessments: cryptoSummary.certificates.slice(0, 25),
      encryptionObservations: cryptoSummary.observations.slice(0, 30),
      correlations: overview.correlations,
      evidenceReferences: history.evidence.map((e) => ({
        evidenceId: e.id,
        artifactType: e.artifactType,
        source: e.source,
        sha256Hash: e.sha256Hash,
        capturedAt: e.capturedAt,
      })),
      recommendations,
      sourceProvenance: Array.from(provenanceSet),
      technicalLimitations: [
        'Never stores or returns plaintext passwords, password hashes, raw session tokens, recovery codes, or private keys.',
        'Stale accounts are flagged only when reliable last-activity timestamps exist.',
        'Filename/metadata PII indicators remain unconfirmed possible indicators unless verified on authorised samples.',
        'Cryptographic assessments perform defensive configuration and public X.509 certificate inspection only.',
      ],
    };
  }

  exportReportAsCsv(report: IdentityPrivacyCryptoReport): string {
    const headers = [
      'finding_id',
      'assessment_id',
      'division_id',
      'division_name',
      'category',
      'severity',
      'confidence',
      'risk_score',
      'verification_status',
      'title',
      'detection_method',
      'recommended_action',
      'source_provenance',
      'limitations',
      'created_at',
    ];
    const rows = report.findings.map((f) =>
      [
        f.id,
        f.assessmentId,
        String(f.divisionId),
        f.divisionName,
        f.category,
        f.severity,
        f.confidence,
        String(f.riskScore),
        f.verificationStatus,
        f.findingTitle,
        f.detectionMethod,
        f.recommendedAction,
        f.sourceProvenance,
        f.limitations,
        f.createdAt,
      ].map(csvEscape),
    );
    return [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  }

  // ---------------------------------------------------------------------------
  // Helpers & Internal Diagnostics
  // ---------------------------------------------------------------------------

  private computeAccountRiskScore(
    privilegeLevel: PrivilegeLevel,
    mfaEnrolled: boolean | null,
    reliable: boolean,
    lastActivityAt: string | null,
    status: AccountStatusType,
  ): number {
    let score = privilegeLevel === 'privileged' ? 40 : privilegeLevel === 'elevated' ? 25 : 10;
    if (mfaEnrolled === false) score += 35;
    else if (mfaEnrolled === null) score += 20;
    if (reliable && lastActivityAt) {
      const ts = Date.parse(lastActivityAt);
      if (Number.isFinite(ts) && Date.now() - ts > 90 * 86_400_000 && status !== 'disabled') {
        score += 20;
      }
    }
    if (status === 'disabled') score = Math.max(5, score - 30);
    return Number(Math.min(100, score).toFixed(1));
  }

  private analyzeIamPolicyJson(rawJson: string): Array<{
    title: string;
    baseImpact: number;
    evidence: Record<string, unknown>;
    explanation: string;
    remediation: string;
  }> {
    const results: Array<{
      title: string;
      baseImpact: number;
      evidence: Record<string, unknown>;
      explanation: string;
      remediation: string;
    }> = [];
    let doc: Record<string, unknown>;
    try {
      doc = JSON.parse(rawJson) as Record<string, unknown>;
    } catch {
      results.push({
        title: 'Submitted IAM policy document is not valid JSON',
        baseImpact: 35,
        evidence: { parseError: true },
        explanation: 'Could not parse IAM JSON statements for wildcard or privilege-escalation review.',
        remediation: 'Provide valid JSON policy syntax before re-running policy analysis.',
      });
      return results;
    }

    const statements = Array.isArray(doc.Statement) ? doc.Statement : [];
    const wildcardActions: number[] = [];
    const wildcardResources: number[] = [];
    const escalationStatements: number[] = [];

    statements.forEach((stmt: Record<string, unknown>, idx: number) => {
      if (String(stmt.Effect || '').toLowerCase() !== 'allow') return;
      const actions = Array.isArray(stmt.Action) ? stmt.Action.map(String) : stmt.Action ? [String(stmt.Action)] : [];
      const resources = Array.isArray(stmt.Resource)
        ? stmt.Resource.map(String)
        : stmt.Resource
          ? [String(stmt.Resource)]
          : [];

      if (actions.some((a) => a === '*' || a === '*:*' || a.endsWith(':*'))) {
        wildcardActions.push(idx);
      }
      if (resources.some((r) => r === '*')) {
        wildcardResources.push(idx);
      }
      if (
        actions.some((a) =>
          /iam:\*|iam:createpolicyversion|iam:passrole|iam:attachrolepolicy|sts:assumerole|\*:\*/i.test(a),
        ) &&
        resources.some((r) => r === '*')
      ) {
        escalationStatements.push(idx);
      }
    });

    if (escalationStatements.length > 0 || wildcardActions.length > 0) {
      results.push({
        title: `IAM policy grants wildcard or privilege-escalation actions (${wildcardActions.length} statement(s))`,
        baseImpact: escalationStatements.length > 0 ? 86 : 72,
        evidence: { wildcardActions, wildcardResources, escalationStatements },
        explanation:
          'Allow statements permit wildcard actions ("*" or "service:*") or broad IAM privilege delegation over "*" resources.',
        remediation: 'Replace wildcard Action/Resource pairs with scoped service actions and explicit ARN constraints.',
      });
    } else if (wildcardResources.length > 0) {
      results.push({
        title: `IAM policy contains wildcard Resource="*" (${wildcardResources.length} statement(s))`,
        baseImpact: 56,
        evidence: { wildcardResources },
        explanation: 'Allow statement applies to all resources ("*") rather than specific resource ARNs.',
        remediation: 'Scope Resource fields to dedicated project/environment ARNs.',
      });
    }
    return results;
  }

  private classifyCryptoStrength(
    inputText: string,
    keySizeBits: number | null,
  ): {
    classification: EncryptionObservationRecord['algorithmClassification'];
    severity: SeverityLevel;
    title: string;
    explanation: string;
    recommendation: string;
    matchedIssues: string[];
  } {
    const lower = inputText.toLowerCase();
    const brokenIssues: string[] = [];
    const weakIssues: string[] = [];

    if (/\bmd5\b/i.test(lower)) brokenIssues.push('MD5 hash algorithm (collision-broken)');
    if (/\bsha-?1\b/i.test(lower)) brokenIssues.push('SHA-1 digest (collision-deprecated)');
    if (/\brc4\b/i.test(lower)) brokenIssues.push('RC4 stream cipher (broken)');
    if (/\b(des|3des|des-cbc3)\b/i.test(lower)) brokenIssues.push('DES / 3DES legacy block cipher');
    if (/\becb\b/i.test(lower)) brokenIssues.push('AES-ECB mode (deterministic block leakage)');
    if (/\bsslv?2\b|\bsslv?3\b|\btls\s*v?1\.0\b|\btls\s*v?1\.1\b|\btlsv1(?![.\d])|\btlsv1_1\b/i.test(lower)) {
      brokenIssues.push('Deprecated SSL/TLS <= 1.1 transport protocol');
    }

    if (/\bcbc\b/i.test(lower) && !/\bgcm\b|\bchacha20\b/i.test(lower)) {
      weakIssues.push('Non-AEAD CBC cipher mode (prefer AES-GCM or ChaCha20-Poly1305)');
    }
    if (keySizeBits !== null && keySizeBits > 0) {
      if (/\brsa\b/i.test(lower) && keySizeBits < 2048) {
        brokenIssues.push(`RSA key length ${keySizeBits} bits (< 2048-bit minimum)`);
      } else if (/\baes\b/i.test(lower) && keySizeBits < 128) {
        brokenIssues.push(`AES key length ${keySizeBits} bits (< 128 bits)`);
      } else if (keySizeBits < 128 && !/\bec\b|\becdsa\b|\bed25519\b/i.test(lower)) {
        weakIssues.push(`Small symmetric key size (${keySizeBits} bits)`);
      }
    }

    if (brokenIssues.length > 0) {
      return {
        classification: 'broken',
        severity: 'HIGH',
        title: `Deprecated or broken cryptography detected: ${brokenIssues[0]}`,
        explanation: `Configuration uses broken or deprecated cryptographic primitives: ${brokenIssues.join('; ')}.`,
        recommendation: 'Migrate to TLS 1.2/1.3 with ECDHE + AES-256-GCM/ChaCha20-Poly1305, SHA-256/SHA-3, and Argon2id/scrypt.',
        matchedIssues: [...brokenIssues, ...weakIssues],
      };
    }

    if (weakIssues.length > 0) {
      return {
        classification: 'weak',
        severity: 'MEDIUM',
        title: `Weak cryptographic configuration: ${weakIssues[0]}`,
        explanation: `Observed non-AEAD or suboptimal cryptographic configuration: ${weakIssues.join('; ')}.`,
        recommendation: 'Prefer AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) with Perfect Forward Secrecy.',
        matchedIssues: weakIssues,
      };
    }

    if (/\btls\s*v?1\.2\b|\btlsv1\.2\b/i.test(lower) && !/\b1\.3\b/.test(lower)) {
      return {
        classification: 'legacy',
        severity: 'INFORMATIONAL',
        title: 'TLS 1.2 posture verified (consider enabling TLS 1.3)',
        explanation: 'TLS 1.2 remains acceptable with AEAD ciphers; TLS 1.3 provides stronger default forward secrecy.',
        recommendation: 'Enable TLS 1.3 alongside strong TLS 1.2 AEAD suites.',
        matchedIssues: [],
      };
    }

    return {
      classification: 'recommended',
      severity: 'INFORMATIONAL',
      title: 'Modern cryptographic posture verified',
      explanation: `Assessed configuration (${inputText.slice(0, 80)}) aligns with recommended cryptographic algorithms.`,
      recommendation: 'Maintain regular key rotation and automated TLS monitoring.',
      matchedIssues: [],
    };
  }

  private async probeSessionCookiesSafely(normalizedUrl: string): Promise<{
    cookieCount: number;
    cookieNames: string[];
    allHttpOnly: boolean;
    allSecure: boolean;
    sameSiteSummary: string | null;
    maxAgeSeconds: number | null;
  }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(normalizedUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
      });
      const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
      if (setCookies.length === 0) {
        return {
          cookieCount: 0,
          cookieNames: [],
          allHttpOnly: true,
          allSecure: true,
          sameSiteSummary: null,
          maxAgeSeconds: null,
        };
      }
      const cookieNames: string[] = [];
      let allHttpOnly = true;
      let allSecure = true;
      const sameSites = new Set<string>();
      let maxAgeSeconds: number | null = null;

      for (const raw of setCookies) {
        const parts = raw.split(';').map((p) => p.trim());
        const namePart = parts[0]?.split('=')[0]?.trim() || 'unnamed_cookie';
        cookieNames.push(namePart); // strictly omit cookie value!
        const attrs = parts.slice(1).map((a) => a.toLowerCase());
        if (!attrs.includes('httponly')) allHttpOnly = false;
        if (!attrs.includes('secure')) allSecure = false;
        const ss = attrs.find((a) => a.startsWith('samesite='));
        if (ss) sameSites.add(ss.split('=')[1] || '');
        const ma = attrs.find((a) => a.startsWith('max-age='));
        if (ma) {
          const parsed = Number(ma.split('=')[1]);
          if (Number.isFinite(parsed)) maxAgeSeconds = parsed;
        }
      }
      return {
        cookieCount: setCookies.length,
        cookieNames,
        allHttpOnly,
        allSecure,
        sameSiteSummary: sameSites.size > 0 ? Array.from(sameSites).join(',') : null,
        maxAgeSeconds,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  private async inspectLiveTlsSafely(
    hostname: string,
    port: number,
  ): Promise<{
    connected: boolean;
    protocol: string | null;
    cipherName: string | null;
    keySizeBits: number | null;
    certAssessment: CertificateAssessmentRecord | null;
    error: string | null;
  }> {
    return new Promise((resolve) => {
      const socket = tls.connect(
        {
          host: hostname,
          port,
          servername: net.isIP(hostname) ? undefined : hostname,
          rejectUnauthorized: false,
          timeout: 5000,
        },
        () => {
          try {
            const protocol = socket.getProtocol() || null;
            const cipher = socket.getCipher();
            const peerCert = socket.getPeerCertificate(true);
            let certAssessment: CertificateAssessmentRecord | null = null;
            let keySizeBits: number | null = null;

            if (peerCert && peerCert.raw) {
              const x509 = new crypto.X509Certificate(peerCert.raw);
              const hostErr = tls.checkServerIdentity(hostname, peerCert);
              const hostnameVerified = !hostErr;
              const chainVerified = socket.authorized;
              const extracted = this.extractFromX509(
                x509,
                hostname,
                { chainVerified, hostnameVerified },
                `live_tls://${hostname}:${port}`,
              );
              certAssessment = extracted.record;
              keySizeBits = certAssessment.keySizeBits;
            }
            socket.end();
            resolve({
              connected: true,
              protocol,
              cipherName: cipher?.name || null,
              keySizeBits,
              certAssessment,
              error: null,
            });
          } catch (err) {
            socket.destroy();
            resolve({
              connected: false,
              protocol: null,
              cipherName: null,
              keySizeBits: null,
              certAssessment: null,
              error: err instanceof Error ? err.message : 'TLS inspection failed.',
            });
          }
        },
      );
      socket.on('timeout', () => {
        socket.destroy();
        resolve({
          connected: false,
          protocol: null,
          cipherName: null,
          keySizeBits: null,
          certAssessment: null,
          error: 'TLS connection timed out.',
        });
      });
      socket.on('error', (err) => {
        resolve({
          connected: false,
          protocol: null,
          cipherName: null,
          keySizeBits: null,
          certAssessment: null,
          error: err.message,
        });
      });
    });
  }

  private extractFromX509(
    x509: crypto.X509Certificate,
    expectedHost: string | null,
    trust: { chainVerified: boolean; hostnameVerified: boolean } | null,
    provenance: string,
  ): { record: CertificateAssessmentRecord; weakSigOrKey: boolean } {
    const nowMs = Date.now();
    const validToMs = Date.parse(x509.validTo);
    const daysRemaining = Number.isFinite(validToMs) ? Math.floor((validToMs - nowMs) / 86_400_000) : null;

    const subjectMatch = x509.subject.match(/CN=([^\n]+)/);
    const subjectCn = subjectMatch ? subjectMatch[1].trim() : x509.subject.split('\n')[0] || expectedHost || 'unknown';
    const sanList = (x509.subjectAltName || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const keyType = x509.publicKey.asymmetricKeyType || 'unknown';
    const details = x509.publicKey.asymmetricKeyDetails || {};
    const keySizeBits =
      typeof details.modulusLength === 'number'
        ? details.modulusLength
        : keyType === 'ec' && typeof details.namedCurve === 'string'
          ? details.namedCurve.includes('384')
            ? 384
            : details.namedCurve.includes('521')
              ? 521
              : 256
          : null;

    let hostnameVerified: boolean | null = trust ? trust.hostnameVerified : null;
    if (hostnameVerified === null && expectedHost) {
      const hostLower = expectedHost.toLowerCase();
      hostnameVerified = sanList.some((san) => san.toLowerCase().includes(hostLower)) || subjectCn.toLowerCase() === hostLower;
    }
    const chainVerified = trust ? trust.chainVerified : null;

    let renewalStatus: CertificateAssessmentRecord['renewalStatus'] = 'healthy';
    if (daysRemaining !== null && daysRemaining <= 0) {
      renewalStatus = 'expired';
    } else if (chainVerified === false || hostnameVerified === false) {
      renewalStatus = 'untrusted';
    } else if (daysRemaining !== null && daysRemaining <= 30) {
      renewalStatus = 'expiring_soon';
    }

    const id = `CERT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const assessedAt = new Date().toISOString();
    const issuerLine = x509.issuer.replace(/\n+/g, ', ');

    this.db
      .prepare(
        `INSERT INTO certificate_assessments (
           id, subject_cn, san_list_json, issuer, signature_algorithm, key_type, key_size_bits,
           valid_from, valid_to, days_remaining, chain_verified, hostname_verified, renewal_status,
           provenance, assessed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        subjectCn,
        JSON.stringify(sanList),
        issuerLine,
        `X.509 (${keyType})`,
        keyType,
        keySizeBits,
        new Date(x509.validFrom).toISOString(),
        new Date(x509.validTo).toISOString(),
        daysRemaining,
        chainVerified === null ? null : chainVerified ? 1 : 0,
        hostnameVerified === null ? null : hostnameVerified ? 1 : 0,
        renewalStatus,
        provenance,
        assessedAt,
      );

    const weakSigOrKey = keyType === 'rsa' && keySizeBits !== null && keySizeBits < 2048;

    return {
      weakSigOrKey,
      record: {
        id,
        subjectCn,
        sanList,
        issuer: issuerLine,
        signatureAlgorithm: `X.509 (${keyType})`,
        keyType,
        keySizeBits,
        validFrom: new Date(x509.validFrom).toISOString(),
        validTo: new Date(x509.validTo).toISOString(),
        daysRemaining,
        chainVerified,
        hostnameVerified,
        renewalStatus,
        provenance,
        assessedAt,
      },
    };
  }

  private ensureLocalGovernanceScope(actor: string, now: string): string {
    const scopeId = 'SCP-P6-LOCAL';
    const existing = this.db.prepare('SELECT id FROM permissions_scope WHERE id = ?').get(scopeId) as
      | { id: string }
      | undefined;
    if (!existing) {
      this.db
        .prepare(
          `INSERT INTO permissions_scope (
             id, asset_id, target_pattern, assessment_mode, consent_granted_by,
             consent_text, scope_notes, expires_at, revoked, created_at
           ) VALUES (?, NULL, 'local://identity-privacy-crypto', 'passive', ?, ?, ?, ?, 0, ?)`,
        )
        .run(
          scopeId,
          actor,
          'Authorised local identity, policy, privacy, and cryptographic configuration governance scope.',
          'Phase 6 local static/governance scope',
          new Date(Date.now() + 365 * 86_400_000).toISOString(),
          now,
        );
    }
    return scopeId;
  }

  private createAssessmentRow(input: {
    assessmentType: string;
    targetScope: string;
    divisionIds: number[];
    permissionId: string | null;
    actor: string;
    provenance: string;
    limitations: string[];
  }): string {
    const id = `P6-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const effectivePermissionId = input.permissionId || this.ensureLocalGovernanceScope(input.actor, now);
    const primaryDiv = (input.divisionIds[0] ?? 29) as 29 | 30 | 31 | 32;

    this.db
      .prepare(
        `INSERT INTO assessments (
           id, asset_id, target, permission_id, division_id, division_name, mode, status,
           started_at, completed_at, duration_ms, summary_json, limitations_json, error_message
         ) VALUES (?, NULL, ?, ?, ?, ?, 'passive', 'running', ?, NULL, NULL, '{}', ?, NULL)`,
      )
      .run(
        id,
        input.targetScope,
        effectivePermissionId,
        primaryDiv,
        divisionNameForId(primaryDiv),
        now,
        JSON.stringify(input.limitations),
      );

    this.db
      .prepare(
        `INSERT INTO phase6_assessments (
           id, assessment_type, target_scope, division_ids_json, permission_id,
           actor, status, overall_risk_score, findings_count, summary, limitations_json,
           provenance, started_at, completed_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'completed', 0, 0, '', ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.assessmentType,
        input.targetScope,
        JSON.stringify(input.divisionIds),
        input.permissionId,
        input.actor,
        JSON.stringify(input.limitations),
        input.provenance,
        now,
        now,
      );
    return id;
  }

  private finalizeAssessmentRow(id: string, overallRiskScore: number, findingsCount: number, summary: string): void {
    const completedAt = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE assessments
         SET status = 'completed', completed_at = ?, duration_ms = 0, summary_json = ?
         WHERE id = ?`,
      )
      .run(completedAt, JSON.stringify({ overallRiskScore, findingsCount, summary }), id);

    this.db
      .prepare(
        `UPDATE phase6_assessments
         SET overall_risk_score = ?, findings_count = ?, summary = ?, completed_at = ?
         WHERE id = ?`,
      )
      .run(overallRiskScore, findingsCount, summary, completedAt, id);
  }

  private createFinding(input: {
    assessmentId: string;
    divisionId: 29 | 30 | 31 | 32;
    title: string;
    baseImpact: number;
    confidenceScore: number;
    detectionMethod: string;
    supportingEvidence: Record<string, unknown>;
    explanation: string;
    recommendedAction: string;
    sourceProvenance: string;
    limitations: string;
    proposeDefensiveAction?: boolean;
  }): IdentityPrivacyFindingRecord {
    const id = `IPF-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const divName = divisionNameForId(input.divisionId);
    const category = categoryForDivision(input.divisionId);
    const riskResult = this.risk.calculateRisk({
      baseImpact: input.baseImpact,
      confidenceScore: input.confidenceScore,
      assetCriticality: 'high',
    });
    const safeEvidence = sanitizeMetadataObject(input.supportingEvidence);

    this.db
      .prepare(
        `INSERT INTO identity_privacy_findings (
           id, assessment_id, division_id, division_name, finding_title, category,
           severity, confidence, confidence_score, risk_score, supporting_evidence_json,
           detection_method, explanation, recommended_action, verification_status,
           source_provenance, limitations, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.assessmentId,
        input.divisionId,
        divName,
        redactSensitiveText(input.title),
        category,
        riskResult.severity,
        riskResult.confidence,
        input.confidenceScore,
        riskResult.riskScore,
        JSON.stringify(safeEvidence),
        input.detectionMethod,
        redactSensitiveText(input.explanation),
        redactSensitiveText(input.recommendedAction),
        input.sourceProvenance,
        input.limitations,
        now,
        now,
      );

    if (input.proposeDefensiveAction || riskResult.severity === 'CRITICAL' || riskResult.severity === 'HIGH') {
      this.actions.proposeAction({
        findingId: null,
        diagnosticId: null,
        title: `[Div ${input.divisionId}] ${input.title}`,
        actionType: `phase6_${category}_remediation`,
        commandOrGuidance: input.recommendedAction,
        riskLevel: riskResult.severity === 'CRITICAL' ? 'high' : 'medium',
      });
    }

    return {
      id,
      assessmentId: input.assessmentId,
      divisionId: input.divisionId,
      divisionName: divName,
      findingTitle: redactSensitiveText(input.title),
      category,
      severity: riskResult.severity,
      confidence: riskResult.confidence,
      confidenceScore: input.confidenceScore,
      riskScore: riskResult.riskScore,
      supportingEvidence: safeEvidence,
      detectionMethod: input.detectionMethod,
      explanation: redactSensitiveText(input.explanation),
      recommendedAction: redactSensitiveText(input.recommendedAction),
      verificationStatus: 'unverified',
      sourceProvenance: input.sourceProvenance,
      limitations: input.limitations,
      createdAt: now,
      updatedAt: now,
    };
  }

  private getAssessmentById(id: string): Phase6AssessmentRecord | null {
    const row = this.db.prepare('SELECT * FROM phase6_assessments WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapPhase6AssessmentRow(row) : null;
  }

  // Row mappers
  private mapAccountRow(r: Record<string, unknown>): IdentityAccountRecord {
    return {
      id: String(r.id),
      accountIdentifier: String(r.account_identifier),
      displayName: String(r.display_name),
      accountType: r.account_type as IdentityAccountRecord['accountType'],
      sourceProvenance: String(r.source_provenance),
      roleName: String(r.role_name),
      mfaEnrolled: r.mfa_enrolled === null || r.mfa_enrolled === undefined ? null : Number(r.mfa_enrolled) === 1,
      status: r.status as AccountStatusType,
      lastActivityAt: r.last_activity_at ? String(r.last_activity_at) : null,
      activityEvidenceReliable: Number(r.activity_evidence_reliable) === 1,
      privilegeLevel: r.privilege_level as PrivilegeLevel,
      riskScore: Number(r.risk_score),
      metadata: safeJsonParse(String(r.metadata_json), {}),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapRolePermissionRow(r: Record<string, unknown>): RolePermissionRecord {
    return {
      id: String(r.id),
      roleName: String(r.role_name),
      permissionScope: String(r.permission_scope),
      resourcePattern: String(r.resource_pattern),
      privilegeTier: r.privilege_tier as PrivilegeLevel,
      leastPrivilegeStatus: r.least_privilege_status as RolePermissionRecord['leastPrivilegeStatus'],
      conflictingWith: r.conflicting_with ? String(r.conflicting_with) : null,
      provenance: String(r.provenance),
      notes: String(r.notes),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapAccessReviewRow(r: Record<string, unknown>): AccessReviewRecord {
    return {
      id: String(r.id),
      targetScope: String(r.target_scope),
      reviewer: String(r.reviewer),
      reviewType: r.review_type as AccessReviewRecord['reviewType'],
      summary: String(r.summary),
      findingsCount: Number(r.findings_count),
      status: r.status as AccessReviewRecord['status'],
      provenance: String(r.provenance),
      details: safeJsonParse(String(r.details_json), {}),
      reviewedAt: String(r.reviewed_at),
    };
  }

  private mapAuthPolicyRow(r: Record<string, unknown>): AuthPolicyRecord {
    return {
      id: String(r.id),
      policyName: String(r.policy_name),
      minPasswordLength: Number(r.min_password_length),
      requiresComplexity: Number(r.requires_complexity) === 1,
      mfaRequiredAll: Number(r.mfa_required_all) === 1,
      mfaRequiredAdmins: Number(r.mfa_required_admins) === 1,
      maxSessionTtlMinutes: Number(r.max_session_ttl_minutes),
      idleTimeoutMinutes: Number(r.idle_timeout_minutes),
      lockoutThreshold: Number(r.lockout_threshold),
      lockoutDurationMinutes: Number(r.lockout_duration_minutes),
      recoveryPolicyMode: String(r.recovery_policy_mode),
      tokenHashingAlgorithm: String(r.token_hashing_algorithm),
      provenance: String(r.provenance),
      riskScore: Number(r.risk_score),
      assessedAt: String(r.assessed_at),
    };
  }

  private mapAuthObservationRow(r: Record<string, unknown>): AuthObservationRecord {
    return {
      id: String(r.id),
      assessmentId: r.assessment_id ? String(r.assessment_id) : null,
      eventCategory: r.event_category as AuthObservationRecord['eventCategory'],
      actorLabel: String(r.actor_label),
      sourceContext: String(r.source_context),
      anomalyFlag: Number(r.anomaly_flag) === 1,
      ruleTriggered: r.rule_triggered ? String(r.rule_triggered) : null,
      severity: r.severity as SeverityLevel,
      confidence: r.confidence as ConfidenceLevel,
      explanation: String(r.explanation),
      observedAt: String(r.observed_at),
      provenance: String(r.provenance),
    };
  }

  private mapSessionRow(r: Record<string, unknown>): SessionSecurityObservationRecord {
    return {
      id: String(r.id),
      assessmentId: r.assessment_id ? String(r.assessment_id) : null,
      targetSurface: String(r.target_surface),
      sessionMechanism: String(r.session_mechanism),
      httpOnly: r.http_only === null || r.http_only === undefined ? null : Number(r.http_only) === 1,
      secureFlag: r.secure_flag === null || r.secure_flag === undefined ? null : Number(r.secure_flag) === 1,
      sameSite: r.same_site ? String(r.same_site) : null,
      maxAgeSeconds: r.max_age_seconds === null || r.max_age_seconds === undefined ? null : Number(r.max_age_seconds),
      revocationSupported: Number(r.revocation_supported) === 1,
      expirationEnforced: Number(r.expiration_enforced) === 1,
      riskScore: Number(r.risk_score),
      severity: r.severity as SeverityLevel,
      explanation: String(r.explanation),
      provenance: String(r.provenance),
      observedAt: String(r.observed_at),
    };
  }

  private mapDataAssetRow(r: Record<string, unknown>): DataAssetRecord {
    return {
      id: String(r.id),
      assetName: String(r.asset_name),
      dataCategory: r.data_category as DataAssetRecord['dataCategory'],
      storageLocation: String(r.storage_location),
      owner: String(r.owner),
      classificationBasis: r.classification_basis as DataAssetRecord['classificationBasis'],
      retentionDays: r.retention_days === null || r.retention_days === undefined ? null : Number(r.retention_days),
      encryptionAtRestState: r.encryption_at_rest_state as DataAssetRecord['encryptionAtRestState'],
      backupPolicyState: r.backup_policy_state as DataAssetRecord['backupPolicyState'],
      sharingScope: r.sharing_scope as DataAssetRecord['sharingScope'],
      metadata: safeJsonParse(String(r.metadata_json), {}),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapPrivacyAssessmentRow(r: Record<string, unknown>): PrivacyAssessmentRecord {
    return {
      id: String(r.id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      assessmentScope: String(r.assessment_scope),
      exposureScore: Number(r.exposure_score),
      confirmedIndicatorsCount: Number(r.confirmed_indicators_count),
      possibleIndicatorsCount: Number(r.possible_indicators_count),
      retentionCompliant:
        r.retention_compliant === null || r.retention_compliant === undefined ? null : Number(r.retention_compliant) === 1,
      minimizationCompliant:
        r.minimization_compliant === null || r.minimization_compliant === undefined
          ? null
          : Number(r.minimization_compliant) === 1,
      explanation: String(r.explanation),
      limitations: String(r.limitations),
      provenance: String(r.provenance),
      assessedAt: String(r.assessed_at),
    };
  }

  private mapDataProtectionPolicyRow(r: Record<string, unknown>): DataProtectionPolicyRecord {
    return {
      id: String(r.id),
      policyName: String(r.policy_name),
      retentionLimitDays: Number(r.retention_limit_days),
      minimizationEnforced: Number(r.minimization_enforced) === 1,
      backupEncryptionRequired: Number(r.backup_encryption_required) === 1,
      backupFrequencyHours: Number(r.backup_frequency_hours),
      accessAuditEnabled: Number(r.access_audit_enabled) === 1,
      sharingRestrictionLevel: r.sharing_restriction_level as DataProtectionPolicyRecord['sharingRestrictionLevel'],
      provenance: String(r.provenance),
      updatedAt: String(r.updated_at),
    };
  }

  private mapCryptoInventoryRow(r: Record<string, unknown>): CryptoInventoryRecord {
    return {
      id: String(r.id),
      targetName: String(r.target_name),
      componentType: r.component_type as CryptoInventoryRecord['componentType'],
      protocolOrAlgorithm: String(r.protocol_or_algorithm),
      keySizeBits: r.key_size_bits === null || r.key_size_bits === undefined ? null : Number(r.key_size_bits),
      encryptionInTransit: r.encryption_in_transit as CryptoInventoryRecord['encryptionInTransit'],
      encryptionAtRest: r.encryption_at_rest as CryptoInventoryRecord['encryptionAtRest'],
      keyRotationDays: r.key_rotation_days === null || r.key_rotation_days === undefined ? null : Number(r.key_rotation_days),
      status: r.status as CryptoInventoryRecord['status'],
      provenance: String(r.provenance),
      assessedAt: String(r.assessed_at),
    };
  }

  private mapCertificateRow(r: Record<string, unknown>): CertificateAssessmentRecord {
    return {
      id: String(r.id),
      subjectCn: String(r.subject_cn),
      sanList: safeJsonParse(String(r.san_list_json), []),
      issuer: String(r.issuer),
      signatureAlgorithm: String(r.signature_algorithm),
      keyType: String(r.key_type),
      keySizeBits: r.key_size_bits === null || r.key_size_bits === undefined ? null : Number(r.key_size_bits),
      validFrom: String(r.valid_from),
      validTo: String(r.valid_to),
      daysRemaining: r.days_remaining === null || r.days_remaining === undefined ? null : Number(r.days_remaining),
      chainVerified: r.chain_verified === null || r.chain_verified === undefined ? null : Number(r.chain_verified) === 1,
      hostnameVerified:
        r.hostname_verified === null || r.hostname_verified === undefined ? null : Number(r.hostname_verified) === 1,
      renewalStatus: r.renewal_status as CertificateAssessmentRecord['renewalStatus'],
      provenance: String(r.provenance),
      assessedAt: String(r.assessed_at),
    };
  }

  private mapEncryptionObservationRow(r: Record<string, unknown>): EncryptionObservationRecord {
    return {
      id: String(r.id),
      inventoryId: r.inventory_id ? String(r.inventory_id) : null,
      assessmentId: r.assessment_id ? String(r.assessment_id) : null,
      observationTitle: String(r.observation_title),
      algorithmClassification: r.algorithm_classification as EncryptionObservationRecord['algorithmClassification'],
      severity: r.severity as SeverityLevel,
      confidence: r.confidence as ConfidenceLevel,
      explanation: String(r.explanation),
      recommendation: String(r.recommendation),
      provenance: String(r.provenance),
      observedAt: String(r.observed_at),
    };
  }

  private mapFindingRow(r: Record<string, unknown>): IdentityPrivacyFindingRecord {
    return {
      id: String(r.id),
      assessmentId: String(r.assessment_id),
      divisionId: Number(r.division_id) as 29 | 30 | 31 | 32,
      divisionName: String(r.division_name),
      findingTitle: String(r.finding_title),
      category: r.category as IdentityPrivacyFindingRecord['category'],
      severity: r.severity as SeverityLevel,
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      riskScore: Number(r.risk_score),
      supportingEvidence: safeJsonParse(String(r.supporting_evidence_json), {}),
      detectionMethod: String(r.detection_method),
      explanation: String(r.explanation),
      recommendedAction: String(r.recommended_action),
      verificationStatus: r.verification_status as VerificationStatus,
      sourceProvenance: String(r.source_provenance),
      limitations: String(r.limitations),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }

  private mapPhase6AssessmentRow(r: Record<string, unknown>): Phase6AssessmentRecord {
    return {
      id: String(r.id),
      assessmentType: String(r.assessment_type),
      targetScope: String(r.target_scope),
      divisionIds: safeJsonParse(String(r.division_ids_json), []),
      permissionId: r.permission_id ? String(r.permission_id) : null,
      actor: String(r.actor),
      status: r.status as Phase6AssessmentRecord['status'],
      overallRiskScore: Number(r.overall_risk_score),
      findingsCount: Number(r.findings_count),
      summary: String(r.summary),
      limitations: safeJsonParse(String(r.limitations_json), []),
      provenance: String(r.provenance),
      startedAt: String(r.started_at),
      completedAt: String(r.completed_at),
    };
  }
}

function outlierSeriesActors(
  actorSeries: Array<[string, number]>,
  outliers: Array<{ index: number; value: number; zScore: number }>,
): string[] {
  return outliers.map((o) => actorSeries[o.index]?.[0]).filter((x): x is string => Boolean(x));
}
