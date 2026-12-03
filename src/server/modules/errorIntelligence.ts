import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { ConfidenceLevel, ErrorDiagnosticRecord } from '../../shared/types.js';
import { DefensiveActionEngine } from '../engines/defensiveActionEngine.js';
import { PermissionAndTrustEngine, safeJsonParse } from '../engines/permissionEngine.js';

export interface DiagnoseErrorInput {
  sourceType: string;
  rawMessage: string;
  statusCode?: number | null;
  actor: string;
}

interface RulePattern {
  id: string;
  classification: string;
  regex: RegExp;
  statusCodes?: number[];
  confidenceScore: number;
  causes: Array<{ cause: string; likelihood: ConfidenceLevel; rationale: string }>;
  actions: Array<{ title: string; riskLevel: 'low' | 'medium' | 'high'; requiresApproval: boolean; steps: string }>;
}

const ERROR_RULES: RulePattern[] = [
  {
    id: 'ERR-TLS-CERT',
    classification: 'TLS / Certificate Trust Failure',
    regex: /CERT_HAS_EXPIRED|ERR_TLS_CERT_ALTNAME_INVALID|UNABLE_TO_VERIFY_LEAF_SIGNATURE|DEPTH_ZERO_SELF_SIGNED_CERT|SSL routines|certificate verify failed/i,
    confidenceScore: 0.84,
    causes: [
      {
        cause: 'Server TLS certificate is expired, self-signed, or missing an intermediate CA chain.',
        likelihood: 'HIGH',
        rationale: 'Error signature matches OpenSSL/Node TLS peer verification rejection codes.',
      },
      {
        cause: 'Requested hostname does not match certificate Subject Alternative Names (SANs).',
        likelihood: 'MEDIUM',
        rationale: 'Common when routing through an unconfigured reverse proxy or CDN origin.',
      },
    ],
    actions: [
      {
        title: 'Inspect certificate chain & renew if expired',
        riskLevel: 'medium',
        requiresApproval: true,
        steps: 'Run EM-SENTINEL Website/TLS assessment against the endpoint, verify fullchain.pem, and renew via ACME/CA if expired.',
      },
    ],
  },
  {
    id: 'ERR-DNS-RES',
    classification: 'DNS Resolution Failure',
    regex: /ENOTFOUND|EAI_AGAIN|NXDOMAIN|SERVFAIL|getaddrinfo/i,
    confidenceScore: 0.82,
    causes: [
      {
        cause: 'Domain name does not exist (NXDOMAIN) or DNS A/AAAA records are not propagated.',
        likelihood: 'HIGH',
        rationale: 'Resolver failed to map hostname to an IP address.',
      },
      {
        cause: 'Temporary recursive DNS resolver outage or egress UDP/53 restriction (EAI_AGAIN).',
        likelihood: 'MEDIUM',
        rationale: 'Transient network or local DNS forwarder failure can trigger EAI_AGAIN.',
      },
    ],
    actions: [
      {
        title: 'Verify authoritative DNS records & local resolver reachability',
        riskLevel: 'low',
        requiresApproval: false,
        steps: 'Check A/AAAA/NS records in Domain & DNS Intelligence and test local resolver latency.',
      },
    ],
  },
  {
    id: 'ERR-HTTP-502-504',
    classification: 'Upstream Gateway / Proxy Error (502/503/504)',
    regex: /\b(502|503|504)\b|Bad Gateway|Gateway Timeout|ECONNREFUSED|ETIMEDOUT|upstream timed out/i,
    statusCodes: [502, 503, 504],
    confidenceScore: 0.74,
    causes: [
      {
        cause: 'Backend application process crashed, restarted, or is not listening on the configured upstream port.',
        likelihood: 'HIGH',
        rationale: 'Reverse proxies return 502/ECONNREFUSED when the upstream socket refuses connections.',
      },
      {
        cause: 'Upstream request exceeded proxy read/connect timeout or connection pool capacity.',
        likelihood: 'MEDIUM',
        rationale: '504 Gateway Timeout indicates the upstream accepted the connection but did not respond in time.',
      },
    ],
    actions: [
      {
        title: 'Inspect upstream service health and proxy timeout thresholds',
        riskLevel: 'medium',
        requiresApproval: true,
        steps: 'Check application process logs, listening port binding, and upstream database latency before restarting workers.',
      },
    ],
  },
  {
    id: 'ERR-HTTP-401-403',
    classification: 'Authentication / Access Control Rejection (401/403)',
    regex: /\b(401|403)\b|Unauthorized|Forbidden|CSRF|invalid signature|jwt expired|permission denied/i,
    statusCodes: [401, 403],
    confidenceScore: 0.78,
    causes: [
      {
        cause: 'Missing, expired, or invalid authentication token / session credential.',
        likelihood: 'HIGH',
        rationale: '401/403 responses commonly stem from token expiry, clock skew, or RBAC role mismatch.',
      },
      {
        cause: 'WAF / reverse-proxy IP or CORS origin policy blocked the request.',
        likelihood: 'MEDIUM',
        rationale: '403 Forbidden can also be generated at the CDN/WAF edge prior to reaching the app.',
      },
    ],
    actions: [
      {
        title: 'Audit auth headers, token expiry, and edge WAF logs',
        riskLevel: 'low',
        requiresApproval: false,
        steps: 'Verify Authorization header presence, server UTC clock synchronization, and CORS origin rules.',
      },
    ],
  },
  {
    id: 'ERR-HTTP-500',
    classification: 'Unhandled Server Application Exception (500)',
    regex: /\b500\b|Internal Server Error|UnhandledPromiseRejection|TypeError:|ReferenceError:|Traceback \(most recent call last\)|SQLITE_ERROR/i,
    statusCodes: [500],
    confidenceScore: 0.68,
    causes: [
      {
        cause: 'Unhandled runtime exception, null dereference, or schema/query mismatch in application code.',
        likelihood: 'HIGH',
        rationale: '500/stack-trace signals an unhandled backend failure; exact root cause requires inspecting the stack frame.',
      },
      {
        cause: 'Missing required environment variable or downstream database lock/constraint failure.',
        likelihood: 'MEDIUM',
        rationale: 'Configuration drift frequently triggers uncaught startup or query errors.',
      },
    ],
    actions: [
      {
        title: 'Capture sanitized stack trace and verify database/env configuration',
        riskLevel: 'medium',
        requiresApproval: true,
        steps: 'Check server exception line number, validate required environment variables, and ensure safe error responses without stack leakage.',
      },
    ],
  },
  {
    id: 'ERR-DEP-MODULE',
    classification: 'Software Dependency / Module Resolution Error',
    regex: /Cannot find module|ERR_MODULE_NOT_FOUND|ModuleNotFoundError|ERESOLVE|peer dependency/i,
    confidenceScore: 0.85,
    causes: [
      {
        cause: 'Required package is missing from node_modules / virtual environment or lockfile is out of sync.',
        likelihood: 'HIGH',
        rationale: 'Module loader could not locate the imported package path.',
      },
      {
        cause: 'Incompatible peer dependency version conflict during install.',
        likelihood: 'MEDIUM',
        rationale: 'ERESOLVE indicates conflicting semver requirements in the dependency graph.',
      },
    ],
    actions: [
      {
        title: 'Verify lockfile integrity and reinstall dependencies cleanly',
        riskLevel: 'low',
        requiresApproval: true,
        steps: 'Compare package.json with lockfile, run dependency audit, and install missing package cleanly.',
      },
    ],
  },
];

export class ErrorIntelligenceModule {
  private readonly actions: DefensiveActionEngine;

  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {
    this.actions = new DefensiveActionEngine(db, permissions);
  }

  diagnose(input: DiagnoseErrorInput): ErrorDiagnosticRecord {
    const id = `ERR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const createdAt = new Date().toISOString();
    const text = input.rawMessage.trim();

    let matchedRule: RulePattern | null = null;
    for (const rule of ERROR_RULES) {
      const regexMatch = rule.regex.test(text);
      const statusMatch =
        input.statusCode != null && rule.statusCodes?.includes(input.statusCode);
      if (regexMatch || statusMatch) {
        matchedRule = rule;
        break;
      }
    }

    const classification = matchedRule
      ? matchedRule.classification
      : 'Unclassified Diagnostic Signal';
    const confidenceScore = matchedRule ? matchedRule.confidenceScore : 0.42;
    const confidenceLevel: ConfidenceLevel =
      confidenceScore >= 0.8 ? 'HIGH' : confidenceScore >= 0.5 ? 'MEDIUM' : 'LOW';

    const possibleCauses = matchedRule
      ? matchedRule.causes
      : [
          {
            cause: 'Insufficient deterministic signature in the supplied error message to isolate a single subsystem.',
            likelihood: 'LOW' as ConfidenceLevel,
            rationale:
              'EM-SENTINEL avoids claiming a proven root cause when supplied evidence does not match a verified diagnostic rule.',
          },
        ];

    const recommendedActions = matchedRule
      ? matchedRule.actions
      : [
          {
            title: 'Collect full context logs and correlation ID',
            riskLevel: 'low' as const,
            requiresApproval: false,
            steps: 'Gather surrounding 20 log lines, HTTP status code, and recent deployment/config changes.',
          },
        ];

    const supportingEvidence = {
      sourceType: input.sourceType,
      statusCode: input.statusCode ?? null,
      matchedRuleId: matchedRule?.id ?? null,
      messageLength: text.length,
      extractedTokens: extractDiagnosticTokens(text),
      epistemicNote:
        'Causes listed are ranked hypotheses supported by the supplied error text, not proof of root cause without runtime verification.',
    };

    this.db
      .prepare(
        `INSERT INTO error_diagnostics
         (id, source_type, raw_message, status_code, classification, possible_causes_json, supporting_evidence_json, confidence_level, confidence_score, recommended_actions_json, approval_status, verification_status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 'unverified', ?)`,
      )
      .run(
        id,
        input.sourceType,
        text.slice(0, 4000),
        input.statusCode ?? null,
        classification,
        JSON.stringify(possibleCauses),
        JSON.stringify(supportingEvidence),
        confidenceLevel,
        confidenceScore,
        JSON.stringify(recommendedActions),
        createdAt,
      );

    // Queue approval-gated defensive actions for consequential recommendations
    for (const act of recommendedActions) {
      if (act.requiresApproval) {
        this.actions.proposeAction({
          diagnosticId: id,
          title: act.title,
          actionType: 'error_remediation',
          commandOrGuidance: act.steps,
          riskLevel: act.riskLevel,
        });
      }
    }

    this.permissions.logAudit({
      actor: input.actor,
      action: 'error_intelligence.diagnosed',
      resourceType: 'error_diagnostic',
      resourceId: id,
      scopeId: null,
      outcome: 'completed',
      details: { classification, confidenceScore, sourceType: input.sourceType },
    });

    return {
      id,
      sourceType: input.sourceType,
      rawMessage: text.slice(0, 4000),
      statusCode: input.statusCode ?? null,
      classification,
      possibleCauses,
      supportingEvidence,
      confidenceLevel,
      confidenceScore,
      recommendedActions,
      approvalStatus: 'pending',
      verificationStatus: 'unverified',
      createdAt,
    };
  }

  updateVerification(id: string, status: 'resolved' | 'persisting', actor: string): ErrorDiagnosticRecord | null {
    const res = this.db
      .prepare('UPDATE error_diagnostics SET verification_status = ? WHERE id = ?')
      .run(status, id);
    if (res.changes === 0) return null;

    this.permissions.logAudit({
      actor,
      action: 'error_intelligence.verification_updated',
      resourceType: 'error_diagnostic',
      resourceId: id,
      scopeId: null,
      outcome: 'completed',
      details: { verificationStatus: status },
    });
    return this.getById(id);
  }

  getById(id: string): ErrorDiagnosticRecord | null {
    const row = this.db
      .prepare('SELECT * FROM error_diagnostics WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.mapRow(row) : null;
  }

  list(limit = 100): ErrorDiagnosticRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM error_diagnostics ORDER BY created_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRow(r));
  }

  private mapRow(r: Record<string, unknown>): ErrorDiagnosticRecord {
    return {
      id: String(r.id),
      sourceType: String(r.source_type),
      rawMessage: String(r.raw_message),
      statusCode: r.status_code != null ? Number(r.status_code) : null,
      classification: String(r.classification),
      possibleCauses: safeJsonParse(String(r.possible_causes_json), []),
      supportingEvidence: safeJsonParse(String(r.supporting_evidence_json), {}),
      confidenceLevel: r.confidence_level as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      recommendedActions: safeJsonParse(String(r.recommended_actions_json), []),
      approvalStatus: r.approval_status as ErrorDiagnosticRecord['approvalStatus'],
      verificationStatus: r.verification_status as ErrorDiagnosticRecord['verificationStatus'],
      createdAt: String(r.created_at),
    };
  }
}

function extractDiagnosticTokens(text: string): string[] {
  const matches = text.match(/\b(?:[A-Z_]{4,}|(?:4|5)\d{2}|ERR_[A-Z0-9_]+|TLSv1(?:\.\d)?)\b/g);
  return [...new Set(matches || [])].slice(0, 12);
}
