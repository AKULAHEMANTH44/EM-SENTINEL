import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { DefensiveActionRecord } from '../../shared/types.js';
import { PermissionAndTrustEngine, safeJsonParse } from './permissionEngine.js';

export interface CreateDefensiveActionInput {
  findingId?: string | null;
  diagnosticId?: string | null;
  title: string;
  actionType: string;
  commandOrGuidance: string;
  riskLevel: 'low' | 'medium' | 'high';
}

export class DefensiveActionEngine {
  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {}

  proposeAction(input: CreateDefensiveActionInput): DefensiveActionRecord {
    const id = `ACT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const createdAt = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO defensive_actions
         (id, finding_id, diagnostic_id, title, action_type, command_or_guidance, risk_level, approval_status, approved_by, approved_at, execution_result_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_approval', NULL, NULL, NULL, ?)`,
      )
      .run(
        id,
        input.findingId ?? null,
        input.diagnosticId ?? null,
        input.title,
        input.actionType,
        input.commandOrGuidance,
        input.riskLevel,
        createdAt,
      );

    return {
      id,
      findingId: input.findingId ?? null,
      diagnosticId: input.diagnosticId ?? null,
      title: input.title,
      actionType: input.actionType,
      commandOrGuidance: input.commandOrGuidance,
      riskLevel: input.riskLevel,
      approvalStatus: 'pending_approval',
      approvedBy: null,
      approvedAt: null,
      executionResult: null,
      createdAt,
    };
  }

  approveAction(actionId: string, actor: string, decision: 'approved' | 'rejected'): DefensiveActionRecord | null {
    const existing = this.getAction(actionId);
    if (!existing) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE defensive_actions
         SET approval_status = ?, approved_by = ?, approved_at = ?
         WHERE id = ?`,
      )
      .run(decision, actor, now, actionId);

    this.permissions.logAudit({
      actor,
      action: `defensive_action.${decision}`,
      resourceType: 'defensive_action',
      resourceId: actionId,
      scopeId: null,
      outcome: decision === 'approved' ? 'allowed' : 'denied',
      details: { title: existing.title, riskLevel: existing.riskLevel },
    });

    return this.getAction(actionId);
  }

  recordExecutionVerification(
    actionId: string,
    actor: string,
    verified: boolean,
    notes: string,
  ): DefensiveActionRecord | null {
    const existing = this.getAction(actionId);
    if (!existing) return null;
    if (existing.approvalStatus !== 'approved' && existing.approvalStatus !== 'executed') {
      throw new Error('Consequential defensive action cannot be executed or verified before explicit operator approval.');
    }

    const nextStatus = verified ? 'verified' : 'executed';
    const result = {
      verified,
      notes,
      verifiedBy: actor,
      verifiedAt: new Date().toISOString(),
    };

    this.db
      .prepare(
        `UPDATE defensive_actions
         SET approval_status = ?, execution_result_json = ?
         WHERE id = ?`,
      )
      .run(nextStatus, JSON.stringify(result), actionId);

    if (verified && existing.findingId) {
      this.db
        .prepare(`UPDATE findings SET verification_status = 'remediated', updated_at = ? WHERE id = ?`)
        .run(new Date().toISOString(), existing.findingId);
    }

    if (verified && existing.diagnosticId) {
      this.db
        .prepare(`UPDATE error_diagnostics SET verification_status = 'resolved' WHERE id = ?`)
        .run(existing.diagnosticId);
    }

    this.permissions.logAudit({
      actor,
      action: verified ? 'defensive_action.verified' : 'defensive_action.executed',
      resourceType: 'defensive_action',
      resourceId: actionId,
      scopeId: null,
      outcome: 'completed',
      details: result,
    });

    return this.getAction(actionId);
  }

  getAction(id: string): DefensiveActionRecord | null {
    const row = this.db.prepare('SELECT * FROM defensive_actions WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapRow(row) : null;
  }

  listActions(): DefensiveActionRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM defensive_actions ORDER BY created_at DESC LIMIT 150')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRow(r));
  }

  private mapRow(r: Record<string, unknown>): DefensiveActionRecord {
    return {
      id: String(r.id),
      findingId: r.finding_id ? String(r.finding_id) : null,
      diagnosticId: r.diagnostic_id ? String(r.diagnostic_id) : null,
      title: String(r.title),
      actionType: String(r.action_type),
      commandOrGuidance: String(r.command_or_guidance),
      riskLevel: r.risk_level as DefensiveActionRecord['riskLevel'],
      approvalStatus: r.approval_status as DefensiveActionRecord['approvalStatus'],
      approvedBy: r.approved_by ? String(r.approved_by) : null,
      approvedAt: r.approved_at ? String(r.approved_at) : null,
      executionResult: r.execution_result_json
        ? safeJsonParse(String(r.execution_result_json), null)
        : null,
      createdAt: String(r.created_at),
    };
  }
}
