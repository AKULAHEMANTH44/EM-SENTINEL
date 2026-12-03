import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import type { DatabaseSync } from 'node:sqlite';
import type { AssessmentMode, AuditLogRecord, PermissionScopeRecord } from '../../shared/types.js';

export interface TargetValidationResult {
  allowed: boolean;
  reason: string;
  normalizedUrl?: string;
  hostname?: string;
  port?: number;
  resolvedAddresses?: string[];
}

export interface ScopeRequest {
  assetId?: string | null;
  targetPattern: string;
  assessmentMode: AssessmentMode;
  consentGrantedBy: string;
  consentText: string;
  scopeNotes: string;
  ttlHours?: number;
}

const RATE_LIMIT_WINDOW_MS = 60_000;
const recentRequestsByActor = new Map<string, number[]>();

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.trim().toLowerCase();
  if (!cleaned) return true;

  // Handle IPv4-mapped IPv6 addresses in dotted (::ffff:127.0.0.1) or hex (::ffff:7f00:1) form
  if (cleaned.startsWith('::ffff:')) {
    const rest = cleaned.slice(7);
    if (net.isIPv4(rest)) {
      return isPrivateOrReservedIpv4(rest);
    }
    const hexMatch = rest.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMatch) {
      const hi = Number.parseInt(hexMatch[1], 16);
      const lo = Number.parseInt(hexMatch[2], 16);
      const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrReservedIpv4(dotted);
    }
  }

  if (net.isIPv4(cleaned)) {
    return isPrivateOrReservedIpv4(cleaned);
  }
  if (net.isIPv6(cleaned)) {
    return isPrivateOrReservedIpv6(cleaned);
  }
  return true;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number(p));
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr4(ipInt: number, base: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(base);
  const mask = prefixLen === 0 ? 0 : (~((1 << (32 - prefixLen)) - 1)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  const blockedCidrs: Array<[string, number]> = [
    ['0.0.0.0', 8],       // Current network
    ['10.0.0.0', 8],      // RFC1918 Private
    ['100.64.0.0', 10],   // Carrier-grade NAT (RFC6598)
    ['127.0.0.0', 8],     // Loopback
    ['169.254.0.0', 16],  // Link-local & cloud metadata (169.254.169.254)
    ['172.16.0.0', 12],   // RFC1918 Private
    ['192.0.0.0', 24],    // IETF Protocol Assignments
    ['192.0.2.0', 24],    // TEST-NET-1
    ['192.168.0.0', 16],  // RFC1918 Private
    ['198.18.0.0', 15],   // Benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24],  // TEST-NET-3
    ['224.0.0.0', 4],     // Multicast
    ['240.0.0.0', 4],     // Reserved / Broadcast
  ];
  return blockedCidrs.some(([base, prefix]) => inCidr4(n, base, prefix));
}

function isPrivateOrReservedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase();
  if (
    normalized === '::' ||
    normalized === '::1' ||
    normalized.startsWith('fe80:') || // Link-local
    normalized.startsWith('fc') ||    // Unique local fc00::/7
    normalized.startsWith('fd') ||    // Unique local fc00::/7
    normalized.startsWith('ff') ||    // Multicast
    normalized.startsWith('2001:db8:') // Documentation
  ) {
    return true;
  }
  return false;
}

export async function validateSafeExternalTarget(
  rawInput: string,
  options?: { skipDnsLookup?: boolean },
): Promise<TargetValidationResult> {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { allowed: false, reason: 'Target URL or domain is required.' };
  }

  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    if (candidate.includes('://') || /^[a-z][a-z0-9+.-]*:(?!\d+(?:[/?#]|$))/i.test(candidate)) {
      return { allowed: false, reason: 'Only http:// and https:// schemes are permitted.' };
    }
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { allowed: false, reason: 'Malformed target URL.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: `Disallowed URI scheme: ${parsed.protocol}` };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'Embedded URL credentials are not permitted.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal'
  ) {
    return {
      allowed: false,
      reason: `Blocked internal or reserved hostname "${hostname}" under SSRF protection policy.`,
    };
  }

  const port = parsed.port
    ? Number(parsed.port)
    : parsed.protocol === 'https:'
      ? 443
      : 80;

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { allowed: false, reason: 'Invalid port number.' };
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      return {
        allowed: false,
        reason: `Blocked private, loopback, or link-local IP address "${hostname}" under SSRF policy.`,
      };
    }
    return {
      allowed: true,
      reason: 'Validated public IP target.',
      normalizedUrl: parsed.toString(),
      hostname,
      port,
      resolvedAddresses: [hostname],
    };
  }

  if (options?.skipDnsLookup) {
    return {
      allowed: true,
      reason: 'Syntax validated (DNS lookup deferred).',
      normalizedUrl: parsed.toString(),
      hostname,
      port,
    };
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    if (!records.length) {
      return { allowed: false, reason: `Hostname "${hostname}" did not resolve to any IP address.` };
    }
    const blocked = records.find((r) => isPrivateOrReservedIp(r.address));
    if (blocked) {
      return {
        allowed: false,
        reason: `DNS resolution for "${hostname}" returned non-public IP (${blocked.address}); blocked by SSRF policy.`,
      };
    }
    return {
      allowed: true,
      reason: 'Target resolved exclusively to public unicast addresses.',
      normalizedUrl: parsed.toString(),
      hostname,
      port,
      resolvedAddresses: records.map((r) => r.address),
    };
  } catch (err) {
    return {
      allowed: false,
      reason: `DNS lookup failed for "${hostname}": ${err instanceof Error ? err.message : 'Unknown DNS error'}`,
    };
  }
}

export class PermissionAndTrustEngine {
  constructor(private readonly db: DatabaseSync) {}

  checkRateLimit(actor: string, maxPerMinute = 20): { allowed: boolean; remaining: number } {
    const now = Date.now();
    const existing = (recentRequestsByActor.get(actor) || []).filter(
      (t) => now - t < RATE_LIMIT_WINDOW_MS,
    );
    if (existing.length >= maxPerMinute) {
      recentRequestsByActor.set(actor, existing);
      return { allowed: false, remaining: 0 };
    }
    existing.push(now);
    recentRequestsByActor.set(actor, existing);
    return { allowed: true, remaining: maxPerMinute - existing.length };
  }

  grantScope(req: ScopeRequest): PermissionScopeRecord {
    const id = `SCP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date();
    const ttl = Math.min(Math.max(req.ttlHours ?? 24, 1), 720);
    const expiresAt = new Date(now.getTime() + ttl * 3600_000).toISOString();
    const createdAt = now.toISOString();

    this.db
      .prepare(
        `INSERT INTO permissions_scope
         (id, asset_id, target_pattern, assessment_mode, consent_granted_by, consent_text, scope_notes, expires_at, revoked, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      )
      .run(
        id,
        req.assetId ?? null,
        req.targetPattern.trim(),
        req.assessmentMode,
        req.consentGrantedBy.trim(),
        req.consentText.trim(),
        req.scopeNotes.trim(),
        expiresAt,
        createdAt,
      );

    this.logAudit({
      actor: req.consentGrantedBy,
      action: 'permission_scope.granted',
      resourceType: 'permission_scope',
      resourceId: id,
      scopeId: id,
      outcome: 'allowed',
      details: {
        targetPattern: req.targetPattern,
        assessmentMode: req.assessmentMode,
        expiresAt,
      },
    });

    return {
      id,
      assetId: req.assetId ?? null,
      targetPattern: req.targetPattern.trim(),
      assessmentMode: req.assessmentMode,
      consentGrantedBy: req.consentGrantedBy.trim(),
      consentText: req.consentText.trim(),
      scopeNotes: req.scopeNotes.trim(),
      expiresAt,
      revoked: false,
      createdAt,
    };
  }

  verifyScopeForTarget(
    permissionId: string,
    target: string,
    requestedMode: AssessmentMode,
    actor: string,
  ): { valid: boolean; reason: string; scope?: PermissionScopeRecord } {
    const row = this.db
      .prepare('SELECT * FROM permissions_scope WHERE id = ?')
      .get(permissionId) as Record<string, unknown> | undefined;

    if (!row) {
      this.logAudit({
        actor,
        action: 'permission_scope.verify',
        resourceType: 'permission_scope',
        resourceId: permissionId || 'missing',
        scopeId: null,
        outcome: 'denied',
        details: { target, reason: 'Permission scope record not found' },
      });
      return { valid: false, reason: 'Authorised consent scope record not found.' };
    }

    const scope: PermissionScopeRecord = {
      id: String(row.id),
      assetId: row.asset_id ? String(row.asset_id) : null,
      targetPattern: String(row.target_pattern),
      assessmentMode: row.assessment_mode as AssessmentMode,
      consentGrantedBy: String(row.consent_granted_by),
      consentText: String(row.consent_text),
      scopeNotes: String(row.scope_notes),
      expiresAt: String(row.expires_at),
      revoked: Boolean(row.revoked),
      createdAt: String(row.created_at),
    };

    if (scope.revoked) {
      this.logAudit({
        actor,
        action: 'permission_scope.verify',
        resourceType: 'permission_scope',
        resourceId: scope.id,
        scopeId: scope.id,
        outcome: 'denied',
        details: { target, reason: 'Scope revoked' },
      });
      return { valid: false, reason: 'Permission scope has been revoked.' };
    }

    if (new Date(scope.expiresAt).getTime() <= Date.now()) {
      this.logAudit({
        actor,
        action: 'permission_scope.verify',
        resourceType: 'permission_scope',
        resourceId: scope.id,
        scopeId: scope.id,
        outcome: 'denied',
        details: { target, reason: 'Scope expired' },
      });
      return { valid: false, reason: 'Permission scope has expired. Renew consent before proceeding.' };
    }

    if (requestedMode === 'authorised_active' && scope.assessmentMode !== 'authorised_active') {
      this.logAudit({
        actor,
        action: 'permission_scope.verify',
        resourceType: 'permission_scope',
        resourceId: scope.id,
        scopeId: scope.id,
        outcome: 'denied',
        details: { target, reason: 'Active mode requested on passive-only scope' },
      });
      return { valid: false, reason: 'Active checks require explicit authorised_active scope.' };
    }

    const normalizedScopeHost = extractHost(scope.targetPattern);
    const normalizedTargetHost = extractHost(target);
    if (!normalizedScopeHost || !normalizedTargetHost || normalizedScopeHost !== normalizedTargetHost) {
      this.logAudit({
        actor,
        action: 'permission_scope.verify',
        resourceType: 'permission_scope',
        resourceId: scope.id,
        scopeId: scope.id,
        outcome: 'denied',
        details: {
          target,
          expectedHost: normalizedScopeHost,
          actualHost: normalizedTargetHost,
          reason: 'Target outside authorised scope',
        },
      });
      return {
        valid: false,
        reason: `Target "${normalizedTargetHost || target}" does not match authorised scope "${normalizedScopeHost}".`,
      };
    }

    return { valid: true, reason: 'Consent scope verified.', scope };
  }

  revokeScope(scopeId: string, actor: string): boolean {
    const res = this.db.prepare('UPDATE permissions_scope SET revoked = 1 WHERE id = ?').run(scopeId);
    if (res.changes > 0) {
      this.logAudit({
        actor,
        action: 'permission_scope.revoked',
        resourceType: 'permission_scope',
        resourceId: scopeId,
        scopeId,
        outcome: 'completed',
        details: {},
      });
      return true;
    }
    return false;
  }

  listScopes(): PermissionScopeRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM permissions_scope ORDER BY created_at DESC LIMIT 100')
      .all() as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      id: String(row.id),
      assetId: row.asset_id ? String(row.asset_id) : null,
      targetPattern: String(row.target_pattern),
      assessmentMode: row.assessment_mode as AssessmentMode,
      consentGrantedBy: String(row.consent_granted_by),
      consentText: String(row.consent_text),
      scopeNotes: String(row.scope_notes),
      expiresAt: String(row.expires_at),
      revoked: Boolean(row.revoked),
      createdAt: String(row.created_at),
    }));
  }

  logAudit(entry: Omit<AuditLogRecord, 'id' | 'timestamp'>): AuditLogRecord {
    const id = `AUD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const timestamp = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO audit_logs (id, actor, action, resource_type, resource_id, scope_id, outcome, details_json, timestamp)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        entry.actor,
        entry.action,
        entry.resourceType,
        entry.resourceId,
        entry.scopeId,
        entry.outcome,
        JSON.stringify(entry.details ?? {}),
        timestamp,
      );
    return { id, ...entry, timestamp };
  }

  listAuditLogs(limit = 150): AuditLogRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      actor: String(r.actor),
      action: String(r.action),
      resourceType: String(r.resource_type),
      resourceId: String(r.resource_id),
      scopeId: r.scope_id ? String(r.scope_id) : null,
      outcome: r.outcome as AuditLogRecord['outcome'],
      details: safeJsonParse(String(r.details_json), {}),
      timestamp: String(r.timestamp),
    }));
  }
}

function extractHost(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed) return '';
  try {
    const u = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`);
    return u.hostname.toLowerCase();
  } catch {
    return trimmed.split('/')[0].split(':')[0];
  }
}

export function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}
