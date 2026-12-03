import crypto from 'node:crypto';
import type {
  DeviceConnectorSummary,
  DeviceOperationDescriptor,
  DeviceOperationId,
  DevicePlatform,
  LocalAgentPairingRecord,
} from '../../shared/types.js';
import { WINDOWS_OPERATION_CATALOG } from '../../agent/windows/types.js';

export interface DeviceOperationExecutionContext {
  pairing: LocalAgentPairingRecord;
  operationId: DeviceOperationId;
  bearerToken?: string;
  limit?: number;
  timeoutMs?: number;
  origin?: string;
}

export interface DeviceOperationExecutionResult {
  ok: boolean;
  status: 'completed' | 'denied' | 'agent_required' | 'unavailable' | 'error';
  data: Record<string, unknown> | null;
  error?: string;
  durationMs: number;
}

export interface DeviceAgentConnector {
  readonly platform: DevicePlatform;
  getOperationCatalog(): DeviceOperationDescriptor[];
  getSummary(pairing?: LocalAgentPairingRecord | null, agentHostTested?: boolean): DeviceConnectorSummary;
  executeOperation(ctx: DeviceOperationExecutionContext): Promise<DeviceOperationExecutionResult>;
}

/**
 * Ensures device agent URLs strictly target localhost / 127.0.0.1 loopback only (anti-SSRF).
 */
export function validateLoopbackAgentUrl(rawUrl: string): { valid: boolean; normalizedUrl?: string; reason?: string } {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, reason: 'Local Agent URL must use http:// or https://.' };
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
      return {
        valid: false,
        reason: `Security policy: local agent must bind to loopback (127.0.0.1 / localhost), rejected "${host}".`,
      };
    }
    return { valid: true, normalizedUrl: parsed.origin };
  } catch {
    return { valid: false, reason: 'Malformed Local Agent URL.' };
  }
}

export class WindowsAgentConnector implements DeviceAgentConnector {
  readonly platform: DevicePlatform = 'windows';

  getOperationCatalog(): DeviceOperationDescriptor[] {
    return WINDOWS_OPERATION_CATALOG;
  }

  getSummary(pairing?: LocalAgentPairingRecord | null, agentHostTested = false): DeviceConnectorSummary {
    const isWindowsPairing = pairing?.platform === 'windows';
    const paired = Boolean(isWindowsPairing && pairing?.status !== 'revoked');
    const connected = Boolean(isWindowsPairing && pairing?.status === 'paired_connected');

    return {
      platform: 'windows',
      connectorName: 'Windows Local Companion Agent (127.0.0.1)',
      status: connected ? 'IMPLEMENTED' : 'REQUIRES_AGENT',
      paired,
      connected,
      agentHostTested,
      supportedOperations: WINDOWS_OPERATION_CATALOG.map((o) => o.operationId),
      unavailableOperations: ['Arbitrary command execution (prohibited)', 'Credential / document / key extraction (prohibited)'],
      notes: connected
        ? 'Connected over authenticated 127.0.0.1 loopback channel with fixed read-only diagnostic whitelist.'
        : 'Windows Local Agent connector is implemented; pair a running local Windows agent on 127.0.0.1 to execute read-only endpoint inspections.',
    };
  }

  async pairWithAgent(params: {
    agentUrl: string;
    pairingSecret: string;
    deviceLabel: string;
    actor: string;
    approvedOperations: DeviceOperationId[];
    origin?: string;
    timeoutMs?: number;
  }): Promise<{
    pairingId: string;
    sessionToken: string;
    expiresAt: string;
    approvedOperations: DeviceOperationId[];
    windowsHostRuntime: boolean;
  }> {
    const urlCheck = validateLoopbackAgentUrl(params.agentUrl);
    if (!urlCheck.valid || !urlCheck.normalizedUrl) {
      throw new Error(urlCheck.reason);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(Math.max(params.timeoutMs ?? 4000, 500), 10_000));
    try {
      const resp = await fetch(`${urlCheck.normalizedUrl}/agent/v1/pair`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: params.origin || 'http://127.0.0.1:3000',
        },
        body: JSON.stringify({
          pairingSecret: params.pairingSecret,
          deviceLabel: params.deviceLabel,
          actor: params.actor,
          approvedOperations: params.approvedOperations,
        }),
        signal: controller.signal,
      });

      const body = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      if (!resp.ok) {
        throw new Error(String(body.error || `Agent pairing failed (${resp.status})`));
      }

      return {
        pairingId: String(body.pairingId),
        sessionToken: String(body.sessionToken),
        expiresAt: String(body.expiresAt),
        approvedOperations: (body.approvedOperations as DeviceOperationId[]) || params.approvedOperations,
        windowsHostRuntime: Boolean(body.windowsHostRuntime),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async notifyAgentLifecycle(params: {
    agentUrl: string;
    action: 'disconnect' | 'revoke';
    bearerToken: string;
    origin?: string;
  }): Promise<void> {
    const urlCheck = validateLoopbackAgentUrl(params.agentUrl);
    if (!urlCheck.valid || !urlCheck.normalizedUrl) return;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      await fetch(`${urlCheck.normalizedUrl}/agent/v1/${params.action}`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${params.bearerToken}`,
          Origin: params.origin || 'http://127.0.0.1:3000',
        },
        signal: controller.signal,
      });
    } catch {
      // Agent may already be stopped cleanly; server still revokes local pairing state
    } finally {
      clearTimeout(timer);
    }
  }

  async executeOperation(ctx: DeviceOperationExecutionContext): Promise<DeviceOperationExecutionResult> {
    const start = Date.now();
    if (ctx.pairing.status !== 'paired_connected') {
      return {
        ok: false,
        status: 'agent_required',
        data: null,
        error: `Windows pairing is currently "${ctx.pairing.status}". Re-pair or reconnect the local agent.`,
        durationMs: Date.now() - start,
      };
    }

    if (!ctx.pairing.approvedOperations.includes(ctx.operationId)) {
      return {
        ok: false,
        status: 'denied',
        data: null,
        error: `Operation "${ctx.operationId}" is not approved in pairing "${ctx.pairing.id}".`,
        durationMs: Date.now() - start,
      };
    }

    if (!ctx.bearerToken) {
      return {
        ok: false,
        status: 'agent_required',
        data: null,
        error: 'Ephemeral session token is unavailable (expired or server restarted). Re-pair the Windows Local Agent.',
        durationMs: Date.now() - start,
      };
    }

    const urlCheck = validateLoopbackAgentUrl(ctx.pairing.agentUrl);
    if (!urlCheck.valid || !urlCheck.normalizedUrl) {
      return {
        ok: false,
        status: 'denied',
        data: null,
        error: urlCheck.reason,
        durationMs: Date.now() - start,
      };
    }

    const timeout = Math.min(Math.max(ctx.timeoutMs ?? 6000, 500), 15_000);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);

    try {
      const resp = await fetch(`${urlCheck.normalizedUrl}/agent/v1/execute`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${ctx.bearerToken}`,
          Origin: ctx.origin || 'http://127.0.0.1:3000',
        },
        body: JSON.stringify({
          operationId: ctx.operationId,
          params: ctx.limit ? { limit: ctx.limit } : {},
        }),
        signal: controller.signal,
      });

      const body = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      if (!resp.ok) {
        return {
          ok: false,
          status: resp.status === 401 || resp.status === 403 ? 'denied' : 'error',
          data: null,
          error: String(body.error || `Agent returned status ${resp.status}`),
          durationMs: Date.now() - start,
        };
      }

      return {
        ok: true,
        status: 'completed',
        data: (body.data as Record<string, unknown>) || {},
        durationMs: Date.now() - start,
      };
    } catch (err) {
      const msg = err instanceof Error && err.name === 'AbortError'
        ? `Operation "${ctx.operationId}" timed out after ${timeout}ms waiting for Windows Local Agent.`
        : err instanceof Error
          ? err.message
          : 'Failed to contact Windows Local Agent.';
      return {
        ok: false,
        status: 'error',
        data: null,
        error: msg,
        durationMs: Date.now() - start,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

export class LinuxAgentConnector implements DeviceAgentConnector {
  readonly platform: DevicePlatform = 'linux';

  getOperationCatalog(): DeviceOperationDescriptor[] {
    return WINDOWS_OPERATION_CATALOG;
  }

  getSummary(): DeviceConnectorSummary {
    return {
      platform: 'linux',
      connectorName: 'Linux Endpoint Agent Connector (Shared Contract)',
      status: 'REQUIRES_AGENT',
      paired: false,
      connected: false,
      agentHostTested: false,
      supportedOperations: [],
      unavailableOperations: [
        'systemd / auditd / AppArmor / SELinux endpoint posture agent (planned for next phase)',
        'Linux package & startup unit inventory agent',
      ],
      notes:
        'Shared DeviceAgentConnector contract is prepared for Linux; live Linux endpoint agent is not yet implemented and never pretended operational.',
    };
  }

  async executeOperation(ctx: DeviceOperationExecutionContext): Promise<DeviceOperationExecutionResult> {
    return {
      ok: false,
      status: 'agent_required',
      data: null,
      error: `Linux Endpoint Agent for "${ctx.operationId}" is not implemented in Phase 4 (Windows Local Agent is the active Phase 4 implementation).`,
      durationMs: 0,
    };
  }
}

export class MacOSAgentConnector implements DeviceAgentConnector {
  readonly platform: DevicePlatform = 'macos';

  getOperationCatalog(): DeviceOperationDescriptor[] {
    return WINDOWS_OPERATION_CATALOG;
  }

  getSummary(): DeviceConnectorSummary {
    return {
      platform: 'macos',
      connectorName: 'macOS Endpoint Agent Connector (Shared Contract)',
      status: 'PLANNED',
      paired: false,
      connected: false,
      agentHostTested: false,
      supportedOperations: [],
      unavailableOperations: [
        'SIP, Gatekeeper, FileVault, LaunchAgents/LaunchDaemons agent (planned)',
      ],
      notes:
        'Shared DeviceAgentConnector contract is prepared for macOS; macOS companion agent is PLANNED and not yet implemented or tested.',
    };
  }

  async executeOperation(ctx: DeviceOperationExecutionContext): Promise<DeviceOperationExecutionResult> {
    return {
      ok: false,
      status: 'unavailable',
      data: null,
      error: `macOS Endpoint Agent for "${ctx.operationId}" is PLANNED and not yet implemented.`,
      durationMs: 0,
    };
  }
}

export class DeviceConnectorRegistry {
  readonly windows = new WindowsAgentConnector();
  readonly linux = new LinuxAgentConnector();
  readonly macos = new MacOSAgentConnector();

  getConnector(platform: DevicePlatform): DeviceAgentConnector {
    if (platform === 'windows') return this.windows;
    if (platform === 'linux') return this.linux;
    return this.macos;
  }

  getAllSummaries(activePairing?: LocalAgentPairingRecord | null, windowsHostTested = false): DeviceConnectorSummary[] {
    return [
      this.windows.getSummary(activePairing, windowsHostTested),
      this.linux.getSummary(),
      this.macos.getSummary(),
    ];
  }
}

export function hashAgentToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}
