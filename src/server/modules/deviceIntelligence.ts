import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type {
  CapabilityStatus,
  ConfidenceLevel,
  DeviceAssessmentRecord,
  DeviceCapabilityStatusItem,
  DeviceFindingRecord,
  DeviceHealthObservation,
  DeviceInventoryRecord,
  DeviceOperationDescriptor,
  DeviceOperationId,
  DevicePlatform,
  DeviceProcessObservation,
  DeviceSecurityPostureRecord,
  DeviceSecurityReport,
  DeviceSoftwareItem,
  DeviceStartupObservation,
  DeviceStatusSummary,
  LocalAgentAuditEventRecord,
  LocalAgentPairingRecord,
  SeverityLevel,
  VerificationStatus,
} from '../../shared/types.js';
import type {
  RawDeviceHealthPayload,
  RawDeviceInventoryPayload,
  RawProcessesPayload,
  RawSecurityPosturePayload,
  RawSoftwarePayload,
  RawStartupPayload,
} from '../../agent/windows/types.js';
import { WINDOWS_OPERATION_CATALOG } from '../../agent/windows/types.js';
import { DefensiveActionEngine } from '../engines/defensiveActionEngine.js';
import { DigitalRealityEngine } from '../engines/digitalRealityEngine.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import { LocalAiEngine } from '../engines/localAiEngine.js';
import { PermissionAndTrustEngine, safeJsonParse } from '../engines/permissionEngine.js';
import { ReasoningEngine } from '../engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';
import {
  DeviceConnectorRegistry,
  hashAgentToken,
  validateLoopbackAgentUrl,
} from './deviceAgentConnector.js';

export interface PairWindowsAgentInput {
  deviceLabel: string;
  agentUrl: string;
  pairingSecret: string;
  approvedOperations: DeviceOperationId[];
  actor: string;
  consentText: string;
  ttlHours?: number;
  origin?: string;
}

export interface RunDeviceAssessmentInput {
  pairingId?: string;
  operations?: DeviceOperationId[];
  processLimit?: number;
  softwareLimit?: number;
  timeoutMs?: number;
  actor: string;
  origin?: string;
  rateLimitPerMinute?: number;
}

export class DeviceIntelligenceModule {
  readonly connectorRegistry = new DeviceConnectorRegistry();
  private readonly reality: DigitalRealityEngine;
  private readonly localAi: LocalAiEngine;
  private readonly evidence: EvidenceIntelligenceEngine;
  private readonly reasoning: ReasoningEngine;
  private readonly risk: RiskIntelligenceEngine;
  private readonly defensiveActions: DefensiveActionEngine;

  // Ephemeral in-memory short-lived agent bearer tokens (NEVER persisted in SQLite)
  private readonly ephemeralTokens = new Map<string, { token: string; expiresAt: number }>();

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
  }

  getOperationsCatalog(): DeviceOperationDescriptor[] {
    return WINDOWS_OPERATION_CATALOG;
  }

  getCapabilities(pairing: LocalAgentPairingRecord | null): DeviceCapabilityStatusItem[] {
    const isWinReady = Boolean(
      pairing &&
        pairing.platform === 'windows' &&
        pairing.status === 'paired_connected' &&
        this.hasValidEphemeralToken(pairing.id),
    );
    const winStatus: CapabilityStatus = isWinReady ? 'IMPLEMENTED' : 'REQUIRES_AGENT';

    return [
      {
        id: 'DEV-CAP-01',
        name: 'Windows Local Agent Pairing & Loopback Transport',
        description: 'Loopback-only 127.0.0.1 pairing, Origin check, SHA-256 session tokens, and audit ledger.',
        status: 'IMPLEMENTED',
        platformSupport: 'Windows 10/11',
        limitation: 'Requires running the companion agent locally on the authorised Windows host.',
      },
      {
        id: 'DEV-CAP-02',
        name: 'Device Hardware & OS Inventory',
        description: 'Reads OS version/build, uptime, CPU, memory, storage volumes, and adapter summary.',
        status: winStatus,
        platformSupport: 'Windows (Agent) | Linux/macOS (Planned)',
        limitation: 'Does not collect user files, credentials, or browser history.',
      },
      {
        id: 'DEV-CAP-03',
        name: 'Bounded Process Inventory',
        description: 'Enumerates bounded processes (PID, name, permitted path, start time, memory/CPU; no CLI args).',
        status: winStatus,
        platformSupport: 'Windows (Agent)',
        limitation: 'Elevated system process paths show access_denied without elevation; CLI arguments excluded by design.',
      },
      {
        id: 'DEV-CAP-04',
        name: 'Installed Software & Metadata Completeness Inventory',
        description: 'Reads Uninstall registry hives and logs missing publisher/version/date fields honestly.',
        status: winStatus,
        platformSupport: 'Windows (Agent)',
        limitation: 'Unprivileged user context may omit per-user Store apps installed for other accounts.',
      },
      {
        id: 'DEV-CAP-05',
        name: 'Startup Persistence Metadata Audit',
        description: 'Inspects Registry Run keys, Startup folder, and non-credential Scheduled Tasks.',
        status: winStatus,
        platformSupport: 'Windows (Agent)',
        limitation: 'Unknown entries are classified as requires_review, never automatically labelled malware.',
      },
      {
        id: 'DEV-CAP-06',
        name: 'Windows Security Posture Controls',
        description: 'Checks Defender, Firewall profiles, Windows Update, Secure Boot, UAC, BitLocker, and OS build.',
        status: isWinReady ? 'PARTIAL' : 'REQUIRES_AGENT',
        platformSupport: 'Windows (Agent)',
        limitation: 'BitLocker/Defender/SecureBoot details may return requires_elevation if agent runs unprivileged.',
      },
      {
        id: 'DEV-CAP-07',
        name: 'Device Health & Performance Telemetry',
        description: 'Tracks CPU, RAM, storage utilization, uptime, and collection errors separately from security findings.',
        status: winStatus,
        platformSupport: 'Windows (Agent)',
        limitation: 'Performance spikes are never presented as proof of compromise.',
      },
      {
        id: 'DEV-CAP-08',
        name: 'Linux & macOS Endpoint Companion Agents',
        description: 'Shared DeviceAgentConnector interface prepared for future read-only Linux and macOS endpoint agents.',
        status: 'PLANNED',
        platformSupport: 'Linux (REQUIRES_AGENT) | macOS (PLANNED)',
        limitation: 'Linux and macOS endpoint agents are not implemented or tested in Phase 4.',
      },
    ];
  }

  getActivePairing(): LocalAgentPairingRecord | null {
    const row = this.db
      .prepare('SELECT * FROM local_agent_pairings ORDER BY created_at DESC LIMIT 1')
      .get() as Record<string, unknown> | undefined;
    if (!row) return null;
    const mapped = mapPairingRow(row);
    // Sync expired or missing ephemeral token state cleanly
    if (mapped.status === 'paired_connected' && !this.hasValidEphemeralToken(mapped.id)) {
      return { ...mapped, status: 'paired_disconnected' };
    }
    return mapped;
  }

  listPairings(): LocalAgentPairingRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM local_agent_pairings ORDER BY created_at DESC LIMIT 20')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => {
      const mapped = mapPairingRow(r);
      if (mapped.status === 'paired_connected' && !this.hasValidEphemeralToken(mapped.id)) {
        return { ...mapped, status: 'paired_disconnected' };
      }
      return mapped;
    });
  }

  getDeviceStatus(): DeviceStatusSummary {
    const activePairing = this.getActivePairing();
    const agentConnected = Boolean(activePairing && activePairing.status === 'paired_connected');
    const agentAuthenticated = Boolean(activePairing && this.hasValidEphemeralToken(activePairing.id));

    const lastAssessRow = this.db
      .prepare('SELECT completed_at, started_at FROM device_assessments ORDER BY started_at DESC LIMIT 1')
      .get() as { completed_at: string | null; started_at: string } | undefined;

    const counts = {
      assessments: (this.db.prepare('SELECT COUNT(*) as c FROM device_assessments').get() as { c: number }).c,
      processes: (this.db.prepare('SELECT COUNT(*) as c FROM device_process_observations').get() as { c: number }).c,
      software: (this.db.prepare('SELECT COUNT(*) as c FROM device_software_inventory').get() as { c: number }).c,
      startupItems: (this.db.prepare('SELECT COUNT(*) as c FROM device_startup_observations').get() as { c: number }).c,
      openFindings: (
        this.db
          .prepare("SELECT COUNT(*) as c FROM device_findings WHERE verification_status NOT IN ('remediated', 'false_positive')")
          .get() as { c: number }
      ).c,
      auditEvents: (this.db.prepare('SELECT COUNT(*) as c FROM local_agent_audit_events').get() as { c: number }).c,
    };

    return {
      overallStatus: agentConnected ? 'OPERATIONAL' : 'AGENT_REQUIRED',
      activePairing,
      agentConnected,
      agentAuthenticated,
      lastAssessmentAt: lastAssessRow?.completed_at || lastAssessRow?.started_at || null,
      connectors: this.connectorRegistry.getAllSummaries(activePairing, false),
      operationsCatalog: WINDOWS_OPERATION_CATALOG,
      capabilities: this.getCapabilities(activePairing),
      counts,
      securityBoundaries: [
        'Windows Local Companion Agent binds exclusively to 127.0.0.1 loopback and rejects non-allowlisted browser Origins.',
        'Agent endpoints never accept arbitrary shell commands, PowerShell strings, CMD lines, or executable paths.',
        'Agent authentication tokens are kept ephemeral in server memory and hashed with SHA-256 in SQLite (never stored or returned in plaintext).',
        'Process command-line arguments, user documents, browser passwords, and private keys are never collected.',
        'Linux and macOS full endpoint agents share DeviceAgentConnector and remain honestly marked REQUIRES_AGENT / PLANNED until implemented.',
      ],
    };
  }

  async pairWindowsAgent(input: PairWindowsAgentInput): Promise<LocalAgentPairingRecord> {
    const urlCheck = validateLoopbackAgentUrl(input.agentUrl);
    if (!urlCheck.valid || !urlCheck.normalizedUrl) {
      throw new Error(urlCheck.reason);
    }

    const validOps = input.approvedOperations.filter((op) =>
      WINDOWS_OPERATION_CATALOG.some((d) => d.operationId === op),
    );
    if (validOps.length === 0) {
      throw new Error('At least one approved read-only device operation is required.');
    }

    const deviceId = `WIN-${crypto.createHash('sha256').update(`${input.deviceLabel}:${urlCheck.normalizedUrl}`).digest('hex').slice(0, 8).toUpperCase()}`;

    const scope = this.permissions.grantScope({
      targetPattern: deviceId,
      assessmentMode: 'authorised_active',
      consentGrantedBy: input.actor,
      consentText: input.consentText || `Explicit read-only Windows Local Agent consent for ${input.deviceLabel}`,
      scopeNotes: `Approved operations: ${validOps.join(', ')}`,
      ttlHours: input.ttlHours ?? 24,
    });

    const pairResp = await this.connectorRegistry.windows.pairWithAgent({
      agentUrl: urlCheck.normalizedUrl,
      pairingSecret: input.pairingSecret,
      deviceLabel: input.deviceLabel,
      actor: input.actor,
      approvedOperations: validOps,
      origin: input.origin,
    });

    // Disconnect previous connected pairings cleanly
    this.db
      .prepare("UPDATE local_agent_pairings SET status = 'paired_disconnected' WHERE status = 'paired_connected'")
      .run();
    this.ephemeralTokens.clear();

    const id = pairResp.pairingId || `PAIR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = new Date().toISOString();
    const tokenHash = hashAgentToken(pairResp.sessionToken);
    const expiresMs = new Date(pairResp.expiresAt).getTime();

    this.db
      .prepare(
        `INSERT INTO local_agent_pairings
         (id, device_id, platform, device_label, agent_url, token_hash, token_expires_at, status, approved_operations_json, permission_scope_id, paired_by, last_heartbeat_at, revoked_at, created_at)
         VALUES (?, ?, 'windows', ?, ?, ?, ?, 'paired_connected', ?, ?, ?, ?, NULL, ?)`,
      )
      .run(
        id,
        deviceId,
        input.deviceLabel.trim(),
        urlCheck.normalizedUrl,
        tokenHash,
        pairResp.expiresAt,
        JSON.stringify(pairResp.approvedOperations),
        scope.id,
        input.actor,
        now,
        now,
      );

    this.ephemeralTokens.set(id, {
      token: pairResp.sessionToken,
      expiresAt: Number.isFinite(expiresMs) ? expiresMs : Date.now() + 3600_000,
    });

    // Ensure device asset exists in Engine 1
    if (!this.reality.findAssetByTarget(deviceId)) {
      this.reality.registerAsset({
        name: input.deviceLabel.trim(),
        assetType: 'device',
        target: deviceId,
        owner: input.actor,
        environment: 'local-endpoint',
        criticality: 'high',
        metadata: { platform: 'windows', agentUrl: urlCheck.normalizedUrl, pairingId: id },
      });
    }

    this.recordAgentAudit({
      pairingId: id,
      deviceId,
      operationId: 'agent.pair',
      actor: input.actor,
      outcome: 'completed',
      durationMs: 0,
      details: { approvedOperations: pairResp.approvedOperations, scopeId: scope.id },
    });

    this.permissions.logAudit({
      actor: input.actor,
      action: 'device_agent.paired',
      resourceType: 'local_agent_pairing',
      resourceId: id,
      scopeId: scope.id,
      outcome: 'completed',
      details: { deviceId, platform: 'windows', approvedOperations: pairResp.approvedOperations },
    });

    return this.getPairingById(id)!;
  }

  async disconnectAgent(pairingId: string | undefined, actor: string, origin?: string): Promise<LocalAgentPairingRecord | null> {
    const target = pairingId ? this.getPairingById(pairingId) : this.getActivePairing();
    if (!target) return null;

    const mem = this.ephemeralTokens.get(target.id);
    if (mem) {
      await this.connectorRegistry.windows.notifyAgentLifecycle({
        agentUrl: target.agentUrl,
        action: 'disconnect',
        bearerToken: mem.token,
        origin,
      });
    }
    this.ephemeralTokens.delete(target.id);

    this.db
      .prepare("UPDATE local_agent_pairings SET status = 'paired_disconnected', token_hash = NULL WHERE id = ?")
      .run(target.id);

    this.recordAgentAudit({
      pairingId: target.id,
      deviceId: target.deviceId,
      operationId: 'agent.disconnect',
      actor,
      outcome: 'completed',
      durationMs: 0,
      details: {},
    });

    this.permissions.logAudit({
      actor,
      action: 'device_agent.disconnected',
      resourceType: 'local_agent_pairing',
      resourceId: target.id,
      scopeId: target.permissionScopeId,
      outcome: 'completed',
      details: { deviceId: target.deviceId },
    });

    return this.getPairingById(target.id);
  }

  async revokePairing(pairingId: string | undefined, actor: string, origin?: string): Promise<LocalAgentPairingRecord | null> {
    const target = pairingId ? this.getPairingById(pairingId) : this.getActivePairing();
    if (!target) return null;

    const mem = this.ephemeralTokens.get(target.id);
    if (mem) {
      await this.connectorRegistry.windows.notifyAgentLifecycle({
        agentUrl: target.agentUrl,
        action: 'revoke',
        bearerToken: mem.token,
        origin,
      });
    }
    this.ephemeralTokens.delete(target.id);

    const now = new Date().toISOString();
    this.db
      .prepare("UPDATE local_agent_pairings SET status = 'revoked', token_hash = NULL, revoked_at = ? WHERE id = ?")
      .run(now, target.id);

    if (target.permissionScopeId) {
      this.permissions.revokeScope(target.permissionScopeId, actor);
    }

    this.recordAgentAudit({
      pairingId: target.id,
      deviceId: target.deviceId,
      operationId: 'agent.revoke',
      actor,
      outcome: 'completed',
      durationMs: 0,
      details: { revokedAt: now },
    });

    this.permissions.logAudit({
      actor,
      action: 'device_agent.revoked',
      resourceType: 'local_agent_pairing',
      resourceId: target.id,
      scopeId: target.permissionScopeId,
      outcome: 'completed',
      details: { deviceId: target.deviceId },
    });

    return this.getPairingById(target.id);
  }

  async runDeviceAssessment(input: RunDeviceAssessmentInput): Promise<{
    assessment: DeviceAssessmentRecord;
    inventory: DeviceInventoryRecord | null;
    processes: DeviceProcessObservation[];
    software: DeviceSoftwareItem[];
    startup: DeviceStartupObservation[];
    securityPosture: DeviceSecurityPostureRecord | null;
    health: DeviceHealthObservation | null;
    findings: DeviceFindingRecord[];
    hypotheses: ReturnType<ReasoningEngine['correlateDeviceFindings']>;
    errors: Array<{ operationId: DeviceOperationId; error: string }>;
  }> {
    const maxPerMin = Math.min(Math.max(input.rateLimitPerMinute ?? 20, 5), 60);
    const rate = this.permissions.checkRateLimit(input.actor, maxPerMin);
    if (!rate.allowed) {
      throw new Error(`Device assessment rate limit exceeded (max ${maxPerMin} per minute per operator).`);
    }

    const pairing = input.pairingId ? this.getPairingById(input.pairingId) : this.getActivePairing();
    if (!pairing) {
      throw new Error('No Local Agent pairing found. Pair an authorised Windows Local Agent before assessing.');
    }
    if (pairing.status === 'revoked') {
      throw new Error('Agent pairing has been revoked. Pair a new session with explicit consent before assessing.');
    }
    if (pairing.status !== 'paired_connected' || !this.hasValidEphemeralToken(pairing.id)) {
      throw new Error('Local Agent is disconnected or session token expired. Re-pair the agent to continue.');
    }
    if (!pairing.permissionScopeId) {
      throw new Error('Missing Engine 7 consent scope on active pairing.');
    }

    const scopeCheck = this.permissions.verifyScopeForTarget(
      pairing.permissionScopeId,
      pairing.deviceId,
      'authorised_active',
      input.actor,
    );
    if (!scopeCheck.valid) {
      throw new Error(scopeCheck.reason);
    }

    const requestedOps: DeviceOperationId[] =
      input.operations && input.operations.length > 0 ? input.operations : pairing.approvedOperations;

    // Enforce per-operation approval (never reuse previous approval for a different unapproved operation!)
    for (const op of requestedOps) {
      if (!pairing.approvedOperations.includes(op)) {
        this.recordAgentAudit({
          pairingId: pairing.id,
          deviceId: pairing.deviceId,
          operationId: op,
          actor: input.actor,
          outcome: 'denied',
          durationMs: 0,
          details: { reason: 'Operation not included in pairing approvedOperations' },
        });
        throw new Error(
          `Permission denied: operation "${op}" was not approved when pairing "${pairing.id}" was authorised.`,
        );
      }
    }

    const assessmentId = `DEVASM-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const startedAt = new Date().toISOString();
    const asset = this.reality.findAssetByTarget(pairing.deviceId);
    const tokenEntry = this.ephemeralTokens.get(pairing.id)!;
    const connector = this.connectorRegistry.getConnector(pairing.platform);

    const limitations = [
      'Read-only inspection via authenticated 127.0.0.1 loopback companion agent.',
      'Process command-line arguments, personal files, browser credentials, and private keys are never collected.',
      'Security control posture does not prove absence of unknown threats; elevation-restricted fields are reported honestly.',
    ];

    // Insert parent rows cleanly so evidence_items & child tables maintain FK integrity
    this.db
      .prepare(
        `INSERT INTO assessments
         (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, completed_at, duration_ms, summary_json, limitations_json, error_message)
         VALUES (?, ?, ?, ?, 17, 'Windows Security Intelligence', 'authorised_active', 'running', ?, NULL, NULL, '{}', ?, NULL)`,
      )
      .run(
        assessmentId,
        asset?.id ?? null,
        pairing.deviceId,
        pairing.permissionScopeId,
        startedAt,
        JSON.stringify(limitations),
      );

    this.db
      .prepare(
        `INSERT INTO device_assessments
         (id, asset_id, device_id, pairing_id, platform, permission_id, actor, status, operations_executed_json, limitations_json, evidence_id, started_at, completed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'running', '[]', ?, NULL, ?, NULL)`,
      )
      .run(
        assessmentId,
        asset?.id ?? null,
        pairing.deviceId,
        pairing.id,
        pairing.platform,
        pairing.permissionScopeId,
        input.actor,
        JSON.stringify(limitations),
        startedAt,
      );

    let inventory: DeviceInventoryRecord | null = null;
    let processes: DeviceProcessObservation[] = [];
    let software: DeviceSoftwareItem[] = [];
    let startup: DeviceStartupObservation[] = [];
    let securityPosture: DeviceSecurityPostureRecord | null = null;
    let health: DeviceHealthObservation | null = null;
    const findings: DeviceFindingRecord[] = [];
    const executedOps: DeviceOperationId[] = [];
    const opErrors: Array<{ operationId: DeviceOperationId; error: string }> = [];

    const evidencePayload: Record<string, unknown> = {
      assessmentId,
      deviceId: pairing.deviceId,
      platform: pairing.platform,
      requestedOperations: requestedOps,
      startedAt,
    };

    for (const opId of requestedOps) {
      const limit =
        opId === 'device.processes.read'
          ? input.processLimit ?? 75
          : opId === 'device.software.read'
            ? input.softwareLimit ?? 150
            : undefined;

      const execRes = await connector.executeOperation({
        pairing,
        operationId: opId,
        bearerToken: tokenEntry.token,
        limit,
        timeoutMs: input.timeoutMs ?? 6000,
        origin: input.origin,
      });

      this.recordAgentAudit({
        pairingId: pairing.id,
        deviceId: pairing.deviceId,
        operationId: opId,
        actor: input.actor,
        outcome: execRes.ok ? 'completed' : execRes.status === 'denied' ? 'denied' : 'failed',
        durationMs: execRes.durationMs,
        details: execRes.ok ? { status: execRes.status } : { error: execRes.error },
      });

      if (!execRes.ok || !execRes.data) {
        opErrors.push({ operationId: opId, error: execRes.error || 'Operation failed.' });
        continue;
      }

      executedOps.push(opId);

      if (opId === 'device.inventory.read') {
        inventory = this.persistInventory(assessmentId, pairing.deviceId, pairing.permissionScopeId, execRes.data as unknown as RawDeviceInventoryPayload);
        evidencePayload.inventory = inventory;
      } else if (opId === 'device.processes.read') {
        processes = this.persistProcesses(assessmentId, pairing.deviceId, execRes.data as unknown as RawProcessesPayload);
        evidencePayload.processSummary = {
          returnedCount: processes.length,
          requiresReviewCount: processes.filter((p) => p.observationStatus === 'requires_review').length,
        };
      } else if (opId === 'device.software.read') {
        software = this.persistSoftware(assessmentId, pairing.deviceId, execRes.data as unknown as RawSoftwarePayload);
        evidencePayload.softwareSummary = { returnedCount: software.length };
      } else if (opId === 'device.startup.read') {
        startup = this.persistStartup(assessmentId, pairing.deviceId, execRes.data as unknown as RawStartupPayload);
        evidencePayload.startupSummary = {
          total: startup.length,
          requiresReview: startup.filter((s) => s.classification === 'requires_review').length,
        };
      } else if (opId === 'device.security_posture.read') {
        securityPosture = this.persistSecurityPosture(assessmentId, pairing.deviceId, execRes.data as unknown as RawSecurityPosturePayload);
        evidencePayload.securityPosture = securityPosture;
      } else if (opId === 'device.health.read') {
        health = this.persistHealth(assessmentId, pairing.deviceId, execRes.data as unknown as RawDeviceHealthPayload);
        evidencePayload.deviceHealth = health;
      }
    }

    // Store cryptographic SHA-256 evidence artifact for all collected endpoint telemetry
    const ev = this.evidence.collectArtifact({
      assessmentId,
      artifactType: 'device_endpoint_telemetry',
      source: pairing.deviceId,
      payload: evidencePayload,
    });

    // Generate honest, evidence-backed findings
    if (securityPosture) {
      findings.push(...this.evaluateSecurityPostureFindings(assessmentId, pairing.deviceId, ev.id, securityPosture));
    }
    if (processes.length > 0) {
      findings.push(...this.evaluateProcessObservations(assessmentId, pairing.deviceId, ev.id, processes));
    }
    if (startup.length > 0) {
      findings.push(...this.evaluateStartupObservations(assessmentId, pairing.deviceId, ev.id, startup));
    }

    const disabledProfiles = (securityPosture?.firewallProfiles || [])
      .filter((p) => p.enabled === false)
      .map((p) => p.profile);
    const bitlockerOff = (securityPosture?.bitlockerVolumes || [])
      .filter((v) => v.protectionStatus === 'off')
      .map((v) => v.mountPoint);

    const hypotheses = this.reasoning.correlateDeviceFindings({
      defenderStatus: securityPosture?.defenderStatus,
      realtimeProtection: securityPosture?.realtimeProtection,
      firewallDisabledProfiles: disabledProfiles,
      uacDisabled: securityPosture?.uacStatus.status === 'disabled',
      bitlockerOffVolumes: bitlockerOff,
      secureBootDisabled: securityPosture?.secureBootStatus === 'disabled',
      startupReviewCount: startup.filter((s) => s.classification === 'requires_review').length,
      processReviewCount: processes.filter((p) => p.observationStatus === 'requires_review').length,
      cpuHigh: (health?.cpuUtilizationPercent ?? 0) >= 90,
      memoryHigh: (health?.memoryUtilizationPercent ?? 0) >= 90,
      storageHigh: (health?.storageMaxUtilizationPercent ?? 0) >= 90,
      elevationRequiredCount: securityPosture?.elevationRequiredFields.length ?? 0,
    });

    const finalStatus: DeviceAssessmentRecord['status'] =
      executedOps.length === 0
        ? 'failed'
        : opErrors.length > 0
          ? 'partial'
          : 'completed';

    const completedAt = new Date().toISOString();
    const durationMs = Math.max(0, new Date(completedAt).getTime() - new Date(startedAt).getTime());

    this.db
      .prepare(
        `UPDATE device_assessments
         SET status = ?, operations_executed_json = ?, evidence_id = ?, completed_at = ?
         WHERE id = ?`,
      )
      .run(finalStatus, JSON.stringify(executedOps), ev.id, completedAt, assessmentId);

    this.db
      .prepare(
        `UPDATE assessments
         SET status = ?, completed_at = ?, duration_ms = ?, summary_json = ?, error_message = ?
         WHERE id = ?`,
      )
      .run(
        finalStatus === 'partial' ? 'completed' : finalStatus,
        completedAt,
        durationMs,
        JSON.stringify({
          operationsExecuted: executedOps.length,
          findingCount: findings.length,
          processCount: processes.length,
          softwareCount: software.length,
          startupCount: startup.length,
        }),
        opErrors.length > 0 ? opErrors.map((e) => `${e.operationId}: ${e.error}`).join('; ') : null,
        assessmentId,
      );

    this.db
      .prepare('UPDATE local_agent_pairings SET last_heartbeat_at = ? WHERE id = ?')
      .run(completedAt, pairing.id);

    this.permissions.logAudit({
      actor: input.actor,
      action: 'device.assessment_completed',
      resourceType: 'device_assessment',
      resourceId: assessmentId,
      scopeId: pairing.permissionScopeId,
      outcome: finalStatus === 'failed' ? 'failed' : 'completed',
      details: {
        deviceId: pairing.deviceId,
        executedOps,
        errors: opErrors,
        findingCount: findings.length,
        evidenceId: ev.id,
      },
    });

    const assessment = this.getAssessmentById(assessmentId)!;
    return {
      assessment,
      inventory,
      processes,
      software,
      startup,
      securityPosture,
      health,
      findings,
      hypotheses,
      errors: opErrors,
    };
  }

  getLatestInventory(): DeviceInventoryRecord | null {
    const row = this.db
      .prepare('SELECT * FROM device_inventory ORDER BY assessed_at DESC LIMIT 1')
      .get() as Record<string, unknown> | undefined;
    return row ? mapInventoryRow(row) : null;
  }

  getLatestProcesses(limit = 100): DeviceProcessObservation[] {
    const latestAssess = this.db
      .prepare('SELECT DISTINCT assessment_id FROM device_process_observations ORDER BY observed_at DESC LIMIT 1')
      .get() as { assessment_id: string } | undefined;
    if (!latestAssess) return [];
    const rows = this.db
      .prepare('SELECT * FROM device_process_observations WHERE assessment_id = ? ORDER BY working_set_mb DESC LIMIT ?')
      .all(latestAssess.assessment_id, limit) as Array<Record<string, unknown>>;
    return rows.map(mapProcessRow);
  }

  getLatestSoftware(limit = 200): DeviceSoftwareItem[] {
    const latestAssess = this.db
      .prepare('SELECT DISTINCT assessment_id FROM device_software_inventory ORDER BY observed_at DESC LIMIT 1')
      .get() as { assessment_id: string } | undefined;
    if (!latestAssess) return [];
    const rows = this.db
      .prepare('SELECT * FROM device_software_inventory WHERE assessment_id = ? ORDER BY name ASC LIMIT ?')
      .all(latestAssess.assessment_id, limit) as Array<Record<string, unknown>>;
    return rows.map(mapSoftwareRow);
  }

  getLatestStartup(): DeviceStartupObservation[] {
    const latestAssess = this.db
      .prepare('SELECT DISTINCT assessment_id FROM device_startup_observations ORDER BY observed_at DESC LIMIT 1')
      .get() as { assessment_id: string } | undefined;
    if (!latestAssess) return [];
    const rows = this.db
      .prepare('SELECT * FROM device_startup_observations WHERE assessment_id = ? ORDER BY source_type ASC, item_name ASC')
      .all(latestAssess.assessment_id) as Array<Record<string, unknown>>;
    return rows.map(mapStartupRow);
  }

  getLatestSecurityPosture(): DeviceSecurityPostureRecord | null {
    const row = this.db
      .prepare('SELECT * FROM device_security_posture ORDER BY observed_at DESC LIMIT 1')
      .get() as Record<string, unknown> | undefined;
    return row ? mapPostureRow(row) : null;
  }

  getLatestAndHistoryHealth(limit = 30): {
    latest: DeviceHealthObservation | null;
    history: DeviceHealthObservation[];
  } {
    const rows = this.db
      .prepare('SELECT * FROM device_health_history ORDER BY observed_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    const history = rows.map(mapHealthRow);
    return {
      latest: history[0] || null,
      history,
    };
  }

  listFindings(severity?: string): DeviceFindingRecord[] {
    const query =
      severity && severity !== 'ALL'
        ? this.db.prepare('SELECT * FROM device_findings WHERE severity = ? ORDER BY risk_score DESC, created_at DESC LIMIT 100').all(severity)
        : this.db.prepare('SELECT * FROM device_findings ORDER BY risk_score DESC, created_at DESC LIMIT 100').all();
    return (query as Array<Record<string, unknown>>).map(mapDeviceFindingRow);
  }

  updateFindingStatus(id: string, status: VerificationStatus, actor: string): boolean {
    const res = this.db
      .prepare('UPDATE device_findings SET verification_status = ? WHERE id = ?')
      .run(status, id);
    if (res.changes > 0) {
      this.permissions.logAudit({
        actor,
        action: 'device_finding.status_updated',
        resourceType: 'device_finding',
        resourceId: id,
        scopeId: null,
        outcome: 'completed',
        details: { verificationStatus: status },
      });
      return true;
    }
    return false;
  }

  listHistory(limit = 40): {
    assessments: DeviceAssessmentRecord[];
    healthHistory: DeviceHealthObservation[];
    auditEvents: LocalAgentAuditEventRecord[];
    softwareSnapshots: Array<{ assessmentId: string; deviceId: string; itemCount: number; observedAt: string }>;
  } {
    const assessRows = this.db
      .prepare('SELECT * FROM device_assessments ORDER BY started_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    const healthRows = this.db
      .prepare('SELECT * FROM device_health_history ORDER BY observed_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    const auditRows = this.db
      .prepare('SELECT * FROM local_agent_audit_events ORDER BY timestamp DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    const swSnaps = this.db
      .prepare(
        `SELECT assessment_id, device_id, COUNT(*) as item_count, MAX(observed_at) as observed_at
         FROM device_software_inventory
         GROUP BY assessment_id, device_id
         ORDER BY observed_at DESC
         LIMIT ?`,
      )
      .all(limit) as Array<Record<string, unknown>>;

    return {
      assessments: assessRows.map(mapDeviceAssessmentRow),
      healthHistory: healthRows.map(mapHealthRow),
      auditEvents: auditRows.map(mapAgentAuditRow),
      softwareSnapshots: swSnaps.map((r) => ({
        assessmentId: String(r.assessment_id),
        deviceId: String(r.device_id),
        itemCount: Number(r.item_count),
        observedAt: String(r.observed_at),
      })),
    };
  }

  listAgentAuditEvents(limit = 60): LocalAgentAuditEventRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM local_agent_audit_events ORDER BY timestamp DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map(mapAgentAuditRow);
  }

  buildDeviceReport(assessmentId?: string): DeviceSecurityReport {
    const activePairing = this.getActivePairing();
    const targetAssessment = assessmentId
      ? this.getAssessmentById(assessmentId)
      : (this.listHistory(1).assessments[0] || null);

    const resolvedAssessmentId = targetAssessment?.id ?? null;
    const inv = resolvedAssessmentId
      ? (() => {
          const r = this.db
            .prepare('SELECT * FROM device_inventory WHERE assessment_id = ? LIMIT 1')
            .get(resolvedAssessmentId) as Record<string, unknown> | undefined;
          return r ? mapInventoryRow(r) : this.getLatestInventory();
        })()
      : this.getLatestInventory();

    const software = resolvedAssessmentId
      ? (
          this.db
            .prepare('SELECT * FROM device_software_inventory WHERE assessment_id = ? ORDER BY name ASC LIMIT 200')
            .all(resolvedAssessmentId) as Array<Record<string, unknown>>
        ).map(mapSoftwareRow)
      : this.getLatestSoftware(200);

    const processes = resolvedAssessmentId
      ? (
          this.db
            .prepare('SELECT * FROM device_process_observations WHERE assessment_id = ? ORDER BY working_set_mb DESC LIMIT 100')
            .all(resolvedAssessmentId) as Array<Record<string, unknown>>
        ).map(mapProcessRow)
      : this.getLatestProcesses(100);

    const startup = resolvedAssessmentId
      ? (
          this.db
            .prepare('SELECT * FROM device_startup_observations WHERE assessment_id = ? ORDER BY source_type ASC')
            .all(resolvedAssessmentId) as Array<Record<string, unknown>>
        ).map(mapStartupRow)
      : this.getLatestStartup();

    const posture = resolvedAssessmentId
      ? (() => {
          const r = this.db
            .prepare('SELECT * FROM device_security_posture WHERE assessment_id = ? LIMIT 1')
            .get(resolvedAssessmentId) as Record<string, unknown> | undefined;
          return r ? mapPostureRow(r) : this.getLatestSecurityPosture();
        })()
      : this.getLatestSecurityPosture();

    const health = resolvedAssessmentId
      ? (() => {
          const r = this.db
            .prepare('SELECT * FROM device_health_history WHERE assessment_id = ? LIMIT 1')
            .get(resolvedAssessmentId) as Record<string, unknown> | undefined;
          return r ? mapHealthRow(r) : this.getLatestAndHistoryHealth(1).latest;
        })()
      : this.getLatestAndHistoryHealth(1).latest;

    const findings = resolvedAssessmentId
      ? (
          this.db
            .prepare('SELECT * FROM device_findings WHERE assessment_id = ? ORDER BY risk_score DESC')
            .all(resolvedAssessmentId) as Array<Record<string, unknown>>
        ).map(mapDeviceFindingRow)
      : this.listFindings();

    const evRows = resolvedAssessmentId
      ? (
          this.db
            .prepare('SELECT id, artifact_type, source, sha256_hash, captured_at FROM evidence_items WHERE assessment_id = ?')
            .all(resolvedAssessmentId) as Array<Record<string, unknown>>
        )
      : (
          this.db
            .prepare("SELECT id, artifact_type, source, sha256_hash, captured_at FROM evidence_items WHERE artifact_type = 'device_endpoint_telemetry' ORDER BY captured_at DESC LIMIT 15")
            .all() as Array<Record<string, unknown>>
        );

    const dist: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFORMATIONAL: 0,
    };
    for (const f of findings) dist[f.severity]++;
    const openFindings = findings.filter((f) => f.verificationStatus !== 'remediated' && f.verificationStatus !== 'false_positive');
    const maxRiskScore = openFindings.length ? Math.max(...openFindings.map((f) => f.riskScore)) : 0;
    const avgRiskScore = openFindings.length
      ? Number((openFindings.reduce((a, b) => a + b.riskScore, 0) / openFindings.length).toFixed(1))
      : 0;
    const order: SeverityLevel[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];
    const highestSeverity = order.find((s) => dist[s] > 0) || 'INFORMATIONAL';

    const recommendations: DeviceSecurityReport['recommendations'] = findings.slice(0, 10).map((f, idx) => ({
      priority: `P${Math.min(idx + 1, 4)}`,
      severity: f.severity,
      area: f.detectionMethod,
      title: f.observation,
      action: f.recommendedRemediation,
    }));
    if (recommendations.length === 0) {
      recommendations.push({
        priority: 'P4',
        severity: 'INFORMATIONAL',
        area: 'Endpoint Baseline',
        title: 'Maintain Read-Only Device Posture Auditing',
        action: 'Periodically re-run authorised Windows Local Agent assessments after OS patching or software changes.',
      });
    }

    return {
      reportId: `DEVREP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      assessmentId: resolvedAssessmentId,
      generatedAt: new Date().toISOString(),
      assessmentScope: {
        deviceId: targetAssessment?.deviceId || activePairing?.deviceId || 'UNPAIRED',
        platform: targetAssessment?.platform || activePairing?.platform || 'windows',
        permissionId: targetAssessment?.permissionId || activePairing?.permissionScopeId || null,
        approvedOperations: activePairing?.approvedOperations || targetAssessment?.operationsExecuted || [],
        consentEnforced: true,
      },
      deviceInformation: {
        deviceId: targetAssessment?.deviceId || inv?.deviceId || activePairing?.deviceId || 'UNPAIRED',
        deviceLabel: activePairing?.deviceLabel || inv?.hostname || 'Unpaired Endpoint',
        hostname: inv?.hostname || 'Unavailable (pair and assess endpoint)',
        pairingStatus: activePairing?.status || 'unpaired',
        lastAssessmentAt: targetAssessment?.completedAt || inv?.assessedAt || null,
      },
      operatingSystemDetails: {
        osName: inv?.osName || posture?.osSupportStatus.osName || 'Unavailable',
        osVersion: inv?.osVersion || posture?.osSupportStatus.version || 'Unavailable',
        osBuild: inv?.osBuild || posture?.osSupportStatus.build || 'Unavailable',
        architecture: inv?.architecture || 'Unavailable',
        uptimeSeconds: inv?.uptimeSeconds ?? health?.uptimeSeconds ?? null,
        supportNote:
          posture?.osSupportStatus.supportNote ||
          'Verify OS build against vendor lifecycle support windows.',
      },
      hardwareInventory: {
        processorModel: inv?.processorModel ?? null,
        processorCores: inv?.processorCores ?? null,
        memoryTotalBytes: inv?.memoryTotalBytes ?? null,
        memoryUsedBytes: inv?.memoryUsedBytes ?? null,
        memoryUsagePercent: inv?.memoryUsagePercent ?? null,
        storageVolumes: inv?.storageVolumes || [],
        networkAdapters: inv?.networkAdapters || [],
        unavailableFields: inv?.unavailableFields || ['hardware_inventory_not_collected'],
      },
      softwareInventory: software,
      processObservations: processes,
      startupObservations: startup,
      securityPosture: posture,
      deviceHealth: health,
      findings,
      riskAssessment: {
        highestSeverity,
        maxRiskScore,
        averageRiskScore: avgRiskScore,
        openFindingsCount: openFindings.length,
        severityDistribution: dist,
      },
      evidenceReferences: evRows.map((r) => ({
        evidenceId: String(r.id),
        artifactType: String(r.artifact_type),
        source: String(r.source),
        sha256Hash: String(r.sha256_hash),
        capturedAt: String(r.captured_at),
      })),
      recommendations,
      collectionLimitations: [
        ...(targetAssessment?.limitations || []),
        'Read-only diagnostics only; command-line arguments, personal documents, keys, and credentials are never collected.',
        'Linux and macOS full endpoint agents remain PLANNED / REQUIRES_AGENT until implemented and tested on real hosts.',
      ],
    };
  }

  exportReportAsCsv(report: DeviceSecurityReport): string {
    const headers = [
      'Section',
      'RecordId',
      'Subject',
      'SeverityOrStatus',
      'MetricOrCategory',
      'Details',
      'ConfidenceOrNote',
      'Timestamp',
    ];
    const rows: string[][] = [];

    rows.push([
      'Device',
      report.deviceInformation.deviceId,
      report.deviceInformation.hostname,
      report.deviceInformation.pairingStatus,
      report.operatingSystemDetails.osName,
      `Version=${report.operatingSystemDetails.osVersion} Build=${report.operatingSystemDetails.osBuild}`,
      `Scope=${report.assessmentScope.permissionId ?? 'none'}`,
      report.generatedAt,
    ]);

    for (const f of report.findings) {
      rows.push([
        'Finding',
        f.id,
        f.deviceId,
        f.severity,
        f.detectionMethod,
        f.observation,
        `Confidence=${f.confidence} (${Math.round(f.confidenceScore * 100)}%) Risk=${f.riskScore}`,
        f.createdAt,
      ]);
    }

    for (const sw of report.softwareInventory.slice(0, 100)) {
      rows.push([
        'Software',
        sw.id,
        sw.name,
        sw.version || 'missing_version',
        sw.publisher || 'missing_publisher',
        sw.registryLocation || 'registry',
        sw.metadataMissing.length ? `Missing: ${sw.metadataMissing.join(';')}` : 'complete',
        sw.observedAt,
      ]);
    }

    for (const p of report.processObservations.slice(0, 60)) {
      rows.push([
        'Process',
        p.id,
        `${p.name} (PID ${p.pid})`,
        p.observationStatus,
        p.pathStatus,
        p.executablePath || 'unavailable',
        `Mem=${p.workingSetMb ?? 'N/A'}MB`,
        p.observedAt,
      ]);
    }

    for (const st of report.startupObservations.slice(0, 60)) {
      rows.push([
        'Startup',
        st.id,
        st.itemName,
        st.classification,
        st.sourceType,
        st.executablePath || st.location,
        `Sig=${st.signatureStatus}`,
        st.observedAt,
      ]);
    }

    return [headers.map(csvEscape).join(','), ...rows.map((r) => r.map(csvEscape).join(','))].join('\n');
  }

  exportSoftwareAsCsv(): string {
    const items = this.getLatestSoftware(300);
    const headers = ['id', 'device_id', 'name', 'publisher', 'version', 'install_date', 'registry_location', 'metadata_missing', 'observed_at'];
    const rows = items.map((sw) => [
      sw.id,
      sw.deviceId,
      sw.name,
      sw.publisher || '',
      sw.version || '',
      sw.installDate || '',
      sw.registryLocation || '',
      sw.metadataMissing.join(';'),
      sw.observedAt,
    ]);
    return [headers.map(csvEscape).join(','), ...rows.map((r) => r.map(csvEscape).join(','))].join('\n');
  }

  private hasValidEphemeralToken(pairingId: string): boolean {
    const entry = this.ephemeralTokens.get(pairingId);
    if (!entry) return false;
    if (entry.expiresAt <= Date.now()) {
      this.ephemeralTokens.delete(pairingId);
      return false;
    }
    return true;
  }

  private getPairingById(id: string): LocalAgentPairingRecord | null {
    const row = this.db
      .prepare('SELECT * FROM local_agent_pairings WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    if (!row) return null;
    const mapped = mapPairingRow(row);
    if (mapped.status === 'paired_connected' && !this.hasValidEphemeralToken(mapped.id)) {
      return { ...mapped, status: 'paired_disconnected' };
    }
    return mapped;
  }

  private getAssessmentById(id: string): DeviceAssessmentRecord | null {
    const row = this.db
      .prepare('SELECT * FROM device_assessments WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? mapDeviceAssessmentRow(row) : null;
  }

  private persistInventory(
    assessmentId: string,
    deviceId: string,
    permissionId: string,
    raw: RawDeviceInventoryPayload,
  ): DeviceInventoryRecord {
    const id = `DEVINV-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const assessedAt = raw.assessedAt || new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO device_inventory
         (id, assessment_id, device_id, hostname, os_name, os_version, os_build, architecture, uptime_seconds, processor_model, processor_cores, memory_total_bytes, memory_used_bytes, memory_usage_percent, storage_volumes_json, network_adapters_json, unavailable_fields_json, permission_id, assessed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        assessmentId,
        deviceId,
        raw.hostname || 'unknown',
        raw.osName || 'Windows',
        raw.osVersion || 'unknown',
        raw.osBuild || 'unknown',
        raw.architecture || 'unknown',
        raw.uptimeSeconds ?? null,
        raw.processorModel ?? null,
        raw.processorCores ?? null,
        raw.memoryTotalBytes ?? null,
        raw.memoryUsedBytes ?? null,
        raw.memoryUsagePercent ?? null,
        JSON.stringify(raw.storageVolumes || []),
        JSON.stringify(raw.networkAdapters || []),
        JSON.stringify(raw.unavailableFields || []),
        permissionId,
        assessedAt,
      );

    return {
      id,
      assessmentId,
      deviceId,
      hostname: raw.hostname || 'unknown',
      osName: raw.osName || 'Windows',
      osVersion: raw.osVersion || 'unknown',
      osBuild: raw.osBuild || 'unknown',
      architecture: raw.architecture || 'unknown',
      uptimeSeconds: raw.uptimeSeconds ?? null,
      processorModel: raw.processorModel ?? null,
      processorCores: raw.processorCores ?? null,
      memoryTotalBytes: raw.memoryTotalBytes ?? null,
      memoryUsedBytes: raw.memoryUsedBytes ?? null,
      memoryUsagePercent: raw.memoryUsagePercent ?? null,
      storageVolumes: raw.storageVolumes || [],
      networkAdapters: raw.networkAdapters || [],
      unavailableFields: raw.unavailableFields || [],
      permissionId,
      assessedAt,
    };
  }

  private persistProcesses(
    assessmentId: string,
    deviceId: string,
    raw: RawProcessesPayload,
  ): DeviceProcessObservation[] {
    const observedAt = raw.observedAt || new Date().toISOString();
    const list = (raw.processes || []).slice(0, 200);

    // Statistical Z-score outlier check using LocalAiEngine (labelled as statistical baseline, never malware)
    const memValues = list.map((p) => p.workingSetMb ?? 0).filter((v) => v > 0);
    const outlierResult = memValues.length >= 4 ? this.localAi.detectOutliers(memValues, 2.5) : { outliers: [] };
    const outlierThresholds = new Set(outlierResult.outliers.map((o) => o.value));

    const insert = this.db.prepare(
      `INSERT INTO device_process_observations
       (id, assessment_id, device_id, pid, name, executable_path, path_status, start_time, cpu_seconds, working_set_mb, observation_status, evidence_note, confidence, confidence_score, observed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const out: DeviceProcessObservation[] = [];
    for (const p of list) {
      const id = `DPRC-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const pathLower = (p.executablePath || '').toLowerCase();
      const runsFromUserTemp =
        pathLower.includes('\\appdata\\local\\temp\\') ||
        pathLower.includes('\\users\\public\\') ||
        pathLower.includes('\\downloads\\');
      const isMemOutlier = p.workingSetMb !== null && outlierThresholds.has(p.workingSetMb) && p.workingSetMb > 1024;

      const observationStatus: 'normal' | 'requires_review' =
        runsFromUserTemp ? 'requires_review' : 'normal';
      const evidenceNote = runsFromUserTemp
        ? `Process binary executes from user-writable path (${p.executablePath}); inspect publisher signature manually.`
        : isMemOutlier
          ? `Statistical Z-score memory outlier (${p.workingSetMb} MB working set; performance observation only).`
          : null;
      const confidence: ConfidenceLevel = runsFromUserTemp ? 'MEDIUM' : 'HIGH';
      const confidenceScore = runsFromUserTemp ? 0.68 : 0.9;

      insert.run(
        id,
        assessmentId,
        deviceId,
        p.pid,
        p.name,
        p.executablePath,
        p.pathStatus,
        p.startTime,
        p.cpuSeconds,
        p.workingSetMb,
        observationStatus,
        evidenceNote,
        confidence,
        confidenceScore,
        observedAt,
      );

      out.push({
        id,
        assessmentId,
        deviceId,
        pid: p.pid,
        name: p.name,
        executablePath: p.executablePath,
        pathStatus: p.pathStatus,
        startTime: p.startTime,
        cpuSeconds: p.cpuSeconds,
        workingSetMb: p.workingSetMb,
        observationStatus,
        evidenceNote,
        confidence,
        confidenceScore,
        observedAt,
      });
    }
    return out;
  }

  private persistSoftware(
    assessmentId: string,
    deviceId: string,
    raw: RawSoftwarePayload,
  ): DeviceSoftwareItem[] {
    const observedAt = raw.observedAt || new Date().toISOString();
    const insert = this.db.prepare(
      `INSERT INTO device_software_inventory
       (id, assessment_id, device_id, name, publisher, version, install_date, registry_location, metadata_missing_json, observed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const out: DeviceSoftwareItem[] = [];
    for (const item of (raw.items || []).slice(0, 300)) {
      const id = `DSW-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const missing = item.metadataMissing?.length
        ? item.metadataMissing
        : [
            ...(!item.publisher ? ['publisher'] : []),
            ...(!item.version ? ['version'] : []),
            ...(!item.installDate ? ['installDate'] : []),
          ];
      insert.run(
        id,
        assessmentId,
        deviceId,
        item.name,
        item.publisher,
        item.version,
        item.installDate,
        item.registryLocation,
        JSON.stringify(missing),
        observedAt,
      );
      out.push({
        id,
        assessmentId,
        deviceId,
        name: item.name,
        publisher: item.publisher,
        version: item.version,
        installDate: item.installDate,
        registryLocation: item.registryLocation,
        metadataMissing: missing,
        observedAt,
      });
    }
    return out;
  }

  private persistStartup(
    assessmentId: string,
    deviceId: string,
    raw: RawStartupPayload,
  ): DeviceStartupObservation[] {
    const observedAt = raw.observedAt || new Date().toISOString();
    const insert = this.db.prepare(
      `INSERT INTO device_startup_observations
       (id, assessment_id, device_id, source_type, location, item_name, executable_path, publisher, signature_status, classification, observed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const out: DeviceStartupObservation[] = [];
    for (const s of (raw.items || []).slice(0, 150)) {
      const id = `DST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      // Never auto-classify unknown startup items as malware; mark as requires_review
      const classification: DeviceStartupObservation['classification'] =
        s.signatureStatus === 'signed_valid' ? 'expected' : 'requires_review';

      insert.run(
        id,
        assessmentId,
        deviceId,
        s.sourceType,
        s.location,
        s.itemName,
        s.executablePath,
        s.publisher,
        s.signatureStatus,
        classification,
        observedAt,
      );
      out.push({
        id,
        assessmentId,
        deviceId,
        sourceType: s.sourceType,
        location: s.location,
        itemName: s.itemName,
        executablePath: s.executablePath,
        publisher: s.publisher,
        signatureStatus: s.signatureStatus,
        classification,
        observedAt,
      });
    }
    return out;
  }

  private persistSecurityPosture(
    assessmentId: string,
    deviceId: string,
    raw: RawSecurityPosturePayload,
  ): DeviceSecurityPostureRecord {
    const id = `DPOST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const observedAt = raw.observedAt || new Date().toISOString();
    const disclaimer =
      'Individual OS security controls (Defender, Firewall, UAC, BitLocker, Secure Boot) reduce specific risks but do not guarantee complete endpoint security or absence of compromise.';

    this.db
      .prepare(
        `INSERT INTO device_security_posture
         (id, assessment_id, device_id, defender_status, realtime_protection, firewall_profiles_json, windows_update_json, secure_boot_status, uac_json, bitlocker_volumes_json, os_support_json, elevation_required_fields_json, disclaimer, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        assessmentId,
        deviceId,
        raw.defenderStatus,
        raw.realtimeProtection,
        JSON.stringify(raw.firewallProfiles || []),
        JSON.stringify(raw.windowsUpdateStatus || { status: 'unavailable', lastHotfixId: null, lastInstalledOn: null, pendingReboot: null }),
        raw.secureBootStatus,
        JSON.stringify(raw.uacStatus || { status: 'unavailable', consentPromptBehaviorAdmin: null }),
        JSON.stringify(raw.bitlockerVolumes || []),
        JSON.stringify(raw.osSupportStatus || { osName: 'Windows', version: 'unknown', build: 'unknown', supportNote: '' }),
        JSON.stringify(raw.elevationRequiredFields || []),
        disclaimer,
        observedAt,
      );

    return {
      id,
      assessmentId,
      deviceId,
      defenderStatus: raw.defenderStatus,
      realtimeProtection: raw.realtimeProtection,
      firewallProfiles: raw.firewallProfiles || [],
      windowsUpdateStatus: raw.windowsUpdateStatus,
      secureBootStatus: raw.secureBootStatus,
      uacStatus: raw.uacStatus,
      bitlockerVolumes: raw.bitlockerVolumes || [],
      osSupportStatus: raw.osSupportStatus,
      elevationRequiredFields: raw.elevationRequiredFields || [],
      disclaimer,
      observedAt,
    };
  }

  private persistHealth(
    assessmentId: string,
    deviceId: string,
    raw: RawDeviceHealthPayload,
  ): DeviceHealthObservation {
    const id = `DHLTH-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const observedAt = raw.observedAt || new Date().toISOString();
    const distinctionNote =
      'Performance metrics (CPU, memory, disk utilization, uptime) reflect operational resource health and are never presented as proof of security compromise.';

    this.db
      .prepare(
        `INSERT INTO device_health_history
         (id, assessment_id, device_id, cpu_utilization_percent, memory_utilization_percent, storage_max_utilization_percent, uptime_seconds, health_observations_json, collection_failures_json, distinction_note, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        assessmentId,
        deviceId,
        raw.cpuUtilizationPercent ?? null,
        raw.memoryUtilizationPercent ?? null,
        raw.storageMaxUtilizationPercent ?? null,
        raw.uptimeSeconds ?? null,
        JSON.stringify(raw.healthObservations || []),
        JSON.stringify(raw.collectionFailures || []),
        distinctionNote,
        observedAt,
      );

    return {
      id,
      assessmentId,
      deviceId,
      cpuUtilizationPercent: raw.cpuUtilizationPercent ?? null,
      memoryUtilizationPercent: raw.memoryUtilizationPercent ?? null,
      storageMaxUtilizationPercent: raw.storageMaxUtilizationPercent ?? null,
      uptimeSeconds: raw.uptimeSeconds ?? null,
      healthObservations: raw.healthObservations || [],
      collectionFailures: raw.collectionFailures || [],
      distinctionNote,
      observedAt,
    };
  }

  private evaluateSecurityPostureFindings(
    assessmentId: string,
    deviceId: string,
    evidenceId: string,
    posture: DeviceSecurityPostureRecord,
  ): DeviceFindingRecord[] {
    const created: DeviceFindingRecord[] = [];

    if (posture.defenderStatus === 'disabled' || posture.realtimeProtection === 'disabled') {
      const f = this.createDeviceFinding({
        assessmentId,
        deviceId,
        observation: `Microsoft Defender protection disabled (Defender=${posture.defenderStatus}, RealTimeProtection=${posture.realtimeProtection}).`,
        detectionMethod: 'Windows Agent Read-Only Get-MpComputerStatus Rule',
        evidenceReference: evidenceId,
        evidenceDetails: { defenderStatus: posture.defenderStatus, realtimeProtection: posture.realtimeProtection },
        baseImpact: 82,
        confidence: 'HIGH',
        confidenceScore: 0.95,
        potentialImpact: 'Real-time behavioral and signature endpoint protection is inactive unless an alternate EDR/AV solution is active.',
        recommendedRemediation: 'Enable Microsoft Defender Real-Time Protection via Windows Security settings or group policy if no third-party AV is intentionally managing the endpoint.',
        limitations: 'Does not enumerate third-party SecurityCenter2 AV registrations when unprivileged.',
      });
      created.push(f);

      this.defensiveActions.proposeAction({
        title: `Review and enable Windows Defender Real-Time Protection on ${deviceId}`,
        actionType: 'windows_posture_hardening',
        commandOrGuidance: 'Open Windows Security -> Virus & threat protection -> Manage settings -> Enable Real-time protection (or PowerShell: Set-MpPreference -DisableRealtimeMonitoring $false with admin approval).',
        riskLevel: 'medium',
      });
    }

    const disabledFw = posture.firewallProfiles.filter((p) => p.enabled === false);
    if (disabledFw.length > 0) {
      created.push(
        this.createDeviceFinding({
          assessmentId,
          deviceId,
          observation: `Windows Defender Firewall disabled for profile(s): ${disabledFw.map((p) => p.profile).join(', ')}.`,
          detectionMethod: 'Windows Agent Read-Only Get-NetFirewallProfile Rule',
          evidenceReference: evidenceId,
          evidenceDetails: { disabledProfiles: disabledFw },
          baseImpact: 74,
          confidence: 'HIGH',
          confidenceScore: 0.93,
          potentialImpact: 'Host listening services are exposed to incoming traffic on networks matching the disabled firewall profile.',
          recommendedRemediation: 'Re-enable Windows Defender Firewall for Domain, Private, and Public profiles.',
          limitations: 'Does not evaluate third-party endpoint firewalls or upstream perimeter ACLs.',
        }),
      );
    }

    if (posture.uacStatus.status === 'disabled') {
      created.push(
        this.createDeviceFinding({
          assessmentId,
          deviceId,
          observation: 'Windows User Account Control (UAC / EnableLUA) is disabled.',
          detectionMethod: 'Windows Agent Read-Only Registry Policy Rule',
          evidenceReference: evidenceId,
          evidenceDetails: { uacStatus: posture.uacStatus },
          baseImpact: 72,
          confidence: 'HIGH',
          confidenceScore: 0.94,
          potentialImpact: 'Applications executed in an administrator session run elevated silently without UAC consent prompts.',
          recommendedRemediation: 'Set EnableLUA = 1 and enforce ConsentPromptBehaviorAdmin prompting.',
          limitations: 'Checked via Policies\\System registry values.',
        }),
      );
    }

    const offBitlocker = posture.bitlockerVolumes.filter((v) => v.protectionStatus === 'off');
    if (offBitlocker.length > 0) {
      created.push(
        this.createDeviceFinding({
          assessmentId,
          deviceId,
          observation: `BitLocker drive encryption is off on fixed volume(s): ${offBitlocker.map((v) => v.mountPoint).join(', ')}.`,
          detectionMethod: 'Windows Agent Read-Only Get-BitLockerVolume Rule',
          evidenceReference: evidenceId,
          evidenceDetails: { bitlockerVolumes: offBitlocker },
          baseImpact: 64,
          confidence: 'HIGH',
          confidenceScore: 0.9,
          potentialImpact: 'Offline physical access to lost or stolen storage media could expose unencrypted volume data.',
          recommendedRemediation: 'Enable BitLocker Device Encryption and back up recovery keys safely.',
          limitations: 'May require TPM hardware and Windows edition support; third-party disk encryption is not checked.',
        }),
      );
    }

    if (posture.secureBootStatus === 'disabled') {
      created.push(
        this.createDeviceFinding({
          assessmentId,
          deviceId,
          observation: 'UEFI Secure Boot is disabled on this Windows endpoint.',
          detectionMethod: 'Windows Agent Read-Only Confirm-SecureBootUEFI Rule',
          evidenceReference: evidenceId,
          evidenceDetails: { secureBootStatus: posture.secureBootStatus },
          baseImpact: 55,
          confidence: 'HIGH',
          confidenceScore: 0.92,
          potentialImpact: 'Bootloader integrity verification prior to OS kernel loading is inactive.',
          recommendedRemediation: 'Enable Secure Boot in system UEFI firmware settings if OS installation uses UEFI GPT.',
          limitations: 'Legacy BIOS or specific VM configurations may not support UEFI Secure Boot.',
        }),
      );
    }

    return created;
  }

  private evaluateProcessObservations(
    assessmentId: string,
    deviceId: string,
    evidenceId: string,
    processes: DeviceProcessObservation[],
  ): DeviceFindingRecord[] {
    const flagged = processes.filter((p) => p.observationStatus === 'requires_review');
    if (flagged.length === 0) return [];
    return [
      this.createDeviceFinding({
        assessmentId,
        deviceId,
        observation: `${flagged.length} running process(es) executing from user-writable temp/download paths flagged for manual review (${flagged.slice(0, 3).map((p) => `${p.name}:${p.pid}`).join(', ')}).`,
        detectionMethod: 'Deterministic Path Heuristic (Non-Malware Review Classification)',
        evidenceReference: evidenceId,
        evidenceDetails: { processes: flagged.slice(0, 10) },
        baseImpact: 45,
        confidence: 'MEDIUM',
        confidenceScore: 0.68,
        potentialImpact: 'Installers or portable tools frequently run from Temp/Downloads, though unverified user-space execution warrants verification.',
        recommendedRemediation: 'Verify Authenticode digital signature and expected software provenance for listed processes; do not terminate without confirming identity.',
        limitations: 'Command-line arguments are omitted by privacy policy; unfamiliar process paths require manual verification rather than implying malware.',
      }),
    ];
  }

  private evaluateStartupObservations(
    assessmentId: string,
    deviceId: string,
    evidenceId: string,
    startup: DeviceStartupObservation[],
  ): DeviceFindingRecord[] {
    const reviewItems = startup.filter((s) => s.classification === 'requires_review');
    if (reviewItems.length === 0) return [];
    const unsignedCount = reviewItems.filter((s) => s.signatureStatus === 'unsigned').length;
    return [
      this.createDeviceFinding({
        assessmentId,
        deviceId,
        observation: `${reviewItems.length} startup entry/entries (${unsignedCount} unsigned) require operator review across Run keys, Startup folder, or Scheduled Tasks.`,
        detectionMethod: 'Windows Agent Startup & Authenticode Signature Review Rule',
        evidenceReference: evidenceId,
        evidenceDetails: {
          reviewCount: reviewItems.length,
          unsignedCount,
          sampleItems: reviewItems.slice(0, 8).map((s) => ({
            itemName: s.itemName,
            sourceType: s.sourceType,
            signatureStatus: s.signatureStatus,
          })),
        },
        baseImpact: unsignedCount > 0 ? 48 : 30,
        confidence: 'MEDIUM',
        confidenceScore: 0.72,
        potentialImpact: 'Unverified persistence entries increase startup attack surface or leftover software bloat; unverified entries are not automatically malicious.',
        recommendedRemediation: 'Confirm business need and publisher legitimacy for each startup item flagged for review.',
        limitations: 'Signature status may show unknown/unavailable for scripts, arguments-embedded commands, or elevation-protected binary paths.',
      }),
    ];
  }

  private createDeviceFinding(params: {
    assessmentId: string;
    deviceId: string;
    observation: string;
    detectionMethod: string;
    evidenceReference: string | null;
    evidenceDetails: Record<string, unknown>;
    baseImpact: number;
    confidence: ConfidenceLevel;
    confidenceScore: number;
    potentialImpact: string;
    recommendedRemediation: string;
    limitations: string;
  }): DeviceFindingRecord {
    const id = `DEVF-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const createdAt = new Date().toISOString();
    const computed = this.risk.calculateRisk({
      baseImpact: params.baseImpact,
      confidenceScore: params.confidenceScore,
      assetCriticality: 'high',
      exposureFactor: 1.0,
    });

    this.db
      .prepare(
        `INSERT INTO device_findings
         (id, assessment_id, device_id, observation, detection_method, evidence_reference, evidence_details_json, severity, confidence, confidence_score, risk_score, potential_impact, recommended_remediation, verification_status, limitations, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?)`,
      )
      .run(
        id,
        params.assessmentId,
        params.deviceId,
        params.observation,
        params.detectionMethod,
        params.evidenceReference,
        JSON.stringify(params.evidenceDetails),
        computed.severity,
        params.confidence,
        params.confidenceScore,
        computed.riskScore,
        params.potentialImpact,
        params.recommendedRemediation,
        params.limitations,
        createdAt,
      );

    return {
      id,
      assessmentId: params.assessmentId,
      deviceId: params.deviceId,
      observation: params.observation,
      detectionMethod: params.detectionMethod,
      evidenceReference: params.evidenceReference,
      evidenceDetails: params.evidenceDetails,
      severity: computed.severity,
      confidence: params.confidence,
      confidenceScore: params.confidenceScore,
      riskScore: computed.riskScore,
      potentialImpact: params.potentialImpact,
      recommendedRemediation: params.recommendedRemediation,
      verificationStatus: 'unverified',
      limitations: params.limitations,
      createdAt,
    };
  }

  private recordAgentAudit(entry: Omit<LocalAgentAuditEventRecord, 'id' | 'timestamp' | 'readOnly'>): void {
    const id = `AGAUD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const timestamp = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO local_agent_audit_events
         (id, pairing_id, device_id, operation_id, actor, outcome, read_only, duration_ms, details_json, timestamp)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      )
      .run(
        id,
        entry.pairingId,
        entry.deviceId,
        entry.operationId,
        entry.actor,
        entry.outcome,
        entry.durationMs,
        JSON.stringify(entry.details ?? {}),
        timestamp,
      );
  }
}

function mapPairingRow(r: Record<string, unknown>): LocalAgentPairingRecord {
  return {
    id: String(r.id),
    deviceId: String(r.device_id),
    platform: r.platform as DevicePlatform,
    deviceLabel: String(r.device_label),
    agentUrl: String(r.agent_url),
    status: r.status as LocalAgentPairingRecord['status'],
    approvedOperations: safeJsonParse(String(r.approved_operations_json), []),
    permissionScopeId: r.permission_scope_id ? String(r.permission_scope_id) : null,
    tokenExpiresAt: String(r.token_expires_at),
    pairedBy: String(r.paired_by),
    lastHeartbeatAt: r.last_heartbeat_at ? String(r.last_heartbeat_at) : null,
    revokedAt: r.revoked_at ? String(r.revoked_at) : null,
    createdAt: String(r.created_at),
  };
}

function mapAgentAuditRow(r: Record<string, unknown>): LocalAgentAuditEventRecord {
  return {
    id: String(r.id),
    pairingId: r.pairing_id ? String(r.pairing_id) : null,
    deviceId: String(r.device_id),
    operationId: String(r.operation_id),
    actor: String(r.actor),
    outcome: r.outcome as LocalAgentAuditEventRecord['outcome'],
    readOnly: true,
    durationMs: r.duration_ms === null || r.duration_ms === undefined ? null : Number(r.duration_ms),
    details: safeJsonParse(String(r.details_json), {}),
    timestamp: String(r.timestamp),
  };
}

function mapDeviceAssessmentRow(r: Record<string, unknown>): DeviceAssessmentRecord {
  return {
    id: String(r.id),
    assetId: r.asset_id ? String(r.asset_id) : null,
    deviceId: String(r.device_id),
    pairingId: r.pairing_id ? String(r.pairing_id) : null,
    platform: r.platform as DevicePlatform,
    permissionId: String(r.permission_id),
    actor: String(r.actor),
    status: r.status as DeviceAssessmentRecord['status'],
    operationsExecuted: safeJsonParse(String(r.operations_executed_json), []),
    limitations: safeJsonParse(String(r.limitations_json), []),
    evidenceId: r.evidence_id ? String(r.evidence_id) : null,
    startedAt: String(r.started_at),
    completedAt: r.completed_at ? String(r.completed_at) : null,
  };
}

function mapInventoryRow(r: Record<string, unknown>): DeviceInventoryRecord {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    deviceId: String(r.device_id),
    hostname: String(r.hostname),
    osName: String(r.os_name),
    osVersion: String(r.os_version),
    osBuild: String(r.os_build),
    architecture: String(r.architecture),
    uptimeSeconds: r.uptime_seconds === null ? null : Number(r.uptime_seconds),
    processorModel: r.processor_model ? String(r.processor_model) : null,
    processorCores: r.processor_cores === null ? null : Number(r.processor_cores),
    memoryTotalBytes: r.memory_total_bytes === null ? null : Number(r.memory_total_bytes),
    memoryUsedBytes: r.memory_used_bytes === null ? null : Number(r.memory_used_bytes),
    memoryUsagePercent: r.memory_usage_percent === null ? null : Number(r.memory_usage_percent),
    storageVolumes: safeJsonParse(String(r.storage_volumes_json), []),
    networkAdapters: safeJsonParse(String(r.network_adapters_json), []),
    unavailableFields: safeJsonParse(String(r.unavailable_fields_json), []),
    permissionId: String(r.permission_id),
    assessedAt: String(r.assessed_at),
  };
}

function mapProcessRow(r: Record<string, unknown>): DeviceProcessObservation {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    deviceId: String(r.device_id),
    pid: Number(r.pid),
    name: String(r.name),
    executablePath: r.executable_path ? String(r.executable_path) : null,
    pathStatus: r.path_status as DeviceProcessObservation['pathStatus'],
    startTime: r.start_time ? String(r.start_time) : null,
    cpuSeconds: r.cpu_seconds === null ? null : Number(r.cpu_seconds),
    workingSetMb: r.working_set_mb === null ? null : Number(r.working_set_mb),
    observationStatus: r.observation_status as DeviceProcessObservation['observationStatus'],
    evidenceNote: r.evidence_note ? String(r.evidence_note) : null,
    confidence: r.confidence as ConfidenceLevel,
    confidenceScore: Number(r.confidence_score),
    observedAt: String(r.observed_at),
  };
}

function mapSoftwareRow(r: Record<string, unknown>): DeviceSoftwareItem {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    deviceId: String(r.device_id),
    name: String(r.name),
    publisher: r.publisher ? String(r.publisher) : null,
    version: r.version ? String(r.version) : null,
    installDate: r.install_date ? String(r.install_date) : null,
    registryLocation: r.registry_location ? String(r.registry_location) : null,
    metadataMissing: safeJsonParse(String(r.metadata_missing_json), []),
    observedAt: String(r.observed_at),
  };
}

function mapStartupRow(r: Record<string, unknown>): DeviceStartupObservation {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    deviceId: String(r.device_id),
    sourceType: r.source_type as DeviceStartupObservation['sourceType'],
    location: String(r.location),
    itemName: String(r.item_name),
    executablePath: r.executable_path ? String(r.executable_path) : null,
    publisher: r.publisher ? String(r.publisher) : null,
    signatureStatus: r.signature_status as DeviceStartupObservation['signatureStatus'],
    classification: r.classification as DeviceStartupObservation['classification'],
    observedAt: String(r.observed_at),
  };
}

function mapPostureRow(r: Record<string, unknown>): DeviceSecurityPostureRecord {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    deviceId: String(r.device_id),
    defenderStatus: r.defender_status as DeviceSecurityPostureRecord['defenderStatus'],
    realtimeProtection: r.realtime_protection as DeviceSecurityPostureRecord['realtimeProtection'],
    firewallProfiles: safeJsonParse(String(r.firewall_profiles_json), []),
    windowsUpdateStatus: safeJsonParse(String(r.windows_update_json), {
      status: 'unavailable',
      lastHotfixId: null,
      lastInstalledOn: null,
      pendingReboot: null,
    }),
    secureBootStatus: r.secure_boot_status as DeviceSecurityPostureRecord['secureBootStatus'],
    uacStatus: safeJsonParse(String(r.uac_json), { status: 'unavailable', consentPromptBehaviorAdmin: null }),
    bitlockerVolumes: safeJsonParse(String(r.bitlocker_volumes_json), []),
    osSupportStatus: safeJsonParse(String(r.os_support_json), { osName: 'Windows', version: '', build: '', supportNote: '' }),
    elevationRequiredFields: safeJsonParse(String(r.elevation_required_fields_json), []),
    disclaimer: String(r.disclaimer),
    observedAt: String(r.observed_at),
  };
}

function mapHealthRow(r: Record<string, unknown>): DeviceHealthObservation {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    deviceId: String(r.device_id),
    cpuUtilizationPercent: r.cpu_utilization_percent === null ? null : Number(r.cpu_utilization_percent),
    memoryUtilizationPercent: r.memory_utilization_percent === null ? null : Number(r.memory_utilization_percent),
    storageMaxUtilizationPercent: r.storage_max_utilization_percent === null ? null : Number(r.storage_max_utilization_percent),
    uptimeSeconds: r.uptime_seconds === null ? null : Number(r.uptime_seconds),
    healthObservations: safeJsonParse(String(r.health_observations_json), []),
    collectionFailures: safeJsonParse(String(r.collection_failures_json), []),
    distinctionNote: String(r.distinction_note),
    observedAt: String(r.observed_at),
  };
}

function mapDeviceFindingRow(r: Record<string, unknown>): DeviceFindingRecord {
  return {
    id: String(r.id),
    assessmentId: String(r.assessment_id),
    deviceId: String(r.device_id),
    observation: String(r.observation),
    detectionMethod: String(r.detection_method),
    evidenceReference: r.evidence_reference ? String(r.evidence_reference) : null,
    evidenceDetails: safeJsonParse(String(r.evidence_details_json), {}),
    severity: r.severity as SeverityLevel,
    confidence: r.confidence as ConfidenceLevel,
    confidenceScore: Number(r.confidence_score),
    riskScore: Number(r.risk_score),
    potentialImpact: String(r.potential_impact),
    recommendedRemediation: String(r.recommended_remediation),
    verificationStatus: r.verification_status as VerificationStatus,
    limitations: String(r.limitations),
    createdAt: String(r.created_at),
  };
}

function csvEscape(raw: string): string {
  let safe = raw ?? '';
  if (/^[=+\-@\t\r]/.test(safe)) {
    safe = `'${safe}`;
  }
  return `"${safe.replace(/"/g, '""')}"`;
}
