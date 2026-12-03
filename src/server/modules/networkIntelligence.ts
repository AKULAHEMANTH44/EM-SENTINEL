import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import os from 'node:os';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AssessmentMode,
  ConfidenceLevel,
  ConnectivityCheckResult,
  ConnectivityErrorCategory,
  DnsRecordInterpretation,
  FirewallObservationResult,
  LatencyMeasurementResult,
  LatencyQualityClass,
  NetworkAvailabilityHistoryItem,
  NetworkCapabilityStatusItem,
  NetworkDnsDiagnosticResult,
  NetworkFindingCategory,
  NetworkFindingRecord,
  NetworkIntelligenceReport,
  NetworkInterfaceObservation,
  NetworkStatusSummary,
  SeverityLevel,
  VerificationStatus,
} from '../../shared/types.js';
import { DigitalRealityEngine } from '../engines/digitalRealityEngine.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import {
  isPrivateOrReservedIp,
  PermissionAndTrustEngine,
  safeJsonParse,
  validateSafeExternalTarget,
} from '../engines/permissionEngine.js';
import { ReasoningEngine } from '../engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';
import { ConfigAndSupplyChainAnalyzer } from './configAndSupplyChainAnalyzer.js';
import { UniversalLocalAgentRegistry } from './localAgentConnector.js';

export interface NetworkConnectivityInput {
  target: string;
  port?: number;
  permissionId: string;
  mode: AssessmentMode;
  actor: string;
  timeoutMs?: number;
  rateLimitPerMinute?: number;
}

export interface NetworkLatencyInput extends NetworkConnectivityInput {
  probeCount?: number;
}

export interface NetworkDnsInput {
  target: string;
  permissionId: string;
  mode: AssessmentMode;
  actor: string;
  rateLimitPerMinute?: number;
}

export interface NetworkFullDiagnoseResult {
  diagnosticSessionId: string;
  connectivity: ConnectivityCheckResult;
  latency: LatencyMeasurementResult;
  dns: NetworkDnsDiagnosticResult;
  hypotheses: ReturnType<ReasoningEngine['correlateNetworkFindings']>;
  findings: NetworkFindingRecord[];
}

export class NetworkIntelligenceModule {
  private readonly reality: DigitalRealityEngine;
  private readonly evidence: EvidenceIntelligenceEngine;
  private readonly reasoning: ReasoningEngine;
  private readonly risk: RiskIntelligenceEngine;
  private readonly configAnalyzer: ConfigAndSupplyChainAnalyzer;
  readonly agentRegistry: UniversalLocalAgentRegistry;

  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {
    this.reality = new DigitalRealityEngine(db);
    this.evidence = new EvidenceIntelligenceEngine(db);
    this.reasoning = new ReasoningEngine();
    this.risk = new RiskIntelligenceEngine();
    this.configAnalyzer = new ConfigAndSupplyChainAnalyzer(db);
    this.agentRegistry = new UniversalLocalAgentRegistry(permissions);
  }

  getCapabilityMatrix(): NetworkCapabilityStatusItem[] {
    const gateway = this.agentRegistry.getHostGatewayInfo();
    return [
      {
        id: 'NET-CAP-01',
        number: 1,
        name: 'Network interface inventory',
        description: 'Enumerates host OS network interfaces, operational state, type, and IP scope.',
        status: 'IMPLEMENTED',
        executionMode: 'local_host_api',
        limitation: 'Reports interfaces visible to the EM-SENTINEL backend host; client endpoint interfaces require local agent.',
      },
      {
        id: 'NET-CAP-02',
        number: 2,
        name: 'Local network configuration information',
        description: 'Reads host platform, kernel release, and local networking configuration posture.',
        status: 'IMPLEMENTED',
        executionMode: 'local_host_api',
        limitation: 'Distinguishes unavailable OS fields explicitly rather than fabricating defaults.',
      },
      {
        id: 'NET-CAP-03',
        number: 3,
        name: 'IPv4 and IPv6 configuration visibility',
        description: 'Inspects assigned IPv4/IPv6 addresses, netmasks, CIDR prefixes, and loopback/LAN/public scopes.',
        status: 'IMPLEMENTED',
        executionMode: 'local_host_api',
        limitation: 'Hardware link-layer counters require netlink/agent telemetry.',
      },
      {
        id: 'NET-CAP-04',
        number: 4,
        name: 'Default gateway information',
        description: 'Reads Linux default IPv4 gateway via /proc/net/route or reports agent requirement on other platforms.',
        status: gateway.status === 'available' ? 'PARTIAL' : 'REQUIRES_AGENT',
        executionMode: gateway.status === 'available' ? 'local_host_api' : 'local_agent',
        limitation: 'IPv6 routing tables and Windows/macOS gateways require the local companion agent.',
      },
      {
        id: 'NET-CAP-05',
        number: 5,
        name: 'DNS configuration',
        description: 'Inspects configured host recursive resolvers with internal IP privacy masking.',
        status: 'IMPLEMENTED',
        executionMode: 'local_host_api',
        limitation: 'Internal LAN resolver octets are masked to prevent infrastructure topology leakage.',
      },
      {
        id: 'NET-CAP-06',
        number: 6,
        name: 'DNS resolution diagnostics',
        description: 'Resolves A, AAAA, MX, NS, TXT, CAA, SPF, and DMARC records with timing and failure diagnostics.',
        status: 'IMPLEMENTED',
        executionMode: 'passive_remote_probe',
        limitation: 'Uses host recursive resolver; DNSSEC RRSIG chain validation is not performed.',
      },
      {
        id: 'NET-CAP-07',
        number: 7,
        name: 'Network connectivity diagnostics',
        description: 'Performs SSRF-filtered DNS resolution, TCP handshake timing, HTTP check, and failure classification.',
        status: 'IMPLEMENTED',
        executionMode: 'passive_remote_probe',
        limitation: 'Requires explicit consent scope; blocks private/loopback/metadata IPs.',
      },
      {
        id: 'NET-CAP-08',
        number: 8,
        name: 'Latency measurement',
        description: 'Runs bounded multi-probe TCP handshake RTT measurements computing min, max, avg, and jitter.',
        status: 'IMPLEMENTED',
        executionMode: 'passive_remote_probe',
        limitation: 'Measures TCP connect RTT from the backend host, not raw ICMP round-trip time.',
      },
      {
        id: 'NET-CAP-09',
        number: 9,
        name: 'Packet-loss measurement',
        description: 'Raw ICMP packet-loss measurement versus honest TCP probe failure-rate telemetry.',
        status: 'REQUIRES_AGENT',
        executionMode: 'local_agent',
        limitation: 'Raw ICMP echo loss is unavailable without privileged raw sockets; never fabricated as 0%.',
      },
      {
        id: 'NET-CAP-10',
        number: 10,
        name: 'Network availability history',
        description: 'Persists timestamped reachability and latency checks in SQLite for trend inspection.',
        status: 'IMPLEMENTED',
        executionMode: 'passive_remote_probe',
        limitation: 'On-demand operator-initiated checks only; continuous background daemon polling is not active.',
      },
      {
        id: 'NET-CAP-11',
        number: 11,
        name: 'Network configuration assessment',
        description: 'Evaluates firewall rulesets, SSHD, Nginx, and container network configs for unsafe exposures.',
        status: 'IMPLEMENTED',
        executionMode: 'local_static_analysis',
        limitation: 'Static configuration analysis; does not modify network devices.',
      },
      {
        id: 'NET-CAP-12',
        number: 12,
        name: 'Firewall configuration visibility',
        description: 'Read-only OS firewall connector check paired with static UFW/iptables rule inspection.',
        status: 'PARTIAL',
        executionMode: 'local_agent',
        limitation: 'Live OS firewall chains (ufw/nftables/pf/Windows Defender) require the local agent.',
      },
      {
        id: 'NET-CAP-13',
        number: 13,
        name: 'Network health reporting',
        description: 'Generates structured 12-section Network Intelligence reports exportable as PDF, JSON, and CSV.',
        status: 'IMPLEMENTED',
        executionMode: 'local_static_analysis',
        limitation: 'Summarises actually recorded SQLite diagnostics and observations only.',
      },
      {
        id: 'NET-CAP-14',
        number: 14,
        name: 'Network diagnostic history',
        description: 'Stores complete diagnostic, latency, and DNS probe logs with timestamps and error categories.',
        status: 'IMPLEMENTED',
        executionMode: 'local_static_analysis',
        limitation: 'Bounded retention queries return latest 100–200 records.',
      },
      {
        id: 'NET-CAP-15',
        number: 15,
        name: 'Network risk assessment',
        description: 'Correlates observations, evidence hashes, and Risk Engine scores to rank remediation priorities.',
        status: 'IMPLEMENTED',
        executionMode: 'local_static_analysis',
        limitation: 'Separates observations and configuration concerns from confirmed vulnerabilities.',
      },
    ];
  }

  getNetworkStatus(): NetworkStatusSummary {
    const { interfaces, gateway } = this.agentRegistry.getHostInterfaces();
    const dnsConfig = this.agentRegistry.getHostDnsConfig();
    const connectors = this.agentRegistry.getAllConnectorSummaries();

    const diagnosticsRun = (
      this.db.prepare('SELECT COUNT(*) as c FROM network_diagnostics').get() as { c: number }
    ).c;
    const measurementsRun = (
      this.db.prepare('SELECT COUNT(*) as c FROM network_measurements').get() as { c: number }
    ).c;
    const dnsLookupsRun = (
      this.db.prepare('SELECT COUNT(*) as c FROM network_dns_records').get() as { c: number }
    ).c;
    const firewallObservations = (
      this.db.prepare('SELECT COUNT(*) as c FROM network_firewall_observations').get() as { c: number }
    ).c;
    const openNetworkFindings = (
      this.db
        .prepare(
          "SELECT COUNT(*) as c FROM network_findings WHERE verification_status NOT IN ('remediated', 'false_positive')",
        )
        .get() as { c: number }
    ).c;

    return {
      overallStatus: 'PARTIAL',
      hostPlatform: `${os.platform()} (${os.arch()})`,
      hostArch: os.arch(),
      hostRelease: os.release(),
      collectedAt: new Date().toISOString(),
      interfaceCount: interfaces.length,
      gateway,
      dnsConfig,
      firewallConnectorSummary: {
        status: 'agent_required',
        explanation:
          'Live host firewall rules require an authenticated local OS companion agent; static UFW/iptables rule review is operational.',
      },
      agentConnectors: connectors,
      capabilities: this.getCapabilityMatrix(),
      counts: {
        diagnosticsRun,
        measurementsRun,
        dnsLookupsRun,
        firewallObservations,
        openNetworkFindings,
      },
      technicalBoundaries: [
        'Web browser runtimes cannot enumerate OS network adapters, raw Wi-Fi radios, ARP caches, or host firewall tables directly.',
        'Backend host diagnostics reflect the EM-SENTINEL server environment and explicitly authorised remote public targets.',
        'Private RFC1918, loopback, link-local, and cloud metadata IPs are blocked on remote diagnostic probes under SSRF policy.',
        'Raw ICMP packet-loss percentage is unavailable in unprivileged environments and is never simulated or reported as 0%.',
      ],
    };
  }

  collectAndPersistInterfaces(actor = 'system'): {
    status: 'available' | 'empty';
    interfaces: NetworkInterfaceObservation[];
    gateway: ReturnType<UniversalLocalAgentRegistry['getHostGatewayInfo']>;
    dnsConfig: ReturnType<UniversalLocalAgentRegistry['getHostDnsConfig']>;
    explanation: string;
  } {
    const { interfaces, gateway } = this.agentRegistry.getHostInterfaces();
    const dnsConfig = this.agentRegistry.getHostDnsConfig();

    const insert = this.db.prepare(
      `INSERT OR REPLACE INTO network_interfaces
       (id, interface_name, interface_type, operational_status, address, family, netmask, cidr, scope, is_internal, gateway, captured_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    for (const iface of interfaces) {
      insert.run(
        iface.id,
        iface.interfaceName,
        iface.interfaceType,
        iface.operationalStatus,
        iface.address,
        iface.family,
        iface.netmask,
        iface.cidr,
        iface.scope,
        iface.isInternal ? 1 : 0,
        iface.gateway,
        iface.capturedAt,
      );
    }

    this.permissions.logAudit({
      actor,
      action: 'network.interfaces_collected',
      resourceType: 'network_interfaces',
      resourceId: 'host',
      scopeId: null,
      outcome: 'completed',
      details: { count: interfaces.length, gatewayStatus: gateway.status },
    });

    return {
      status: interfaces.length > 0 ? 'available' : 'empty',
      interfaces,
      gateway,
      dnsConfig,
      explanation:
        interfaces.length > 0
          ? `Enumerated ${interfaces.length} address bindings across host OS interfaces.`
          : 'Node os.networkInterfaces() returned no active interface bindings.',
    };
  }

  async runConnectivityCheck(input: NetworkConnectivityInput): Promise<ConnectivityCheckResult> {
    const maxPerMin = Math.min(Math.max(input.rateLimitPerMinute ?? 20, 5), 60);
    const rate = this.permissions.checkRateLimit(input.actor, maxPerMin);
    if (!rate.allowed) {
      throw new Error(`Network diagnostic rate limit exceeded (max ${maxPerMin} per minute per operator).`);
    }

    const scopeCheck = this.permissions.verifyScopeForTarget(
      input.permissionId,
      input.target,
      input.mode,
      input.actor,
    );
    if (!scopeCheck.valid) {
      throw new Error(scopeCheck.reason);
    }

    const syntaxCheck = await validateSafeExternalTarget(input.target, { skipDnsLookup: true });
    if (!syntaxCheck.allowed || !syntaxCheck.hostname || !syntaxCheck.normalizedUrl) {
      this.permissions.logAudit({
        actor: input.actor,
        action: 'network.ssrf_blocked',
        resourceType: 'network_connectivity',
        resourceId: input.target,
        scopeId: input.permissionId,
        outcome: 'denied',
        details: { reason: syntaxCheck.reason },
      });
      throw new Error(syntaxCheck.reason);
    }

    const hostname = syntaxCheck.hostname;
    const port = input.port ?? syntaxCheck.port ?? 443;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Port must be an integer between 1 and 65535.');
    }

    const timeoutMs = Math.min(Math.max(input.timeoutMs ?? 5000, 500), 15_000);
    const diagId = `NETD-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const checkedAt = new Date().toISOString();

    const asset = this.ensureNetworkAsset(hostname, `${hostname}:${port}`, input.actor, {
      port,
      lastCheckedAt: checkedAt,
    });

    // Resolve DNS explicitly so we differentiate SSRF private IP blocks vs genuine DNS failures
    let resolvedIps: string[] = [];
    let dnsStatus: ConnectivityCheckResult['dnsStatus'] = 'resolved';
    let dnsMs: number | null = 0;
    let tcpConnectMs: number | null = null;
    let httpStatus: number | null = null;
    let responseMs: number | null = null;
    let available = false;
    let timedOut = false;
    let errorCategory: ConnectivityErrorCategory = 'REACHABLE';
    let errorMessage: string | null = null;

    if (net.isIP(hostname) !== 0) {
      if (isPrivateOrReservedIp(hostname)) {
        throw new Error(`Blocked private or reserved IP address "${hostname}" under SSRF policy.`);
      }
      resolvedIps = [hostname];
      dnsStatus = 'ip_literal';
      dnsMs = 0;
    } else {
      const dnsStart = Date.now();
      try {
        const records = await dns.lookup(hostname, { all: true });
        dnsMs = Date.now() - dnsStart;
        if (!records.length) {
          dnsStatus = 'failed';
          errorCategory = 'DNS_FAILURE';
          errorMessage = `DNS lookup returned zero addresses for ${hostname}.`;
        } else {
          const blocked = records.find((r) => isPrivateOrReservedIp(r.address));
          if (blocked) {
            this.permissions.logAudit({
              actor: input.actor,
              action: 'network.ssrf_blocked',
              resourceType: 'network_connectivity',
              resourceId: hostname,
              scopeId: input.permissionId,
              outcome: 'denied',
              details: { resolvedIp: blocked.address },
            });
            throw new Error(
              `DNS resolution for "${hostname}" returned non-public IP (${blocked.address}); blocked by SSRF policy.`,
            );
          }
          resolvedIps = records.map((r) => r.address);
          dnsStatus = 'resolved';
        }
      } catch (err) {
        if (err instanceof Error && err.message.includes('SSRF policy')) {
          throw err;
        }
        dnsMs = Date.now() - dnsStart;
        dnsStatus = 'failed';
        errorCategory = 'DNS_FAILURE';
        errorMessage = err instanceof Error ? err.message : 'DNS resolution failed.';
      }
    }

    if (dnsStatus !== 'failed' && resolvedIps.length > 0) {
      const targetIp = resolvedIps[0];
      const tcpProbe = await probeTcpConnection(targetIp, port, timeoutMs);
      tcpConnectMs = tcpProbe.durationMs;
      timedOut = tcpProbe.timedOut;

      if (tcpProbe.ok) {
        available = true;
        errorCategory = 'REACHABLE';
        if (port === 443 || port === 80) {
          const httpStart = Date.now();
          try {
            const scheme = port === 443 ? 'https' : 'http';
            const probeUrl = `${scheme}://${hostname}${port === 443 || port === 80 ? '' : `:${port}`}/`;
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), Math.min(timeoutMs, 5000));
            try {
              const resp = await fetch(probeUrl, {
                method: 'HEAD',
                redirect: 'manual',
                signal: controller.signal,
              });
              httpStatus = resp.status;
              responseMs = Date.now() - httpStart;
            } finally {
              clearTimeout(timer);
            }
          } catch (httpErr) {
            responseMs = Date.now() - httpStart;
            const msg = httpErr instanceof Error ? httpErr.message : '';
            if (/tls|cert|ssl|handshake/i.test(msg)) {
              errorCategory = 'TLS_ERROR';
              errorMessage = `TCP port ${port} connected, but TLS/HTTP HEAD raised: ${msg}`;
            }
          }
        }
      } else {
        available = false;
        errorCategory = tcpProbe.category;
        errorMessage = tcpProbe.errorMessage;
      }
    }

    this.registerParentAssessment({
      id: diagId,
      assetId: asset.id,
      target: `${hostname}:${port}`,
      permissionId: input.permissionId,
      divisionId: 9,
      divisionName: 'Network Intelligence',
      mode: input.mode,
      startedAt: checkedAt,
      summary: { available, errorCategory, tcpConnectMs, dnsStatus },
      limitations: ['Bounded TCP/DNS connectivity check from EM-SENTINEL host.'],
    });

    const ev = this.evidence.collectArtifact({
      assessmentId: diagId,
      artifactType: 'network_connectivity_diagnostic',
      source: `${hostname}:${port}`,
      payload: {
        targetInput: input.target,
        hostname,
        port,
        resolvedIps,
        available,
        dnsStatus,
        dnsMs,
        tcpConnectMs,
        httpStatus,
        responseMs,
        timeoutMs,
        timedOut,
        errorCategory,
        errorMessage,
        checkedAt,
      },
    });

    this.db
      .prepare(
        `INSERT INTO network_diagnostics
         (id, target_input, hostname, port, resolved_ips_json, available, dns_status, dns_ms, tcp_connect_ms, http_status, response_ms, timeout_ms, timed_out, error_category, error_message, permission_id, actor, evidence_id, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        diagId,
        input.target,
        hostname,
        port,
        JSON.stringify(resolvedIps),
        available ? 1 : 0,
        dnsStatus,
        dnsMs,
        tcpConnectMs,
        httpStatus,
        responseMs,
        timeoutMs,
        timedOut ? 1 : 0,
        errorCategory,
        errorMessage,
        input.permissionId,
        input.actor,
        ev.id,
        checkedAt,
      );

    this.recordAvailabilityHistory({
      target: `${hostname}:${port}`,
      hostname,
      port,
      checkType: 'connectivity',
      available,
      latencyMs: tcpConnectMs,
      errorCategory: available ? 'REACHABLE' : errorCategory,
      checkedAt,
    });

    if (!available) {
      const sev: SeverityLevel = errorCategory === 'DNS_FAILURE' ? 'HIGH' : 'MEDIUM';
      const impactScore = errorCategory === 'DNS_FAILURE' ? 68 : 54;
      this.createNetworkFinding({
        diagnosticId: diagId,
        affectedAssetOrInterface: `${hostname}:${port}`,
        category: 'observation',
        detectionMethod: 'SSRF-validated DNS + TCP connectivity probe',
        observedResult: `Target ${hostname}:${port} unreachable (${errorCategory}): ${errorMessage || 'connection failed'}`,
        evidence: {
          diagId,
          evidenceId: ev.id,
          dnsStatus,
          dnsMs,
          tcpConnectMs,
          errorCategory,
        },
        severity: sev,
        confidence: 'HIGH',
        confidenceScore: 0.92,
        baseImpact: impactScore,
        assetCriticality: asset.criticality,
        potentialImpact:
          'Service unavailability or network/firewall reachability failure prevents authorised clients from connecting to this endpoint.',
        recommendedRemediation:
          errorCategory === 'DNS_FAILURE'
            ? 'Verify authoritative DNS records and local recursive resolver reachability for the target hostname.'
            : 'Verify the listening service status, upstream firewall/security group ingress rules for the target port, and routing path.',
        limitations: 'Measured from the EM-SENTINEL backend host; local network filters or remote rate-limits may differ from user networks.',
      });
    }

    this.permissions.logAudit({
      actor: input.actor,
      action: 'network.connectivity_checked',
      resourceType: 'network_diagnostic',
      resourceId: diagId,
      scopeId: input.permissionId,
      outcome: 'completed',
      details: { hostname, port, available, errorCategory, tcpConnectMs },
    });

    return {
      id: diagId,
      targetInput: input.target,
      hostname,
      port,
      resolvedIps,
      available,
      dnsStatus,
      dnsMs,
      tcpConnectMs,
      httpStatus,
      responseMs,
      timeoutMs,
      timedOut,
      errorCategory,
      errorMessage,
      permissionId: input.permissionId,
      actor: input.actor,
      evidenceId: ev.id,
      checkedAt,
    };
  }

  async runLatencyMeasurement(input: NetworkLatencyInput): Promise<LatencyMeasurementResult> {
    const maxPerMin = Math.min(Math.max(input.rateLimitPerMinute ?? 20, 5), 60);
    const rate = this.permissions.checkRateLimit(input.actor, maxPerMin);
    if (!rate.allowed) {
      throw new Error(`Latency diagnostic rate limit exceeded (max ${maxPerMin} per minute per operator).`);
    }

    const scopeCheck = this.permissions.verifyScopeForTarget(
      input.permissionId,
      input.target,
      input.mode,
      input.actor,
    );
    if (!scopeCheck.valid) {
      throw new Error(scopeCheck.reason);
    }

    const syntaxCheck = await validateSafeExternalTarget(input.target, { skipDnsLookup: true });
    if (!syntaxCheck.allowed || !syntaxCheck.hostname) {
      throw new Error(syntaxCheck.reason);
    }

    const hostname = syntaxCheck.hostname;
    const port = input.port ?? syntaxCheck.port ?? 443;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Port must be an integer between 1 and 65535.');
    }

    const probeCount = Math.min(Math.max(input.probeCount ?? 4, 2), 6);
    const timeoutMs = Math.min(Math.max(input.timeoutMs ?? 4000, 500), 8000);
    const measId = `NETM-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const measuredAt = new Date().toISOString();

    let connectHost = hostname;
    if (net.isIP(hostname) !== 0) {
      if (isPrivateOrReservedIp(hostname)) {
        throw new Error(`Blocked private or reserved IP address "${hostname}" under SSRF policy.`);
      }
    } else {
      const records = await dns.lookup(hostname, { all: true }).catch(() => []);
      if (!records.length) {
        throw new Error(`DNS lookup failed for "${hostname}"; cannot measure TCP latency.`);
      }
      const blocked = records.find((r) => isPrivateOrReservedIp(r.address));
      if (blocked) {
        throw new Error(`DNS resolved to private/reserved IP (${blocked.address}); blocked by SSRF policy.`);
      }
      connectHost = records[0].address;
    }

    const samplesMs: number[] = [];
    let tcpFailedProbeCount = 0;

    for (let i = 0; i < probeCount; i++) {
      const res = await probeTcpConnection(connectHost, port, timeoutMs);
      if (res.ok && res.durationMs !== null) {
        samplesMs.push(res.durationMs);
      } else {
        tcpFailedProbeCount++;
      }
    }

    const successCount = samplesMs.length;
    const tcpFailureRatePercent = Number(((tcpFailedProbeCount / probeCount) * 100).toFixed(1));
    const minMs = successCount > 0 ? Math.min(...samplesMs) : null;
    const maxMs = successCount > 0 ? Math.max(...samplesMs) : null;
    const avgMs =
      successCount > 0
        ? Number((samplesMs.reduce((a, b) => a + b, 0) / successCount).toFixed(2))
        : null;

    let jitterMs: number | null = null;
    if (samplesMs.length >= 2) {
      let deltaSum = 0;
      for (let i = 1; i < samplesMs.length; i++) {
        deltaSum += Math.abs(samplesMs[i] - samplesMs[i - 1]);
      }
      jitterMs = Number((deltaSum / (samplesMs.length - 1)).toFixed(2));
    }

    const qualityClass = classifyLatencyQuality(avgMs, jitterMs, tcpFailureRatePercent);
    const packetLossNote =
      'Raw ICMP packet-loss percentage is unavailable in this unprivileged environment (requires CAP_NET_RAW / local agent). ICMP packet loss is NOT reported as 0%; TCP handshake failure ratio is measured separately.';
    const limitations = [
      packetLossNote,
      `Measured ${probeCount} bounded TCP SYN-ACK connection handshakes to ${hostname}:${port}.`,
      'Latency reflects network path from the EM-SENTINEL backend host rather than end-user client devices.',
    ];

    const asset = this.ensureNetworkAsset(hostname, `${hostname}:${port}`, input.actor, {
      port,
      lastMeasuredAt: measuredAt,
    });

    this.registerParentAssessment({
      id: measId,
      assetId: asset.id,
      target: `${hostname}:${port}`,
      permissionId: input.permissionId,
      divisionId: 9,
      divisionName: 'Network Intelligence',
      mode: input.mode,
      startedAt: measuredAt,
      summary: { probeCount, successCount, avgMs, jitterMs, qualityClass, packetLossAvailable: false },
      limitations,
    });

    const ev = this.evidence.collectArtifact({
      assessmentId: measId,
      artifactType: 'network_latency_measurement',
      source: `${hostname}:${port}`,
      payload: {
        hostname,
        port,
        probeCount,
        successCount,
        tcpFailedProbeCount,
        tcpFailureRatePercent,
        samplesMs,
        minMs,
        maxMs,
        avgMs,
        jitterMs,
        icmpPacketLossPercent: null,
        packetLossAvailable: false,
        qualityClass,
        measuredAt,
      },
    });

    this.db
      .prepare(
        `INSERT INTO network_measurements
         (id, target_input, hostname, port, probe_method, probe_count, success_count, tcp_failed_probe_count, tcp_failure_rate_percent, samples_json, min_ms, max_ms, avg_ms, jitter_ms, icmp_packet_loss_percent, packet_loss_available, packet_loss_note, quality_class, limitations_json, permission_id, actor, evidence_id, measured_at)
         VALUES (?, ?, ?, ?, 'TCP connect handshake RTT', ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        measId,
        input.target,
        hostname,
        port,
        probeCount,
        successCount,
        tcpFailedProbeCount,
        tcpFailureRatePercent,
        JSON.stringify(samplesMs),
        minMs,
        maxMs,
        avgMs,
        jitterMs,
        packetLossNote,
        qualityClass,
        JSON.stringify(limitations),
        input.permissionId,
        input.actor,
        ev.id,
        measuredAt,
      );

    this.recordAvailabilityHistory({
      target: `${hostname}:${port}`,
      hostname,
      port,
      checkType: 'latency_probe',
      available: successCount > 0,
      latencyMs: avgMs,
      errorCategory: successCount > 0 ? 'REACHABLE' : 'CONNECTION_TIMEOUT',
      checkedAt: measuredAt,
    });

    if (qualityClass === 'POOR' || qualityClass === 'UNAVAILABLE' || tcpFailedProbeCount > 0) {
      this.createNetworkFinding({
        diagnosticId: measId,
        affectedAssetOrInterface: `${hostname}:${port}`,
        category: tcpFailedProbeCount > 0 ? 'configuration_concern' : 'observation',
        detectionMethod: `Bounded ${probeCount}-probe TCP connect RTT measurement`,
        observedResult: `Quality=${qualityClass} | Avg=${avgMs ?? 'N/A'}ms | Jitter=${jitterMs ?? 'N/A'}ms | TCP Probe Failures=${tcpFailureRatePercent}%`,
        evidence: {
          measId,
          evidenceId: ev.id,
          samplesMs,
          avgMs,
          jitterMs,
          tcpFailureRatePercent,
          icmpPacketLossPercent: null,
        },
        severity: qualityClass === 'UNAVAILABLE' ? 'MEDIUM' : 'LOW',
        confidence: 'HIGH',
        confidenceScore: 0.9,
        baseImpact: qualityClass === 'UNAVAILABLE' ? 52 : 34,
        assetCriticality: 'medium',
        potentialImpact:
          'Elevated latency variance or intermittent TCP probe drops can degrade TLS handshake reliability and application responsiveness.',
        recommendedRemediation:
          'Inspect intermediate routing, load-balancer SYN backlog/rate limits, and host congestion metrics along the network path.',
        limitations: packetLossNote,
      });
    }

    this.permissions.logAudit({
      actor: input.actor,
      action: 'network.latency_measured',
      resourceType: 'network_measurement',
      resourceId: measId,
      scopeId: input.permissionId,
      outcome: 'completed',
      details: { hostname, port, probeCount, successCount, avgMs, jitterMs, qualityClass },
    });

    return {
      id: measId,
      targetInput: input.target,
      hostname,
      port,
      probeMethod: 'TCP connect handshake RTT',
      probeCount,
      successCount,
      tcpFailedProbeCount,
      tcpFailureRatePercent,
      samplesMs,
      minMs,
      maxMs,
      avgMs,
      jitterMs,
      icmpPacketLossPercent: null,
      packetLossAvailable: false,
      packetLossNote,
      qualityClass,
      limitations,
      permissionId: input.permissionId,
      actor: input.actor,
      evidenceId: ev.id,
      measuredAt,
    };
  }

  async runDnsDiagnostic(input: NetworkDnsInput): Promise<NetworkDnsDiagnosticResult> {
    const maxPerMin = Math.min(Math.max(input.rateLimitPerMinute ?? 20, 5), 60);
    const rate = this.permissions.checkRateLimit(input.actor, maxPerMin);
    if (!rate.allowed) {
      throw new Error(`DNS diagnostic rate limit exceeded (max ${maxPerMin} per minute per operator).`);
    }

    const scopeCheck = this.permissions.verifyScopeForTarget(
      input.permissionId,
      input.target,
      input.mode,
      input.actor,
    );
    if (!scopeCheck.valid) {
      throw new Error(scopeCheck.reason);
    }

    const syntaxCheck = await validateSafeExternalTarget(input.target, { skipDnsLookup: true });
    if (!syntaxCheck.allowed || !syntaxCheck.hostname) {
      throw new Error(syntaxCheck.reason);
    }

    const hostname = syntaxCheck.hostname;
    const dnsId = `NDNS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const checkedAt = new Date().toISOString();
    const start = Date.now();

    const errors: Record<string, string> = {};
    let a: string[] = [];
    let aaaa: string[] = [];
    let mx: Array<{ exchange: string; priority: number }> = [];
    let ns: string[] = [];
    let txt: string[] = [];
    let caa: Array<Record<string, unknown>> = [];
    let dmarcTxt: string[] = [];

    if (net.isIP(hostname) !== 0) {
      if (isPrivateOrReservedIp(hostname)) {
        throw new Error(`Blocked private or reserved IP "${hostname}" under SSRF policy.`);
      }
      errors.IP_LITERAL = 'Target is an IP literal; domain DNS RR queries (A/AAAA/MX/NS/TXT/CAA) are not applicable.';
    } else {
      const [rA, rAAAA, rMX, rNS, rTXT, rCAA, rDmarc] = await Promise.allSettled([
        dns.resolve4(hostname),
        dns.resolve6(hostname),
        dns.resolveMx(hostname),
        dns.resolveNs(hostname),
        dns.resolveTxt(hostname),
        dns.resolveCaa(hostname),
        dns.resolveTxt(`_dmarc.${hostname}`),
      ]);

      if (rA.status === 'fulfilled') a = rA.value;
      else errors.A = sanitizeDnsErr(rA.reason);

      if (rAAAA.status === 'fulfilled') aaaa = rAAAA.value;
      else errors.AAAA = sanitizeDnsErr(rAAAA.reason);

      if (rMX.status === 'fulfilled') mx = rMX.value;
      else errors.MX = sanitizeDnsErr(rMX.reason);

      if (rNS.status === 'fulfilled') ns = rNS.value;
      else errors.NS = sanitizeDnsErr(rNS.reason);

      if (rTXT.status === 'fulfilled') txt = rTXT.value.map((chunks) => chunks.join(''));
      else errors.TXT = sanitizeDnsErr(rTXT.reason);

      if (rCAA.status === 'fulfilled') caa = rCAA.value as unknown as Array<Record<string, unknown>>;
      else errors.CAA = sanitizeDnsErr(rCAA.reason);

      if (rDmarc.status === 'fulfilled') dmarcTxt = rDmarc.value.map((chunks) => chunks.join(''));
      else errors.DMARC = sanitizeDnsErr(rDmarc.reason);
    }

    // SSRF guard on returned A/AAAA addresses
    const returnedPrivate = [...a, ...aaaa].find((ip) => isPrivateOrReservedIp(ip));
    if (returnedPrivate) {
      this.permissions.logAudit({
        actor: input.actor,
        action: 'network.ssrf_blocked',
        resourceType: 'network_dns',
        resourceId: hostname,
        scopeId: input.permissionId,
        outcome: 'denied',
        details: { returnedPrivate },
      });
      throw new Error(`DNS resolution for "${hostname}" returned non-public IP (${returnedPrivate}); blocked by SSRF policy.`);
    }

    const lookupMs = Date.now() - start;
    const spfRecords = txt.filter((t) => /^v=spf1\b/i.test(t.trim()));
    const dmarcRecords = dmarcTxt.filter((t) => /^v=DMARC1\b/i.test(t.trim()));

    const interpretations: DnsRecordInterpretation[] = [
      {
        recordType: 'A',
        status: a.length > 0 ? 'observed' : errors.A ? 'error' : 'missing',
        meaning: 'Maps hostname to IPv4 unicast addresses for network routing.',
        concern: a.length === 0 ? `No IPv4 A records resolved (${errors.A || 'empty'}).` : null,
        evidence: a,
      },
      {
        recordType: 'AAAA',
        status: aaaa.length > 0 ? 'observed' : errors.AAAA ? 'error' : 'missing',
        meaning: 'Maps hostname to IPv6 addresses for modern dual-stack connectivity.',
        concern: aaaa.length === 0 ? 'No IPv6 AAAA records observed; IPv6-only networks rely on NAT64/DNS64.' : null,
        evidence: aaaa,
      },
      {
        recordType: 'MX',
        status: mx.length > 0 ? 'observed' : errors.MX ? 'error' : 'missing',
        meaning: 'Specifies authoritative mail exchanger servers and priorities.',
        concern: mx.length === 0 ? 'No MX records configured on this hostname (expected if domain does not receive email).' : null,
        evidence: mx,
      },
      {
        recordType: 'NS',
        status: ns.length > 0 ? 'observed' : errors.NS ? 'error' : 'missing',
        meaning: 'Identifies authoritative nameservers delegating the DNS zone.',
        concern:
          ns.length === 0
            ? 'No NS records at queried hostname (often expected for subdomains vs zone apex).'
            : ns.length < 2
              ? 'Only one NS record observed; multiple nameservers improve DNS availability resilience.'
              : null,
        evidence: ns,
      },
      {
        recordType: 'TXT',
        status: txt.length > 0 ? 'observed' : errors.TXT ? 'error' : 'missing',
        meaning: 'Carries SPF policies, domain ownership verification tokens, and service metadata.',
        concern: null,
        evidence: txt,
      },
      {
        recordType: 'CAA',
        status: caa.length > 0 ? 'observed' : errors.CAA ? 'error' : 'missing',
        meaning: 'Restricts which Certificate Authorities may issue TLS certificates for the domain.',
        concern: caa.length === 0 ? 'No CAA records found at hostname; any publicly trusted CA could issue certificates unless set on parent apex.' : null,
        evidence: caa,
      },
      {
        recordType: 'SPF',
        status: spfRecords.length > 0 ? 'observed' : 'missing',
        meaning: 'Authorises legitimate SMTP senders for the domain.',
        concern:
          spfRecords.length === 0
            ? 'No SPF record found.'
            : spfRecords.some((r) => /\+all\b/i.test(r))
              ? 'Permissive "+all" SPF qualifier allows any host to send spoofed mail.'
              : null,
        evidence: spfRecords,
      },
      {
        recordType: 'DMARC',
        status: dmarcRecords.length > 0 ? 'observed' : errors.DMARC ? 'error' : 'missing',
        meaning: 'Instructs receiving mail servers how to handle SPF/DKIM failures.',
        concern:
          dmarcRecords.length === 0
            ? 'No DMARC policy published at _dmarc subdomain.'
            : dmarcRecords.some((r) => /\bp=none\b/i.test(r))
              ? 'DMARC policy is set to p=none (monitoring only, no quarantine/reject enforcement).'
              : null,
        evidence: dmarcRecords,
      },
    ];

    const recommendations: string[] = [];
    if (a.length === 0 && aaaa.length === 0 && net.isIP(hostname) === 0) {
      recommendations.push('Investigate domain registration, authoritative nameservers, and A/AAAA zone records.');
    }
    if (caa.length === 0 && net.isIP(hostname) === 0) {
      recommendations.push('Publish DNS CAA records restricting certificate issuance to authorised Certificate Authorities.');
    }
    if (spfRecords.length === 0 || dmarcRecords.length === 0) {
      recommendations.push('Publish or tighten SPF (-all) and DMARC (p=quarantine or p=reject) records if domain sends or guards against email spoofing.');
    }
    if (ns.length === 1) {
      recommendations.push('Configure at least two geographically distributed authoritative nameservers.');
    }
    if (recommendations.length === 0) {
      recommendations.push('Maintain DNS monitoring and periodically audit zone delegations and TTL configurations.');
    }

    const asset = this.ensureNetworkAsset(hostname, hostname, input.actor, {
      lastDnsCheckAt: checkedAt,
    });

    this.registerParentAssessment({
      id: dnsId,
      assetId: asset.id,
      target: hostname,
      permissionId: input.permissionId,
      divisionId: 5,
      divisionName: 'DNS Intelligence',
      mode: input.mode,
      startedAt: checkedAt,
      summary: { hostname, lookupMs, aCount: a.length, aaaaCount: aaaa.length, errorCount: Object.keys(errors).length },
      limitations: ['Observed via host recursive DNS resolver.'],
    });

    const ev = this.evidence.collectArtifact({
      assessmentId: dnsId,
      artifactType: 'network_dns_diagnostic',
      source: hostname,
      payload: {
        hostname,
        lookupMs,
        records: { a, aaaa, mx, ns, txt, caa, dmarcTxt, spfRecords },
        errors,
        checkedAt,
      },
    });

    this.db
      .prepare(
        `INSERT INTO network_dns_records
         (id, hostname, lookup_ms, records_json, errors_json, interpretations_json, recommendations_json, permission_id, actor, evidence_id, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        dnsId,
        hostname,
        lookupMs,
        JSON.stringify({ a, aaaa, mx, ns, txt, caa, dmarcTxt, spfRecords }),
        JSON.stringify(errors),
        JSON.stringify(interpretations),
        JSON.stringify(recommendations),
        input.permissionId,
        input.actor,
        ev.id,
        checkedAt,
      );

    // Record conservative DNS findings
    if (a.length === 0 && aaaa.length === 0 && net.isIP(hostname) === 0) {
      this.createNetworkFinding({
        diagnosticId: dnsId,
        affectedAssetOrInterface: hostname,
        category: 'configuration_concern',
        detectionMethod: 'Division 5 Multi-Record DNS Diagnostic',
        observedResult: `Hostname ${hostname} failed to resolve any A or AAAA address (${errors.A || 'ENOTFOUND'}).`,
        evidence: { dnsId, evidenceId: ev.id, errors },
        severity: 'HIGH',
        confidence: 'HIGH',
        confidenceScore: 0.94,
        baseImpact: 65,
        assetCriticality: 'medium',
        potentialImpact: 'Unresolvable hostname causes complete service outage for dependent clients.',
        recommendedRemediation: 'Verify DNS zone records and registrar nameserver delegation.',
        limitations: 'Observed via local host recursive DNS resolver.',
      });
    } else if (caa.length === 0 && net.isIP(hostname) === 0) {
      this.createNetworkFinding({
        diagnosticId: dnsId,
        affectedAssetOrInterface: hostname,
        category: 'configuration_concern',
        detectionMethod: 'Division 5 CAA Policy Lookup',
        observedResult: `No DNS CAA records observed on ${hostname}.`,
        evidence: { dnsId, evidenceId: ev.id, caa },
        severity: 'LOW',
        confidence: 'HIGH',
        confidenceScore: 0.88,
        baseImpact: 28,
        assetCriticality: 'medium',
        potentialImpact: 'Without CAA restriction, any publicly trusted CA could potentially issue certificates for the domain.',
        recommendedRemediation: 'Publish a DNS CAA record (e.g., 0 issue "letsencrypt.org").',
        limitations: 'Parent apex CAA records may still apply if this target is a subdomain.',
      });
    }

    this.permissions.logAudit({
      actor: input.actor,
      action: 'network.dns_diagnosed',
      resourceType: 'network_dns',
      resourceId: dnsId,
      scopeId: input.permissionId,
      outcome: 'completed',
      details: { hostname, lookupMs, aCount: a.length, aaaaCount: aaaa.length, errorCount: Object.keys(errors).length },
    });

    return {
      id: dnsId,
      hostname,
      lookupMs,
      records: { a, aaaa, mx, ns, txt, caa, dmarcTxt, spfRecords },
      errors,
      interpretations,
      recommendations,
      permissionId: input.permissionId,
      actor: input.actor,
      evidenceId: ev.id,
      checkedAt,
    };
  }

  async runFullDiagnose(input: NetworkLatencyInput): Promise<NetworkFullDiagnoseResult> {
    const diagnosticSessionId = `NETDIAG-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const connectivity = await this.runConnectivityCheck(input);
    const dnsResult = await this.runDnsDiagnostic({
      target: input.target,
      permissionId: input.permissionId,
      mode: input.mode,
      actor: input.actor,
      rateLimitPerMinute: input.rateLimitPerMinute ?? 30,
    });

    let latency: LatencyMeasurementResult;
    if (connectivity.dnsStatus !== 'failed') {
      latency = await this.runLatencyMeasurement({
        ...input,
        rateLimitPerMinute: input.rateLimitPerMinute ?? 30,
      });
    } else {
      const measuredAt = new Date().toISOString();
      const packetLossNote =
        'Raw ICMP packet-loss percentage is unavailable in this environment and was not run because DNS resolution failed.';
      latency = {
        id: `NETM-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
        targetInput: input.target,
        hostname: connectivity.hostname,
        port: connectivity.port,
        probeMethod: 'TCP connect handshake RTT (skipped due to DNS failure)',
        probeCount: 0,
        successCount: 0,
        tcpFailedProbeCount: 0,
        tcpFailureRatePercent: 0,
        samplesMs: [],
        minMs: null,
        maxMs: null,
        avgMs: null,
        jitterMs: null,
        icmpPacketLossPercent: null,
        packetLossAvailable: false,
        packetLossNote,
        qualityClass: 'UNAVAILABLE',
        limitations: [packetLossNote],
        permissionId: input.permissionId,
        actor: input.actor,
        evidenceId: null,
        measuredAt,
      };
    }

    const gateway = this.agentRegistry.getHostGatewayInfo();
    const hypotheses = this.reasoning.correlateNetworkFindings({
      dnsStatus: connectivity.dnsStatus,
      dnsErrorCount: Object.keys(dnsResult.errors).length,
      available: connectivity.available,
      errorCategory: connectivity.errorCategory,
      avgLatencyMs: latency.avgMs,
      jitterMs: latency.jitterMs,
      tcpFailureRatePercent: latency.tcpFailureRatePercent,
      packetLossAvailable: latency.packetLossAvailable,
      gatewayAvailable: gateway.status === 'available',
      firewallStatus: 'agent_required',
    });

    const findings = this.listFindings(undefined, connectivity.hostname);
    return {
      diagnosticSessionId,
      connectivity,
      latency,
      dns: dnsResult,
      hypotheses,
      findings,
    };
  }

  async inspectFirewall(options?: {
    staticRulesText?: string;
    actor?: string;
    permissionId?: string | null;
  }): Promise<FirewallObservationResult> {
    const actor = options?.actor ?? 'operator';
    const observedAt = new Date().toISOString();
    const obsId = `NFW-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const disclaimer =
      'Firewall "enabled" or static rule acceptance alone does not verify effective inbound/outbound network protection without testing active interface bindings and packet filtering.';

    const agentResponse = await this.agentRegistry.runReadOnlyDiagnostic({
      requestId: `REQ-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      platform: os.platform() === 'win32' ? 'windows' : os.platform() === 'darwin' ? 'macos' : 'linux',
      diagnosticType: 'firewall_status',
      consentGranted: true,
      permissionId: options?.permissionId ?? null,
      actor,
      timeoutMs: 3000,
    });

    let source: FirewallObservationResult['source'] = 'local_os_connector';
    let firewallStatus: FirewallObservationResult['firewallStatus'] = 'agent_required';
    let staticAnalysisSummary: string | null = null;
    const inconsistencies: string[] = [];
    let staticFindings: FirewallObservationResult['staticFindings'] = [];
    const limitations = [...agentResponse.limitations];

    if (options?.staticRulesText && options.staticRulesText.trim().length > 0) {
      source = 'static_rule_review';
      const analyzed = this.configAnalyzer.analyzeConfiguration('firewall_rules', options.staticRulesText);
      staticAnalysisSummary = analyzed.summary;
      staticFindings = analyzed.findings.map((f) => ({
        title: f.title,
        severity: f.severity,
        evidenceLine: f.evidenceLine,
        impact: f.impact,
        remediation: f.remediation,
      }));

      const lower = options.staticRulesText.toLowerCase();
      if (lower.includes('status: active') && lower.includes('default: allow (incoming)')) {
        firewallStatus = 'enabled';
        inconsistencies.push(
          'Firewall reports active status while default incoming policy is ALLOW — active state does not provide default-deny protection.',
        );
      } else if (lower.includes('status: active')) {
        firewallStatus = 'enabled';
      } else if (lower.includes('status: inactive') || lower.includes('disabled')) {
        firewallStatus = 'disabled';
        inconsistencies.push('Supplied firewall output indicates firewall filtering is disabled/inactive.');
      } else {
        firewallStatus = 'unknown';
      }

      for (const sf of staticFindings) {
        this.createNetworkFinding({
          diagnosticId: obsId,
          affectedAssetOrInterface: 'Host/Submitted Firewall Policy',
          category: 'configuration_concern',
          detectionMethod: 'Static Firewall Ruleset Inspection',
          observedResult: `${sf.title}: ${sf.evidenceLine}`,
          evidence: { obsId, evidenceLine: sf.evidenceLine },
          severity: sf.severity,
          confidence: 'HIGH',
          confidenceScore: 0.9,
          baseImpact: sf.severity === 'CRITICAL' ? 88 : sf.severity === 'HIGH' ? 72 : 48,
          assetCriticality: 'high',
          potentialImpact: sf.impact,
          recommendedRemediation: sf.remediation,
          limitations: 'Static rule analysis only; live kernel netfilter state is not verified without a local agent.',
        });
      }
    } else {
      limitations.push(agentResponse.explanation);
    }

    this.db
      .prepare(
        `INSERT INTO network_firewall_observations
         (id, source, platform, firewall_status, profiles_checked_json, static_analysis_summary, inconsistencies_json, static_findings_json, limitations_json, effective_protection_disclaimer, observed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        obsId,
        source,
        `${os.platform()} (${os.arch()})`,
        firewallStatus,
        JSON.stringify(agentResponse.data?.profilesChecked ?? []),
        staticAnalysisSummary,
        JSON.stringify(inconsistencies),
        JSON.stringify(staticFindings),
        JSON.stringify(limitations),
        disclaimer,
        observedAt,
      );

    return {
      id: obsId,
      source,
      platform: `${os.platform()} (${os.arch()})`,
      firewallStatus,
      profilesChecked: (agentResponse.data?.profilesChecked as string[]) || [],
      staticAnalysisSummary,
      inconsistencies,
      staticFindings,
      limitations,
      effectiveProtectionDisclaimer: disclaimer,
      observedAt,
    };
  }

  listFirewallObservations(limit = 20): FirewallObservationResult[] {
    const rows = this.db
      .prepare('SELECT * FROM network_firewall_observations ORDER BY observed_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      source: r.source as FirewallObservationResult['source'],
      platform: String(r.platform),
      firewallStatus: r.firewall_status as FirewallObservationResult['firewallStatus'],
      profilesChecked: safeJsonParse(String(r.profiles_checked_json), []),
      staticAnalysisSummary: r.static_analysis_summary ? String(r.static_analysis_summary) : null,
      inconsistencies: safeJsonParse(String(r.inconsistencies_json), []),
      staticFindings: safeJsonParse(String(r.static_findings_json), []),
      limitations: safeJsonParse(String(r.limitations_json), []),
      effectiveProtectionDisclaimer: String(r.effective_protection_disclaimer),
      observedAt: String(r.observed_at),
    }));
  }

  listHistory(limit = 60): {
    diagnostics: ConnectivityCheckResult[];
    measurements: LatencyMeasurementResult[];
    dnsRecords: NetworkDnsDiagnosticResult[];
    availabilityHistory: NetworkAvailabilityHistoryItem[];
  } {
    const diagRows = this.db
      .prepare('SELECT * FROM network_diagnostics ORDER BY checked_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    const measRows = this.db
      .prepare('SELECT * FROM network_measurements ORDER BY measured_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    const dnsRows = this.db
      .prepare('SELECT * FROM network_dns_records ORDER BY checked_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    const availRows = this.db
      .prepare('SELECT * FROM network_availability_history ORDER BY checked_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;

    return {
      diagnostics: diagRows.map((r) => ({
        id: String(r.id),
        targetInput: String(r.target_input),
        hostname: String(r.hostname),
        port: Number(r.port),
        resolvedIps: safeJsonParse(String(r.resolved_ips_json), []),
        available: Boolean(r.available),
        dnsStatus: r.dns_status as ConnectivityCheckResult['dnsStatus'],
        dnsMs: r.dns_ms != null ? Number(r.dns_ms) : null,
        tcpConnectMs: r.tcp_connect_ms != null ? Number(r.tcp_connect_ms) : null,
        httpStatus: r.http_status != null ? Number(r.http_status) : null,
        responseMs: r.response_ms != null ? Number(r.response_ms) : null,
        timeoutMs: Number(r.timeout_ms),
        timedOut: Boolean(r.timed_out),
        errorCategory: r.error_category as ConnectivityErrorCategory,
        errorMessage: r.error_message ? String(r.error_message) : null,
        permissionId: String(r.permission_id),
        actor: String(r.actor),
        evidenceId: r.evidence_id ? String(r.evidence_id) : null,
        checkedAt: String(r.checked_at),
      })),
      measurements: measRows.map((r) => ({
        id: String(r.id),
        targetInput: String(r.target_input),
        hostname: String(r.hostname),
        port: Number(r.port),
        probeMethod: String(r.probe_method),
        probeCount: Number(r.probe_count),
        successCount: Number(r.success_count),
        tcpFailedProbeCount: Number(r.tcp_failed_probe_count),
        tcpFailureRatePercent: Number(r.tcp_failure_rate_percent),
        samplesMs: safeJsonParse(String(r.samples_json), []),
        minMs: r.min_ms != null ? Number(r.min_ms) : null,
        maxMs: r.max_ms != null ? Number(r.max_ms) : null,
        avgMs: r.avg_ms != null ? Number(r.avg_ms) : null,
        jitterMs: r.jitter_ms != null ? Number(r.jitter_ms) : null,
        icmpPacketLossPercent: null,
        packetLossAvailable: false,
        packetLossNote: String(r.packet_loss_note),
        qualityClass: r.quality_class as LatencyQualityClass,
        limitations: safeJsonParse(String(r.limitations_json), []),
        permissionId: String(r.permission_id),
        actor: String(r.actor),
        evidenceId: r.evidence_id ? String(r.evidence_id) : null,
        measuredAt: String(r.measured_at),
      })),
      dnsRecords: dnsRows.map((r) => ({
        id: String(r.id),
        hostname: String(r.hostname),
        lookupMs: Number(r.lookup_ms),
        records: safeJsonParse(String(r.records_json), {
          a: [],
          aaaa: [],
          mx: [],
          ns: [],
          txt: [],
          caa: [],
          dmarcTxt: [],
          spfRecords: [],
        }),
        errors: safeJsonParse(String(r.errors_json), {}),
        interpretations: safeJsonParse(String(r.interpretations_json), []),
        recommendations: safeJsonParse(String(r.recommendations_json), []),
        permissionId: String(r.permission_id),
        actor: String(r.actor),
        evidenceId: r.evidence_id ? String(r.evidence_id) : null,
        checkedAt: String(r.checked_at),
      })),
      availabilityHistory: availRows.map((r) => ({
        id: String(r.id),
        target: String(r.target),
        hostname: String(r.hostname),
        port: Number(r.port),
        checkType: r.check_type as NetworkAvailabilityHistoryItem['checkType'],
        available: Boolean(r.available),
        latencyMs: r.latency_ms != null ? Number(r.latency_ms) : null,
        errorCategory: r.error_category as NetworkAvailabilityHistoryItem['errorCategory'],
        checkedAt: String(r.checked_at),
      })),
    };
  }

  listFindings(severity?: string, affectedFilter?: string): NetworkFindingRecord[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (severity && severity !== 'ALL') {
      clauses.push('severity = ?');
      params.push(severity);
    }
    if (affectedFilter) {
      clauses.push('affected_asset_or_interface LIKE ?');
      params.push(`%${affectedFilter}%`);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM network_findings ${where} ORDER BY risk_score DESC, created_at DESC LIMIT 200`)
      .all(...params) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: String(r.id),
      diagnosticId: r.diagnostic_id ? String(r.diagnostic_id) : null,
      affectedAssetOrInterface: String(r.affected_asset_or_interface),
      category: r.category as NetworkFindingCategory,
      detectionMethod: String(r.detection_method),
      observedResult: String(r.observed_result),
      evidence: safeJsonParse(String(r.evidence_json), {}),
      severity: r.severity as SeverityLevel,
      confidence: r.confidence as ConfidenceLevel,
      confidenceScore: Number(r.confidence_score),
      riskScore: Number(r.risk_score),
      potentialImpact: String(r.potential_impact),
      recommendedRemediation: String(r.recommended_remediation),
      verificationStatus: r.verification_status as VerificationStatus,
      limitations: String(r.limitations),
      createdAt: String(r.created_at),
    }));
  }

  buildNetworkReport(targetFilter = 'ALL'): NetworkIntelligenceReport {
    const { interfaces, gateway } = this.agentRegistry.getHostInterfaces();
    const dnsConfig = this.agentRegistry.getHostDnsConfig();
    const history = this.listHistory(50);
    const firewallObservations = this.listFirewallObservations(20);
    const findings = this.listFindings(undefined, targetFilter !== 'ALL' ? targetFilter : undefined);

    const filterFn = <T extends { hostname: string }>(arr: T[]) =>
      targetFilter !== 'ALL' ? arr.filter((item) => item.hostname === targetFilter) : arr;

    const connectivityResults = filterFn(history.diagnostics);
    const dnsFindings = filterFn(history.dnsRecords);
    const latencyMeasurements = filterFn(history.measurements);

    const severityDistribution: Record<SeverityLevel, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFORMATIONAL: 0,
    };
    let maxRiskScore = 0;
    let totalRisk = 0;
    for (const f of findings) {
      severityDistribution[f.severity]++;
      if (f.riskScore > maxRiskScore) maxRiskScore = f.riskScore;
      totalRisk += f.riskScore;
    }
    const highestSeverity: SeverityLevel =
      severityDistribution.CRITICAL > 0
        ? 'CRITICAL'
        : severityDistribution.HIGH > 0
          ? 'HIGH'
          : severityDistribution.MEDIUM > 0
            ? 'MEDIUM'
            : severityDistribution.LOW > 0
              ? 'LOW'
              : 'INFORMATIONAL';

    const evidenceRows = this.db
      .prepare(
        "SELECT id, artifact_type, source, sha256_hash, captured_at FROM evidence_items WHERE artifact_type LIKE 'network_%' ORDER BY captured_at DESC LIMIT 60",
      )
      .all() as Array<Record<string, unknown>>;

    const scopesCount = (
      this.db.prepare('SELECT COUNT(*) as c FROM permissions_scope WHERE revoked = 0').get() as { c: number }
    ).c;

    const recommendations: NetworkIntelligenceReport['recommendations'] = findings
      .slice(0, 10)
      .map((f, idx) => ({
        priority: `P${Math.min(idx + 1, 4)}`,
        severity: f.severity,
        area: f.affectedAssetOrInterface,
        title: f.observedResult,
        action: f.recommendedRemediation,
      }));

    if (firewallObservations.length === 0 || firewallObservations.every((fw) => fw.firewallStatus === 'agent_required')) {
      recommendations.push({
        priority: 'P3',
        severity: 'INFORMATIONAL',
        area: 'Host Firewall Visibility',
        title: 'Live OS firewall state unverified in web runtime',
        action: 'Export host firewall rules (UFW/iptables/netsh) into the static firewall reviewer or attach a signed local OS agent.',
      });
    }

    return {
      reportId: `NETREP-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      assessmentScope: {
        scopeMode: 'host_and_authorised_network_diagnostics',
        targetFilter,
        consentEnforced: true,
        totalPermissionsEvaluated: scopesCount,
      },
      assessmentTimestamp: new Date().toISOString(),
      interfaceObservations: {
        hostPlatform: `${os.platform()} (${os.arch()})`,
        gateway,
        dnsConfig,
        interfaces,
      },
      connectivityResults,
      dnsFindings,
      latencyMeasurements,
      packetLossStatus: {
        icmpPacketLossAvailable: false,
        explanation:
          'Raw ICMP packet-loss measurement is unavailable without privileged raw sockets or a local companion agent; TCP probe connection failure rate is reported separately and ICMP packet loss is never defaulted to 0%.',
        recentTcpProbeFailureRates: latencyMeasurements.slice(0, 15).map((m) => ({
          target: `${m.hostname}:${m.port}`,
          tcpFailureRatePercent: m.tcpFailureRatePercent,
          measuredAt: m.measuredAt,
        })),
      },
      firewallObservations,
      riskAssessment: {
        highestSeverity,
        maxRiskScore,
        averageRiskScore: findings.length > 0 ? Number((totalRisk / findings.length).toFixed(1)) : 0,
        severityDistribution,
        openNetworkFindingsCount: findings.filter(
          (f) => f.verificationStatus !== 'remediated' && f.verificationStatus !== 'false_positive',
        ).length,
        findings,
      },
      evidenceReferences: evidenceRows.map((r) => ({
        evidenceId: String(r.id),
        artifactType: String(r.artifact_type),
        source: String(r.source),
        sha256Hash: String(r.sha256_hash),
        capturedAt: String(r.captured_at),
      })),
      recommendations,
      technicalLimitations: [
        'Host interface and gateway data reflect the EM-SENTINEL backend server host; client LAN endpoints require a local OS companion agent.',
        'Raw packet capture (PCAP), Wi-Fi 802.11 BSSID scanning, and ICMP echo packet-loss counters are unavailable in unprivileged browser/container runtimes.',
        'Private RFC1918, loopback, and cloud metadata endpoints are blocked for remote probes under SSRF protection.',
      ],
    };
  }

  exportReportAsCsv(report: NetworkIntelligenceReport): string {
    const csvEscape = (val: unknown): string => {
      const s = String(val ?? '');
      const safe = /^[=+\-@]/.test(s) ? `'${s}` : s;
      return `"${safe.replace(/"/g, '""')}"`;
    };

    const lines: string[] = [];
    lines.push(
      ['Section', 'RecordId', 'TargetOrInterface', 'StatusOrSeverity', 'CategoryOrMetric', 'ValueOrObservation', 'ConfidenceOrNote', 'Timestamp']
        .map(csvEscape)
        .join(','),
    );

    for (const iface of report.interfaceObservations.interfaces) {
      lines.push(
        [
          'Interface',
          iface.id,
          iface.interfaceName,
          iface.operationalStatus,
          `${iface.family} (${iface.scope})`,
          `${iface.address} / ${iface.cidr ?? iface.netmask}`,
          iface.gateway ? `Gateway: ${iface.gateway}` : 'No direct gateway bound',
          iface.capturedAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }

    for (const conn of report.connectivityResults) {
      lines.push(
        [
          'Connectivity',
          conn.id,
          `${conn.hostname}:${conn.port}`,
          conn.available ? 'REACHABLE' : conn.errorCategory,
          `DNS=${conn.dnsMs ?? 'N/A'}ms | TCP=${conn.tcpConnectMs ?? 'N/A'}ms`,
          conn.errorMessage || `HTTP=${conn.httpStatus ?? 'N/A'}`,
          `Scope=${conn.permissionId}`,
          conn.checkedAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }

    for (const meas of report.latencyMeasurements) {
      lines.push(
        [
          'LatencyAndQuality',
          meas.id,
          `${meas.hostname}:${meas.port}`,
          meas.qualityClass,
          `Avg=${meas.avgMs ?? 'N/A'}ms | Jitter=${meas.jitterMs ?? 'N/A'}ms`,
          `TCPFailRate=${meas.tcpFailureRatePercent}% (${meas.successCount}/${meas.probeCount} probes)`,
          'ICMP packet loss: unavailable',
          meas.measuredAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }

    for (const f of report.riskAssessment.findings) {
      lines.push(
        [
          'NetworkFinding',
          f.id,
          f.affectedAssetOrInterface,
          f.severity,
          f.category,
          f.observedResult,
          `Confidence=${f.confidence} (${Math.round(f.confidenceScore * 100)}%) Risk=${f.riskScore}`,
          f.createdAt,
        ]
          .map(csvEscape)
          .join(','),
      );
    }

    return lines.join('\n');
  }

  updateFindingStatus(id: string, status: VerificationStatus, actor: string): boolean {
    const res = this.db
      .prepare('UPDATE network_findings SET verification_status = ? WHERE id = ?')
      .run(status, id);
    if (res.changes > 0) {
      this.permissions.logAudit({
        actor,
        action: 'network_finding.status_updated',
        resourceType: 'network_finding',
        resourceId: id,
        scopeId: null,
        outcome: 'completed',
        details: { verificationStatus: status },
      });
      return true;
    }
    return false;
  }

  private recordAvailabilityHistory(entry: Omit<NetworkAvailabilityHistoryItem, 'id'>): void {
    const id = `NAV-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    this.db
      .prepare(
        `INSERT INTO network_availability_history
         (id, target, hostname, port, check_type, available, latency_ms, error_category, checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        entry.target,
        entry.hostname,
        entry.port,
        entry.checkType,
        entry.available ? 1 : 0,
        entry.latencyMs,
        entry.errorCategory,
        entry.checkedAt,
      );
  }

  private createNetworkFinding(params: {
    diagnosticId: string | null;
    affectedAssetOrInterface: string;
    category: NetworkFindingCategory;
    detectionMethod: string;
    observedResult: string;
    evidence: Record<string, unknown>;
    severity: SeverityLevel;
    confidence: ConfidenceLevel;
    confidenceScore: number;
    baseImpact: number;
    assetCriticality: 'critical' | 'high' | 'medium' | 'low';
    potentialImpact: string;
    recommendedRemediation: string;
    limitations: string;
  }): NetworkFindingRecord {
    const id = `NETF-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const createdAt = new Date().toISOString();
    const computed = this.risk.calculateRisk({
      baseImpact: params.baseImpact,
      confidenceScore: params.confidenceScore,
      assetCriticality: params.assetCriticality,
      exposureFactor: 1.0,
    });

    this.db
      .prepare(
        `INSERT INTO network_findings
         (id, diagnostic_id, affected_asset_or_interface, category, detection_method, observed_result, evidence_json, severity, confidence, confidence_score, risk_score, potential_impact, recommended_remediation, verification_status, limitations, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unverified', ?, ?)`,
      )
      .run(
        id,
        params.diagnosticId,
        params.affectedAssetOrInterface,
        params.category,
        params.detectionMethod,
        params.observedResult,
        JSON.stringify(params.evidence),
        params.severity,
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
      diagnosticId: params.diagnosticId,
      affectedAssetOrInterface: params.affectedAssetOrInterface,
      category: params.category,
      detectionMethod: params.detectionMethod,
      observedResult: params.observedResult,
      evidence: params.evidence,
      severity: params.severity,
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

  private ensureNetworkAsset(
    hostname: string,
    target: string,
    owner: string,
    metadata: Record<string, unknown>,
  ) {
    const existing = this.reality.findAssetByTarget(hostname);
    if (existing) return existing;
    return this.reality.registerAsset({
      name: hostname,
      assetType: 'network',
      target,
      owner,
      environment: 'authorised-diagnostic',
      criticality: 'medium',
      metadata,
    });
  }

  private registerParentAssessment(params: {
    id: string;
    assetId: string | null;
    target: string;
    permissionId: string;
    divisionId: number;
    divisionName: string;
    mode: AssessmentMode;
    startedAt: string;
    summary: Record<string, unknown>;
    limitations: string[];
  }): void {
    const completedAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT OR IGNORE INTO assessments
         (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, completed_at, duration_ms, summary_json, limitations_json, error_message)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?, 0, ?, ?, NULL)`,
      )
      .run(
        params.id,
        params.assetId,
        params.target,
        params.permissionId,
        params.divisionId,
        params.divisionName,
        params.mode,
        params.startedAt,
        completedAt,
        JSON.stringify(params.summary),
        JSON.stringify(params.limitations),
      );
  }
}

async function probeTcpConnection(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<{
  ok: boolean;
  durationMs: number | null;
  timedOut: boolean;
  category: ConnectivityErrorCategory;
  errorMessage: string | null;
}> {
  return new Promise((resolve) => {
    const start = Date.now();
    let settled = false;
    const socket = net.createConnection({ host, port });

    const finish = (res: {
      ok: boolean;
      durationMs: number | null;
      timedOut: boolean;
      category: ConnectivityErrorCategory;
      errorMessage: string | null;
    }) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(res);
    };

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => {
      finish({
        ok: true,
        durationMs: Date.now() - start,
        timedOut: false,
        category: 'REACHABLE',
        errorMessage: null,
      });
    });

    socket.once('timeout', () => {
      finish({
        ok: false,
        durationMs: Date.now() - start,
        timedOut: true,
        category: 'CONNECTION_TIMEOUT',
        errorMessage: `TCP connection to ${host}:${port} timed out after ${timeoutMs}ms.`,
      });
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      const code = err.code || '';
      let category: ConnectivityErrorCategory = 'UNKNOWN_ERROR';
      if (code === 'ECONNREFUSED') category = 'CONNECTION_REFUSED';
      else if (code === 'ETIMEDOUT' || code === 'EHOSTUNREACH') category = 'CONNECTION_TIMEOUT';
      else if (code === 'ENETUNREACH') category = 'NETWORK_UNREACHABLE';
      else if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') category = 'DNS_FAILURE';

      finish({
        ok: false,
        durationMs: Date.now() - start,
        timedOut: category === 'CONNECTION_TIMEOUT',
        category,
        errorMessage: err.message || `TCP probe error (${code || 'unknown'})`,
      });
    });
  });
}

function classifyLatencyQuality(
  avgMs: number | null,
  jitterMs: number | null,
  tcpFailureRatePercent: number,
): LatencyQualityClass {
  if (avgMs === null || tcpFailureRatePercent >= 100) return 'UNAVAILABLE';
  if (tcpFailureRatePercent > 0 || avgMs >= 250 || (jitterMs !== null && jitterMs >= 50)) {
    return 'POOR';
  }
  if (avgMs >= 120 || (jitterMs !== null && jitterMs >= 25)) return 'FAIR';
  if (avgMs >= 45 || (jitterMs !== null && jitterMs >= 10)) return 'GOOD';
  return 'EXCELLENT';
}

function sanitizeDnsErr(err: unknown): string {
  if (err && typeof err === 'object' && 'code' in err) {
    return String((err as { code?: unknown }).code || 'DNS_ERROR');
  }
  if (err instanceof Error) return err.message;
  return 'DNS_ERROR';
}
