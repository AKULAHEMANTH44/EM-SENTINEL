import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import type {
  GatewayInfo,
  LocalAgentConnectorSummary,
  LocalAgentDiagnosticRequest,
  LocalAgentDiagnosticResponse,
  LocalDnsConfigInfo,
  NetworkInterfaceObservation,
  UniversalAgentPlatform,
} from '../../shared/types.js';
import { isPrivateOrReservedIp, type PermissionAndTrustEngine } from '../engines/permissionEngine.js';

export interface LocalAgentConnectorAdapter {
  readonly platform: UniversalAgentPlatform;
  getSummary(): LocalAgentConnectorSummary;
  executeReadOnlyDiagnostic(req: LocalAgentDiagnosticRequest): Promise<LocalAgentDiagnosticResponse>;
}

const ALLOWED_DIAGNOSTIC_TYPES = new Set<LocalAgentDiagnosticRequest['diagnosticType']>([
  'interfaces',
  'gateway',
  'dns_config',
  'firewall_status',
  'routing_table',
]);

function classifyInterfaceType(name: string, internal: boolean): NetworkInterfaceObservation['interfaceType'] {
  if (internal || name === 'lo' || name.startsWith('lo')) return 'loopback';
  const lower = name.toLowerCase();
  if (lower.startsWith('wlan') || lower.startsWith('wl') || lower.includes('wi-fi') || lower.includes('wifi')) {
    return 'wireless';
  }
  if (
    lower.startsWith('tun') ||
    lower.startsWith('tap') ||
    lower.startsWith('wg') ||
    lower.startsWith('ppp') ||
    lower.startsWith('utun') ||
    lower.includes('vpn')
  ) {
    return 'tunnel_or_vpn';
  }
  if (
    lower.startsWith('eth') ||
    lower.startsWith('en') ||
    lower.startsWith('br') ||
    lower.startsWith('veth') ||
    lower.startsWith('docker')
  ) {
    return 'ethernet_or_virtual';
  }
  return 'unknown';
}

function classifyIpScope(address: string, internal: boolean): NetworkInterfaceObservation['scope'] {
  if (internal || address === '127.0.0.1' || address === '::1') return 'loopback';
  const lower = address.toLowerCase();
  if (lower.startsWith('169.254.') || lower.startsWith('fe80:')) return 'link_local';
  if (isPrivateOrReservedIp(lower)) return 'private_lan';
  return 'public_unicast';
}

function parseLinuxDefaultGateway(): GatewayInfo {
  if (os.platform() !== 'linux') {
    return {
      status: 'agent_required',
      defaultGatewayIp: null,
      interfaceName: null,
      source: 'os_platform_check',
      explanation: `Default gateway inspection on ${os.platform()} requires an authenticated local OS companion agent.`,
    };
  }

  try {
    const raw = fs.readFileSync('/proc/net/route', 'utf8');
    const lines = raw.trim().split(/\r?\n/).slice(1);
    for (const line of lines) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 4) continue;
      const iface = cols[0];
      const destHex = cols[1];
      const gwHex = cols[2];
      const flags = Number.parseInt(cols[3], 16);
      // Destination 00000000 with RTF_UP (0x1) and RTF_GATEWAY (0x2)
      if (destHex === '00000000' && (flags & 0x3) === 0x3 && /^[0-9a-fA-F]{8}$/.test(gwHex)) {
        const bytes = gwHex.match(/.{2}/g)!;
        // /proc/net/route stores IPv4 in host byte order (little-endian on x86_64/arm64)
        const ipBytes =
          os.endianness() === 'LE'
            ? [
                Number.parseInt(bytes[3], 16),
                Number.parseInt(bytes[2], 16),
                Number.parseInt(bytes[1], 16),
                Number.parseInt(bytes[0], 16),
              ]
            : bytes.map((b) => Number.parseInt(b, 16));
        const gatewayIp = ipBytes.join('.');
        return {
          status: 'available',
          defaultGatewayIp: gatewayIp,
          interfaceName: iface,
          source: '/proc/net/route (read-only Linux kernel routing table)',
          explanation: `Observed default IPv4 gateway via interface ${iface}.`,
        };
      }
    }
    return {
      status: 'unavailable',
      defaultGatewayIp: null,
      interfaceName: null,
      source: '/proc/net/route',
      explanation: 'No IPv4 default gateway entry (0.0.0.0) is currently present in /proc/net/route.',
    };
  } catch {
    return {
      status: 'agent_required',
      defaultGatewayIp: null,
      interfaceName: null,
      source: '/proc/net/route',
      explanation: 'Kernel routing table (/proc/net/route) is unreadable in this runtime environment.',
    };
  }
}

function readLocalDnsConfig(): LocalDnsConfigInfo {
  try {
    const servers = dns.getServers();
    const mapped = servers.map((srv) => {
      const cleaned = srv.trim();
      const family: 'IPv4' | 'IPv6' = net.isIPv6(cleaned) ? 'IPv6' : 'IPv4';
      let classification: LocalDnsConfigInfo['serversMaskedOrClassified'][number]['classification'] =
        'public_resolver';
      let displayValue = cleaned;

      if (cleaned === '127.0.0.1' || cleaned === '127.0.0.53' || cleaned === '::1') {
        classification = 'loopback_stub';
        displayValue = cleaned;
      } else if (cleaned.startsWith('169.254.') || cleaned.toLowerCase().startsWith('fe80:')) {
        classification = 'link_local_resolver';
        displayValue = family === 'IPv4' ? `${cleaned.split('.').slice(0, 2).join('.')}.x.x (link-local)` : 'fe80::* (link-local)';
      } else if (isPrivateOrReservedIp(cleaned)) {
        classification = 'private_lan_resolver';
        if (family === 'IPv4') {
          const octets = cleaned.split('.');
          displayValue = `${octets[0]}.${octets[1]}.x.x (internal resolver redacted)`;
        } else {
          displayValue = `${cleaned.split(':').slice(0, 2).join(':')}:* (internal resolver redacted)`;
        }
      } else {
        classification = 'public_resolver';
        displayValue = cleaned;
      }

      return { classification, family, displayValue };
    });

    return {
      status: 'available',
      serverCount: mapped.length,
      serversMaskedOrClassified: mapped,
      source: 'Node.js dns.getServers()',
      privacyNote:
        'Internal private-LAN DNS resolver addresses are partially masked to avoid exposing internal topology in exported artifacts.',
    };
  } catch {
    return {
      status: 'unavailable',
      serverCount: 0,
      serversMaskedOrClassified: [],
      source: 'Node.js dns.getServers()',
      privacyNote: 'Host DNS resolver configuration is unavailable in this environment.',
    };
  }
}

function inspectHostInterfaces(gateway: GatewayInfo): NetworkInterfaceObservation[] {
  const ifaces = os.networkInterfaces();
  const capturedAt = new Date().toISOString();
  const list: NetworkInterfaceObservation[] = [];

  for (const [name, entries] of Object.entries(ifaces)) {
    if (!entries) continue;
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      const family: 'IPv4' | 'IPv6' = entry.family === 'IPv6' ? 'IPv6' : 'IPv4';
      const gwForIface =
        family === 'IPv4' && gateway.status === 'available' && gateway.interfaceName === name
          ? gateway.defaultGatewayIp
          : null;

      list.push({
        id: `IF-${name.replace(/[^a-zA-Z0-9_-]/g, '_')}-${family}-${i}`,
        interfaceName: name,
        interfaceType: classifyInterfaceType(name, entry.internal),
        operationalStatus: 'up',
        address: entry.address,
        family,
        netmask: entry.netmask,
        cidr: entry.cidr ?? null,
        scope: classifyIpScope(entry.address, entry.internal),
        isInternal: entry.internal,
        gateway: gwForIface,
        capturedAt,
      });
    }
  }

  return list;
}

class LinuxRuntimeAndAgentConnector implements LocalAgentConnectorAdapter {
  readonly platform: UniversalAgentPlatform = 'linux';

  getSummary(): LocalAgentConnectorSummary {
    const isLinuxHost = os.platform() === 'linux';
    return {
      platform: 'linux',
      connectorName: 'Linux Local Host & Companion Agent Connector',
      status: isLinuxHost ? 'LIMITED_LOCAL_RUNTIME' : 'AGENT_REQUIRED',
      authRequirement: 'Local daemon mutual-TLS / signed operator token for privileged hooks',
      consentRequired: true,
      readOnlyOnly: true,
      supportedDiagnostics: isLinuxHost
        ? ['interfaces (os.networkInterfaces)', 'gateway (/proc/net/route)', 'dns_config (dns.getServers)']
        : [],
      unavailableDiagnostics: [
        'active nftables / iptables kernel ruleset (requires root or local agent)',
        'raw ICMP sockets / libpcap capture',
        '802.11 Wi-Fi radio BSSID scanning',
      ],
      notes: isLinuxHost
        ? 'Read-only unprivileged kernel network descriptors are inspected via Node OS APIs; active firewall/netfilter and raw packet diagnostics require the local companion agent.'
        : 'Host is not Linux; Linux endpoint diagnostics require a Linux companion agent.',
    };
  }

  async executeReadOnlyDiagnostic(
    req: LocalAgentDiagnosticRequest,
  ): Promise<LocalAgentDiagnosticResponse> {
    const started = Date.now();
    const capturedAt = new Date().toISOString();

    if (!req.consentGranted) {
      return {
        requestId: req.requestId,
        platform: this.platform,
        diagnosticType: req.diagnosticType,
        status: 'denied',
        readOnly: true,
        capturedAt,
        durationMs: Date.now() - started,
        data: null,
        explanation: 'Explicit user consent is required prior to running local diagnostic requests.',
        limitations: ['Blocked by consent policy.'],
      };
    }

    if (!ALLOWED_DIAGNOSTIC_TYPES.has(req.diagnosticType)) {
      return {
        requestId: req.requestId,
        platform: this.platform,
        diagnosticType: req.diagnosticType,
        status: 'denied',
        readOnly: true,
        capturedAt,
        durationMs: Date.now() - started,
        data: null,
        explanation: 'Diagnostic request type is not on the read-only allowlist.',
        limitations: [],
      };
    }

    if (req.diagnosticType === 'interfaces') {
      const gateway = parseLinuxDefaultGateway();
      const interfaces = inspectHostInterfaces(gateway);
      return {
        requestId: req.requestId,
        platform: this.platform,
        diagnosticType: req.diagnosticType,
        status: 'completed',
        readOnly: true,
        capturedAt,
        durationMs: Date.now() - started,
        data: { interfaces, gateway },
        explanation: `Collected ${interfaces.length} non-sensitive host interface address records via Node OS interfaces.`,
        limitations: [
          'Link speed, physical duplex, and hardware RX/TX counters require netlink/sysfs agent access.',
        ],
      };
    }

    if (req.diagnosticType === 'gateway' || req.diagnosticType === 'routing_table') {
      const gateway = parseLinuxDefaultGateway();
      return {
        requestId: req.requestId,
        platform: this.platform,
        diagnosticType: req.diagnosticType,
        status: gateway.status === 'available' ? 'completed' : gateway.status === 'unavailable' ? 'unavailable' : 'agent_required',
        readOnly: true,
        capturedAt,
        durationMs: Date.now() - started,
        data: { gateway },
        explanation: gateway.explanation,
        limitations: [
          'IPv6 default route table and policy-based routing tables require privileged netlink/agent telemetry.',
        ],
      };
    }

    if (req.diagnosticType === 'dns_config') {
      const dnsConfig = readLocalDnsConfig();
      return {
        requestId: req.requestId,
        platform: this.platform,
        diagnosticType: req.diagnosticType,
        status: dnsConfig.status === 'available' ? 'completed' : 'unavailable',
        readOnly: true,
        capturedAt,
        durationMs: Date.now() - started,
        data: { dnsConfig },
        explanation: `Observed ${dnsConfig.serverCount} configured DNS resolver entry/entries.`,
        limitations: [dnsConfig.privacyNote],
      };
    }

    // firewall_status — never guess, never run arbitrary shell commands
    return {
      requestId: req.requestId,
      platform: this.platform,
      diagnosticType: 'firewall_status',
      status: 'agent_required',
      readOnly: true,
      capturedAt,
      durationMs: Date.now() - started,
      data: {
        firewallStatus: 'agent_required',
        profilesChecked: [],
      },
      explanation:
        'Live Linux nftables/iptables/UFW kernel state cannot be inspected without privileged root/CAP_NET_ADMIN access or an authorised local companion agent. Submit exported firewall rules for static inspection instead.',
      limitations: [
        'Web backend runs unprivileged and cannot inspect host netfilter chains directly.',
      ],
    };
  }
}

class RemoteCompanionOnlyConnector implements LocalAgentConnectorAdapter {
  constructor(
    readonly platform: UniversalAgentPlatform,
    private readonly connectorName: string,
    private readonly platformNotes: string,
    private readonly unavailableDiagnostics: string[],
  ) {}

  getSummary(): LocalAgentConnectorSummary {
    return {
      platform: this.platform,
      connectorName: this.connectorName,
      status: 'AGENT_REQUIRED',
      authRequirement: 'Signed local companion agent token + mutual TLS loopback channel',
      consentRequired: true,
      readOnlyOnly: true,
      supportedDiagnostics: [],
      unavailableDiagnostics: this.unavailableDiagnostics,
      notes: this.platformNotes,
    };
  }

  async executeReadOnlyDiagnostic(
    req: LocalAgentDiagnosticRequest,
  ): Promise<LocalAgentDiagnosticResponse> {
    return {
      requestId: req.requestId,
      platform: this.platform,
      diagnosticType: req.diagnosticType,
      status: req.consentGranted ? 'agent_required' : 'denied',
      readOnly: true,
      capturedAt: new Date().toISOString(),
      durationMs: 0,
      data: null,
      explanation: req.consentGranted
        ? `${this.connectorName} is not connected in this web runtime. Install and authorise the read-only local OS agent to execute ${req.diagnosticType} on ${this.platform}.`
        : 'Explicit user consent is required.',
      limitations: [this.platformNotes],
    };
  }
}

export class UniversalLocalAgentRegistry {
  private readonly adapters: Map<UniversalAgentPlatform, LocalAgentConnectorAdapter>;

  constructor(private readonly permissions: PermissionAndTrustEngine) {
    this.adapters = new Map<UniversalAgentPlatform, LocalAgentConnectorAdapter>([
      ['linux', new LinuxRuntimeAndAgentConnector()],
      [
        'windows',
        new RemoteCompanionOnlyConnector(
          'windows',
          'Windows Companion Agent Connector',
          'Requires signed local Windows agent (NetAdapter, Get-NetFirewallProfile, Get-DnsClientServerAddress, WMI/Registry read-only).',
          [
            'Windows Defender Firewall Domain/Private/Public profiles',
            'Win32 network adapter & default gateway telemetry',
            'ARP / local subnet neighbor cache',
          ],
        ),
      ],
      [
        'macos',
        new RemoteCompanionOnlyConnector(
          'macos',
          'macOS Companion Agent Connector',
          'Requires signed local macOS agent (scutil, pfctl read-only, Application Firewall socketfilterfw).',
          [
            'macOS pfctl packet filter & Application Firewall status',
            'Airport / CoreWLAN wireless interface diagnostics',
            'scutil --dns & routing table inspection',
          ],
        ),
      ],
    ]);
  }

  getAllConnectorSummaries(): LocalAgentConnectorSummary[] {
    return [
      this.adapters.get('linux')!.getSummary(),
      this.adapters.get('windows')!.getSummary(),
      this.adapters.get('macos')!.getSummary(),
    ];
  }

  getHostGatewayInfo(): GatewayInfo {
    return parseLinuxDefaultGateway();
  }

  getHostDnsConfig(): LocalDnsConfigInfo {
    return readLocalDnsConfig();
  }

  getHostInterfaces(): { interfaces: NetworkInterfaceObservation[]; gateway: GatewayInfo } {
    const gateway = parseLinuxDefaultGateway();
    return {
      interfaces: inspectHostInterfaces(gateway),
      gateway,
    };
  }

  async runReadOnlyDiagnostic(req: LocalAgentDiagnosticRequest): Promise<LocalAgentDiagnosticResponse> {
    const adapter = this.adapters.get(req.platform);
    if (!adapter) {
      return {
        requestId: req.requestId,
        platform: req.platform,
        diagnosticType: req.diagnosticType,
        status: 'unavailable',
        readOnly: true,
        capturedAt: new Date().toISOString(),
        durationMs: 0,
        data: null,
        explanation: `Unsupported connector platform: ${req.platform}`,
        limitations: [],
      };
    }

    const boundedTimeout = Math.min(Math.max(req.timeoutMs || 4000, 500), 10_000);
    const responsePromise = adapter.executeReadOnlyDiagnostic({
      ...req,
      timeoutMs: boundedTimeout,
    });
    const timeoutPromise = new Promise<LocalAgentDiagnosticResponse>((resolve) => {
      setTimeout(() => {
        resolve({
          requestId: req.requestId,
          platform: req.platform,
          diagnosticType: req.diagnosticType,
          status: 'error',
          readOnly: true,
          capturedAt: new Date().toISOString(),
          durationMs: boundedTimeout,
          data: null,
          explanation: `Local diagnostic connector timed out after ${boundedTimeout}ms.`,
          limitations: ['Connector timeout boundary enforced.'],
        });
      }, boundedTimeout);
    });

    const response = await Promise.race([responsePromise, timeoutPromise]);

    this.permissions.logAudit({
      actor: req.actor,
      action: `network_agent.${req.diagnosticType}`,
      resourceType: 'local_agent_connector',
      resourceId: req.platform,
      scopeId: req.permissionId ?? null,
      outcome:
        response.status === 'completed'
          ? 'completed'
          : response.status === 'denied'
            ? 'denied'
            : 'failed',
      details: {
        requestId: req.requestId,
        status: response.status,
        readOnly: true,
        durationMs: response.durationMs,
      },
    });

    return response;
  }
}
