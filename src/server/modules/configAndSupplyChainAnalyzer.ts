import os from 'node:os';
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { SeverityLevel } from '../../shared/types.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';

export type ConfigAnalysisKind =
  | 'firewall_rules'
  | 'sshd_config'
  | 'nginx_config'
  | 'dockerfile'
  | 'docker_compose'
  | 'iam_policy'
  | 'android_manifest'
  | 'package_json'
  | 'requirements_txt';

export interface StaticConfigFinding {
  title: string;
  severity: SeverityLevel;
  confidenceScore: number;
  divisionId: number;
  divisionName: string;
  evidenceLine: string;
  impact: string;
  remediation: string;
}

export interface ConfigAnalysisReport {
  analysisId: string;
  kind: ConfigAnalysisKind;
  findings: StaticConfigFinding[];
  matchedAdvisories: Array<Record<string, unknown>>;
  summary: string;
  limitations: string[];
  analyzedAt: string;
}

export class ConfigAndSupplyChainAnalyzer {
  private readonly evidence: EvidenceIntelligenceEngine;
  private readonly risk: RiskIntelligenceEngine;

  constructor(private readonly db: DatabaseSync) {
    this.evidence = new EvidenceIntelligenceEngine(db);
    this.risk = new RiskIntelligenceEngine();
  }

  getHostEnvironmentTelemetry() {
    const interfaces = os.networkInterfaces();
    const sanitizedInterfaces: Array<{
      name: string;
      family: string;
      address: string;
      internal: boolean;
      cidr: string | null;
    }> = [];

    for (const [name, addrs] of Object.entries(interfaces)) {
      if (!addrs) continue;
      for (const a of addrs) {
        sanitizedInterfaces.push({
          name,
          family: a.family,
          address: a.address,
          internal: a.internal,
          cidr: a.cidr,
        });
      }
    }

    return {
      hostname: os.hostname(),
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      uptimeSeconds: Math.round(os.uptime()),
      totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
      freeMemoryMb: Math.round(os.freemem() / (1024 * 1024)),
      cpuCount: os.cpus().length,
      networkInterfaces: sanitizedInterfaces,
      companionAgentStatus: 'NOT_CONNECTED',
      boundaryNotice:
        'Browser and server sandboxes only expose local runtime host interfaces. Remote endpoint hardware, Wi-Fi 802.11 radios, BitLocker/FileVault, and local LAN ARP sweeps require an authorised local companion agent.',
    };
  }

  analyzeConfiguration(kind: ConfigAnalysisKind, content: string): ConfigAnalysisReport {
    const text = content || '';
    const findings: StaticConfigFinding[] = [];
    const matchedAdvisories: Array<Record<string, unknown>> = [];
    const lines = text.split(/\r?\n/);

    if (kind === 'firewall_rules') {
      const hasDefaultDeny =
        /default:\s*deny\s*\(incoming\)/i.test(text) ||
        /:INPUT\s+DROP/i.test(text) ||
        /policy\s+DROP/i.test(text);

      if (!hasDefaultDeny) {
        findings.push({
          title: 'No explicit default-deny inbound firewall policy detected',
          severity: 'MEDIUM',
          confidenceScore: 0.78,
          divisionId: 11,
          divisionName: 'Firewall and Network Configuration',
          evidenceLine: 'Missing "Default: deny (incoming)" or ":INPUT DROP"',
          impact: 'Services listening on high/ephemeral ports may be exposed if not explicitly blocked.',
          remediation: 'Configure default inbound deny (e.g. "ufw default deny incoming" or "iptables -P INPUT DROP").',
        });
      }

      const sensitivePorts = [
        { port: '22', service: 'SSH', impact: 'Exposes remote shell to brute-force attacks.' },
        { port: '23', service: 'Telnet', impact: 'Cleartext unencrypted remote administration protocol.' },
        { port: '3389', service: 'RDP', impact: 'High-value remote desktop target exposed to the internet.' },
        { port: '5432', service: 'PostgreSQL', impact: 'Direct database network exposure.' },
        { port: '3306', service: 'MySQL', impact: 'Direct database network exposure.' },
        { port: '6379', service: 'Redis', impact: 'Often unauthenticated in-memory store exposed publicly.' },
        { port: '27017', service: 'MongoDB', impact: 'Direct database exposure.' },
      ];

      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const isAnywhere =
          /anywhere|0\.0\.0\.0\/0|::\/0/i.test(trimmed) && /allow|accept/i.test(trimmed);
        if (isAnywhere) {
          for (const sp of sensitivePorts) {
            const portRe = new RegExp(`\\b${sp.port}(?:/(?:tcp|udp))?\\b`, 'i');
            if (portRe.test(trimmed)) {
              findings.push({
                title: `Unrestricted 0.0.0.0/0 inbound rule for ${sp.service} (port ${sp.port})`,
                severity: sp.port === '23' || sp.port === '6379' || sp.port === '3389' ? 'CRITICAL' : 'HIGH',
                confidenceScore: 0.92,
                divisionId: 11,
                divisionName: 'Firewall and Network Configuration',
                evidenceLine: trimmed.slice(0, 140),
                impact: sp.impact,
                remediation: `Restrict port ${sp.port} ingress to VPN/bastion CIDR ranges rather than Anywhere / 0.0.0.0/0.`,
              });
            }
          }
        }
      }
    } else if (kind === 'sshd_config') {
      if (/^\s*PermitRootLogin\s+yes\b/im.test(text)) {
        findings.push({
          title: 'SSH PermitRootLogin enabled',
          severity: 'HIGH',
          confidenceScore: 0.95,
          divisionId: 13,
          divisionName: 'Server Security Intelligence',
          evidenceLine: 'PermitRootLogin yes',
          impact: 'Allows direct root authentication attempts over SSH.',
          remediation: 'Set PermitRootLogin no and use unprivileged sudo accounts.',
        });
      }
      if (/^\s*PasswordAuthentication\s+yes\b/im.test(text)) {
        findings.push({
          title: 'SSH PasswordAuthentication enabled',
          severity: 'MEDIUM',
          confidenceScore: 0.9,
          divisionId: 13,
          divisionName: 'Server Security Intelligence',
          evidenceLine: 'PasswordAuthentication yes',
          impact: 'Exposes SSH daemon to credential stuffing and password brute force.',
          remediation: 'Set PasswordAuthentication no and enforce Ed25519/RSA key-based authentication.',
        });
      }
      if (/^\s*PermitEmptyPasswords\s+yes\b/im.test(text)) {
        findings.push({
          title: 'SSH PermitEmptyPasswords enabled',
          severity: 'CRITICAL',
          confidenceScore: 0.99,
          divisionId: 13,
          divisionName: 'Server Security Intelligence',
          evidenceLine: 'PermitEmptyPasswords yes',
          impact: 'Accounts without passwords can authenticate directly.',
          remediation: 'Set PermitEmptyPasswords no immediately.',
        });
      }
    } else if (kind === 'nginx_config') {
      if (/server_tokens\s+on\s*;/i.test(text) || !/server_tokens\s+off\s*;/i.test(text)) {
        findings.push({
          title: 'Nginx server_tokens not explicitly disabled',
          severity: 'LOW',
          confidenceScore: 0.85,
          divisionId: 13,
          divisionName: 'Server Security Intelligence',
          evidenceLine: 'server_tokens off; not found',
          impact: 'Exposes exact Nginx version in Server headers and error pages.',
          remediation: 'Add server_tokens off; inside http {} or server {} block.',
        });
      }
      if (/TLSv1(\.0)?\b|TLSv1\.1\b|SSLv3\b/i.test(text)) {
        findings.push({
          title: 'Deprecated SSL/TLS protocol configured in Nginx ssl_protocols',
          severity: 'HIGH',
          confidenceScore: 0.95,
          divisionId: 32,
          divisionName: 'Cryptography and Encryption Assessment',
          evidenceLine: lines.find((l) => /ssl_protocols/i.test(l))?.trim() || 'Legacy TLS protocol reference',
          impact: 'Permits weak legacy TLS 1.0/1.1 or SSLv3 negotiation.',
          remediation: 'Set ssl_protocols TLSv1.2 TLSv1.3;',
        });
      }
      if (/autoindex\s+on\s*;/i.test(text)) {
        findings.push({
          title: 'Directory listing (autoindex on) enabled',
          severity: 'MEDIUM',
          confidenceScore: 0.92,
          divisionId: 2,
          divisionName: 'Web Application Security',
          evidenceLine: 'autoindex on;',
          impact: 'May expose static directory contents to unauthenticated visitors.',
          remediation: 'Set autoindex off; unless intentional public file browsing is required.',
        });
      }
    } else if (kind === 'dockerfile') {
      if (/^FROM\s+\S+:latest\b/im.test(text) || /^FROM\s+[^:\s]+\s*$/im.test(text)) {
        findings.push({
          title: 'Unpinned :latest or untagged base image in Dockerfile',
          severity: 'MEDIUM',
          confidenceScore: 0.9,
          divisionId: 15,
          divisionName: 'Container and Virtualisation Security',
          evidenceLine: lines.find((l) => /^FROM\s+/i.test(l))?.trim() || 'FROM instruction',
          impact: 'Non-deterministic builds can silently pull breaking or compromised base layers.',
          remediation: 'Pin base images to an explicit version tag and SHA-256 digest.',
        });
      }
      if (!/^\s*USER\s+(?!root\b)\S+/im.test(text)) {
        findings.push({
          title: 'Container runs as root (no non-root USER directive)',
          severity: 'HIGH',
          confidenceScore: 0.9,
          divisionId: 15,
          divisionName: 'Container and Virtualisation Security',
          evidenceLine: 'No non-root USER instruction found',
          impact: 'Increases container breakout blast radius if application process is compromised.',
          remediation: 'Create and switch to a non-root user (e.g. USER node or USER 10001).',
        });
      }
      if (/curl\s+[^|\n]+\|\s*(?:sh|bash)/i.test(text)) {
        findings.push({
          title: 'Unverified remote script piped directly to shell (curl | sh)',
          severity: 'HIGH',
          confidenceScore: 0.94,
          divisionId: 24,
          divisionName: 'Software Dependency and Supply Chain Security',
          evidenceLine: lines.find((l) => /curl\s+[^|\n]+\|\s*(?:sh|bash)/i.test(l))?.trim() || 'curl | sh',
          impact: 'Supply-chain compromise or MITM during build executes arbitrary commands.',
          remediation: 'Download installer artifact, verify SHA-256 checksum, then execute.',
        });
      }
    } else if (kind === 'docker_compose') {
      if (/privileged:\s*true/i.test(text)) {
        findings.push({
          title: 'Docker Compose service configured with privileged: true',
          severity: 'CRITICAL',
          confidenceScore: 0.98,
          divisionId: 15,
          divisionName: 'Container and Virtualisation Security',
          evidenceLine: 'privileged: true',
          impact: 'Grants container full host kernel capabilities and device access.',
          remediation: 'Remove privileged: true and grant only minimal Linux capabilities via cap_add if strictly needed.',
        });
      }
      if (/\/var\/run\/docker\.sock/i.test(text)) {
        findings.push({
          title: 'Host Docker socket (/var/run/docker.sock) mounted into container',
          severity: 'HIGH',
          confidenceScore: 0.96,
          divisionId: 15,
          divisionName: 'Container and Virtualisation Security',
          evidenceLine: '/var/run/docker.sock',
          impact: 'Allows container process to control host Docker daemon and escalate to root on host.',
          remediation: 'Avoid mounting docker.sock inside application containers; use rootless or scoped proxy if required.',
        });
      }
      if (/network_mode:\s*["']?host["']?/i.test(text)) {
        findings.push({
          title: 'Container configured with host network namespace (network_mode: host)',
          severity: 'MEDIUM',
          confidenceScore: 0.92,
          divisionId: 15,
          divisionName: 'Container and Virtualisation Security',
          evidenceLine: 'network_mode: host',
          impact: 'Bypasses container network isolation and exposes host loopback services.',
          remediation: 'Use isolated bridge networks and explicit port bindings.',
        });
      }
    } else if (kind === 'iam_policy') {
      if (/"Action"\s*:\s*"\*"/i.test(text) && /"Resource"\s*:\s*"\*"/i.test(text)) {
        findings.push({
          title: 'Overly broad IAM policy with Action: "*" and Resource: "*"',
          severity: 'CRITICAL',
          confidenceScore: 0.96,
          divisionId: 14,
          divisionName: 'Cloud Security Intelligence',
          evidenceLine: '"Action": "*" with "Resource": "*"',
          impact: 'Grants full administrative privileges across all cloud resources.',
          remediation: 'Apply least-privilege scoping to specific service actions and resource ARNs.',
        });
      }
    } else if (kind === 'android_manifest') {
      if (/android:debuggable=["']true["']/i.test(text)) {
        findings.push({
          title: 'Android application marked android:debuggable="true"',
          severity: 'HIGH',
          confidenceScore: 0.98,
          divisionId: 20,
          divisionName: 'Android Security Intelligence',
          evidenceLine: 'android:debuggable="true"',
          impact: 'Allows runtime debugger attachment and internal sandbox inspection on devices.',
          remediation: 'Remove android:debuggable="true" from release manifests.',
        });
      }
      if (/android:usesCleartextTraffic=["']true["']/i.test(text)) {
        findings.push({
          title: 'Android cleartext HTTP traffic permitted (usesCleartextTraffic="true")',
          severity: 'MEDIUM',
          confidenceScore: 0.95,
          divisionId: 20,
          divisionName: 'Android Security Intelligence',
          evidenceLine: 'android:usesCleartextTraffic="true"',
          impact: 'Permits unencrypted HTTP network requests from the mobile app.',
          remediation: 'Set usesCleartextTraffic="false" and enforce HTTPS via network_security_config.xml.',
        });
      }
      if (/android:allowBackup=["']true["']/i.test(text)) {
        findings.push({
          title: 'Android application data backup enabled (allowBackup="true")',
          severity: 'LOW',
          confidenceScore: 0.92,
          divisionId: 20,
          divisionName: 'Android Security Intelligence',
          evidenceLine: 'android:allowBackup="true"',
          impact: 'Application local data may be extracted via ADB backups on unlocked devices.',
          remediation: 'Set android:allowBackup="false" or configure explicit dataExtractionRules.',
        });
      }
    } else if (kind === 'package_json') {
      try {
        const pkg = JSON.parse(text) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
          scripts?: Record<string, string>;
        };
        const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        for (const [name, ver] of Object.entries(allDeps)) {
          if (ver === '*' || ver === 'latest') {
            findings.push({
              title: `Unpinned wildcard dependency "${name}": "${ver}"`,
              severity: 'MEDIUM',
              confidenceScore: 0.95,
              divisionId: 24,
              divisionName: 'Software Dependency and Supply Chain Security',
              evidenceLine: `"${name}": "${ver}"`,
              impact: 'Pulls arbitrary future major releases without integrity control.',
              remediation: `Pin "${name}" to an explicit semver version and commit package-lock.json.`,
            });
          }
          if (/^(?:git\+|http:\/\/)/i.test(ver)) {
            findings.push({
              title: `Insecure or unverified external dependency source for "${name}"`,
              severity: 'HIGH',
              confidenceScore: 0.92,
              divisionId: 24,
              divisionName: 'Software Dependency and Supply Chain Security',
              evidenceLine: `"${name}": "${ver}"`,
              impact: 'Remote git/HTTP sources bypass registry integrity checks and may fetch tampered code.',
              remediation: 'Resolve dependencies from trusted HTTPS registries with lockfile SHA-512 integrity hashes.',
            });
          }
          // Match against local_advisories table
          const advRows = this.db
            .prepare("SELECT * FROM local_advisories WHERE LOWER(package_name) = LOWER(?) AND ecosystem = 'npm'")
            .all(name) as Array<Record<string, unknown>>;
          for (const adv of advRows) {
            matchedAdvisories.push({ ...adv, declaredVersion: ver });
          }
        }
        if (pkg.scripts?.preinstall || pkg.scripts?.postinstall) {
          findings.push({
            title: 'Package lifecycle install hook detected (preinstall/postinstall)',
            severity: 'INFORMATIONAL',
            confidenceScore: 0.95,
            divisionId: 24,
            divisionName: 'Software Dependency and Supply Chain Security',
            evidenceLine: JSON.stringify({
              preinstall: pkg.scripts.preinstall,
              postinstall: pkg.scripts.postinstall,
            }),
            impact: 'Install hooks execute automatically during npm install; verify script safety.',
            remediation: 'Review lifecycle scripts and consider --ignore-scripts in untrusted CI builds.',
          });
        }
      } catch {
        findings.push({
          title: 'Invalid JSON in package.json input',
          severity: 'INFORMATIONAL',
          confidenceScore: 1.0,
          divisionId: 24,
          divisionName: 'Software Dependency and Supply Chain Security',
          evidenceLine: 'JSON.parse failed',
          impact: 'Manifest could not be parsed for dependency risks.',
          remediation: 'Provide valid JSON content from package.json.',
        });
      }
    } else if (kind === 'requirements_txt') {
      for (const line of lines) {
        const clean = line.split('#')[0].trim();
        if (!clean) continue;
        if (!clean.includes('==') && !clean.includes('===')) {
          findings.push({
            title: `Unpinned Python dependency "${clean}"`,
            severity: 'LOW',
            confidenceScore: 0.9,
            divisionId: 24,
            divisionName: 'Software Dependency and Supply Chain Security',
            evidenceLine: clean,
            impact: 'Builds without == exact pins may introduce untested upstream releases.',
            remediation: 'Pin dependencies with == and hash verification (pip-compile --generate-hashes).',
          });
        }
        const pkgName = clean.split(/[=<>!~[\s]/)[0].trim();
        if (pkgName) {
          const advRows = this.db
            .prepare("SELECT * FROM local_advisories WHERE LOWER(package_name) = LOWER(?) AND ecosystem = 'pypi'")
            .all(pkgName) as Array<Record<string, unknown>>;
          for (const adv of advRows) {
            matchedAdvisories.push({ ...adv, declaredSpec: clean });
          }
        }
      }
    }

    const analysisId = `CFG-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const analyzedAt = new Date().toISOString();
    const summary =
      findings.length > 0
        ? `Identified ${findings.length} configuration/supply-chain issue(s) and ${matchedAdvisories.length} local advisory reference(s) for ${kind}.`
        : `No static rule violations matched in the supplied ${kind} snippet (${matchedAdvisories.length} advisory reference(s)).`;

    return {
      analysisId,
      kind,
      findings,
      matchedAdvisories,
      summary,
      limitations: [
        'Static rule-based inspection of user-supplied configuration text only.',
        'Advisory matches reflect packages named in the local offline advisory catalog and require version verification against lockfiles.',
      ],
      analyzedAt,
    };
  }

  listAdvisories(query?: string) {
    if (query && query.trim()) {
      const q = `%${query.trim().toLowerCase()}%`;
      return this.db
        .prepare(
          `SELECT * FROM local_advisories
           WHERE LOWER(cve_id) LIKE ? OR LOWER(package_name) LIKE ? OR LOWER(summary) LIKE ?
           ORDER BY cve_id DESC`,
        )
        .all(q, q, q);
    }
    return this.db.prepare('SELECT * FROM local_advisories ORDER BY cve_id DESC').all();
  }
}
