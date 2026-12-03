import type { ConfidenceLevel } from '../../shared/types.js';

export interface ReasoningHypothesis {
  statement: string;
  evidenceBasis: 'confirmed_observation' | 'possible_cause';
  confidence: ConfidenceLevel;
  confidenceScore: number;
  supportingFacts: string[];
  limitations: string;
}

export interface WebCorrelationSignals {
  httpsAvailable: boolean;
  httpAvailable?: boolean;
  redirectsToHttps: boolean;
  hasHsts: boolean;
  hasCsp?: boolean;
  cspPermissive?: boolean;
  tlsConnected?: boolean;
  tlsDaysRemaining: number | null;
  tlsAuthorized: boolean | null;
  tlsHostnameVerified?: boolean | null;
  hasCaa: boolean;
  hasSpf: boolean;
  hasDmarc: boolean;
  spfQualifier?: string;
  dmarcPolicy?: string;
  dnsErrorCount?: number;
  mixedContentCount?: number;
  scriptsMissingSri?: number;
  insecureCookiesCount?: number;
}

export class ReasoningEngine {
  /**
   * Correlates website, DNS, TLS, header, and cookie observations into explicit root-cause
   * or defense-in-depth explanations, never asserting unproven claims as confirmed vulnerabilities.
   */
  correlateWebFindings(signals: WebCorrelationSignals): ReasoningHypothesis[] {
    const hypotheses: ReasoningHypothesis[] = [];

    if (signals.httpsAvailable && !signals.redirectsToHttps && signals.httpAvailable !== false) {
      hypotheses.push({
        statement:
          'Plaintext HTTP requests do not automatically upgrade to HTTPS, leaving initial requests exposed to passive downgrade or interception.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.95,
        supportingFacts: [
          'HTTPS endpoint is reachable',
          'HTTP probe did not redirect via 301/302/307/308 to https://',
        ],
        limitations: 'Observed on the assessed URL path; other virtual hosts or CDN edge rules may behave differently.',
      });
    }

    if (signals.httpsAvailable && !signals.hasHsts) {
      hypotheses.push({
        statement:
          'Absence of Strict-Transport-Security (HSTS) means browsers may still attempt plaintext HTTP before following server redirects.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.92,
        supportingFacts: ['HTTPS response omitted Strict-Transport-Security header'],
        limitations: 'Missing HSTS is a transport-hardening gap, not an active exploit by itself.',
      });
    }

    if (signals.tlsHostnameVerified === false) {
      hypotheses.push({
        statement:
          'Served TLS certificate SAN/CN does not match the assessed hostname, causing browsers to reject the connection.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.97,
        supportingFacts: ['tls.checkServerIdentity hostname verification failed'],
        limitations: 'Common when a CDN, reverse proxy, or default virtual host serves a fallback certificate.',
      });
    }

    if (signals.tlsAuthorized === false && signals.tlsHostnameVerified !== false) {
      hypotheses.push({
        statement:
          'TLS peer certificate failed CA trust verification (self-signed, missing intermediate chain, or untrusted issuer).',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.95,
        supportingFacts: ['TLS handshake reported socket.authorized=false'],
        limitations: 'Evaluated against the host system OpenSSL/Node CA trust store.',
      });
    }

    if (signals.tlsDaysRemaining !== null && signals.tlsDaysRemaining <= 0) {
      hypotheses.push({
        statement:
          'TLS certificate validity period has already elapsed, indicating an expired certificate is actively being served.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.99,
        supportingFacts: [`Certificate expired (${signals.tlsDaysRemaining} days remaining)`],
        limitations: 'Calculated relative to the local EM-SENTINEL host UTC clock.',
      });
    } else if (signals.tlsDaysRemaining !== null && signals.tlsDaysRemaining <= 21) {
      hypotheses.push({
        statement:
          'TLS certificate is approaching expiration, which could indicate a stalled ACME/Certbot renewal pipeline or manual renewal schedule.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.72,
        supportingFacts: [`Certificate valid_to leaves ${signals.tlsDaysRemaining} days remaining`],
        limitations: 'Cannot observe internal ACME renewal timers or certificate manager state externally.',
      });
    }

    if (signals.httpsAvailable && (signals.mixedContentCount ?? 0) > 0) {
      hypotheses.push({
        statement:
          'HTTPS HTML document references plaintext http:// subresources, weakening transport integrity and triggering browser mixed-content blocking.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.88,
        supportingFacts: [`Detected ${signals.mixedContentCount} http:// reference(s) inside HTTPS HTML payload`],
        limitations: 'Static regex scan over bounded top-level HTML only; dynamic JS-injected URLs are not executed.',
      });
    }

    if ((signals.hasCsp === false || signals.cspPermissive) && ((signals.scriptsMissingSri ?? 0) > 0 || (signals.insecureCookiesCount ?? 0) > 0)) {
      hypotheses.push({
        statement:
          'Weak or absent Content-Security-Policy combined with third-party scripts lacking SRI or cookies missing HttpOnly increases potential client-side impact if an XSS or CDN compromise occurs.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.78,
        supportingFacts: [
          `CSP missing/permissive: ${signals.hasCsp === false ? 'missing' : 'permissive'}`,
          `External scripts without SRI: ${signals.scriptsMissingSri ?? 0}`,
          `Cookies with missing hardening flags: ${signals.insecureCookiesCount ?? 0}`,
        ],
        limitations: 'Defense-in-depth correlation only; does not verify or prove any exploitable XSS vulnerability exists.',
      });
    }

    if (signals.tlsConnected && !signals.hasCaa) {
      hypotheses.push({
        statement:
          'Domain publishes HTTPS/TLS services without DNS CAA records restricting which Certificate Authorities may issue certificates.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.88,
        supportingFacts: ['TLS endpoint active', 'DNS CAA query returned no records for hostname'],
        limitations: 'Parent apex domain CAA records may still apply up the DNS hierarchy.',
      });
    }

    if (!signals.hasSpf || !signals.hasDmarc || signals.spfQualifier === '+all' || signals.dmarcPolicy === 'none') {
      hypotheses.push({
        statement:
          'Email authentication DNS posture has gaps (missing or permissive SPF/DMARC), weakening external spoofing protections.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.89,
        supportingFacts: [
          `SPF status: ${signals.spfQualifier || (signals.hasSpf ? 'present' : 'missing')}`,
          `DMARC policy: ${signals.dmarcPolicy || (signals.hasDmarc ? 'present' : 'missing')}`,
        ],
        limitations: 'Applies primarily if the domain sends email; parked domains still benefit from "v=spf1 -all" and "p=reject".',
      });
    }

    if ((signals.dnsErrorCount ?? 0) > 0) {
      hypotheses.push({
        statement:
          'One or more DNS record queries returned transient or authoritative resolution errors rather than clean empty responses.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.74,
        supportingFacts: [`${signals.dnsErrorCount} DNS record type lookup(s) errored`],
        limitations: 'Could result from local resolver timeouts, DNSSEC validation issues, or upstream authoritative nameserver problems.',
      });
    }

    return hypotheses;
  }

  /**
   * Correlates network connectivity, latency/jitter, DNS resolution, gateway visibility,
   * and firewall observations into conservative explanations separating verified facts
   * from possible causes and environment limitations.
   */
  correlateNetworkFindings(signals: {
    dnsStatus: 'resolved' | 'failed' | 'ip_literal';
    dnsErrorCount: number;
    available: boolean;
    errorCategory: string;
    avgLatencyMs: number | null;
    jitterMs: number | null;
    tcpFailureRatePercent: number | null;
    packetLossAvailable: boolean;
    gatewayAvailable: boolean;
    firewallStatus: string;
  }): ReasoningHypothesis[] {
    const hypotheses: ReasoningHypothesis[] = [];

    if (signals.dnsStatus === 'failed' && !signals.available) {
      hypotheses.push({
        statement:
          'Connectivity failure originates at DNS name resolution before any TCP connection attempt could be established.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.94,
        supportingFacts: [
          'DNS lookup failed for target hostname',
          `Error category classified as ${signals.errorCategory}`,
        ],
        limitations: 'Cannot distinguish local recursive resolver failure from authoritative domain expiration without secondary resolver checks.',
      });
    } else if (signals.dnsStatus !== 'failed' && !signals.available) {
      hypotheses.push({
        statement:
          'DNS resolution succeeded, indicating the reachability failure occurs on the network path, target host firewall, or listening service port.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.9,
        supportingFacts: [
          `DNS resolved cleanly (${signals.dnsStatus})`,
          `TCP probe failed with ${signals.errorCategory}`,
        ],
        limitations: 'Intermediate firewalls, cloud security groups, or closed target ports produce similar TCP timeouts or refusals.',
      });
    }

    if ((signals.tcpFailureRatePercent ?? 0) > 0 && (signals.tcpFailureRatePercent ?? 0) < 100) {
      hypotheses.push({
        statement:
          'Intermittent TCP connection drops were observed across repeated probes, suggesting path instability, rate limiting, or upstream load-balancer flapping.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.76,
        supportingFacts: [
          `TCP probe failure rate: ${signals.tcpFailureRatePercent}%`,
          'Some probes succeeded while others timed out or reset',
        ],
        limitations: 'TCP handshake retries can be throttled by SYN rate-limiters on remote targets.',
      });
    }

    if ((signals.jitterMs ?? 0) >= 40 || (signals.avgLatencyMs ?? 0) >= 250) {
      hypotheses.push({
        statement:
          'Elevated round-trip latency or jitter indicates high path distance, bufferbloat, congestion, or overloaded target handshake handling.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.84,
        supportingFacts: [
          `Average TCP connect RTT: ${signals.avgLatencyMs ?? 'N/A'} ms`,
          `Estimated jitter: ${signals.jitterMs ?? 'N/A'} ms`,
        ],
        limitations: 'Reflects path conditions from the EM-SENTINEL backend host only.',
      });
    }

    if (signals.dnsErrorCount > 0) {
      hypotheses.push({
        statement:
          'One or more DNS record queries errored during diagnostic resolution, which may degrade dual-stack reachability or mail/certificate verification.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.72,
        supportingFacts: [`${signals.dnsErrorCount} DNS record query type(s) returned errors`],
        limitations: 'Some errors reflect missing optional records or upstream resolver timeouts.',
      });
    }

    if (!signals.packetLossAvailable) {
      hypotheses.push({
        statement:
          'Raw ICMP packet-loss percentage cannot be measured from this unprivileged runtime; packet health relies on TCP handshake success ratios only.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.98,
        supportingFacts: ['Unprivileged Node/container runtime lacks CAP_NET_RAW ICMP socket access'],
        limitations: 'Install or attach the authorised local agent connector if ICMP echo statistics are required.',
      });
    }

    if (!signals.gatewayAvailable || signals.firewallStatus === 'agent_required') {
      hypotheses.push({
        statement:
          'Full host firewall rules and/or OS routing posture require an authenticated local OS companion agent and cannot be verified passively.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.95,
        supportingFacts: [
          `Gateway visibility: ${signals.gatewayAvailable ? 'available' : 'unavailable/agent_required'}`,
          `Firewall connector state: ${signals.firewallStatus}`,
        ],
        limitations: 'Use the static firewall rule reviewer or attach a read-only OS companion connector.',
      });
    }

    return hypotheses;
  }

  /**
   * Correlates endpoint posture, startup entries, process heuristics, and resource health
   * while separating security configuration gaps from performance headroom issues.
   */
  correlateDeviceFindings(signals: {
    defenderStatus?: string;
    realtimeProtection?: string;
    firewallDisabledProfiles: string[];
    uacDisabled?: boolean;
    bitlockerOffVolumes: string[];
    secureBootDisabled?: boolean;
    startupReviewCount: number;
    processReviewCount: number;
    cpuHigh?: boolean;
    memoryHigh?: boolean;
    storageHigh?: boolean;
    elevationRequiredCount: number;
  }): ReasoningHypothesis[] {
    const hypotheses: ReasoningHypothesis[] = [];

    if (signals.defenderStatus === 'disabled' || signals.realtimeProtection === 'disabled') {
      hypotheses.push({
        statement:
          'Endpoint antivirus or real-time protection is disabled, leaving runtime execution without active Defender signature/behaviour monitoring.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.94,
        supportingFacts: [
          `Defender status: ${signals.defenderStatus ?? 'unknown'}`,
          `Real-time protection: ${signals.realtimeProtection ?? 'unknown'}`,
        ],
        limitations: 'A third-party endpoint security agent may be installed instead; check installed software inventory.',
      });
    }

    if (signals.firewallDisabledProfiles.length > 0) {
      hypotheses.push({
        statement: `Windows Defender Firewall is disabled on profile(s): ${signals.firewallDisabledProfiles.join(', ')}, widening host port exposure on matching networks.`,
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.92,
        supportingFacts: [`Disabled profiles: ${signals.firewallDisabledProfiles.join(', ')}`],
        limitations: 'Effective network reachability also depends on upstream router/NAT/VPN firewalls.',
      });
    }

    if (signals.bitlockerOffVolumes.length > 0) {
      hypotheses.push({
        statement: `BitLocker drive encryption is off on volume(s) (${signals.bitlockerOffVolumes.join(', ')}), leaving offline physical storage unencrypted by BitLocker.`,
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.9,
        supportingFacts: [`Unencrypted volumes: ${signals.bitlockerOffVolumes.join(', ')}`],
        limitations: 'Third-party full-disk encryption tools are not detected via Get-BitLockerVolume.',
      });
    }

    if (signals.uacDisabled || signals.secureBootDisabled) {
      hypotheses.push({
        statement: 'Core OS integrity / privilege boundaries (UAC and/or Secure Boot) are weakened.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.91,
        supportingFacts: [
          `UAC disabled: ${Boolean(signals.uacDisabled)}`,
          `Secure Boot disabled: ${Boolean(signals.secureBootDisabled)}`,
        ],
        limitations: 'UEFI firmware compatibility on older hardware or virtual machines can restrict Secure Boot.',
      });
    }

    if (signals.startupReviewCount > 0 || signals.processReviewCount > 0) {
      hypotheses.push({
        statement:
          'Unverified or user-space persistence/process observations require operator review; absence of a signature is not proof of malware.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.72,
        supportingFacts: [
          `Startup items flagged for review: ${signals.startupReviewCount}`,
          `Process items flagged for review: ${signals.processReviewCount}`,
        ],
        limitations: 'Deterministic metadata checks do not execute dynamic sandbox analysis or signature YARA rules.',
      });
    }

    if (signals.cpuHigh || signals.memoryHigh || signals.storageHigh) {
      hypotheses.push({
        statement:
          'High host CPU, memory, or storage utilization is a performance/capacity observation and does not indicate a security compromise on its own.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.88,
        supportingFacts: [
          `High CPU: ${Boolean(signals.cpuHigh)}`,
          `High Memory: ${Boolean(signals.memoryHigh)}`,
          `High Storage: ${Boolean(signals.storageHigh)}`,
        ],
        limitations: 'Performance telemetry reflects point-in-time read-only resource sampling.',
      });
    }

    if (signals.elevationRequiredCount > 0) {
      hypotheses.push({
        statement:
          'One or more Windows posture controls could not be inspected under current privilege level and were marked requires_elevation without privilege escalation.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.97,
        supportingFacts: [`Controls requiring elevation: ${signals.elevationRequiredCount}`],
        limitations: 'Run the local agent in an authorised elevated context only if operator explicitly approves inspecting those controls.',
      });
    }

    return hypotheses;
  }

  /**
   * Correlates identity privilege, MFA/authentication gaps, session controls,
   * privacy/at-rest protection posture, and cryptographic weaknesses without overclaiming.
   */
  correlateIdentityPrivacyCryptoFindings(signals: {
    privilegedWithoutMfaCount: number;
    excessiveOrConflictingRolesCount: number;
    staleAccountsWithReliableEvidenceCount: number;
    weakAuthPolicyCount: number;
    authAnomalyCount: number;
    insecureSessionCount: number;
    unencryptedSensitiveDataAssetsCount: number;
    confirmedPrivacyExposureCount: number;
    possiblePrivacyIndicatorsCount: number;
    weakOrDeprecatedCryptoCount: number;
    expiredOrUntrustedCertsCount: number;
  }): ReasoningHypothesis[] {
    const hypotheses: ReasoningHypothesis[] = [];

    if (signals.privilegedWithoutMfaCount > 0 || signals.excessiveOrConflictingRolesCount > 0) {
      hypotheses.push({
        statement:
          'Privileged identity exposure is compounded when elevated or conflicting roles coexist with missing MFA enforcement.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.93,
        supportingFacts: [
          `Privileged/elevated accounts without verified MFA: ${signals.privilegedWithoutMfaCount}`,
          `Roles flagged excessive or conflicting: ${signals.excessiveOrConflictingRolesCount}`,
        ],
        limitations: 'External IdP conditional-access policies (e.g. hardware-token enforcement upstream) are not visible unless exported or configured.',
      });
    }

    if (signals.staleAccountsWithReliableEvidenceCount > 0) {
      hypotheses.push({
        statement:
          'Dormant accounts identified from reliable activity timestamps increase orphaned access surface if credentials remain valid.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.89,
        supportingFacts: [`Stale accounts with verified activity timestamps: ${signals.staleAccountsWithReliableEvidenceCount}`],
        limitations: 'Accounts lacking reliable last-activity telemetry are excluded and marked unknown rather than assumed inactive.',
      });
    }

    if (signals.authAnomalyCount > 0 && (signals.weakAuthPolicyCount > 0 || signals.insecureSessionCount > 0)) {
      hypotheses.push({
        statement:
          'Repeated authentication anomalies alongside permissive lockout/session controls heighten credential-abuse and session-hijacking exposure.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.78,
        supportingFacts: [
          `Authentication event anomalies detected: ${signals.authAnomalyCount}`,
          `Auth policies with elevated risk: ${signals.weakAuthPolicyCount}`,
          `Session observations with missing flags/controls: ${signals.insecureSessionCount}`,
        ],
        limitations: 'Statistical auth baselines operate on sanitized operator-supplied logs and cannot verify intent without network/WAF context.',
      });
    } else if (signals.insecureSessionCount > 0) {
      hypotheses.push({
        statement:
          'Session handling weaknesses (missing HttpOnly, Secure, SameSite, bounded TTL, or revocation support) weaken token confidentiality against XSS or transport downgrade.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.9,
        supportingFacts: [`Weak session observations recorded: ${signals.insecureSessionCount}`],
        limitations: 'Evaluated from submitted session metadata or passive response Set-Cookie headers only.',
      });
    }

    if (signals.unencryptedSensitiveDataAssetsCount > 0 || signals.confirmedPrivacyExposureCount > 0) {
      hypotheses.push({
        statement:
          'Sensitive data assets lacking confirmed encryption-at-rest or containing confirmed PII/secret patterns in authorised samples require immediate protection and redaction.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.92,
        supportingFacts: [
          `Sensitive assets with disabled/unknown encryption at rest: ${signals.unencryptedSensitiveDataAssetsCount}`,
          `Confirmed PII/credential indicators in authorised samples: ${signals.confirmedPrivacyExposureCount}`,
        ],
        limitations: 'Underlying volume encryption managed by cloud providers or OS BitLocker may mitigate exposure if verified separately.',
      });
    } else if (signals.possiblePrivacyIndicatorsCount > 0) {
      hypotheses.push({
        statement:
          'Metadata and filename patterns suggest potential sensitive-data presence, requiring operator verification on authorised content.',
        evidenceBasis: 'possible_cause',
        confidence: 'MEDIUM',
        confidenceScore: 0.65,
        supportingFacts: [`Metadata/filename possible indicators: ${signals.possiblePrivacyIndicatorsCount}`],
        limitations: 'Metadata classification never treats filenames or labels alone as confirmed data exposure.',
      });
    }

    if (signals.weakOrDeprecatedCryptoCount > 0 || signals.expiredOrUntrustedCertsCount > 0) {
      hypotheses.push({
        statement:
          'Deprecated cryptographic algorithms/protocols or expired/untrusted X.509 certificates undermine confidentiality, integrity, and client trust.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.95,
        supportingFacts: [
          `Weak/deprecated cryptographic inventory items: ${signals.weakOrDeprecatedCryptoCount}`,
          `Expired, expiring-soon, or untrusted certificates: ${signals.expiredOrUntrustedCertsCount}`,
        ],
        limitations: 'Defensive assessment only; cipher negotiation depends on client/server handshake preferences.',
      });
    }

    return hypotheses;
  }

  /**
   * Transparent local algorithm correlating observations across Phases 2–7.
   * Only correlates signals sharing an explicit asset/host/indicator/time link;
   * unrelated observations remain separate and are never force-merged.
   */
  correlateCrossPhaseIncidentSignals(
    signals: Array<{
      id: string;
      phase: 'phase2_website' | 'phase3_network' | 'phase4_device' | 'phase5_threat' | 'phase6_identity' | 'phase7_forensics';
      assetOrHost: string;
      indicatorOrTopic: string;
      severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
      timestamp: string;
      evidenceRef: string;
      reliability: ConfidenceLevel;
      summary: string;
    }>,
  ): Array<{
    sourceSignalId: string;
    targetSignalId: string;
    relationshipType: 'cross_phase_correlation' | 'temporal_proximity' | 'shared_asset_or_indicator';
    relationshipExplanation: string;
    supportingEvidenceRefs: string[];
    confidence: ConfidenceLevel;
    confidenceScore: number;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
    timestamp: string;
    sourceReliability: ConfidenceLevel;
    limitations: string;
  }> {
    const correlations: Array<{
      sourceSignalId: string;
      targetSignalId: string;
      relationshipType: 'cross_phase_correlation' | 'temporal_proximity' | 'shared_asset_or_indicator';
      relationshipExplanation: string;
      supportingEvidenceRefs: string[];
      confidence: ConfidenceLevel;
      confidenceScore: number;
      severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
      timestamp: string;
      sourceReliability: ConfidenceLevel;
      limitations: string;
    }> = [];

    const sevRank: Record<string, number> = {
      CRITICAL: 5,
      HIGH: 4,
      MEDIUM: 3,
      LOW: 2,
      INFORMATIONAL: 1,
    };

    const normalizeToken = (raw: string) =>
      raw
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .split('/')[0]
        .split(':')[0];

    for (let i = 0; i < signals.length; i++) {
      for (let j = i + 1; j < signals.length; j++) {
        const a = signals[i];
        const b = signals[j];
        if (a.phase === b.phase && a.id === b.id) continue;

        const hostA = normalizeToken(a.assetOrHost);
        const hostB = normalizeToken(b.assetOrHost);
        const indA = a.indicatorOrTopic.trim().toLowerCase();
        const indB = b.indicatorOrTopic.trim().toLowerCase();

        const sharedAsset = Boolean(
          hostA &&
            hostB &&
            hostA !== 'unknown' &&
            hostB !== 'unknown' &&
            (hostA === hostB || hostA.includes(hostB) || hostB.includes(hostA)),
        );

        const sharedIndicator = Boolean(
          indA &&
            indB &&
            indA.length >= 4 &&
            indB.length >= 4 &&
            (indA === indB || indA.includes(indB) || indB.includes(indA)),
        );

        const tsA = Date.parse(a.timestamp);
        const tsB = Date.parse(b.timestamp);
        const withinWindow =
          Number.isFinite(tsA) && Number.isFinite(tsB) && Math.abs(tsA - tsB) <= 6 * 3600_000;

        // Strict guard: never link unrelated signals that lack shared asset/indicator
        if (!sharedAsset && !sharedIndicator) {
          continue;
        }

        const relScore =
          (a.reliability === 'HIGH' ? 0.3 : a.reliability === 'MEDIUM' ? 0.2 : 0.1) +
          (b.reliability === 'HIGH' ? 0.3 : b.reliability === 'MEDIUM' ? 0.2 : 0.1) +
          (sharedAsset ? 0.2 : 0) +
          (sharedIndicator ? 0.15 : 0) +
          (withinWindow ? 0.05 : 0);

        const confidenceScore = Number(Math.min(0.96, Math.max(0.45, relScore)).toFixed(2));
        const confidence: ConfidenceLevel =
          confidenceScore >= 0.8 ? 'HIGH' : confidenceScore >= 0.55 ? 'MEDIUM' : 'LOW';

        const worstSeverity =
          (sevRank[a.severity] ?? 1) >= (sevRank[b.severity] ?? 1) ? a.severity : b.severity;

        const sourceReliability: ConfidenceLevel =
          a.reliability === 'LOW' || b.reliability === 'LOW'
            ? 'LOW'
            : a.reliability === 'MEDIUM' || b.reliability === 'MEDIUM'
              ? 'MEDIUM'
              : 'HIGH';

        const relationshipType =
          a.phase !== b.phase
            ? 'cross_phase_correlation'
            : sharedIndicator
              ? 'shared_asset_or_indicator'
              : 'temporal_proximity';

        const reasons: string[] = [];
        if (sharedAsset) reasons.push(`shared asset/host "${a.assetOrHost}"`);
        if (sharedIndicator) reasons.push(`matching indicator/topic "${a.indicatorOrTopic}"`);
        if (withinWindow) reasons.push('events occurred within 6-hour proximity window');

        correlations.push({
          sourceSignalId: a.id,
          targetSignalId: b.id,
          relationshipType,
          relationshipExplanation: `Linked ${a.phase} (${a.summary}) with ${b.phase} (${b.summary}) based on ${reasons.join(' and ')}.`,
          supportingEvidenceRefs: [a.evidenceRef, b.evidenceRef].filter(Boolean),
          confidence,
          confidenceScore,
          severity: worstSeverity,
          timestamp: new Date(
            Math.max(Number.isFinite(tsA) ? tsA : 0, Number.isFinite(tsB) ? tsB : 0) || Date.now(),
          ).toISOString(),
          sourceReliability,
          limitations:
            'Deterministic cross-phase correlation based on explicit asset/indicator overlap; requires analyst review to confirm causal incident linkage.',
        });

        if (correlations.length >= 60) {
          return correlations;
        }
      }
    }

    return correlations;
  }

  correlateAiMlPredictiveSignals(params: {
    crossPhaseSignals: Array<{
      phase: string;
      source: string;
      openCount: number;
      maxRiskScore: number;
      evidenceCount: number;
    }>;
    driftAlertsCount: number;
    highRiskModelsCount: number;
    openMlFindingsCount: number;
  }): {
    correlatedSignals: Array<{
      phase: string;
      source: string;
      correlationStrength: number;
      evidenceCount: number;
      note: string;
    }>;
    causationBoundaryNote: string;
  } {
    const correlatedSignals = params.crossPhaseSignals
      .filter((s) => s.evidenceCount > 0 || s.openCount > 0 || s.maxRiskScore > 0)
      .map((s) => {
        const riskFactor = Math.min(1, s.maxRiskScore / 100);
        const volumeFactor = Math.min(1, s.openCount / 10);
        const aiAmplifier =
          params.driftAlertsCount > 0 || params.highRiskModelsCount > 0 || params.openMlFindingsCount > 0
            ? 0.1
            : 0;
        const strength = Number(
          Math.min(0.95, Math.max(0.15, 0.55 * riskFactor + 0.35 * volumeFactor + aiAmplifier)).toFixed(2),
        );
        return {
          phase: s.phase,
          source: s.source,
          correlationStrength: strength,
          evidenceCount: s.evidenceCount,
          note: `${s.openCount} open issue(s), max observed risk ${s.maxRiskScore}/100 across ${s.evidenceCount} recorded artifact(s); statistical alignment only.`,
        };
      })
      .sort((a, b) => b.correlationStrength - a.correlationStrength);

    return {
      correlatedSignals,
      causationBoundaryNote:
        'Observational correlation only: co-occurring risk elevation across divisions indicates prioritization priority, NOT validated causal proof without controlled verification.',
    };
  }

  /**
   * Correlates infrastructure, cloud, container/VM, IoT, hardware/firmware,
   * electromagnetic research quality, and system reliability observations into
   * transparent hypotheses distinguishing confirmed observations from possible causes.
   */
  correlateInfrastructureSignals(signals: {
    weakServersCount: number;
    publicCloudExposedCount: number;
    cloudEncryptionOrLoggingGapsCount: number;
    privilegedContainersCount: number;
    containerSecretMountCount: number;
    vmIsolationOrBackupGapsCount: number;
    iotExposedOrCleartextCount: number;
    firmwareIntegrityMismatchesCount: number;
    hardwareTrustGapsCount: number;
    emCalibrationWarningsCount: number;
    reliabilityAnomaliesCount: number;
  }): ReasoningHypothesis[] {
    const hypotheses: ReasoningHypothesis[] = [];

    if (signals.weakServersCount > 0 || signals.reliabilityAnomaliesCount > 0) {
      hypotheses.push({
        statement:
          signals.weakServersCount > 0 && signals.reliabilityAnomaliesCount > 0
            ? 'Server hardening gaps coexist with reliability or capacity anomalies, raising operational outage and exposure priority.'
            : signals.weakServersCount > 0
              ? 'Server inventory or static configuration checks identified authentication, TLS, patch, or bind-scope hardening gaps.'
              : 'System diagnostics detected performance or reliability deviation relative to the recorded host baseline.',
        evidenceBasis:
          signals.weakServersCount > 0 ? 'confirmed_observation' : 'possible_cause',
        confidence: signals.weakServersCount > 0 ? 'HIGH' : 'MEDIUM',
        confidenceScore: signals.weakServersCount > 0 ? 0.91 : 0.74,
        supportingFacts: [
          `Servers with hardening or patch gaps: ${signals.weakServersCount}`,
          `Reliability/capacity anomalies observed: ${signals.reliabilityAnomaliesCount}`,
        ],
        limitations:
          'Host kernel sysctl and live CIS OS benchmark rules remain agent-dependent unless paired with an authorised companion agent.',
      });
    }

    if (signals.publicCloudExposedCount > 0 || signals.cloudEncryptionOrLoggingGapsCount > 0) {
      hypotheses.push({
        statement:
          'Publicly exposed cloud resources combined with missing encryption, logging, or IAM guardrails widen unauthorized access and audit blind spots.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.93,
        supportingFacts: [
          `Cloud assets flagged with public exposure: ${signals.publicCloudExposedCount}`,
          `Cloud assets missing encryption/logging/backup controls: ${signals.cloudEncryptionOrLoggingGapsCount}`,
        ],
        limitations:
          'Assessed strictly from authorised offline JSON/CSV exports; live cloud account APIs are not queried without explicit connector configuration.',
      });
    }

    if (signals.privilegedContainersCount > 0 || signals.containerSecretMountCount > 0 || signals.vmIsolationOrBackupGapsCount > 0) {
      hypotheses.push({
        statement:
          'Container privilege escalation paths, socket/secret mounts, or VM isolation/snapshot gaps weaken workload containment boundaries.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.9,
        supportingFacts: [
          `Root/privileged containers: ${signals.privilegedContainersCount}`,
          `Containers with secret or Docker socket mount risk: ${signals.containerSecretMountCount}`,
          `VM isolation or snapshot backup gaps: ${signals.vmIsolationOrBackupGapsCount}`,
        ],
        limitations:
          'Evaluated statically from manifests and metadata; untrusted containers and VMs are never executed.',
      });
    }

    if (signals.iotExposedOrCleartextCount > 0 || signals.firmwareIntegrityMismatchesCount > 0 || signals.hardwareTrustGapsCount > 0) {
      hypotheses.push({
        statement:
          'IoT exposure or cleartext protocols alongside firmware integrity/lifecycle gaps or disabled TPM/Secure Boot weaken device hardware trust roots.',
        evidenceBasis:
          signals.firmwareIntegrityMismatchesCount > 0 || signals.iotExposedOrCleartextCount > 0
            ? 'confirmed_observation'
            : 'possible_cause',
        confidence: signals.firmwareIntegrityMismatchesCount > 0 ? 'HIGH' : 'MEDIUM',
        confidenceScore: signals.firmwareIntegrityMismatchesCount > 0 ? 0.94 : 0.8,
        supportingFacts: [
          `IoT devices with exposure/cleartext/default-config risk: ${signals.iotExposedOrCleartextCount}`,
          `Firmware integrity mismatches or unverified provenance: ${signals.firmwareIntegrityMismatchesCount}`,
          `Hardware observations missing enabled TPM/Secure Boot: ${signals.hardwareTrustGapsCount}`,
        ],
        limitations:
          'Live UEFI NVRAM, PCIe IOMMU DMA, and BLE radio states require dedicated hardware or privileged local companion agents and are never fabricated.',
      });
    }

    if (signals.emCalibrationWarningsCount > 0) {
      hypotheses.push({
        statement:
          'Electromagnetic or timing research datasets with expired/missing calibration or elevated noise variance reduce statistical reproducibility confidence.',
        evidenceBasis: 'confirmed_observation',
        confidence: 'HIGH',
        confidenceScore: 0.89,
        supportingFacts: [
          `Research datasets with calibration or noise quality warnings: ${signals.emCalibrationWarningsCount}`,
        ],
        limitations:
          'Covers defensive non-invasive benchmark governance only; physical RF capture hardware (SDR) is not attached in this runtime.',
      });
    }

    return hypotheses;
  }
}


