import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AssessmentMode,
  AssessmentRecord,
  ConfidenceLevel,
  CookieAnalysisItem,
  DnsRecordInterpretation,
  DnsSummary,
  FindingRecord,
  RedirectHop,
  SecurityHeaderAnalysis,
  SeverityLevel,
  TlsSummary,
  WebsiteAvailabilityRecord,
  WebsiteSecurityReport,
} from '../../shared/types.js';
import { DefensiveActionEngine } from '../engines/defensiveActionEngine.js';
import { DigitalRealityEngine } from '../engines/digitalRealityEngine.js';
import { EvidenceIntelligenceEngine } from '../engines/evidenceEngine.js';
import {
  PermissionAndTrustEngine,
  safeJsonParse,
  validateSafeExternalTarget,
} from '../engines/permissionEngine.js';
import { ReasoningEngine } from '../engines/reasoningEngine.js';
import { RiskIntelligenceEngine } from '../engines/riskEngine.js';

export type {
  CookieAnalysisItem,
  DnsRecordInterpretation,
  DnsSummary,
  RedirectHop,
  SecurityHeaderAnalysis,
  TlsSummary,
  WebsiteAvailabilityRecord,
  WebsiteSecurityReport,
};

export const MAX_RESPONSE_BODY_BYTES = 512 * 1024;
const MAX_SNIPPET_CHARS = 64_000;

export interface RunWebsiteAssessmentInput {
  target: string;
  permissionId: string;
  mode: AssessmentMode;
  actor: string;
  timeoutMs?: number;
  rateLimitPerMinute?: number;
}

export interface SchemeAvailabilityResult {
  scheme: 'http' | 'https';
  available: boolean;
  status: number | null;
  finalUrl: string;
  redirectsToHttps: boolean;
  latencyMs: number | null;
  error: string | null;
}

export interface WebsiteAssessmentResult {
  assessment: AssessmentRecord;
  findings: FindingRecord[];
  report: WebsiteSecurityReport;
  availabilityHistory: WebsiteAvailabilityRecord[];
  telemetry: {
    targetUrl: string;
    finalUrl: string;
    reachable: boolean;
    httpStatus: number | null;
    totalDurationMs: number;
    ttfbMs: number | null;
    contentLengthBytes: number;
    responseTruncated: boolean;
    maxBytesLimit: number;
    httpAvailability: SchemeAvailabilityResult;
    httpsAvailability: SchemeAvailabilityResult;
    httpsEnforced: boolean;
    redirectChain: RedirectHop[];
    headers: Record<string, string>;
    securityHeaders: SecurityHeaderAnalysis[];
    cookies: CookieAnalysisItem[];
    exposedTechnologies: string[];
    externalScriptOrigins: string[];
    scriptsMissingSri: number;
    insecureFormActions: string[];
    mixedContentLinks: string[];
    securityTxtPresent: boolean;
    securityTxtLocation: string | null;
    robotsTxtPresent: boolean;
    dns: DnsSummary;
    tls: TlsSummary;
    hypotheses: ReturnType<ReasoningEngine['correlateWebFindings']>;
  };
}

export class WebsiteAssessmentModule {
  private readonly reality: DigitalRealityEngine;
  private readonly evidence: EvidenceIntelligenceEngine;
  private readonly reasoning: ReasoningEngine;
  private readonly risk: RiskIntelligenceEngine;
  private readonly actions: DefensiveActionEngine;

  constructor(
    private readonly db: DatabaseSync,
    private readonly permissions: PermissionAndTrustEngine,
  ) {
    this.reality = new DigitalRealityEngine(db);
    this.evidence = new EvidenceIntelligenceEngine(db);
    this.reasoning = new ReasoningEngine();
    this.risk = new RiskIntelligenceEngine();
    this.actions = new DefensiveActionEngine(db, permissions);
  }

  async runPassiveAssessment(input: RunWebsiteAssessmentInput): Promise<WebsiteAssessmentResult> {
    const startTime = Date.now();

    // 1. Rate-limit check
    const maxPerMin = Math.min(Math.max(input.rateLimitPerMinute ?? 20, 5), 60);
    const rate = this.permissions.checkRateLimit(input.actor, maxPerMin);
    if (!rate.allowed) {
      throw new Error(`Assessment rate limit exceeded (max ${maxPerMin} assessments per minute per operator).`);
    }

    // 2. Permission & Scope enforcement (Engine 7)
    const scopeCheck = this.permissions.verifyScopeForTarget(
      input.permissionId,
      input.target,
      input.mode,
      input.actor,
    );
    if (!scopeCheck.valid || !scopeCheck.scope) {
      throw new Error(scopeCheck.reason);
    }
    const grantedScope = scopeCheck.scope;

    // 3. SSRF & Public Target validation
    const validation = await validateSafeExternalTarget(input.target);
    if (!validation.allowed || !validation.normalizedUrl || !validation.hostname) {
      this.permissions.logAudit({
        actor: input.actor,
        action: 'assessment.ssrf_blocked',
        resourceType: 'assessment',
        resourceId: input.target,
        scopeId: input.permissionId,
        outcome: 'denied',
        details: { reason: validation.reason },
      });
      throw new Error(validation.reason);
    }

    const targetUrl = validation.normalizedUrl;
    const targetParsed = new URL(targetUrl);
    const hostname = validation.hostname;
    const timeoutMs = Math.min(Math.max(input.timeoutMs ?? 8000, 2000), 15000);

    // Ensure asset exists in Digital Reality Engine (Engine 1)
    let asset = this.reality.findAssetByTarget(hostname);
    if (!asset) {
      asset = this.reality.registerAsset({
        name: hostname,
        assetType: 'website',
        target: targetUrl,
        owner: input.actor,
        environment: 'external-authorised',
        criticality: 'high',
        metadata: { autoRegisteredDuringAssessment: true },
      });
    }

    const assessmentId = `ASM-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const startedAt = new Date().toISOString();

    const standardLimitations = [
      'Passive inspection only; no intrusive exploitation, brute force, or authenticated crawling performed.',
      'Observations reflect network reachability, headers, DNS, and TLS visible from the EM-SENTINEL host at the assessment timestamp.',
      'Missing security headers indicate reduced defense-in-depth posture and are never automatically marked as confirmed exploitable vulnerabilities.',
      `HTTP response body inspection is strictly bounded at ${MAX_RESPONSE_BODY_BYTES} bytes (${Math.round(MAX_RESPONSE_BODY_BYTES / 1024)} KB) to prevent oversized payload processing.`,
    ];

    this.db
      .prepare(
        `INSERT INTO assessments
         (id, asset_id, target, permission_id, division_id, division_name, mode, status, started_at, completed_at, duration_ms, summary_json, limitations_json, error_message)
         VALUES (?, ?, ?, ?, 1, 'Website Intelligence', ?, 'running', ?, NULL, NULL, '{}', ?, NULL)`,
      )
      .run(
        assessmentId,
        asset.id,
        targetUrl,
        input.permissionId,
        input.mode,
        startedAt,
        JSON.stringify(standardLimitations),
      );

    try {
      // 4. Perform bounded HTTP fetch on primary URL with manual redirect hopping + SSRF re-validation
      const httpData = await this.fetchWithSafeRedirects(targetUrl, timeoutMs);
      const finalParsed = new URL(httpData.finalUrl);

      // 5. Dual HTTP and HTTPS availability & HTTPS enforcement verification
      const [httpAvailability, httpsAvailability] = await this.evaluateDualSchemeAvailability(
        targetParsed,
        httpData,
        Math.min(timeoutMs, 6000),
      );

      const redirectsToHttps =
        httpAvailability.redirectsToHttps ||
        (targetUrl.startsWith('http://') &&
          httpData.redirectChain.some((h) => h.location?.startsWith('https://')) &&
          httpData.finalUrl.startsWith('https://'));

      const httpsEnforced =
        httpsAvailability.available && (!httpAvailability.available || redirectsToHttps);

      // 6. Perform expanded DNS resolution
      const dnsSummary = await this.inspectDns(hostname);

      // 7. Perform TLS handshake & explicit hostname/chain verification
      const tlsPort = finalParsed.port && finalParsed.protocol === 'https:' ? Number(finalParsed.port) : 443;
      const shouldCheckTls =
        finalParsed.protocol === 'https:' ||
        validation.port === 443 ||
        httpsAvailability.available;
      const tlsHost = finalParsed.protocol === 'https:' ? finalParsed.hostname : targetParsed.hostname;
      const tlsSummary = shouldCheckTls
        ? await this.inspectTls(tlsHost, tlsPort, timeoutMs)
        : {
            connected: false,
            authorized: false,
            chainVerified: false,
            hostnameVerified: false,
            hostnameVerificationError: null,
            authorizationError: null,
            failureExplanation: 'Neither the target URL nor HTTPS probe resolved an active TLS endpoint.',
            protocol: null,
            cipherName: null,
            cipherVersion: null,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            fingerprint256: null,
            subjectAltName: null,
            error: 'Target did not resolve to an HTTPS endpoint.',
          };

      // 8. Passive robots.txt / security.txt probes (check both /.well-known/security.txt and /security.txt)
      const origin = `${finalParsed.protocol}//${finalParsed.host}`;
      const [wellKnownSecTxt, rootSecTxt, robotsTxtPresent] = await Promise.all([
        this.checkPathExists(`${origin}/.well-known/security.txt`, 3500),
        this.checkPathExists(`${origin}/security.txt`, 3500),
        this.checkPathExists(`${origin}/robots.txt`, 3500),
      ]);
      const securityTxtLocation = wellKnownSecTxt
        ? `${origin}/.well-known/security.txt`
        : rootSecTxt
          ? `${origin}/security.txt`
          : null;
      const securityTxtPresent = Boolean(securityTxtLocation);

      // 9. Parse passive HTML, 6 Security Headers & Cookies
      const isHttpsFinal = finalParsed.protocol === 'https:';
      const htmlAnalysis = analyzePassiveHtml(httpData.bodySnippet, finalParsed);
      const exposedTechnologies = extractExposedTechnologies(httpData.headers, httpData.bodySnippet);
      const cookies = parseAndAnalyzeCookies(httpData.setCookieHeaders, isHttpsFinal);
      const securityHeaders = analyzeSecurityHeaders(httpData.headers, isHttpsFinal, httpData.finalUrl);

      // 10. Collect raw immutable Evidence Artifacts (Engine 3)
      const evHttp = this.evidence.collectArtifact({
        assessmentId,
        artifactType: 'http_response_headers',
        source: httpData.finalUrl,
        payload: {
          httpStatus: httpData.httpStatus,
          ttfbMs: httpData.ttfbMs,
          contentLengthBytes: httpData.contentLengthBytes,
          responseTruncated: httpData.responseTruncated,
          httpAvailability,
          httpsAvailability,
          httpsEnforced,
          redirectChain: httpData.redirectChain,
          headers: httpData.headers,
          securityHeaders,
          cookies,
        },
      });

      const evDns = this.evidence.collectArtifact({
        assessmentId,
        artifactType: 'dns_records_snapshot',
        source: hostname,
        payload: dnsSummary as unknown as Record<string, unknown>,
      });

      const evTls = this.evidence.collectArtifact({
        assessmentId,
        artifactType: 'tls_handshake_snapshot',
        source: `${tlsHost}:${tlsPort}`,
        payload: tlsSummary as unknown as Record<string, unknown>,
      });

      const evidenceRefs = [evHttp, evDns, evTls].map((e) => ({
        evidenceId: e.id,
        artifactType: e.artifactType,
        source: e.source,
        sha256Hash: e.sha256Hash,
        capturedAt: e.capturedAt,
      }));

      // 11. Generate structured, honest, evidence-backed findings via Risk & Reasoning Engines
      const findings: FindingRecord[] = [];
      const addFinding = (spec: {
        divisionId: number;
        divisionName: string;
        title: string;
        technicalDescription: string;
        evidence: Record<string, unknown>;
        baseImpact: number;
        confidenceScore: number;
        potentialImpact: string;
        recommendedRemediation: string;
        limitations: string;
        proposeAction?: { actionType: string; commandOrGuidance: string; riskLevel: 'low' | 'medium' | 'high' };
      }) => {
        const riskCalc = this.risk.calculateRisk({
          baseImpact: spec.baseImpact,
          confidenceScore: spec.confidenceScore,
          assetCriticality: asset!.criticality,
        });
        const findingId = `FND-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
        const now = new Date().toISOString();

        this.db
          .prepare(
            `INSERT INTO findings
             (id, assessment_id, asset_id, affected_asset, division_id, division_name, title, technical_description, evidence_json, severity, confidence, confidence_score, risk_score, potential_impact, recommended_remediation, verification_status, limitations, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'verified_present', ?, ?, ?)`,
          )
          .run(
            findingId,
            assessmentId,
            asset!.id,
            httpData.finalUrl,
            spec.divisionId,
            spec.divisionName,
            spec.title,
            spec.technicalDescription,
            JSON.stringify(spec.evidence),
            riskCalc.severity,
            riskCalc.confidence,
            spec.confidenceScore,
            riskCalc.riskScore,
            spec.potentialImpact,
            spec.recommendedRemediation,
            spec.limitations,
            now,
            now,
          );

        const rec: FindingRecord = {
          id: findingId,
          assessmentId,
          assetId: asset!.id,
          affectedAsset: httpData.finalUrl,
          divisionId: spec.divisionId,
          divisionName: spec.divisionName,
          title: spec.title,
          technicalDescription: spec.technicalDescription,
          evidence: spec.evidence,
          severity: riskCalc.severity,
          confidence: riskCalc.confidence,
          confidenceScore: spec.confidenceScore,
          riskScore: riskCalc.riskScore,
          potentialImpact: spec.potentialImpact,
          recommendedRemediation: spec.recommendedRemediation,
          verificationStatus: 'verified_present',
          limitations: spec.limitations,
          createdAt: now,
          updatedAt: now,
        };
        findings.push(rec);

        if (spec.proposeAction) {
          this.actions.proposeAction({
            findingId,
            title: `Remediate: ${spec.title}`,
            actionType: spec.proposeAction.actionType,
            commandOrGuidance: spec.proposeAction.commandOrGuidance,
            riskLevel: spec.proposeAction.riskLevel,
          });
        }
      };

      // Evaluate Findings from real observations
      if (!httpData.reachable) {
        addFinding({
          divisionId: 1,
          divisionName: 'Website Intelligence',
          title: 'Target HTTP/HTTPS endpoint unreachable during passive check',
          technicalDescription: `Connection to ${targetUrl} did not yield an HTTP response within ${timeoutMs}ms.`,
          evidence: { targetUrl, error: httpData.errorMessage },
          baseImpact: 70,
          confidenceScore: 0.9,
          potentialImpact: 'Service availability impact or firewall/network blocking from assessment origin.',
          recommendedRemediation: 'Verify service uptime, DNS A/AAAA records, and upstream ingress rules.',
          limitations: 'Reachability reflects network path from this EM-SENTINEL host only.',
        });
      } else {
        if (!isHttpsFinal) {
          addFinding({
            divisionId: 6,
            divisionName: 'SSL, TLS and Certificate Intelligence',
            title: 'Endpoint served over unencrypted HTTP',
            technicalDescription: `Final response URL (${httpData.finalUrl}) used plaintext HTTP rather than HTTPS.`,
            evidence: { finalUrl: httpData.finalUrl, status: httpData.httpStatus },
            baseImpact: 88,
            confidenceScore: 0.98,
            potentialImpact: 'Traffic, session cookies, and credentials can be intercepted or modified in transit.',
            recommendedRemediation: 'Provision a valid TLS certificate and enforce permanent 301/308 redirects to HTTPS.',
            limitations: 'Observed on the requested URL path.',
            proposeAction: {
              actionType: 'tls_enforcement',
              commandOrGuidance: 'Configure TLS 1.2+/1.3 termination and 301 redirect from port 80 to https://$host$request_uri.',
              riskLevel: 'medium',
            },
          });
        } else if (httpAvailability.available && !httpAvailability.redirectsToHttps) {
          addFinding({
            divisionId: 6,
            divisionName: 'SSL, TLS and Certificate Intelligence',
            title: 'Plaintext HTTP reachable without automatic redirect to HTTPS',
            technicalDescription: `HTTP probe to ${httpAvailability.finalUrl} returned status ${httpAvailability.status} without redirecting to https://.`,
            evidence: {
              httpStatus: httpAvailability.status,
              httpFinalUrl: httpAvailability.finalUrl,
              httpsAvailable: httpsAvailability.available,
            },
            baseImpact: 55,
            confidenceScore: 0.94,
            potentialImpact: 'Initial unencrypted client connections are not automatically upgraded to HTTPS.',
            recommendedRemediation: 'Configure permanent HTTP 301/308 redirects from port 80 to HTTPS on port 443.',
            limitations: 'Tested on root/target path only.',
            proposeAction: {
              actionType: 'tls_enforcement',
              commandOrGuidance: 'return 301 https://$host$request_uri;',
              riskLevel: 'low',
            },
          });
        }

        // Security header findings (never classified as confirmed exploitable vulnerabilities!)
        for (const hdr of securityHeaders) {
          if (hdr.status === 'missing' || hdr.status === 'present_weak') {
            const impactByHeader: Record<string, number> = {
              'content-security-policy': hdr.status === 'missing' ? 50 : 46,
              'strict-transport-security': 50,
              'frame-protection': 44,
              'x-content-type-options': 34,
              'referrer-policy': 26,
              'permissions-policy': 24,
            };
            const divisionId = hdr.header === 'referrer-policy' ? 7 : hdr.header === 'permissions-policy' ? 3 : 2;
            const divisionName =
              divisionId === 7
                ? 'Web Privacy and Cookie Security'
                : divisionId === 3
                  ? 'Browser Security'
                  : 'Web Application Security';

            addFinding({
              divisionId,
              divisionName,
              title:
                hdr.status === 'missing'
                  ? `Missing ${hdr.displayName} security header`
                  : `Weak ${hdr.displayName} header configuration`,
              technicalDescription: hdr.findingDescription,
              evidence: hdr.supportingEvidence,
              baseImpact: impactByHeader[hdr.header] ?? 32,
              confidenceScore: hdr.confidenceScore,
              potentialImpact:
                'Reduces browser-enforced defense-in-depth hardening. Header absence alone does not prove an exploitable vulnerability.',
              recommendedRemediation: hdr.remediationRecommendation,
              limitations:
                'Passive HTTP response header check only; server-side/application logic and runtime exploitability were not tested.',
              proposeAction:
                hdr.header === 'strict-transport-security' ||
                hdr.header === 'content-security-policy' ||
                hdr.header === 'x-content-type-options'
                  ? {
                      actionType: 'http_header_hardening',
                      commandOrGuidance: hdr.expectedConfiguration,
                      riskLevel: 'low',
                    }
                  : undefined,
            });
          }
        }

        const h = httpData.headers;
        if (h['access-control-allow-origin'] === '*') {
          addFinding({
            divisionId: 4,
            divisionName: 'API and Web Service Security',
            title: 'Wildcard CORS header (Access-Control-Allow-Origin: *) observed',
            technicalDescription: 'Endpoint returned Access-Control-Allow-Origin: * on passive GET response.',
            evidence: {
              accessControlAllowOrigin: h['access-control-allow-origin'],
              accessControlAllowCredentials: h['access-control-allow-credentials'] ?? null,
            },
            baseImpact: h['access-control-allow-credentials'] === 'true' ? 75 : 22,
            confidenceScore: 0.9,
            potentialImpact: 'Any external origin can read responses from this endpoint (acceptable only for intentional public assets).',
            recommendedRemediation: 'Restrict Access-Control-Allow-Origin to explicit trusted origins if responses contain non-public data.',
            limitations: 'Tested via passive GET without Origin preflight variations.',
          });
        }

        if (exposedTechnologies.length > 0) {
          addFinding({
            divisionId: 1,
            divisionName: 'Website Intelligence',
            title: 'Public server/technology headers exposed',
            technicalDescription: `Response revealed technology stack markers: ${exposedTechnologies.join(', ')}.`,
            evidence: { exposedTechnologies, server: h['server'] ?? null, xPoweredBy: h['x-powered-by'] ?? null },
            baseImpact: 18,
            confidenceScore: 0.95,
            potentialImpact: 'Assists passive reconnaissance in identifying server stack or software banners.',
            recommendedRemediation: 'Suppress X-Powered-By and detailed Server version banners at the reverse proxy.',
            limitations: 'Some edge CDNs inject their own Server header by design.',
          });
        }

        // Cookie attribute checks
        for (const c of cookies) {
          if (c.issues.length > 0) {
            addFinding({
              divisionId: 7,
              divisionName: 'Web Privacy and Cookie Security',
              title: `Cookie "${c.name}" attribute hardening gap`,
              technicalDescription: `Set-Cookie for "${c.name}" reported: ${c.issues.join('; ')}.`,
              evidence: { cookie: c },
              baseImpact: !c.secure || !c.httpOnly ? 54 : 32,
              confidenceScore: 0.95,
              potentialImpact: 'Increases exposure to client-side script access, plaintext transmission, or CSRF if the cookie carries session state.',
              recommendedRemediation: `Review whether "${c.name}" stores sensitive state and add HttpOnly, Secure, and appropriate SameSite attributes.`,
              limitations: 'Only inspects Set-Cookie headers returned on initial unauthenticated passive GET request.',
            });
          }
        }

        // Mixed content or insecure form actions
        if (isHttpsFinal && htmlAnalysis.mixedContentLinks.length > 0) {
          addFinding({
            divisionId: 2,
            divisionName: 'Web Application Security',
            title: 'Passive mixed-content HTTP references found in HTML',
            technicalDescription: `Detected ${htmlAnalysis.mixedContentLinks.length} http:// asset reference(s) in an HTTPS page.`,
            evidence: { sampleLinks: htmlAnalysis.mixedContentLinks.slice(0, 5) },
            baseImpact: 42,
            confidenceScore: 0.85,
            potentialImpact: 'Subresources loaded over HTTP degrade HTTPS integrity and may be blocked by browsers.',
            recommendedRemediation: 'Update embedded resource references to https:// or relative paths.',
            limitations: 'Scanned bounded initial HTML payload snippet only.',
          });
        }

        if (isHttpsFinal && htmlAnalysis.insecureFormActions.length > 0) {
          addFinding({
            divisionId: 2,
            divisionName: 'Web Application Security',
            title: 'HTML form submits over plaintext HTTP from HTTPS page',
            technicalDescription: `Detected ${htmlAnalysis.insecureFormActions.length} <form action="http://..."> target(s).`,
            evidence: { sampleFormActions: htmlAnalysis.insecureFormActions.slice(0, 5) },
            baseImpact: 58,
            confidenceScore: 0.9,
            potentialImpact: 'Form submissions could transmit user-entered fields over plaintext HTTP.',
            recommendedRemediation: 'Update form action targets to https:// or relative URLs.',
            limitations: 'Static HTML attribute check only.',
          });
        }

        if (htmlAnalysis.scriptsMissingSri > 0) {
          addFinding({
            divisionId: 7,
            divisionName: 'Web Privacy and Cookie Security',
            title: 'External scripts loaded without Subresource Integrity (SRI)',
            technicalDescription: `Found ${htmlAnalysis.scriptsMissingSri} third-party <script> tag(s) without an integrity attribute.`,
            evidence: {
              externalScriptOrigins: htmlAnalysis.externalScriptOrigins,
              scriptsMissingSri: htmlAnalysis.scriptsMissingSri,
            },
            baseImpact: 36,
            confidenceScore: 0.88,
            potentialImpact: 'Compromise of a third-party origin could deliver tampered JavaScript to visitors.',
            recommendedRemediation: 'Add integrity="sha384-..." and crossorigin="anonymous" attributes or self-host static assets.',
            limitations: 'Dynamic script loaders often cannot use static SRI hashes.',
          });
        }
      }

      // TLS Findings
      if (shouldCheckTls && !tlsSummary.connected) {
        addFinding({
          divisionId: 6,
          divisionName: 'SSL, TLS and Certificate Intelligence',
          title: 'TLS handshake failed on HTTPS port',
          technicalDescription: tlsSummary.failureExplanation || `TLS connection failed: ${tlsSummary.error}`,
          evidence: { host: tlsHost, port: tlsPort, error: tlsSummary.error },
          baseImpact: 78,
          confidenceScore: 0.92,
          potentialImpact: 'HTTPS clients cannot establish an encrypted TLS session with this host.',
          recommendedRemediation: 'Verify port 443 listener, TLS certificate chain installation, and supported TLS versions.',
          limitations: 'Observed from the EM-SENTINEL host network context.',
        });
      } else if (tlsSummary.connected) {
        if (!tlsSummary.hostnameVerified) {
          addFinding({
            divisionId: 6,
            divisionName: 'SSL, TLS and Certificate Intelligence',
            title: 'TLS certificate hostname verification failed',
            technicalDescription:
              tlsSummary.hostnameVerificationError ||
              `Certificate Subject/SAN (${tlsSummary.subjectAltName || 'none'}) does not match ${tlsHost}.`,
            evidence: {
              hostname: tlsHost,
              subject: tlsSummary.subject,
              subjectAltName: tlsSummary.subjectAltName,
              hostnameVerificationError: tlsSummary.hostnameVerificationError,
            },
            baseImpact: 88,
            confidenceScore: 0.98,
            potentialImpact: 'Browsers reject connections due to hostname mismatch.',
            recommendedRemediation: 'Issue a TLS certificate containing the assessed hostname in Subject Alternative Name (SAN).',
            limitations: 'Verified with Node.js tls.checkServerIdentity.',
          });
        }

        if (!tlsSummary.chainVerified) {
          addFinding({
            divisionId: 6,
            divisionName: 'SSL, TLS and Certificate Intelligence',
            title: 'TLS certificate chain failed CA trust verification',
            technicalDescription:
              tlsSummary.failureExplanation ||
              `TLS peer certificate chain was not trusted (${tlsSummary.authorizationError || 'unknown reason'}).`,
            evidence: {
              authorizationError: tlsSummary.authorizationError,
              subject: tlsSummary.subject,
              issuer: tlsSummary.issuer,
            },
            baseImpact: 86,
            confidenceScore: 0.96,
            potentialImpact: 'Browsers display certificate trust warnings and encrypted channels cannot authenticate server identity.',
            recommendedRemediation: 'Install a valid publicly trusted CA certificate and full intermediate chain.',
            limitations: 'Evaluated against the Node/OpenSSL CA trust store.',
          });
        }

        if (tlsSummary.daysRemaining !== null && tlsSummary.daysRemaining <= 21) {
          addFinding({
            divisionId: 6,
            divisionName: 'SSL, TLS and Certificate Intelligence',
            title:
              tlsSummary.daysRemaining <= 0
                ? 'TLS certificate has expired'
                : `TLS certificate expires soon (${tlsSummary.daysRemaining} days remaining)`,
            technicalDescription: `Certificate validTo is ${tlsSummary.validTo} (${tlsSummary.daysRemaining} days remaining).`,
            evidence: { validFrom: tlsSummary.validFrom, validTo: tlsSummary.validTo, daysRemaining: tlsSummary.daysRemaining },
            baseImpact: tlsSummary.daysRemaining <= 0 ? 92 : 68,
            confidenceScore: 0.99,
            potentialImpact: 'Expired certificates cause immediate TLS connection failures and user trust errors.',
            recommendedRemediation: 'Renew the TLS certificate immediately and verify automated ACME/Certbot renewal timers.',
            limitations: 'Calculated against system UTC clock.',
            proposeAction: {
              actionType: 'certificate_renewal',
              commandOrGuidance: 'Renew TLS certificate and reload ingress/reverse-proxy configuration.',
              riskLevel: 'medium',
            },
          });
        }

        if (tlsSummary.protocol === 'TLSv1' || tlsSummary.protocol === 'TLSv1.1') {
          addFinding({
            divisionId: 32,
            divisionName: 'Cryptography and Encryption Assessment',
            title: `Deprecated TLS protocol negotiated (${tlsSummary.protocol})`,
            technicalDescription: `Server negotiated deprecated protocol ${tlsSummary.protocol}.`,
            evidence: { protocol: tlsSummary.protocol, cipher: tlsSummary.cipherName },
            baseImpact: 72,
            confidenceScore: 0.98,
            potentialImpact: 'Legacy TLS 1.0/1.1 protocols have known cryptographic weaknesses and fail modern compliance baselines.',
            recommendedRemediation: 'Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 with AEAD ciphers.',
            limitations: 'Tests default handshake only.',
          });
        }
      }

      // DNS Findings (including SPF/DMARC weakness, CAA absence, and resolution failures)
      if (!dnsSummary.hasSpf) {
        addFinding({
          divisionId: 5,
          divisionName: 'Domain and DNS Intelligence',
          title: 'No SPF TXT record published for domain',
          technicalDescription: `DNS TXT lookup for ${hostname} did not return a v=spf1 policy.`,
          evidence: { hostname, txtRecords: dnsSummary.txt },
          baseImpact: 34,
          confidenceScore: 0.9,
          potentialImpact: 'External mail receivers lack sender authorization rules for this domain.',
          recommendedRemediation: 'Publish a TXT SPF record (or "v=spf1 -all" if the domain sends no email).',
          limitations: 'Check performed on assessed hostname; apex domain policies may differ for subdomains.',
        });
      } else if (dnsSummary.spfPolicyQualifier === '+all') {
        addFinding({
          divisionId: 5,
          divisionName: 'Domain and DNS Intelligence',
          title: 'Overly permissive SPF record (+all) observed',
          technicalDescription: `SPF record allows any IP address via "+all": ${dnsSummary.spfRecords.join(' | ')}`,
          evidence: { spfRecords: dnsSummary.spfRecords, qualifier: dnsSummary.spfPolicyQualifier },
          baseImpact: 64,
          confidenceScore: 0.96,
          potentialImpact: 'Permits any internet host to pass SPF checks when spoofing this domain.',
          recommendedRemediation: 'Replace "+all" with "-all" (hard fail) or "~all" (soft fail) after auditing authorised senders.',
          limitations: 'Static DNS TXT inspection.',
        });
      }

      if (!dnsSummary.hasDmarc) {
        addFinding({
          divisionId: 5,
          divisionName: 'Domain and DNS Intelligence',
          title: 'No DMARC policy published at _dmarc subdomain',
          technicalDescription: `DNS TXT lookup for _dmarc.${hostname} returned no v=DMARC1 record.`,
          evidence: { queried: `_dmarc.${hostname}`, dmarcTxt: dnsSummary.dmarcTxt },
          baseImpact: 36,
          confidenceScore: 0.9,
          potentialImpact: 'Increases susceptibility to domain spoofing and brand phishing.',
          recommendedRemediation: 'Publish a DMARC TXT record at _dmarc.<domain> starting with p=quarantine or p=reject.',
          limitations: 'Evaluated on exact hostname queried.',
        });
      } else if (dnsSummary.dmarcPolicy === 'none') {
        addFinding({
          divisionId: 5,
          divisionName: 'Domain and DNS Intelligence',
          title: 'DMARC policy set to monitoring-only (p=none)',
          technicalDescription: `DMARC TXT record at _dmarc.${hostname} sets p=none, which does not quarantine or reject spoofed mail.`,
          evidence: { dmarcTxt: dnsSummary.dmarcTxt, dmarcPolicy: dnsSummary.dmarcPolicy },
          baseImpact: 26,
          confidenceScore: 0.94,
          potentialImpact: 'Spoofed email failing SPF/DKIM alignment is reported but still delivered.',
          recommendedRemediation: 'Once DMARC reports confirm legitimate mail alignment, transition policy to p=quarantine and then p=reject.',
          limitations: 'Evaluated on exact hostname queried.',
        });
      }

      if (!dnsSummary.hasCaa) {
        addFinding({
          divisionId: 5,
          divisionName: 'Domain and DNS Intelligence',
          title: 'No DNS CAA record restricting certificate authorities',
          technicalDescription: `No CAA record was returned for ${hostname}.`,
          evidence: { hostname, caa: dnsSummary.caa },
          baseImpact: 14,
          confidenceScore: 0.88,
          potentialImpact: 'Any publicly trusted CA could issue certificates for the domain without explicit CAA restriction.',
          recommendedRemediation: 'Publish DNS CAA records specifying authorised CAs (e.g. 0 issue "letsencrypt.org").',
          limitations: 'Informational best-practice check; parent domain CAA records may still apply.',
        });
      }

      const dnsErrorEntries = Object.entries(dnsSummary.errors);
      if (dnsErrorEntries.length > 0) {
        addFinding({
          divisionId: 5,
          divisionName: 'Domain and DNS Intelligence',
          title: `DNS resolution error(s) encountered for ${dnsErrorEntries.map(([k]) => k).join(', ')}`,
          technicalDescription: `Authoritative/recursive DNS resolution returned errors: ${dnsErrorEntries.map(([k, v]) => `${k}: ${v}`).join('; ')}.`,
          evidence: { dnsErrors: dnsSummary.errors },
          baseImpact: 38,
          confidenceScore: 0.85,
          potentialImpact: 'Intermittent DNS errors or DNSSEC failures can disrupt availability or record validation.',
          recommendedRemediation: 'Verify authoritative nameserver health, zone delegation, and DNSSEC signatures.',
          limitations: 'Reflects DNS queries from the EM-SENTINEL host resolver.',
        });
      }

      // 12. Reasoning Engine correlation (Engine 4)
      const cspHeader = securityHeaders.find((s) => s.header === 'content-security-policy');
      const hstsHeader = securityHeaders.find((s) => s.header === 'strict-transport-security');
      const hypotheses = this.reasoning.correlateWebFindings({
        httpsAvailable: httpsAvailability.available || (isHttpsFinal && httpData.reachable),
        httpAvailable: httpAvailability.available,
        redirectsToHttps,
        hasHsts: hstsHeader?.status === 'present_strong' || hstsHeader?.status === 'present_weak',
        hasCsp: cspHeader?.status === 'present_strong' || cspHeader?.status === 'present_weak',
        cspPermissive: cspHeader?.status === 'present_weak',
        tlsConnected: tlsSummary.connected,
        tlsDaysRemaining: tlsSummary.daysRemaining,
        tlsAuthorized: tlsSummary.connected ? tlsSummary.authorized : null,
        tlsHostnameVerified: tlsSummary.connected ? tlsSummary.hostnameVerified : null,
        hasCaa: dnsSummary.hasCaa,
        hasSpf: dnsSummary.hasSpf,
        hasDmarc: dnsSummary.hasDmarc,
        spfQualifier: dnsSummary.spfPolicyQualifier,
        dmarcPolicy: dnsSummary.dmarcPolicy,
        dnsErrorCount: dnsErrorEntries.length,
        mixedContentCount: htmlAnalysis.mixedContentLinks.length,
        scriptsMissingSri: htmlAnalysis.scriptsMissingSri,
        insecureCookiesCount: cookies.filter((c) => c.issues.length > 0).length,
      });

      const totalDurationMs = Date.now() - startTime;
      const completedAt = new Date().toISOString();

      // 13. Persist Website Availability History (Migration v2 table)
      const availId = `AVL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      this.db
        .prepare(
          `INSERT INTO website_availability_history
           (id, assessment_id, asset_id, target_url, hostname, http_reachable, http_status, https_reachable, https_status, https_enforced, ttfb_ms, total_duration_ms, tls_connected, checked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          availId,
          assessmentId,
          asset.id,
          targetUrl,
          hostname,
          httpAvailability.available ? 1 : 0,
          httpAvailability.status,
          httpsAvailability.available ? 1 : 0,
          httpsAvailability.status,
          httpsEnforced ? 1 : 0,
          httpData.ttfbMs,
          totalDurationMs,
          tlsSummary.connected ? 1 : 0,
          completedAt,
        );

      const availabilityHistory = this.getAvailabilityHistory(hostname, 25);

      // 14. Build & persist complete 13-section Website Security Report
      const severityDistribution: Record<SeverityLevel, number> = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        INFORMATIONAL: 0,
      };
      for (const f of findings) {
        severityDistribution[f.severity]++;
      }

      const recommendations = findings
        .slice()
        .sort((a, b) => b.riskScore - a.riskScore)
        .map((f, idx) => ({
          priority: `R${idx + 1}`,
          severity: f.severity,
          title: f.title,
          action: f.recommendedRemediation,
          sourceArea: f.divisionName,
        }));

      const reportId = `RPT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
      const report: WebsiteSecurityReport = {
        reportId,
        assessmentId,
        websiteIdentification: {
          targetUrl,
          finalUrl: httpData.finalUrl,
          hostname,
          assetId: asset.id,
          assetName: asset.name,
          environment: asset.environment,
          criticality: asset.criticality,
        },
        assessmentScope: {
          permissionId: input.permissionId,
          mode: input.mode,
          divisionId: 1,
          divisionName: 'Website Intelligence',
          targetPattern: grantedScope.targetPattern,
          consentGrantedBy: grantedScope.consentGrantedBy,
        },
        assessmentTimestamp: startedAt,
        completedAt,
        durationMs: totalDurationMs,
        websiteAvailability: {
          reachable: httpData.reachable,
          httpAvailable: httpAvailability.available,
          httpStatus: httpAvailability.status,
          httpLatencyMs: httpAvailability.latencyMs,
          httpError: httpAvailability.error,
          httpsAvailable: httpsAvailability.available,
          httpsStatus: httpsAvailability.status,
          httpsLatencyMs: httpsAvailability.latencyMs,
          httpsError: httpsAvailability.error,
          httpsEnforced,
          ttfbMs: httpData.ttfbMs,
          contentLengthBytes: httpData.contentLengthBytes,
          responseTruncated: httpData.responseTruncated,
          maxBytesLimit: MAX_RESPONSE_BODY_BYTES,
          redirectChain: httpData.redirectChain,
          robotsTxtPresent,
          securityTxtPresent,
          securityTxtLocation,
          exposedTechnologies,
          mixedContentLinks: htmlAnalysis.mixedContentLinks,
          scriptsMissingSri: htmlAnalysis.scriptsMissingSri,
          insecureFormActions: htmlAnalysis.insecureFormActions,
        },
        tlsStatus: tlsSummary,
        dnsInformation: dnsSummary,
        securityHeaders,
        cookieConfiguration: cookies,
        observedIssues: findings.map((f) => ({
          findingId: f.id,
          title: f.title,
          severity: f.severity,
          confidence: f.confidence,
          confidenceScore: f.confidenceScore,
          riskScore: f.riskScore,
          technicalDescription: f.technicalDescription,
          recommendedRemediation: f.recommendedRemediation,
          limitations: f.limitations,
        })),
        severityDistribution,
        evidenceReferences: evidenceRefs,
        recommendations,
        assessmentLimitations: standardLimitations,
        correlatedHypotheses: hypotheses,
      };

      this.db
        .prepare(
          `INSERT INTO website_reports (id, assessment_id, asset_id, target_url, report_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(reportId, assessmentId, asset.id, targetUrl, JSON.stringify(report), completedAt);

      const summary = {
        httpStatus: httpData.httpStatus,
        httpAvailable: httpAvailability.available,
        httpsAvailable: httpsAvailability.available,
        httpsEnforced,
        finalUrl: httpData.finalUrl,
        findingCount: findings.length,
        tlsProtocol: tlsSummary.protocol,
        tlsHostnameVerified: tlsSummary.hostnameVerified,
        tlsChainVerified: tlsSummary.chainVerified,
        tlsDaysRemaining: tlsSummary.daysRemaining,
        dnsLookupMs: dnsSummary.lookupMs,
        ttfbMs: httpData.ttfbMs,
        reportId,
      };

      this.db
        .prepare(
          `UPDATE assessments
           SET status = 'completed', completed_at = ?, duration_ms = ?, summary_json = ?
           WHERE id = ?`,
        )
        .run(completedAt, totalDurationMs, JSON.stringify(summary), assessmentId);

      this.permissions.logAudit({
        actor: input.actor,
        action: 'assessment.website_passive.completed',
        resourceType: 'assessment',
        resourceId: assessmentId,
        scopeId: input.permissionId,
        outcome: 'completed',
        details: summary,
      });

      return {
        assessment: {
          id: assessmentId,
          assetId: asset.id,
          target: targetUrl,
          permissionId: input.permissionId,
          divisionId: 1,
          divisionName: 'Website Intelligence',
          mode: input.mode,
          status: 'completed',
          startedAt,
          completedAt,
          durationMs: totalDurationMs,
          summary,
          limitations: standardLimitations,
          errorMessage: null,
        },
        findings,
        report,
        availabilityHistory,
        telemetry: {
          targetUrl,
          finalUrl: httpData.finalUrl,
          reachable: httpData.reachable,
          httpStatus: httpData.httpStatus,
          totalDurationMs,
          ttfbMs: httpData.ttfbMs,
          contentLengthBytes: httpData.contentLengthBytes,
          responseTruncated: httpData.responseTruncated,
          maxBytesLimit: MAX_RESPONSE_BODY_BYTES,
          httpAvailability,
          httpsAvailability,
          httpsEnforced,
          redirectChain: httpData.redirectChain,
          headers: httpData.headers,
          securityHeaders,
          cookies,
          exposedTechnologies,
          externalScriptOrigins: htmlAnalysis.externalScriptOrigins,
          scriptsMissingSri: htmlAnalysis.scriptsMissingSri,
          insecureFormActions: htmlAnalysis.insecureFormActions,
          mixedContentLinks: htmlAnalysis.mixedContentLinks,
          securityTxtPresent,
          securityTxtLocation,
          robotsTxtPresent,
          dns: dnsSummary,
          tls: tlsSummary,
          hypotheses,
        },
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Assessment failed unexpectedly';
      this.db
        .prepare(
          `UPDATE assessments SET status = 'failed', completed_at = ?, duration_ms = ?, error_message = ? WHERE id = ?`,
        )
        .run(new Date().toISOString(), Date.now() - startTime, msg, assessmentId);
      throw err;
    }
  }

  getAvailabilityHistory(hostname?: string, limit = 50): WebsiteAvailabilityRecord[] {
    const safeLimit = Math.min(Math.max(limit, 1), 200);
    const rows = hostname
      ? (this.db
          .prepare(
            'SELECT * FROM website_availability_history WHERE hostname = ? ORDER BY checked_at DESC LIMIT ?',
          )
          .all(hostname.toLowerCase(), safeLimit) as Array<Record<string, unknown>>)
      : (this.db
          .prepare('SELECT * FROM website_availability_history ORDER BY checked_at DESC LIMIT ?')
          .all(safeLimit) as Array<Record<string, unknown>>);

    return rows.map((r) => ({
      id: String(r.id),
      assessmentId: String(r.assessment_id),
      assetId: r.asset_id ? String(r.asset_id) : null,
      targetUrl: String(r.target_url),
      hostname: String(r.hostname),
      httpReachable: Boolean(r.http_reachable),
      httpStatus: r.http_status != null ? Number(r.http_status) : null,
      httpsReachable: Boolean(r.https_reachable),
      httpsStatus: r.https_status != null ? Number(r.https_status) : null,
      httpsEnforced: Boolean(r.https_enforced),
      ttfbMs: r.ttfb_ms != null ? Number(r.ttfb_ms) : null,
      totalDurationMs: Number(r.total_duration_ms),
      tlsConnected: Boolean(r.tls_connected),
      checkedAt: String(r.checked_at),
    }));
  }

  listWebsiteReports(limit = 50): Array<{
    reportId: string;
    assessmentId: string;
    targetUrl: string;
    createdAt: string;
  }> {
    const rows = this.db
      .prepare('SELECT id, assessment_id, target_url, created_at FROM website_reports ORDER BY created_at DESC LIMIT ?')
      .all(Math.min(Math.max(limit, 1), 200)) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      reportId: String(r.id),
      assessmentId: String(r.assessment_id),
      targetUrl: String(r.target_url),
      createdAt: String(r.created_at),
    }));
  }

  getWebsiteReport(assessmentId: string): WebsiteSecurityReport | null {
    const row = this.db
      .prepare('SELECT report_json FROM website_reports WHERE assessment_id = ?')
      .get(assessmentId) as { report_json: string } | undefined;
    if (!row) return null;
    return safeJsonParse<WebsiteSecurityReport | null>(row.report_json, null);
  }

  exportWebsiteReportAsCsv(report: WebsiteSecurityReport): string {
    const rows: string[][] = [
      ['section', 'item', 'status_or_severity', 'observed_value', 'expected_or_remediation', 'details'],
      [
        'identification',
        report.websiteIdentification.hostname,
        report.assessmentScope.mode,
        report.websiteIdentification.finalUrl,
        `Permission ${report.assessmentScope.permissionId}`,
        `Report ${report.reportId} / Assessment ${report.assessmentId} @ ${report.assessmentTimestamp}`,
      ],
      [
        'availability_http',
        `http://${report.websiteIdentification.hostname}`,
        report.websiteAvailability.httpAvailable ? 'REACHABLE' : 'UNREACHABLE',
        String(report.websiteAvailability.httpStatus ?? 'N/A'),
        `HTTPS Enforced: ${report.websiteAvailability.httpsEnforced ? 'YES' : 'NO'}`,
        report.websiteAvailability.httpError || `${report.websiteAvailability.httpLatencyMs ?? 0}ms`,
      ],
      [
        'availability_https',
        `https://${report.websiteIdentification.hostname}`,
        report.websiteAvailability.httpsAvailable ? 'REACHABLE' : 'UNREACHABLE',
        String(report.websiteAvailability.httpsStatus ?? 'N/A'),
        `robots.txt: ${report.websiteAvailability.robotsTxtPresent} | security.txt: ${report.websiteAvailability.securityTxtPresent}`,
        report.websiteAvailability.httpsError || `${report.websiteAvailability.httpsLatencyMs ?? 0}ms`,
      ],
      [
        'tls',
        report.websiteIdentification.hostname,
        report.tlsStatus.connected ? (report.tlsStatus.authorized ? 'TRUSTED' : 'UNTRUSTED') : 'FAILED',
        `${report.tlsStatus.protocol || 'N/A'} | HostnameVerified=${report.tlsStatus.hostnameVerified} | ChainVerified=${report.tlsStatus.chainVerified}`,
        report.tlsStatus.validTo ? `Expires ${report.tlsStatus.validTo} (${report.tlsStatus.daysRemaining}d)` : 'N/A',
        report.tlsStatus.failureExplanation || `Issuer: ${JSON.stringify(report.tlsStatus.issuer)}`,
      ],
    ];

    for (const interp of report.dnsInformation.interpretations) {
      rows.push([
        'dns',
        interp.recordType,
        interp.status.toUpperCase(),
        typeof interp.evidence === 'string' ? interp.evidence : JSON.stringify(interp.evidence),
        interp.concern || 'No concern identified',
        interp.meaning,
      ]);
    }

    for (const hdr of report.securityHeaders) {
      rows.push([
        'security_header',
        hdr.displayName,
        `${hdr.status} (${hdr.severity})`,
        hdr.observedHeader ?? 'MISSING',
        hdr.expectedConfiguration,
        `${hdr.findingDescription} | Remediation: ${hdr.remediationRecommendation}`,
      ]);
    }

    for (const cookie of report.cookieConfiguration) {
      rows.push([
        'cookie',
        cookie.name,
        cookie.severity,
        `HttpOnly=${cookie.httpOnly}; Secure=${cookie.secure}; SameSite=${cookie.sameSite ?? 'unset'}`,
        cookie.issues.length ? cookie.issues.join('; ') : 'Configured with standard hardening attributes',
        `Path=${cookie.path ?? '/'} Domain=${cookie.domain ?? 'host-only'}`,
      ]);
    }

    for (const issue of report.observedIssues) {
      rows.push([
        'finding',
        issue.findingId,
        `${issue.severity} (${issue.confidence})`,
        issue.title,
        issue.recommendedRemediation,
        `${issue.technicalDescription} | Limitations: ${issue.limitations}`,
      ]);
    }

    for (const evd of report.evidenceReferences) {
      rows.push([
        'evidence_reference',
        evd.evidenceId,
        'VERIFIED_SHA256',
        evd.sha256Hash,
        evd.artifactType,
        `${evd.source} @ ${evd.capturedAt}`,
      ]);
    }

    for (const lim of report.assessmentLimitations) {
      rows.push(['limitation', 'scope_boundary', 'INFORMATIONAL', lim, '', '']);
    }

    return rows.map((row) => row.map(csvEscapeCell).join(',')).join('\n');
  }

  private async evaluateDualSchemeAvailability(
    targetParsed: URL,
    primaryFetch: Awaited<ReturnType<WebsiteAssessmentModule['fetchWithSafeRedirects']>>,
    timeoutMs: number,
  ): Promise<[SchemeAvailabilityResult, SchemeAvailabilityResult]> {
    const httpProbeTarget = `http://${targetParsed.host}${targetParsed.pathname}${targetParsed.search}`;
    const httpsProbeTarget = `https://${targetParsed.host}${targetParsed.pathname}${targetParsed.search}`;

    let httpAvailability: SchemeAvailabilityResult;
    let httpsAvailability: SchemeAvailabilityResult;

    if (targetParsed.protocol === 'http:') {
      const firstHopRedirect = primaryFetch.redirectChain[0];
      const redirectedHttps =
        Boolean(firstHopRedirect && firstHopRedirect.location?.startsWith('https://')) ||
        primaryFetch.finalUrl.startsWith('https://');
      httpAvailability = {
        scheme: 'http',
        available: primaryFetch.reachable || Boolean(firstHopRedirect),
        status: firstHopRedirect ? firstHopRedirect.status : primaryFetch.httpStatus,
        finalUrl: primaryFetch.finalUrl,
        redirectsToHttps: redirectedHttps,
        latencyMs: firstHopRedirect ? firstHopRedirect.durationMs : primaryFetch.ttfbMs,
        error: primaryFetch.errorMessage,
      };
      if (primaryFetch.finalUrl.startsWith('https://') && primaryFetch.reachable) {
        httpsAvailability = {
          scheme: 'https',
          available: true,
          status: primaryFetch.httpStatus,
          finalUrl: primaryFetch.finalUrl,
          redirectsToHttps: true,
          latencyMs: primaryFetch.ttfbMs,
          error: null,
        };
      } else {
        httpsAvailability = await this.probeSchemeSingle(httpsProbeTarget, 'https', timeoutMs);
      }
    } else {
      httpsAvailability = {
        scheme: 'https',
        available: primaryFetch.reachable,
        status: primaryFetch.httpStatus,
        finalUrl: primaryFetch.finalUrl,
        redirectsToHttps: false,
        latencyMs: primaryFetch.ttfbMs,
        error: primaryFetch.errorMessage,
      };
      httpAvailability = await this.probeSchemeSingle(httpProbeTarget, 'http', timeoutMs);
    }

    return [httpAvailability, httpsAvailability];
  }

  private async probeSchemeSingle(
    url: string,
    scheme: 'http' | 'https',
    timeoutMs: number,
  ): Promise<SchemeAvailabilityResult> {
    const check = await validateSafeExternalTarget(url);
    if (!check.allowed) {
      return {
        scheme,
        available: false,
        status: null,
        finalUrl: url,
        redirectsToHttps: false,
        latencyMs: null,
        error: check.reason,
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const t0 = Date.now();
    try {
      const res = await fetch(url, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'EM-SENTINEL-Passive-Assessor/1.0 (+authorised-passive-check)',
          Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
        },
      });
      const latencyMs = Date.now() - t0;
      const location = res.headers.get('location');
      await res.body?.cancel().catch(() => {});
      let resolvedLoc: string | null = null;
      if (location) {
        try {
          resolvedLoc = new URL(location, url).toString();
        } catch {
          resolvedLoc = location;
        }
      }
      const redirectsToHttps =
        scheme === 'http' &&
        res.status >= 300 &&
        res.status < 400 &&
        Boolean(resolvedLoc?.startsWith('https://'));

      return {
        scheme,
        available: true,
        status: res.status,
        finalUrl: resolvedLoc || url,
        redirectsToHttps,
        latencyMs,
        error: null,
      };
    } catch (err) {
      return {
        scheme,
        available: false,
        status: null,
        finalUrl: url,
        redirectsToHttps: false,
        latencyMs: null,
        error: err instanceof Error ? err.message : `${scheme.toUpperCase()} probe failed`,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  private async fetchWithSafeRedirects(initialUrl: string, timeoutMs: number) {
    const redirectChain: RedirectHop[] = [];
    let currentUrl = initialUrl;
    const maxRedirects = 5;

    for (let hop = 0; hop <= maxRedirects; hop++) {
      // Re-validate every redirect hop against SSRF rules
      if (hop > 0) {
        const hopCheck = await validateSafeExternalTarget(currentUrl);
        if (!hopCheck.allowed) {
          return {
            reachable: false,
            finalUrl: currentUrl,
            httpStatus: null,
            ttfbMs: null,
            contentLengthBytes: 0,
            responseTruncated: false,
            redirectChain,
            headers: {} as Record<string, string>,
            setCookieHeaders: [] as string[],
            bodySnippet: '',
            errorMessage: `Redirect destination blocked by SSRF policy: ${hopCheck.reason}`,
          };
        }
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const hopStart = Date.now();

      try {
        const res = await fetch(currentUrl, {
          method: 'GET',
          redirect: 'manual',
          signal: controller.signal,
          headers: {
            'User-Agent': 'EM-SENTINEL-Passive-Assessor/1.0 (+authorised-passive-check)',
            Accept: 'text/html,application/json;q=0.9,*/*;q=0.8',
          },
        });
        const ttfbMs = Date.now() - hopStart;

        const location = res.headers.get('location');
        if (res.status >= 300 && res.status < 400 && location) {
          clearTimeout(timer);
          await res.body?.cancel().catch(() => {});
          if (hop >= maxRedirects) {
            return {
              reachable: false,
              finalUrl: currentUrl,
              httpStatus: res.status,
              ttfbMs,
              contentLengthBytes: 0,
              responseTruncated: false,
              redirectChain,
              headers: {} as Record<string, string>,
              setCookieHeaders: [] as string[],
              bodySnippet: '',
              errorMessage: `Exceeded maximum safe redirect hop limit (${maxRedirects}).`,
            };
          }
          const nextUrl = new URL(location, currentUrl).toString();
          redirectChain.push({
            url: currentUrl,
            status: res.status,
            location: nextUrl,
            durationMs: ttfbMs,
          });
          currentUrl = nextUrl;
          continue;
        }

        const headers: Record<string, string> = {};
        res.headers.forEach((value, key) => {
          headers[key.toLowerCase()] = value;
        });

        const setCookieHeaders =
          typeof res.headers.getSetCookie === 'function'
            ? res.headers.getSetCookie()
            : headers['set-cookie']
              ? [headers['set-cookie']]
              : [];

        const bodyResult = await readBoundedBody(res, MAX_RESPONSE_BODY_BYTES);
        clearTimeout(timer);

        return {
          reachable: true,
          finalUrl: currentUrl,
          httpStatus: res.status,
          ttfbMs,
          contentLengthBytes: bodyResult.byteLength,
          responseTruncated: bodyResult.truncated,
          redirectChain,
          headers,
          setCookieHeaders,
          bodySnippet: bodyResult.text.slice(0, MAX_SNIPPET_CHARS),
          errorMessage: null,
        };
      } catch (err) {
        clearTimeout(timer);
        return {
          reachable: false,
          finalUrl: currentUrl,
          httpStatus: null,
          ttfbMs: null,
          contentLengthBytes: 0,
          responseTruncated: false,
          redirectChain,
          headers: {} as Record<string, string>,
          setCookieHeaders: [] as string[],
          bodySnippet: '',
          errorMessage: err instanceof Error ? err.message : 'Network fetch error',
        };
      }
    }

    return {
      reachable: false,
      finalUrl: currentUrl,
      httpStatus: null,
      ttfbMs: null,
      contentLengthBytes: 0,
      responseTruncated: false,
      redirectChain,
      headers: {} as Record<string, string>,
      setCookieHeaders: [] as string[],
      bodySnippet: '',
      errorMessage: `Exceeded maximum safe redirect hop limit (${maxRedirects}).`,
    };
  }

  private async checkPathExists(url: string, timeoutMs: number): Promise<boolean> {
    const check = await validateSafeExternalTarget(url);
    if (!check.allowed) return false;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'EM-SENTINEL-Passive-Assessor/1.0' },
      });
      await res.body?.cancel().catch(() => {});
      return res.status >= 200 && res.status < 300;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  private async inspectDns(hostname: string): Promise<DnsSummary> {
    const t0 = Date.now();
    if (net.isIP(hostname) !== 0) {
      return buildDnsSummary({
        hostname,
        a: net.isIPv4(hostname) ? [hostname] : [],
        aaaa: net.isIPv6(hostname) ? [hostname] : [],
        mx: [],
        ns: [],
        txt: [],
        caa: [],
        dmarcTxt: [],
        errors: {},
        lookupMs: Date.now() - t0,
      });
    }

    const errors: Record<string, string> = {};

    const captureLookup = async <T>(
      recordType: string,
      fn: () => Promise<T>,
      fallback: T,
    ): Promise<T> => {
      try {
        return await fn();
      } catch (err) {
        const code =
          typeof err === 'object' && err !== null && 'code' in err
            ? String((err as { code?: unknown }).code)
            : '';
        // ENODATA and ENOTFOUND mean the domain simply lacks records for this RR type, not a server failure
        if (code !== 'ENODATA' && code !== 'ENOTFOUND') {
          errors[recordType] =
            err instanceof Error ? `${code ? `[${code}] ` : ''}${err.message}` : `DNS ${recordType} lookup error`;
        }
        return fallback;
      }
    };

    const [a, aaaa, mx, ns, txtChunks, caa, dmarcChunks] = await Promise.all([
      captureLookup('A', () => dns.resolve4(hostname), [] as string[]),
      captureLookup('AAAA', () => dns.resolve6(hostname), [] as string[]),
      captureLookup('MX', () => dns.resolveMx(hostname), [] as Array<{ exchange: string; priority: number }>),
      captureLookup('NS', () => dns.resolveNs(hostname), [] as string[]),
      captureLookup('TXT', () => dns.resolveTxt(hostname), [] as string[][]),
      captureLookup('CAA', () => dns.resolveCaa(hostname), []),
      captureLookup('DMARC', () => dns.resolveTxt(`_dmarc.${hostname}`), [] as string[][]),
    ]);

    return buildDnsSummary({
      hostname,
      a,
      aaaa,
      mx,
      ns,
      txt: txtChunks.map((parts) => parts.join('')),
      caa: caa.map((entry) => ({ ...entry }) as Record<string, unknown>),
      dmarcTxt: dmarcChunks.map((parts) => parts.join('')),
      errors,
      lookupMs: Date.now() - t0,
    });
  }

  private inspectTls(hostname: string, port: number, timeoutMs: number): Promise<TlsSummary> {
    return new Promise((resolve) => {
      let settled = false;
      const done = (result: TlsSummary) => {
        if (!settled) {
          settled = true;
          resolve(result);
        }
      };

      const socket = tls.connect(
        {
          host: hostname,
          port,
          ...(net.isIP(hostname) === 0 ? { servername: hostname } : {}),
          rejectUnauthorized: false, // Inspect verification failures honestly rather than aborting handshake
        },
        () => {
          try {
            const cert = socket.getPeerCertificate(false);
            const cipher = socket.getCipher();
            const protocol = socket.getProtocol();
            const chainVerified = socket.authorized;
            const authorizationError = socket.authorizationError
              ? String(socket.authorizationError)
              : null;

            let hostnameVerified = false;
            let hostnameVerificationError: string | null = null;
            if (cert && (cert.subject || cert.raw)) {
              const idErr = tls.checkServerIdentity(hostname, cert);
              if (idErr) {
                hostnameVerified = false;
                hostnameVerificationError = idErr.message;
              } else {
                hostnameVerified = true;
              }
            } else {
              hostnameVerificationError = 'Peer did not present a valid X.509 certificate.';
            }

            const validToStr = cert?.valid_to ? new Date(cert.valid_to).toISOString() : null;
            const validFromStr = cert?.valid_from ? new Date(cert.valid_from).toISOString() : null;
            const daysRemaining = cert?.valid_to
              ? Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / (1000 * 60 * 60 * 24))
              : null;

            const authorized = chainVerified && hostnameVerified;
            const failureExplanation = explainTlsFailure(
              null,
              authorizationError,
              hostnameVerificationError,
              daysRemaining,
            );

            socket.end();
            done({
              connected: true,
              authorized,
              chainVerified,
              hostnameVerified,
              hostnameVerificationError,
              authorizationError,
              failureExplanation,
              protocol: protocol || null,
              cipherName: cipher?.name || null,
              cipherVersion: cipher?.version || null,
              subject: cert?.subject ? { ...cert.subject } : null,
              issuer: cert?.issuer ? { ...cert.issuer } : null,
              validFrom: validFromStr,
              validTo: validToStr,
              daysRemaining,
              fingerprint256: cert?.fingerprint256 || null,
              subjectAltName: cert?.subjectaltname || null,
              error: null,
            });
          } catch (err) {
            socket.destroy();
            const errMsg = err instanceof Error ? err.message : 'TLS inspection error';
            done({
              connected: false,
              authorized: false,
              chainVerified: false,
              hostnameVerified: false,
              hostnameVerificationError: null,
              authorizationError: null,
              failureExplanation: explainTlsFailure(errMsg, null, null, null),
              protocol: null,
              cipherName: null,
              cipherVersion: null,
              subject: null,
              issuer: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              fingerprint256: null,
              subjectAltName: null,
              error: errMsg,
            });
          }
        },
      );

      socket.setTimeout(timeoutMs, () => {
        socket.destroy();
        const errMsg = `TLS handshake timed out after ${timeoutMs}ms`;
        done({
          connected: false,
          authorized: false,
          chainVerified: false,
          hostnameVerified: false,
          hostnameVerificationError: null,
          authorizationError: null,
          failureExplanation: explainTlsFailure(errMsg, null, null, null),
          protocol: null,
          cipherName: null,
          cipherVersion: null,
          subject: null,
          issuer: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          fingerprint256: null,
          subjectAltName: null,
          error: errMsg,
        });
      });

      socket.on('error', (err) => {
        const errCode = (err as { code?: string }).code || err.message;
        done({
          connected: false,
          authorized: false,
          chainVerified: false,
          hostnameVerified: false,
          hostnameVerificationError: null,
          authorizationError: null,
          failureExplanation: explainTlsFailure(errCode, null, null, null),
          protocol: null,
          cipherName: null,
          cipherVersion: null,
          subject: null,
          issuer: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          fingerprint256: null,
          subjectAltName: null,
          error: err.message,
        });
      });
    });
  }
}

export async function readBoundedBody(
  res: Response,
  maxBytes = MAX_RESPONSE_BODY_BYTES,
): Promise<{ text: string; byteLength: number; truncated: boolean }> {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const raw = await res.text();
    const total = Buffer.byteLength(raw, 'utf8');
    if (total > maxBytes) {
      return {
        text: Buffer.from(raw, 'utf8').subarray(0, maxBytes).toString('utf8'),
        byteLength: maxBytes,
        truncated: true,
      };
    }
    return { text: raw, byteLength: total, truncated: false };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }

      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  return {
    text: Buffer.concat(chunks).toString('utf8'),
    byteLength: total,
    truncated,
  };
}

export function analyzeSecurityHeaders(
  headers: Record<string, string>,
  isHttps: boolean,
  finalUrl: string,
): SecurityHeaderAnalysis[] {
  const results: SecurityHeaderAnalysis[] = [];

  // 1. Content-Security-Policy
  const csp = headers['content-security-policy'] ?? null;
  if (!csp) {
    results.push({
      header: 'content-security-policy',
      displayName: 'Content-Security-Policy',
      status: 'missing',
      observedHeader: null,
      expectedConfiguration:
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
      findingDescription:
        'Content-Security-Policy header was absent on the top-level response. While its absence reduces defense-in-depth script origin control, missing CSP alone does not confirm an exploitable XSS vulnerability.',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      confidenceScore: 0.95,
      supportingEvidence: { checkedHeader: 'content-security-policy', observedValue: null, finalUrl },
      remediationRecommendation:
        "Define a Content-Security-Policy (beginning with Content-Security-Policy-Report-Only if tuning) restricting script-src, object-src 'none', and base-uri 'self'.",
    });
  } else {
    const lowerCsp = csp.toLowerCase();
    const isPermissive =
      lowerCsp.includes("'unsafe-inline'") ||
      lowerCsp.includes("'unsafe-eval'") ||
      /(?:script-src|default-src)[^;]*\*/.test(lowerCsp);
    results.push({
      header: 'content-security-policy',
      displayName: 'Content-Security-Policy',
      status: isPermissive ? 'present_weak' : 'present_strong',
      observedHeader: csp,
      expectedConfiguration:
        "Strict policy avoiding 'unsafe-inline', 'unsafe-eval', and broad wildcard (*) sources in script-src/default-src",
      findingDescription: isPermissive
        ? "Content-Security-Policy is present but includes permissive tokens ('unsafe-inline', 'unsafe-eval', or wildcard *) that weaken XSS mitigation."
        : 'Content-Security-Policy is present without unsafe-inline, unsafe-eval, or wildcard script sources.',
      severity: isPermissive ? 'MEDIUM' : 'INFORMATIONAL',
      confidence: 'HIGH',
      confidenceScore: 0.91,
      supportingEvidence: { observedValue: csp, isPermissive },
      remediationRecommendation: isPermissive
        ? "Replace 'unsafe-inline' with cryptographic nonces or SHA-256/384 hashes and remove 'unsafe-eval'."
        : 'Maintain CSP directives and periodically review allowed third-party origins.',
    });
  }

  // 2. Strict-Transport-Security (HSTS)
  const hsts = headers['strict-transport-security'] ?? null;
  if (!isHttps) {
    results.push({
      header: 'strict-transport-security',
      displayName: 'Strict-Transport-Security',
      status: 'not_applicable',
      observedHeader: hsts,
      expectedConfiguration: 'max-age=31536000; includeSubDomains (served over HTTPS)',
      findingDescription:
        'Final response was served over plaintext HTTP; browsers ignore Strict-Transport-Security headers sent over non-HTTPS connections.',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      confidenceScore: 0.95,
      supportingEvidence: { isHttps, observedValue: hsts },
      remediationRecommendation:
        'Migrate the endpoint to HTTPS first, then emit Strict-Transport-Security: max-age=31536000; includeSubDomains.',
    });
  } else if (!hsts) {
    results.push({
      header: 'strict-transport-security',
      displayName: 'Strict-Transport-Security',
      status: 'missing',
      observedHeader: null,
      expectedConfiguration: 'max-age=31536000; includeSubDomains',
      findingDescription:
        'HTTPS response omitted Strict-Transport-Security (HSTS). This reduces defense-in-depth downgrade protection on repeat visits rather than indicating a direct exploit.',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      confidenceScore: 0.95,
      supportingEvidence: { checkedHeader: 'strict-transport-security', observedValue: null, finalUrl },
      remediationRecommendation:
        'Add Strict-Transport-Security: max-age=31536000; includeSubDomains after confirming all subdomains support HTTPS.',
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const isStrong = maxAge >= 15_768_000;
    results.push({
      header: 'strict-transport-security',
      displayName: 'Strict-Transport-Security',
      status: isStrong ? 'present_strong' : 'present_weak',
      observedHeader: hsts,
      expectedConfiguration: 'max-age=31536000; includeSubDomains (max-age >= 15768000)',
      findingDescription: isStrong
        ? `Strict-Transport-Security is configured with max-age=${maxAge} seconds.`
        : `Strict-Transport-Security header is present, but max-age (${maxAge}s) is below recommended 6-12 month baseline.`,
      severity: isStrong ? 'INFORMATIONAL' : 'LOW',
      confidence: 'HIGH',
      confidenceScore: 0.95,
      supportingEvidence: { observedValue: hsts, maxAge },
      remediationRecommendation: isStrong
        ? 'Keep HSTS active and verify includeSubDomains coverage where appropriate.'
        : 'Increase HSTS max-age to at least 31536000 (1 year).',
    });
  }

  // 3. X-Content-Type-Options
  const xcto = headers['x-content-type-options'] ?? null;
  if (!xcto) {
    results.push({
      header: 'x-content-type-options',
      displayName: 'X-Content-Type-Options',
      status: 'missing',
      observedHeader: null,
      expectedConfiguration: 'nosniff',
      findingDescription:
        'X-Content-Type-Options header was omitted. Missing nosniff is a hardening gap and does not alone establish a MIME-confusion vulnerability.',
      severity: 'LOW',
      confidence: 'HIGH',
      confidenceScore: 0.95,
      supportingEvidence: { checkedHeader: 'x-content-type-options', observedValue: null },
      remediationRecommendation: 'Return X-Content-Type-Options: nosniff on all HTTP responses.',
    });
  } else {
    const valid = xcto.trim().toLowerCase() === 'nosniff';
    results.push({
      header: 'x-content-type-options',
      displayName: 'X-Content-Type-Options',
      status: valid ? 'present_strong' : 'present_weak',
      observedHeader: xcto,
      expectedConfiguration: 'nosniff',
      findingDescription: valid
        ? 'X-Content-Type-Options is properly set to nosniff.'
        : `X-Content-Type-Options value "${xcto}" does not equal "nosniff".`,
      severity: valid ? 'INFORMATIONAL' : 'LOW',
      confidence: 'HIGH',
      confidenceScore: 0.95,
      supportingEvidence: { observedValue: xcto },
      remediationRecommendation: valid
        ? 'No change required.'
        : 'Set X-Content-Type-Options strictly to "nosniff".',
    });
  }

  // 4. Referrer-Policy
  const rp = headers['referrer-policy'] ?? null;
  const strongReferrerValues = [
    'no-referrer',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin',
    'origin-when-cross-origin',
  ];
  if (!rp) {
    results.push({
      header: 'referrer-policy',
      displayName: 'Referrer-Policy',
      status: 'missing',
      observedHeader: null,
      expectedConfiguration: 'strict-origin-when-cross-origin or no-referrer',
      findingDescription:
        'Referrer-Policy header was absent; browsers fall back to default referrer rules (typically strict-origin-when-cross-origin in modern browsers). Missing header is informational/low hardening guidance.',
      severity: 'LOW',
      confidence: 'HIGH',
      confidenceScore: 0.92,
      supportingEvidence: { checkedHeader: 'referrer-policy', observedValue: null },
      remediationRecommendation: 'Explicitly set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.',
    });
  } else {
    const normalized = rp.toLowerCase();
    const unsafe = normalized.includes('unsafe-url');
    const recognizedStrong = strongReferrerValues.some((v) => normalized.includes(v));
    results.push({
      header: 'referrer-policy',
      displayName: 'Referrer-Policy',
      status: unsafe || !recognizedStrong ? 'present_weak' : 'present_strong',
      observedHeader: rp,
      expectedConfiguration: 'strict-origin-when-cross-origin or no-referrer',
      findingDescription: unsafe
        ? 'Referrer-Policy uses "unsafe-url", transmitting full URLs including query parameters to external origins.'
        : recognizedStrong
          ? `Referrer-Policy restricts cross-origin referrer leakage (${rp}).`
          : `Referrer-Policy (${rp}) may expose more URL detail than strict-origin-when-cross-origin.`,
      severity: unsafe ? 'MEDIUM' : recognizedStrong ? 'INFORMATIONAL' : 'LOW',
      confidence: 'HIGH',
      confidenceScore: 0.92,
      supportingEvidence: { observedValue: rp },
      remediationRecommendation:
        unsafe || !recognizedStrong
          ? 'Change Referrer-Policy to strict-origin-when-cross-origin or no-referrer.'
          : 'Maintain explicit Referrer-Policy configuration.',
    });
  }

  // 5. Permissions-Policy
  const pp = headers['permissions-policy'] ?? headers['feature-policy'] ?? null;
  if (!pp) {
    results.push({
      header: 'permissions-policy',
      displayName: 'Permissions-Policy',
      status: 'missing',
      observedHeader: null,
      expectedConfiguration: 'camera=(), microphone=(), geolocation=()',
      findingDescription:
        'Permissions-Policy header was omitted, leaving powerful browser APIs governed only by default origin prompt rules. Absence is a defense-in-depth hardening observation, not an active vulnerability.',
      severity: 'LOW',
      confidence: 'HIGH',
      confidenceScore: 0.92,
      supportingEvidence: { checkedHeader: 'permissions-policy', observedValue: null },
      remediationRecommendation:
        'Publish a Permissions-Policy header explicitly disabling unused browser capabilities (e.g. camera=(), microphone=(), geolocation=()).',
    });
  } else {
    const hasWildcardAll = /=\s*\*/.test(pp);
    results.push({
      header: 'permissions-policy',
      displayName: 'Permissions-Policy',
      status: hasWildcardAll ? 'present_weak' : 'present_strong',
      observedHeader: pp,
      expectedConfiguration: 'Explicit capability allowlists or disabled defaults such as camera=(), microphone=()',
      findingDescription: hasWildcardAll
        ? 'Permissions-Policy delegates one or more browser features to wildcard "*" origins.'
        : 'Permissions-Policy restricts browser API feature delegations.',
      severity: hasWildcardAll ? 'LOW' : 'INFORMATIONAL',
      confidence: 'HIGH',
      confidenceScore: 0.9,
      supportingEvidence: { observedValue: pp },
      remediationRecommendation: hasWildcardAll
        ? 'Avoid wildcard "*" feature delegation and restrict features to () or "self".'
        : 'Keep Permissions-Policy aligned with minimal required browser APIs.',
    });
  }

  // 6. Frame Protection Configuration (X-Frame-Options / CSP frame-ancestors)
  const xfo = headers['x-frame-options'] ?? null;
  const frameAncestorsMatch = csp ? csp.match(/frame-ancestors\s+([^;]+)/i) : null;
  const frameAncestorsVal = frameAncestorsMatch ? frameAncestorsMatch[1].trim() : null;
  if (!xfo && !frameAncestorsVal) {
    results.push({
      header: 'frame-protection',
      displayName: 'Frame Protection (X-Frame-Options / CSP frame-ancestors)',
      status: 'missing',
      observedHeader: null,
      expectedConfiguration: "CSP frame-ancestors 'self' (or 'none') and X-Frame-Options: DENY or SAMEORIGIN",
      findingDescription:
        'Neither X-Frame-Options nor CSP frame-ancestors was present. Missing framing headers reduce clickjacking defenses rather than proving an exploitable UI redress attack.',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      confidenceScore: 0.93,
      supportingEvidence: { xFrameOptions: null, cspFrameAncestors: null },
      remediationRecommendation:
        "Set Content-Security-Policy frame-ancestors 'self' (or 'none') alongside X-Frame-Options: SAMEORIGIN or DENY.",
    });
  } else {
    const xfoValid = xfo ? /^(deny|sameorigin)$/i.test(xfo.trim()) : false;
    const faWeak = frameAncestorsVal ? frameAncestorsVal.includes('*') : false;
    const isStrong = Boolean((frameAncestorsVal && !faWeak) || xfoValid);
    const observedCombined = [
      xfo ? `X-Frame-Options: ${xfo}` : null,
      frameAncestorsVal ? `CSP frame-ancestors: ${frameAncestorsVal}` : null,
    ]
      .filter(Boolean)
      .join(' | ');

    results.push({
      header: 'frame-protection',
      displayName: 'Frame Protection (X-Frame-Options / CSP frame-ancestors)',
      status: isStrong ? 'present_strong' : 'present_weak',
      observedHeader: observedCombined,
      expectedConfiguration: "CSP frame-ancestors 'self' (or 'none') and X-Frame-Options: DENY or SAMEORIGIN",
      findingDescription: isStrong
        ? 'Framing protections restrict third-party embedding.'
        : 'Framing directive contains permissive wildcard or non-standard X-Frame-Options value.',
      severity: isStrong ? 'INFORMATIONAL' : 'LOW',
      confidence: 'HIGH',
      confidenceScore: 0.92,
      supportingEvidence: { xFrameOptions: xfo, cspFrameAncestors: frameAncestorsVal },
      remediationRecommendation: isStrong
        ? 'Maintain framing protections.'
        : "Use X-Frame-Options: DENY/SAMEORIGIN and CSP frame-ancestors 'self' or explicit trusted origins.",
    });
  }

  return results;
}

export function parseAndAnalyzeCookies(
  rawHeaders: string[],
  isHttps: boolean,
): CookieAnalysisItem[] {
  return rawHeaders.map((line) => {
    const parts = line.split(';').map((p) => p.trim());
    const [nameValue, ...attrs] = parts;
    const eqIdx = nameValue.indexOf('=');
    const name = eqIdx > 0 ? nameValue.slice(0, eqIdx).trim() : nameValue.trim();

    let httpOnly = false;
    let secure = false;
    let sameSite: string | null = null;
    let path: string | null = null;
    let domain: string | null = null;
    let maxAgeOrExpires: string | null = null;

    for (const attr of attrs) {
      const lower = attr.toLowerCase();
      if (lower === 'httponly') httpOnly = true;
      else if (lower === 'secure') secure = true;
      else if (lower.startsWith('samesite=')) sameSite = attr.slice(9).trim();
      else if (lower.startsWith('path=')) path = attr.slice(5).trim();
      else if (lower.startsWith('domain=')) domain = attr.slice(7).trim();
      else if (lower.startsWith('max-age=')) maxAgeOrExpires = attr;
      else if (lower.startsWith('expires=')) maxAgeOrExpires = maxAgeOrExpires || attr;
    }

    const issues: string[] = [];
    if (!httpOnly) issues.push('Missing HttpOnly flag (readable via document.cookie)');
    if (isHttps && !secure) issues.push('Missing Secure flag on HTTPS endpoint');
    else if (!secure) issues.push('Missing Secure flag');
    if (!sameSite) {
      issues.push('Missing SameSite attribute');
    } else if (sameSite.toLowerCase() === 'none' && !secure) {
      issues.push('SameSite=None specified without required Secure flag');
    }

    let severity: SeverityLevel = 'INFORMATIONAL';
    if (!secure || !httpOnly) {
      severity = !secure && !httpOnly ? 'MEDIUM' : 'LOW';
    } else if (issues.length > 0) {
      severity = 'LOW';
    }

    return {
      name: name || 'unnamed_cookie',
      httpOnly,
      secure,
      sameSite,
      path,
      domain,
      maxAgeOrExpires,
      issues,
      severity,
    };
  });
}

export function buildDnsSummary(input: {
  hostname: string;
  a: string[];
  aaaa: string[];
  mx: Array<{ exchange: string; priority: number }>;
  ns: string[];
  txt: string[];
  caa: Array<Record<string, unknown>>;
  dmarcTxt: string[];
  errors: Record<string, string>;
  lookupMs: number;
}): DnsSummary {
  const spfRecords = input.txt.filter((t) => /\bv=spf1\b/i.test(t));
  const hasSpf = spfRecords.length > 0;
  let spfPolicyQualifier: DnsSummary['spfPolicyQualifier'] = 'missing';
  if (hasSpf) {
    const joined = spfRecords[0].toLowerCase();
    if (joined.includes('+all')) spfPolicyQualifier = '+all';
    else if (joined.includes('-all')) spfPolicyQualifier = '-all';
    else if (joined.includes('~all')) spfPolicyQualifier = '~all';
    else if (joined.includes('?all')) spfPolicyQualifier = '?all';
    else spfPolicyQualifier = 'other';
  }

  const dmarcMatches = input.dmarcTxt.filter((t) => /\bv=dmarc1\b/i.test(t));
  const hasDmarc = dmarcMatches.length > 0;
  let dmarcPolicy: DnsSummary['dmarcPolicy'] = 'missing';
  if (hasDmarc) {
    const pMatch = dmarcMatches[0].match(/(?:^|[;\s])p\s*=\s*(reject|quarantine|none)\b/i);
    if (pMatch) {
      dmarcPolicy = pMatch[1].toLowerCase() as 'reject' | 'quarantine' | 'none';
    } else {
      dmarcPolicy = 'other';
    }
  }

  const hasCaa = input.caa.length > 0;

  const interpretations: DnsRecordInterpretation[] = [
    {
      recordType: 'A',
      status: input.errors['A'] ? 'error' : input.a.length > 0 ? 'observed' : 'missing',
      meaning: 'Maps the hostname to IPv4 address(es) for client routing.',
      concern: input.errors['A']
        ? `DNS A lookup error: ${input.errors['A']}`
        : input.a.length === 0
          ? 'No IPv4 A records found for this exact hostname (may rely on CNAME or IPv6-only).'
          : null,
      evidence: input.a,
    },
    {
      recordType: 'AAAA',
      status: input.errors['AAAA'] ? 'error' : input.aaaa.length > 0 ? 'observed' : 'missing',
      meaning: 'Maps the hostname to IPv6 address(es).',
      concern: input.errors['AAAA']
        ? `DNS AAAA lookup error: ${input.errors['AAAA']}`
        : input.aaaa.length === 0
          ? 'No IPv6 AAAA records published (informational: IPv4-only reachability).'
          : null,
      evidence: input.aaaa,
    },
    {
      recordType: 'MX',
      status: input.errors['MX'] ? 'error' : input.mx.length > 0 ? 'observed' : 'missing',
      meaning: 'Identifies mail exchangers handling inbound SMTP for the domain.',
      concern: input.errors['MX'] ? `DNS MX lookup error: ${input.errors['MX']}` : null,
      evidence: input.mx,
    },
    {
      recordType: 'NS',
      status: input.errors['NS'] ? 'error' : input.ns.length > 0 ? 'observed' : 'missing',
      meaning: 'Identifies authoritative nameservers delegating the DNS zone.',
      concern: input.errors['NS']
        ? `DNS NS lookup error: ${input.errors['NS']}`
        : input.ns.length === 1
          ? 'Only a single NS record returned; redundant nameservers improve DNS availability.'
          : null,
      evidence: input.ns,
    },
    {
      recordType: 'TXT',
      status: input.errors['TXT'] ? 'error' : input.txt.length > 0 ? 'observed' : 'missing',
      meaning: 'Carries arbitrary domain metadata, service ownership verifications, and SPF policies.',
      concern: input.errors['TXT'] ? `DNS TXT lookup error: ${input.errors['TXT']}` : null,
      evidence: input.txt,
    },
    {
      recordType: 'CAA',
      status: input.errors['CAA'] ? 'error' : hasCaa ? 'observed' : 'missing',
      meaning: 'Specifies which Certificate Authorities are permitted to issue TLS certificates for the domain.',
      concern: input.errors['CAA']
        ? `DNS CAA lookup error: ${input.errors['CAA']}`
        : !hasCaa
          ? 'No CAA record observed on hostname; parent apex CAA policies may still apply.'
          : null,
      evidence: input.caa,
    },
    {
      recordType: 'SPF',
      status: input.errors['TXT'] ? 'error' : hasSpf ? 'observed' : 'missing',
      meaning: 'Lists servers authorised to send email on behalf of the domain.',
      concern: !hasSpf
        ? 'No v=spf1 TXT record observed on this hostname.'
        : spfPolicyQualifier === '+all'
          ? 'SPF uses permissive +all mechanism, allowing any host to pass SPF checks.'
          : spfPolicyQualifier === '?all'
            ? 'SPF uses neutral ?all qualifier rather than ~all or -all enforcement.'
            : null,
      evidence: spfRecords,
    },
    {
      recordType: 'DMARC',
      status: input.errors['DMARC'] ? 'error' : hasDmarc ? 'observed' : 'missing',
      meaning: 'Defines receiver handling and reporting rules when SPF/DKIM authentication fails.',
      concern: input.errors['DMARC']
        ? `DMARC lookup error: ${input.errors['DMARC']}`
        : !hasDmarc
          ? `No v=DMARC1 record found at _dmarc.${input.hostname}.`
          : dmarcPolicy === 'none'
            ? 'DMARC policy is monitoring-only (p=none); unauthorized mail is not quarantined or rejected.'
            : null,
      evidence: input.dmarcTxt,
    },
  ];

  return {
    a: input.a,
    aaaa: input.aaaa,
    mx: input.mx,
    ns: input.ns,
    txt: input.txt,
    caa: input.caa,
    dmarcTxt: input.dmarcTxt,
    spfRecords,
    spfPolicyQualifier,
    dmarcPolicy,
    hasSpf,
    hasDmarc,
    hasCaa,
    errors: input.errors,
    interpretations,
    lookupMs: input.lookupMs,
  };
}

export function explainTlsFailure(
  transportError: string | null,
  authorizationError: string | null,
  hostnameError: string | null,
  daysRemaining: number | null,
): string | null {
  const parts: string[] = [];

  if (transportError) {
    const upper = transportError.toUpperCase();
    if (upper.includes('TIMED OUT') || upper.includes('ETIMEDOUT')) {
      parts.push('TLS TCP/handshake timed out before the server completed certificate negotiation.');
    } else if (upper.includes('ECONNREFUSED')) {
      parts.push('TCP connection was refused on port 443; no TLS listener is accepting connections.');
    } else if (upper.includes('ECONNRESET') || upper.includes('WRONG_VERSION_NUMBER')) {
      parts.push('TLS handshake failed during protocol negotiation (peer reset or non-TLS listener on port).');
    } else {
      parts.push(`TLS transport error: ${transportError}`);
    }
  }

  if (hostnameError) {
    parts.push(`Hostname mismatch: ${hostnameError}`);
  }

  if (authorizationError) {
    const upper = authorizationError.toUpperCase();
    if (upper.includes('DEPTH_ZERO_SELF_SIGNED_CERT') || upper.includes('SELF_SIGNED')) {
      parts.push('Server presented a self-signed certificate not trusted by standard public CAs.');
    } else if (upper.includes('UNABLE_TO_VERIFY_LEAF_SIGNATURE')) {
      parts.push('Server certificate chain is incomplete (missing intermediate CA certificates).');
    } else if (upper.includes('CERT_HAS_EXPIRED')) {
      parts.push('Server presented an expired TLS certificate.');
    } else if (upper.includes('ERR_TLS_CERT_ALTNAME_INVALID') && !hostnameError) {
      parts.push('Certificate Subject Alternative Name (SAN) does not match the requested hostname.');
    } else {
      parts.push(`CA chain verification error: ${authorizationError}`);
    }
  }

  if (daysRemaining !== null && daysRemaining <= 0 && !parts.some((p) => p.includes('expired'))) {
    parts.push(`Certificate validity ended ${Math.abs(daysRemaining)} day(s) ago.`);
  }

  return parts.length > 0 ? parts.join(' ') : null;
}

export function extractExposedTechnologies(headers: Record<string, string>, html: string): string[] {
  const markers: string[] = [];
  if (headers['server']) markers.push(`Server: ${headers['server']}`);
  if (headers['x-powered-by']) markers.push(`X-Powered-By: ${headers['x-powered-by']}`);
  if (headers['x-aspnet-version']) markers.push(`X-AspNet-Version: ${headers['x-aspnet-version']}`);
  if (headers['via']) markers.push(`Via: ${headers['via']}`);

  const genMatch = html.match(/<meta\s+name=["']generator["']\s+content=["']([^"']{1,80})["']/i);
  if (genMatch) {
    markers.push(`HTML Generator: ${genMatch[1]}`);
  }
  return markers;
}

export function analyzePassiveHtml(html: string, baseUrl: URL) {
  const externalScriptOrigins = new Set<string>();
  let scriptsMissingSri = 0;
  const mixedContentLinks: string[] = [];
  const insecureFormActions: string[] = [];

  const scriptRegex = /<script\b([^>]*)>/gi;
  let match: RegExpExecArray | null;
  while ((match = scriptRegex.exec(html)) !== null) {
    const attrs = match[1];
    const srcMatch = attrs.match(/\bsrc=["']([^"']+)["']/i);
    if (srcMatch) {
      const src = srcMatch[1];
      if (src.startsWith('http://')) {
        mixedContentLinks.push(src);
      }
      try {
        const resolved = new URL(src, baseUrl);
        if (resolved.origin !== baseUrl.origin) {
          externalScriptOrigins.add(resolved.origin);
          if (!/\bintegrity=["']sha(256|384|512)-/i.test(attrs)) {
            scriptsMissingSri++;
          }
        }
      } catch {
        // ignore malformed relative src
      }
    }
  }

  const assetRegex = /<(?:img|link|iframe)\b[^>]*\b(?:src|href)=["'](http:\/\/[^"']+)["']/gi;
  while ((match = assetRegex.exec(html)) !== null) {
    mixedContentLinks.push(match[1]);
  }

  const formRegex = /<form\b[^>]*\baction=["'](http:\/\/[^"']+)["']/gi;
  while ((match = formRegex.exec(html)) !== null) {
    insecureFormActions.push(match[1]);
  }

  return {
    externalScriptOrigins: [...externalScriptOrigins],
    scriptsMissingSri,
    mixedContentLinks: [...new Set(mixedContentLinks)],
    insecureFormActions: [...new Set(insecureFormActions)],
  };
}

function csvEscapeCell(raw: string): string {
  let safe = raw ?? '';
  if (/^[=+\-@\t\r]/.test(safe)) {
    safe = `'${safe}`;
  }
  return `"${safe.replace(/"/g, '""')}"`;
}
