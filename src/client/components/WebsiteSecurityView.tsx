import { useEffect, useState, type FormEvent } from 'react';
import { Globe, Lock, ShieldCheck } from 'lucide-react';
import { api, type AuthUser } from '../api';
import type {
  AssessmentRecord,
  CookieAnalysisItem,
  DnsSummary,
  FindingRecord,
  PermissionScopeRecord,
  RedirectHop,
  SecurityHeaderAnalysis,
  TlsSummary,
  WebsiteAvailabilityRecord,
  WebsiteSecurityReport,
} from '../../shared/types';
import { ConfidenceText, EmptyState, Panel, SeverityText, StatusNotice, formatUtcTime } from './ui';

interface WebsiteTelemetryViewData {
  targetUrl: string;
  finalUrl: string;
  reachable: boolean;
  httpStatus: number | null;
  totalDurationMs: number;
  ttfbMs: number | null;
  contentLengthBytes: number;
  responseTruncated: boolean;
  maxBytesLimit: number;
  httpAvailability: {
    scheme: 'http' | 'https';
    available: boolean;
    status: number | null;
    finalUrl: string;
    redirectsToHttps: boolean;
    latencyMs: number | null;
    error: string | null;
  };
  httpsAvailability: {
    scheme: 'http' | 'https';
    available: boolean;
    status: number | null;
    finalUrl: string;
    redirectsToHttps: boolean;
    latencyMs: number | null;
    error: string | null;
  };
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
  hypotheses: Array<{
    statement: string;
    evidenceBasis: 'confirmed_observation' | 'possible_cause';
    confidence: 'HIGH' | 'MEDIUM' | 'LOW';
    confidenceScore: number;
    supportingFacts: string[];
    limitations: string;
  }>;
}

export function WebsiteSecurityView({
  currentUser,
  scopes,
  onOpenAuth,
  onRefreshData,
}: {
  currentUser: AuthUser | null;
  scopes: PermissionScopeRecord[];
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
}) {
  const [target, setTarget] = useState('https://example.com');
  const [consentChecked, setConsentChecked] = useState(false);
  const [scopeNotes, setScopeNotes] = useState('Authorised passive header, DNS, TLS, and availability inspection.');
  const [selectedScopeId, setSelectedScopeId] = useState<string>('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [availabilityHistory, setAvailabilityHistory] = useState<WebsiteAvailabilityRecord[]>([]);
  const [result, setResult] = useState<{
    assessment: AssessmentRecord;
    findings: FindingRecord[];
    report?: WebsiteSecurityReport;
    telemetry: Record<string, unknown>;
  } | null>(null);

  useEffect(() => {
    api
      .listWebsiteAvailability()
      .then((res) => setAvailabilityHistory(res.history))
      .catch(() => {});
  }, []);

  const activeScopes = scopes.filter((s) => !s.revoked && new Date(s.expiresAt).getTime() > Date.now());

  const handleRunAssessment = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }

    setRunning(true);
    try {
      let scopeId = selectedScopeId;
      if (!scopeId) {
        if (!consentChecked) {
          setError('Explicit user consent confirmation is required before running any assessment.');
          setRunning(false);
          return;
        }
        const granted = await api.grantScope({
          targetPattern: target.trim(),
          assessmentMode: 'passive',
          consentText: `I confirm I own or am explicitly authorised to perform passive security inspection of ${target.trim()}.`,
          scopeNotes,
          ttlHours: 24,
        });
        scopeId = granted.scope.id;
      }

      const assessmentRes = await api.runWebsiteAssessment({
        target: target.trim(),
        permissionId: scopeId,
        mode: 'passive',
      });
      setResult(assessmentRes);
      if (assessmentRes.availabilityHistory) {
        setAvailabilityHistory(assessmentRes.availabilityHistory);
      } else {
        const hist = await api.listWebsiteAvailability();
        setAvailabilityHistory(hist.history);
      }
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Website assessment failed.');
    } finally {
      setRunning(false);
    }
  };

  const telemetry = result?.telemetry as WebsiteTelemetryViewData | undefined;

  return (
    <div className="space-y-6">
      <Panel
        title="Website, DNS, TLS & Security Header Passive Assessment"
        subtitle="Divisions 01, 02, 05, 06, 07, 08 · Governed by Engine 7 SSRF and consent controls"
      >
        <form onSubmit={handleRunAssessment} className="space-y-4">
          {error && <StatusNotice kind="error" message={error} />}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <div className="lg:col-span-6">
              <label htmlFor="target-url" className="block text-xs font-medium text-slate-300">
                Authorised Target URL or Domain
              </label>
              <input
                id="target-url"
                type="text"
                required
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="https://example.com"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3.5 py-2.5 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <p className="mt-1.5 text-xs text-slate-400">
                Private, loopback, link-local (169.254.169.254), and internal addresses are blocked server-side on every redirect hop.
              </p>
            </div>

            <div className="lg:col-span-6">
              <label htmlFor="existing-scope" className="block text-xs font-medium text-slate-300">
                Consent Scope (Engine 7)
              </label>
              <select
                id="existing-scope"
                value={selectedScopeId}
                onChange={(e) => setSelectedScopeId(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3.5 py-2.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="">Create new passive consent scope for this target</option>
                {activeScopes.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.id} — {s.targetPattern} ({s.assessmentMode})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {!selectedScopeId && (
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-3">
              <div className="flex items-start gap-2.5 text-xs text-slate-300">
                <ShieldCheck className="h-4 w-4 shrink-0 text-cyan-400 mt-0.5" />
                <div>
                  <p className="font-medium text-slate-100">Passive Scope & Bounded Read Disclosure</p>
                  <p className="mt-1 text-slate-400 leading-relaxed">
                    Passive mode checks HTTP and HTTPS availability, HTTPS redirect enforcement, bounded GET inspection (max 512 KB), manual SSRF-validated redirects (max 5), native DNS lookups (A/AAAA/MX/NS/TXT/CAA/SPF/DMARC), and live TLS handshake/hostname verification. No intrusive payloads or crawling are performed.
                  </p>
                </div>
              </div>

              <div>
                <label htmlFor="scope-notes" className="block text-xs font-medium text-slate-400">
                  Authorisation Notes
                </label>
                <input
                  id="scope-notes"
                  type="text"
                  value={scopeNotes}
                  onChange={(e) => setScopeNotes(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <label className="flex items-center gap-2.5 text-xs text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={consentChecked}
                  onChange={(e) => setConsentChecked(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-600 bg-[#0F1624] text-cyan-500 focus:ring-cyan-500"
                />
                <span>
                  I confirm I own or hold explicit authorisation to passively assess this target and consent to logging this scope in the audit ledger.
                </span>
              </label>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-400">
              {currentUser
                ? `Authenticated Operator: ${currentUser.username} (${currentUser.role})`
                : 'Operator sign-in required to execute live assessments.'}
            </div>
            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-5 py-2.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Globe className="h-3.5 w-3.5" />
              <span>{running ? 'Running Passive Inspection...' : 'Run Passive Assessment'}</span>
            </button>
          </div>
        </form>
      </Panel>

      {!result && !running && (
        <EmptyState
          title="Ready for Passive Website, DNS & TLS Assessment"
          description="Submit an authorised external domain or URL above to inspect dual HTTP/HTTPS availability, 6 security headers, cookie attributes, TLS hostname/chain trust, DNS records, and response latency."
        />
      )}

      {result && telemetry && (
        <div className="space-y-6">
          {/* Summary Strip */}
          <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Primary Status</p>
              <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                {telemetry.httpStatus ?? 'Unreachable'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">HTTPS Enforced</p>
              <p
                className={`mt-1 font-mono text-xl font-semibold ${
                  telemetry.httpsEnforced ? 'text-emerald-400' : 'text-amber-300'
                }`}
              >
                {telemetry.httpsEnforced ? 'Yes' : 'No'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">TTFB / Total</p>
              <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                {telemetry.ttfbMs ?? '—'}ms / {telemetry.totalDurationMs}ms
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">TLS & Expiry</p>
              <p className="mt-1 font-mono text-xl font-semibold text-cyan-300 tabular-nums">
                {telemetry.tls.protocol || 'None'}
                {telemetry.tls.daysRemaining !== null ? ` · ${telemetry.tls.daysRemaining}d` : ''}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Findings Logged</p>
              <p className="mt-1 font-mono text-xl font-semibold text-amber-300 tabular-nums">
                {result.findings.length}
              </p>
            </div>
          </div>

          {/* Availability, Redirects, Content & Exposure */}
          <Panel
            title="HTTP/HTTPS Availability, Redirect Chain & Content Exposure"
            subtitle={`Final URL: ${telemetry.finalUrl} · Body Read: ${telemetry.contentLengthBytes} bytes${
              telemetry.responseTruncated ? ` (truncated at ${telemetry.maxBytesLimit} byte safety limit)` : ''
            }`}
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                <p className="font-semibold text-slate-200">Plaintext HTTP Probe</p>
                <p className="font-mono text-slate-300 tabular-nums">
                  Available: {telemetry.httpAvailability.available ? 'Yes' : 'No'} · Status:{' '}
                  {telemetry.httpAvailability.status ?? 'N/A'} · Latency:{' '}
                  {telemetry.httpAvailability.latencyMs ?? '—'}ms
                </p>
                <p className="text-slate-400">
                  Redirects to HTTPS: {telemetry.httpAvailability.redirectsToHttps ? 'Yes' : 'No'}
                </p>
                {telemetry.httpAvailability.error && (
                  <p className="text-amber-300">{telemetry.httpAvailability.error}</p>
                )}
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                <p className="font-semibold text-slate-200">Encrypted HTTPS Probe</p>
                <p className="font-mono text-slate-300 tabular-nums">
                  Available: {telemetry.httpsAvailability.available ? 'Yes' : 'No'} · Status:{' '}
                  {telemetry.httpsAvailability.status ?? 'N/A'} · Latency:{' '}
                  {telemetry.httpsAvailability.latencyMs ?? '—'}ms
                </p>
                <p className="text-slate-400">
                  HTTPS Enforced: {telemetry.httpsEnforced ? 'Enforced' : 'Not fully enforced'}
                </p>
                {telemetry.httpsAvailability.error && (
                  <p className="text-rose-300">{telemetry.httpsAvailability.error}</p>
                )}
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                <p className="font-semibold text-slate-200">Passive Surface & Discovery</p>
                <p className="text-slate-300">
                  robots.txt: <span className="font-mono">{telemetry.robotsTxtPresent ? 'Present' : 'Absent'}</span> ·{' '}
                  security.txt:{' '}
                  <span className="font-mono">
                    {telemetry.securityTxtPresent ? 'Present' : 'Absent'}
                  </span>
                </p>
                <p className="text-slate-400">
                  Mixed Content: {telemetry.mixedContentLinks.length} · External Scripts Missing SRI:{' '}
                  {telemetry.scriptsMissingSri}
                </p>
                <p className="text-slate-400 truncate">
                  Tech Exposure:{' '}
                  {telemetry.exposedTechnologies.length
                    ? telemetry.exposedTechnologies.join(', ')
                    : 'None detected in headers'}
                </p>
              </div>
            </div>

            {telemetry.redirectChain.length > 0 && (
              <div className="mt-4 overflow-x-auto">
                <p className="mb-2 text-xs font-medium text-slate-300">
                  Redirect Chain ({telemetry.redirectChain.length} hop(s) — every hop SSRF-validated)
                </p>
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-1.5 pr-3 font-medium">Hop URL</th>
                      <th className="py-1.5 pr-3 font-medium">Status</th>
                      <th className="py-1.5 pr-3 font-medium">Location</th>
                      <th className="py-1.5 font-medium">Duration</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {telemetry.redirectChain.map((hop, idx) => (
                      <tr key={idx}>
                        <td className="py-1.5 pr-3 text-slate-300 truncate max-w-[260px]">{hop.url}</td>
                        <td className="py-1.5 pr-3 text-cyan-300 tabular-nums">{hop.status}</td>
                        <td className="py-1.5 pr-3 text-slate-300 truncate max-w-[260px]">
                          {hop.location || '—'}
                        </td>
                        <td className="py-1.5 text-slate-400 tabular-nums">{hop.durationMs}ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          {/* Security Header Intelligence (6 Headers) */}
          <Panel
            title="Security Header Intelligence (6 Core Controls)"
            subtitle="Evaluates defense-in-depth browser headers; missing headers alone are not classified as confirmed exploitable vulnerabilities"
          >
            <div className="space-y-3">
              {telemetry.securityHeaders.map((hdr) => (
                <div key={hdr.header} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-3">
                      <span className="font-display text-sm font-semibold text-slate-100">
                        {hdr.displayName}
                      </span>
                      <span
                        className={`font-mono font-medium ${
                          hdr.status === 'present_strong'
                            ? 'text-emerald-400'
                            : hdr.status === 'present_weak'
                              ? 'text-amber-300'
                              : hdr.status === 'missing'
                                ? 'text-yellow-300'
                                : 'text-slate-400'
                        }`}
                      >
                        {hdr.status.replace('_', ' ').toUpperCase()}
                      </span>
                    </div>
                    <div className="flex items-center gap-3">
                      <SeverityText severity={hdr.severity} />
                      <ConfidenceText confidence={hdr.confidence} score={hdr.confidenceScore} />
                    </div>
                  </div>

                  <div className="mt-2.5 grid grid-cols-1 gap-2 md:grid-cols-2">
                    <div>
                      <span className="text-slate-400">Observed Header: </span>
                      <span className="font-mono text-slate-200 break-all">
                        {hdr.observedHeader ?? 'Not returned'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">Expected Configuration: </span>
                      <span className="font-mono text-cyan-300 break-all">{hdr.expectedConfiguration}</span>
                    </div>
                  </div>

                  <p className="mt-2 text-slate-300">{hdr.findingDescription}</p>
                  <p className="mt-1 text-slate-400">
                    <span className="font-medium text-slate-300">Remediation:</span> {hdr.remediationRecommendation}
                  </p>
                </div>
              ))}
            </div>
          </Panel>

          {/* TLS & DNS Telemetry Details */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel
              title="TLS & Certificate Intelligence"
              subtitle="Live handshake, explicit hostname verification, and CA chain check"
            >
              {telemetry.tls.connected ? (
                <dl className="space-y-2.5 text-xs">
                  <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">TLS Connection Status</dt>
                    <dd className={telemetry.tls.authorized ? 'text-emerald-400 font-medium' : 'text-rose-400 font-medium'}>
                      {telemetry.tls.authorized ? 'Connected & Fully Verified' : 'Connected with Verification Failures'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Hostname Verification</dt>
                    <dd className={telemetry.tls.hostnameVerified ? 'text-emerald-400 font-medium' : 'text-rose-400 font-medium'}>
                      {telemetry.tls.hostnameVerified
                        ? 'Matched (checkServerIdentity OK)'
                        : `Failed (${telemetry.tls.hostnameVerificationError || 'Mismatch'})`}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Certificate Chain Trust</dt>
                    <dd className={telemetry.tls.chainVerified ? 'text-emerald-400 font-medium' : 'text-rose-400 font-medium'}>
                      {telemetry.tls.chainVerified
                        ? 'Trusted by Host CA Store'
                        : `Untrusted (${telemetry.tls.authorizationError || 'Invalid chain'})`}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Subject / Issuer</dt>
                    <dd className="font-mono text-slate-200 text-right">
                      CN={String(telemetry.tls.subject?.CN ?? '—')} · Issuer:{' '}
                      {String(telemetry.tls.issuer?.O ?? telemetry.tls.issuer?.CN ?? '—')}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Valid From / Expiry</dt>
                    <dd className="font-mono text-slate-200 text-right tabular-nums">
                      {formatUtcTime(telemetry.tls.validFrom)} → {formatUtcTime(telemetry.tls.validTo)} (
                      {telemetry.tls.daysRemaining ?? '—'}d)
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 border-b border-slate-800/80 pb-2">
                    <dt className="text-slate-400">Protocol & Cipher</dt>
                    <dd className="font-mono text-slate-200 text-right">
                      {telemetry.tls.protocol} · {telemetry.tls.cipherName}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-slate-400">SHA-256 Fingerprint</dt>
                    <dd className="font-mono text-slate-400 truncate max-w-[260px]">
                      {telemetry.tls.fingerprint256 || '—'}
                    </dd>
                  </div>
                  {telemetry.tls.failureExplanation && (
                    <div className="rounded border border-rose-500/30 bg-rose-950/20 p-2.5 text-rose-200">
                      {telemetry.tls.failureExplanation}
                    </div>
                  )}
                </dl>
              ) : (
                <div className="space-y-2 text-xs">
                  <p className="text-rose-300 font-medium">TLS Connection Failed</p>
                  <p className="text-slate-300">
                    {telemetry.tls.failureExplanation || telemetry.tls.error || 'TLS not available.'}
                  </p>
                </div>
              )}
            </Panel>

            <Panel
              title="DNS & Domain Intelligence"
              subtitle={`Lookup latency: ${telemetry.dns.lookupMs}ms · SPF=${telemetry.dns.spfPolicyQualifier} · DMARC=${telemetry.dns.dmarcPolicy}`}
            >
              <div className="space-y-2 text-xs">
                {telemetry.dns.interpretations.map((interp) => (
                  <div
                    key={interp.recordType}
                    className="rounded-lg border border-slate-800/80 bg-[#090D16] p-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-cyan-300">{interp.recordType}</span>
                      <span
                        className={`font-mono text-[11px] font-medium ${
                          interp.status === 'observed'
                            ? 'text-emerald-400'
                            : interp.status === 'error'
                              ? 'text-rose-400'
                              : 'text-slate-400'
                        }`}
                      >
                        {interp.status.toUpperCase()}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-400">{interp.meaning}</p>
                    <p className="mt-1 font-mono text-[11px] text-slate-200 break-all">
                      {Array.isArray(interp.evidence)
                        ? interp.evidence.length
                          ? interp.evidence
                              .map((item) => (typeof item === 'string' ? item : JSON.stringify(item)))
                              .join(', ')
                          : 'No records'
                        : JSON.stringify(interp.evidence)}
                    </p>
                    {interp.concern && <p className="mt-1 text-amber-300">{interp.concern}</p>}
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          {/* Cookie Security Attributes */}
          <Panel
            title={`Cookie Security Attributes (${telemetry.cookies.length})`}
            subtitle="Inspects HttpOnly, Secure, SameSite, Path, and Domain flags on returned Set-Cookie headers"
          >
            {telemetry.cookies.length === 0 ? (
              <p className="text-xs text-slate-400">
                No Set-Cookie headers were returned on the unauthenticated passive GET request.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Cookie Name</th>
                      <th className="py-2 pr-3 font-medium">HttpOnly</th>
                      <th className="py-2 pr-3 font-medium">Secure</th>
                      <th className="py-2 pr-3 font-medium">SameSite</th>
                      <th className="py-2 pr-3 font-medium">Severity</th>
                      <th className="py-2 font-medium">Observed Issues</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {telemetry.cookies.map((c, idx) => (
                      <tr key={`${c.name}-${idx}`}>
                        <td className="py-2 pr-3 font-mono text-slate-200">{c.name}</td>
                        <td className="py-2 pr-3 font-mono">{c.httpOnly ? 'Yes' : 'No'}</td>
                        <td className="py-2 pr-3 font-mono">{c.secure ? 'Yes' : 'No'}</td>
                        <td className="py-2 pr-3 font-mono">{c.sameSite || 'Unset'}</td>
                        <td className="py-2 pr-3">
                          <SeverityText severity={c.severity} />
                        </td>
                        <td className="py-2 text-slate-300">
                          {c.issues.length ? c.issues.join('; ') : 'No attribute issues detected'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          {/* Reasoning Hypotheses */}
          {telemetry.hypotheses.length > 0 && (
            <Panel title="Reasoning Engine Correlation" subtitle="Engine 4 observations and explicit assessment boundaries">
              <div className="space-y-2.5">
                {telemetry.hypotheses.map((h, i) => (
                  <div key={i} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-cyan-300">
                        {h.evidenceBasis === 'confirmed_observation' ? 'Confirmed Observation' : 'Possible Cause'}
                      </span>
                      <ConfidenceText confidence={h.confidence} score={h.confidenceScore} />
                    </div>
                    <p className="mt-1.5 text-slate-200">{h.statement}</p>
                    <p className="mt-1 text-slate-400">Limitation: {h.limitations}</p>
                  </div>
                ))}
              </div>
            </Panel>
          )}

          {/* Structured Findings */}
          <Panel
            title={`Generated Findings (${result.findings.length})`}
            subtitle={`Assessment ${result.assessment.id} · Saved to Evidence Centre & Website Reports`}
          >
            {result.findings.length === 0 ? (
              <p className="text-sm text-emerald-400 flex items-center gap-2">
                <Lock className="h-4 w-4" />
                No passive header, TLS, or DNS configuration issues triggered rules on this target.
              </p>
            ) : (
              <div className="space-y-3">
                {result.findings.map((f) => (
                  <div key={f.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-3">
                        <span className="font-mono text-xs text-slate-400">{f.id}</span>
                        <SeverityText severity={f.severity} />
                        <span className="text-xs text-slate-400">·</span>
                        <span className="text-xs text-slate-300">{f.divisionName}</span>
                      </div>
                      <div className="flex items-center gap-3">
                        <ConfidenceText confidence={f.confidence} score={f.confidenceScore} />
                        <span className="font-mono text-xs text-slate-300 tabular-nums">
                          Risk {f.riskScore}
                        </span>
                      </div>
                    </div>
                    <h4 className="mt-2 font-display text-sm font-semibold text-slate-100">{f.title}</h4>
                    <p className="mt-1 text-xs text-slate-300">{f.technicalDescription}</p>
                    <p className="mt-2 text-xs text-slate-400">
                      <span className="text-slate-300 font-medium">Remediation:</span> {f.recommendedRemediation}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* Persisted Website Availability History */}
      <Panel
        title={`Website Availability History (${availabilityHistory.length})`}
        subtitle="Historical HTTP, HTTPS, TLS, and latency telemetry recorded in SQLite"
      >
        {availabilityHistory.length === 0 ? (
          <p className="text-xs text-slate-400">
            No availability checks recorded yet. Completed website assessments automatically log availability snapshots here.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3 font-medium">Checked At</th>
                  <th className="py-2 pr-3 font-medium">Hostname</th>
                  <th className="py-2 pr-3 font-medium">HTTP</th>
                  <th className="py-2 pr-3 font-medium">HTTPS</th>
                  <th className="py-2 pr-3 font-medium">Enforced</th>
                  <th className="py-2 pr-3 font-medium">TLS</th>
                  <th className="py-2 pr-3 font-medium">TTFB</th>
                  <th className="py-2 font-medium">Total</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {availabilityHistory.map((h) => (
                  <tr key={h.id}>
                    <td className="py-2 pr-3 text-slate-400 whitespace-nowrap tabular-nums">
                      {formatUtcTime(h.checkedAt)}
                    </td>
                    <td className="py-2 pr-3 text-slate-200">{h.hostname}</td>
                    <td className="py-2 pr-3 text-slate-300 tabular-nums">
                      {h.httpReachable ? h.httpStatus ?? 'OK' : 'Down'}
                    </td>
                    <td className="py-2 pr-3 text-slate-300 tabular-nums">
                      {h.httpsReachable ? h.httpsStatus ?? 'OK' : 'Down'}
                    </td>
                    <td className={`py-2 pr-3 ${h.httpsEnforced ? 'text-emerald-400' : 'text-amber-300'}`}>
                      {h.httpsEnforced ? 'Yes' : 'No'}
                    </td>
                    <td className={`py-2 pr-3 ${h.tlsConnected ? 'text-emerald-400' : 'text-rose-400'}`}>
                      {h.tlsConnected ? 'OK' : 'No'}
                    </td>
                    <td className="py-2 pr-3 text-slate-300 tabular-nums">{h.ttfbMs ?? '—'}ms</td>
                    <td className="py-2 text-slate-400 tabular-nums">{h.totalDurationMs}ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
