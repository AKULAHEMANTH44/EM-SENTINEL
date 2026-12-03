import { useEffect, useState, type FormEvent } from 'react';
import { jsPDF } from 'jspdf';
import { ArrowLeft, CheckCircle2, Download, Plus, Search, ShieldAlert, XCircle } from 'lucide-react';
import { api, hasAuthToken, type AuthUser } from '../api';
import { DIVISION_GROUPS, DIVISIONS } from '../../shared/divisions';
import type {
  AiMlPredictiveReport,
  AssessmentRecord,
  AssetRecord,
  AuditLogRecord,
  DefensiveActionRecord,
  DeviceSecurityReport,
  DivisionDefinition,
  FindingRecord,
  ForensicsIncidentReport,
  IdentityPrivacyCryptoReport,
  InfrastructureIotHardwareReport,
  NetworkIntelligenceReport,
  UserRole,
  WebsiteSecurityReport,
} from '../../shared/types';
import { buildAiMlPredictiveReportPdf } from './AiMlPredictiveView';
import { buildDeviceReportPdf, triggerTextDownload } from './DeviceSecurityView';
import { buildForensicsIncidentReportPdf } from './DigitalForensicsIncidentView';
import { buildIdentityPrivacyCryptoReportPdf } from './IdentityPrivacyCryptoView';
import { buildInfrastructureReportPdf } from './InfrastructureIotHardwareView';
import { buildNetworkReportPdf } from './NetworkIntelligenceView';
import {
  CapabilityStatusText,
  EmptyState,
  Panel,
  SeverityText,
  StatusNotice,
  formatUtcTime,
} from './ui';

export function LiveIntelligenceView({
  currentUser,
  onOpenAuth,
  onRefreshData,
}: {
  currentUser: AuthUser | null;
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
}) {
  const [nodes, setNodes] = useState<
    Array<{
      asset: AssetRecord;
      openFindingCount: number;
      criticalOrHighCount: number;
      divisionsAssessed: number[];
    }>
  >([]);
  const [name, setName] = useState('');
  const [assetType, setAssetType] = useState<AssetRecord['assetType']>('website');
  const [target, setTarget] = useState('');
  const [owner, setOwner] = useState('Security Engineering');
  const [environment, setEnvironment] = useState('production');
  const [criticality, setCriticality] = useState<AssetRecord['criticality']>('high');
  const [error, setError] = useState<string | null>(null);

  const loadGraph = async () => {
    try {
      const res = await api.getRealityGraph();
      setNodes(res.nodes);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadGraph();
  }, []);

  const handleRegisterAsset = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.createAsset({
        name,
        assetType,
        target,
        owner,
        environment,
        criticality,
      });
      setName('');
      setTarget('');
      await loadGraph();
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to register asset.');
    }
  };

  return (
    <div className="space-y-6">
      <Panel
        title="Register Authorised Asset in Digital Reality Engine"
        subtitle="Engine 1 · Maintains inventory of authorised websites, domains, networks, servers, and applications"
      >
        <form onSubmit={handleRegisterAsset} className="grid grid-cols-1 gap-3 sm:grid-cols-6 text-xs">
          {error && (
            <div className="sm:col-span-6">
              <StatusNotice kind="error" message={error} />
            </div>
          )}
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Asset name (e.g. Corp Portal)"
            className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
          />
          <select
            value={assetType}
            onChange={(e) => setAssetType(e.target.value as AssetRecord['assetType'])}
            className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
          >
            <option value="website">Website</option>
            <option value="domain">Domain</option>
            <option value="api">API</option>
            <option value="server">Server</option>
            <option value="network">Network</option>
            <option value="device">Device</option>
            <option value="container">Container</option>
            <option value="application">Application</option>
          </select>
          <input
            type="text"
            required
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Target URL / Host"
            className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
          />
          <select
            value={criticality}
            onChange={(e) => setCriticality(e.target.value as AssetRecord['criticality'])}
            className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
          >
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <input
            type="text"
            required
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            placeholder="Owner"
            className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
          />
          <input
            type="text"
            required
            value={environment}
            onChange={(e) => setEnvironment(e.target.value)}
            placeholder="Environment"
            className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
          />
          <button
            type="submit"
            className="sm:col-span-2 inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500"
          >
            <Plus className="h-3.5 w-3.5" /> Register Asset
          </button>
        </form>
      </Panel>

      <Panel
        title={`Digital Reality Asset Graph (${nodes.length})`}
        subtitle="Correlated view of registered assets, assessed divisions, and open finding counts"
      >
        {nodes.length === 0 ? (
          <EmptyState
            title="No Registered Assets Yet"
            description="Register an asset above or run a passive website assessment (which automatically registers the authorised target)."
          />
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {nodes.map(({ asset, openFindingCount, criticalOrHighCount, divisionsAssessed }) => (
              <div key={asset.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-cyan-300">{asset.id}</span>
                  <span className="text-slate-400 uppercase">{asset.criticality}</span>
                </div>
                <h4 className="font-display text-sm font-semibold text-slate-100">{asset.name}</h4>
                <p className="font-mono text-slate-300 truncate">{asset.target}</p>
                <div className="flex items-center gap-2 text-slate-400 pt-1">
                  <span>{asset.assetType}</span>
                  <span>·</span>
                  <span>{asset.environment}</span>
                  <span>·</span>
                  <span>{asset.owner}</span>
                </div>
                <div className="flex items-center justify-between border-t border-slate-800 pt-2 font-mono tabular-nums">
                  <span className="text-slate-300">Open: {openFindingCount}</span>
                  <span className={criticalOrHighCount > 0 ? 'text-rose-400' : 'text-emerald-400'}>
                    Crit/High: {criticalOrHighCount}
                  </span>
                  <span className="text-slate-400">Divs: {divisionsAssessed.length}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

export function DefensiveActionsView({
  currentUser,
  actions,
  onOpenAuth,
  onRefreshData,
}: {
  currentUser: AuthUser | null;
  actions: DefensiveActionRecord[];
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
}) {
  const [error, setError] = useState<string | null>(null);
  const [notesById, setNotesById] = useState<Record<string, string>>({});

  const handleDecision = async (id: string, decision: 'approved' | 'rejected') => {
    setError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.decideAction(id, decision);
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to record decision.');
    }
  };

  const handleVerify = async (id: string) => {
    setError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.verifyAction(id, true, notesById[id] || 'Verified remediated by operator.');
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    }
  };

  return (
    <Panel
      title={`Approval-Gated Defensive Actions (${actions.length})`}
      subtitle="Engine 6 · Consequential remediations always require explicit operator approval before execution or verification"
    >
      {error && (
        <div className="mb-4">
          <StatusNotice kind="error" message={error} />
        </div>
      )}
      {actions.length === 0 ? (
        <EmptyState
          title="No Defensive Actions Queued"
          description="Assessments and Error Intelligence diagnostics automatically queue proposed defensive remediations here for operator approval."
        />
      ) : (
        <div className="space-y-3">
          {actions.map((act) => (
            <div key={act.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-cyan-300">{act.id}</span>
                  <span className="text-slate-500">·</span>
                  <span className="text-slate-300">{act.actionType}</span>
                  <span className="text-slate-500">·</span>
                  <span className="text-amber-300">Risk: {act.riskLevel}</span>
                </div>
                <span
                  className={`font-medium ${
                    act.approvalStatus === 'verified' || act.approvalStatus === 'approved'
                      ? 'text-emerald-400'
                      : act.approvalStatus === 'rejected'
                        ? 'text-rose-400'
                        : 'text-amber-300'
                  }`}
                >
                  {act.approvalStatus.replace('_', ' ')}
                </span>
              </div>

              <h4 className="font-display text-sm font-semibold text-slate-100">{act.title}</h4>
              <pre className="overflow-x-auto rounded border border-slate-800 bg-[#0F1624] p-2.5 font-mono text-[11px] text-slate-200">
                {act.commandOrGuidance}
              </pre>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <span className="text-slate-400">
                  {act.approvedBy ? `Reviewed by ${act.approvedBy} at ${formatUtcTime(act.approvedAt)}` : `Queued ${formatUtcTime(act.createdAt)}`}
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  {act.approvalStatus === 'pending_approval' && (
                    <>
                      <button
                        type="button"
                        onClick={() => handleDecision(act.id, 'approved')}
                        className="inline-flex items-center gap-1 rounded bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" /> Approve Action
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDecision(act.id, 'rejected')}
                        className="inline-flex items-center gap-1 rounded border border-rose-500/40 px-3 py-1.5 text-rose-300 hover:bg-rose-950/40"
                      >
                        <XCircle className="h-3.5 w-3.5" /> Reject
                      </button>
                    </>
                  )}
                  {act.approvalStatus === 'approved' && (
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        placeholder="Verification note..."
                        value={notesById[act.id] || ''}
                        onChange={(e) =>
                          setNotesById((prev) => ({ ...prev, [act.id]: e.target.value }))
                        }
                        className="rounded border border-slate-700 bg-[#0F1624] px-2.5 py-1 text-slate-200"
                      />
                      <button
                        type="button"
                        onClick={() => handleVerify(act.id)}
                        className="rounded bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500"
                      >
                        Verify Remediated
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}

export function AuditHistoryView({ logs }: { logs: AuditLogRecord[] }) {
  return (
    <Panel
      title={`Immutable Audit History (${logs.length})`}
      subtitle="Engine 7 accountability ledger recording scope grants, SSRF blocks, assessments, and operator approvals"
    >
      {logs.length === 0 ? (
        <EmptyState
          title="No Audit Events Recorded"
          description="All operator authentications, consent scopes, assessments, and approvals are logged here automatically."
        />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3 font-medium">Timestamp</th>
                <th className="py-2 pr-3 font-medium">Actor</th>
                <th className="py-2 pr-3 font-medium">Action</th>
                <th className="py-2 pr-3 font-medium">Resource</th>
                <th className="py-2 pr-3 font-medium">Outcome</th>
                <th className="py-2 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {logs.map((log) => (
                <tr key={log.id} className="hover:bg-slate-900/40">
                  <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                    {formatUtcTime(log.timestamp)}
                  </td>
                  <td className="py-2.5 pr-3 font-medium text-slate-200">{log.actor}</td>
                  <td className="py-2.5 pr-3 font-mono text-cyan-300">{log.action}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{log.resourceId}</td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={
                        log.outcome === 'denied' || log.outcome === 'failed'
                          ? 'text-rose-400 font-medium'
                          : 'text-emerald-400 font-medium'
                      }
                    >
                      {log.outcome}
                    </span>
                  </td>
                  <td className="py-2.5 font-mono text-[11px] text-slate-400 max-w-[260px] truncate">
                    {JSON.stringify(log.details)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function buildWebsiteReportPdf(report: WebsiteSecurityReport): jsPDF {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  let y = 48;

  const ensureSpace = (needed = 40) => {
    if (y + needed > 780) {
      doc.addPage();
      y = 48;
    }
  };

  const addHeading = (title: string) => {
    ensureSpace(32);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text(title, 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
  };

  const addWrapped = (text: string, lineHeight = 12) => {
    const lines = doc.splitTextToSize(text, 515) as string[];
    for (const line of lines) {
      ensureSpace(lineHeight + 4);
      doc.text(line, 40, y);
      y += lineHeight;
    }
  };

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(17);
  doc.text('EM-SENTINEL Website Security Assessment Report', 40, y);
  y += 22;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  addWrapped(`Report ID: ${report.reportId} | Assessment ID: ${report.assessmentId}`);
  addWrapped(`Assessment Timestamp: ${report.assessmentTimestamp} (Completed: ${report.completedAt}, ${report.durationMs}ms)`);
  y += 6;

  addHeading('1. Website Identification & 2. Assessment Scope');
  addWrapped(`Target URL: ${report.websiteIdentification.targetUrl} | Final URL: ${report.websiteIdentification.finalUrl}`);
  addWrapped(`Hostname: ${report.websiteIdentification.hostname} | Asset: ${report.websiteIdentification.assetName} (${report.websiteIdentification.criticality})`);
  addWrapped(`Scope ID: ${report.assessmentScope.permissionId} | Mode: ${report.assessmentScope.mode} | Granted By: ${report.assessmentScope.consentGrantedBy}`);
  y += 6;

  addHeading('3. Website Availability & Passive Discovery');
  addWrapped(
    `HTTP: ${report.websiteAvailability.httpAvailable ? `Available (${report.websiteAvailability.httpStatus})` : 'Unavailable'} | HTTPS: ${
      report.websiteAvailability.httpsAvailable ? `Available (${report.websiteAvailability.httpsStatus})` : 'Unavailable'
    } | HTTPS Enforced: ${report.websiteAvailability.httpsEnforced ? 'Yes' : 'No'}`,
  );
  addWrapped(
    `TTFB: ${report.websiteAvailability.ttfbMs ?? 'N/A'}ms | Body Bytes: ${report.websiteAvailability.contentLengthBytes}${
      report.websiteAvailability.responseTruncated ? ' (truncated)' : ''
    } | robots.txt: ${report.websiteAvailability.robotsTxtPresent} | security.txt: ${report.websiteAvailability.securityTxtPresent}`,
  );
  y += 6;

  addHeading('4. TLS & Certificate Intelligence');
  if (report.tlsStatus.connected) {
    addWrapped(
      `Connected: Yes | Trusted Chain: ${report.tlsStatus.chainVerified} | Hostname Verified: ${report.tlsStatus.hostnameVerified} | Protocol: ${report.tlsStatus.protocol}`,
    );
    addWrapped(
      `Subject CN: ${String(report.tlsStatus.subject?.CN ?? 'N/A')} | Issuer: ${String(
        report.tlsStatus.issuer?.O ?? report.tlsStatus.issuer?.CN ?? 'N/A',
      )}`,
    );
    addWrapped(
      `Valid From: ${report.tlsStatus.validFrom} | Expiry: ${report.tlsStatus.validTo} (${report.tlsStatus.daysRemaining ?? 'N/A'} days remaining)`,
    );
    if (report.tlsStatus.failureExplanation) {
      addWrapped(`Failure Note: ${report.tlsStatus.failureExplanation}`);
    }
  } else {
    addWrapped(`TLS Failed: ${report.tlsStatus.failureExplanation || report.tlsStatus.error || 'Unavailable'}`);
  }
  y += 6;

  addHeading('5. DNS & Domain Intelligence');
  addWrapped(
    `A: ${report.dnsInformation.a.join(', ') || 'None'} | AAAA: ${report.dnsInformation.aaaa.join(', ') || 'None'}`,
  );
  addWrapped(
    `NS: ${report.dnsInformation.ns.join(', ') || 'None'} | SPF: ${report.dnsInformation.spfPolicyQualifier} | DMARC: ${report.dnsInformation.dmarcPolicy} | CAA: ${report.dnsInformation.hasCaa}`,
  );
  for (const interp of report.dnsInformation.interpretations) {
    if (interp.concern) {
      addWrapped(`- ${interp.recordType} (${interp.status}): ${interp.concern}`);
    }
  }
  y += 6;

  addHeading('6. Security Headers Intelligence (6 Core Controls)');
  for (const hdr of report.securityHeaders) {
    addWrapped(
      `[${hdr.status.toUpperCase()} | ${hdr.severity}] ${hdr.displayName}: Observed=${hdr.observedHeader ?? 'MISSING'} | Expected=${hdr.expectedConfiguration}`,
    );
    addWrapped(`  Remediation: ${hdr.remediationRecommendation}`);
  }
  y += 6;

  addHeading(`7. Cookie Configuration (${report.cookieConfiguration.length})`);
  if (report.cookieConfiguration.length === 0) {
    addWrapped('No Set-Cookie headers observed on initial passive GET.');
  } else {
    for (const c of report.cookieConfiguration) {
      addWrapped(
        `- ${c.name} [${c.severity}]: HttpOnly=${c.httpOnly}, Secure=${c.secure}, SameSite=${c.sameSite ?? 'Unset'} | ${
          c.issues.length ? c.issues.join('; ') : 'Hardened'
        }`,
      );
    }
  }
  y += 6;

  addHeading(`8. Observed Issues & 9. Severity Distribution (${report.observedIssues.length} issues)`);
  addWrapped(
    `Critical=${report.severityDistribution.CRITICAL}, High=${report.severityDistribution.HIGH}, Medium=${report.severityDistribution.MEDIUM}, Low=${report.severityDistribution.LOW}, Info=${report.severityDistribution.INFORMATIONAL}`,
  );
  for (const issue of report.observedIssues) {
    addWrapped(
      `[${issue.severity}] ${issue.findingId} — ${issue.title} (Confidence: ${issue.confidence} ${Math.round(
        issue.confidenceScore * 100,
      )}%, Risk ${issue.riskScore})`,
    );
  }
  y += 6;

  addHeading(`10. Evidence References (${report.evidenceReferences.length})`);
  for (const ev of report.evidenceReferences) {
    addWrapped(`- ${ev.evidenceId} (${ev.artifactType}) SHA-256: ${ev.sha256Hash}`);
  }
  y += 6;

  addHeading(`11. Prioritized Recommendations (${report.recommendations.length})`);
  for (const rec of report.recommendations) {
    addWrapped(`${rec.priority} [${rec.severity}] ${rec.title}: ${rec.action}`);
  }
  y += 6;

  addHeading('12. Assessment Limitations');
  for (const lim of report.assessmentLimitations) {
    addWrapped(`- ${lim}`);
  }

  return doc;
}

export function ReportsView({
  assessments,
  findings,
  currentUser = null,
}: {
  assessments: AssessmentRecord[];
  findings: FindingRecord[];
  currentUser?: AuthUser | null;
}) {
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>('ALL');
  const [websiteReport, setWebsiteReport] = useState<WebsiteSecurityReport | null>(null);
  const [networkReport, setNetworkReport] = useState<NetworkIntelligenceReport | null>(null);
  const [deviceReport, setDeviceReport] = useState<DeviceSecurityReport | null>(null);
  const [deviceReportError, setDeviceReportError] = useState<string | null>(null);
  const [identityReport, setIdentityReport] = useState<IdentityPrivacyCryptoReport | null>(null);
  const [identityReportError, setIdentityReportError] = useState<string | null>(null);
  const [forensicsReport, setForensicsReport] = useState<ForensicsIncidentReport | null>(null);
  const [forensicsReportError, setForensicsReportError] = useState<string | null>(null);
  const [aiMlReport, setAiMlReport] = useState<AiMlPredictiveReport | null>(null);
  const [aiMlReportError, setAiMlReportError] = useState<string | null>(null);
  const [infraReport, setInfraReport] = useState<InfrastructureIotHardwareReport | null>(null);
  const [infraReportError, setInfraReportError] = useState<string | null>(null);
  const [loadingReport, setLoadingReport] = useState(false);

  useEffect(() => {
    api
      .getNetworkReport('ALL')
      .then((res) => setNetworkReport(res.report))
      .catch(() => setNetworkReport(null));
  }, []);

  useEffect(() => {
    if (!currentUser || !hasAuthToken()) {
      setDeviceReport(null);
      setIdentityReport(null);
      setForensicsReport(null);
      setAiMlReport(null);
      setInfraReport(null);
      return;
    }
    api
      .getDeviceReport()
      .then((res) => {
        setDeviceReport(res.report);
        setDeviceReportError(null);
      })
      .catch((err) => {
        setDeviceReport(null);
        setDeviceReportError(err instanceof Error ? err.message : 'Unable to load device report.');
      });
    api
      .getIdentityReport()
      .then((res) => {
        setIdentityReport(res.report);
        setIdentityReportError(null);
      })
      .catch((err) => {
        setIdentityReport(null);
        setIdentityReportError(err instanceof Error ? err.message : 'Unable to load Phase 6 report.');
      });
    api
      .getForensicsReport()
      .then((res) => {
        setForensicsReport(res.report);
        setForensicsReportError(null);
      })
      .catch((err) => {
        setForensicsReport(null);
        setForensicsReportError(err instanceof Error ? err.message : 'Unable to load Phase 7 report.');
      });
    api
      .getAiMlReport()
      .then((res) => {
        setAiMlReport(res.report);
        setAiMlReportError(null);
      })
      .catch((err) => {
        setAiMlReport(null);
        setAiMlReportError(err instanceof Error ? err.message : 'Unable to load Phase 8 report.');
      });
    api
      .getInfrastructureReport()
      .then((res) => {
        setInfraReport(res.report);
        setInfraReportError(null);
      })
      .catch((err) => {
        setInfraReport(null);
        setInfraReportError(err instanceof Error ? err.message : 'Unable to load Phase 9 report.');
      });
  }, [currentUser]);

  useEffect(() => {
    if (selectedAssessmentId === 'ALL') {
      setWebsiteReport(null);
      return;
    }
    setLoadingReport(true);
    api
      .getWebsiteReport(selectedAssessmentId)
      .then((res) => setWebsiteReport(res.report))
      .catch(() => setWebsiteReport(null))
      .finally(() => setLoadingReport(false));
  }, [selectedAssessmentId]);

  const scopedFindings =
    selectedAssessmentId === 'ALL'
      ? findings
      : findings.filter((f) => f.assessmentId === selectedAssessmentId);

  const selectedAssessment =
    selectedAssessmentId === 'ALL'
      ? null
      : assessments.find((a) => a.id === selectedAssessmentId) || null;

  const severityCounts = {
    CRITICAL: scopedFindings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: scopedFindings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: scopedFindings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: scopedFindings.filter((f) => f.severity === 'LOW').length,
    INFORMATIONAL: scopedFindings.filter((f) => f.severity === 'INFORMATIONAL').length,
  };

  const handleDownloadPdf = () => {
    if (websiteReport) {
      const doc = buildWebsiteReportPdf(websiteReport);
      doc.save(`em-sentinel-website-report-${selectedAssessmentId.toLowerCase()}.pdf`);
      return;
    }

    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    let y = 48;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(18);
    doc.text('EM-SENTINEL Cybersecurity Assessment Report', 40, y);
    y += 22;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.text(`Generated: ${new Date().toISOString()}`, 40, y);
    y += 14;
    doc.text(
      `Scope: ${selectedAssessment ? `${selectedAssessment.target} (${selectedAssessment.mode})` : 'All Stored Authorised Assessments'}`,
      40,
      y,
    );
    y += 14;
    doc.text(
      `Severity Distribution: Critical=${severityCounts.CRITICAL}, High=${severityCounts.HIGH}, Medium=${severityCounts.MEDIUM}, Low=${severityCounts.LOW}, Info=${severityCounts.INFORMATIONAL}`,
      40,
      y,
    );
    y += 24;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('Limitations & Methodology', 40, y);
    y += 16;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    const limText = doc.splitTextToSize(
      'Findings reflect passive or static configuration checks executed under explicit user consent. No intrusive exploitation or unverified inferences were performed.',
      510,
    );
    doc.text(limText, 40, y);
    y += limText.length * 12 + 16;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text(`Findings (${scopedFindings.length})`, 40, y);
    y += 18;

    for (const f of scopedFindings) {
      if (y > 740) {
        doc.addPage();
        y = 48;
      }
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      const titleLines = doc.splitTextToSize(`[${f.severity}] ${f.id} — ${f.title}`, 510);
      doc.text(titleLines, 40, y);
      y += titleLines.length * 12 + 2;

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9);
      const meta = `Asset: ${f.affectedAsset} | Division: ${f.divisionName} | Confidence: ${f.confidence} (${Math.round(f.confidenceScore * 100)}%) | Status: ${f.verificationStatus}`;
      doc.text(doc.splitTextToSize(meta, 510), 40, y);
      y += 14;

      const remLines = doc.splitTextToSize(`Remediation: ${f.recommendedRemediation}`, 510);
      doc.text(remLines, 40, y);
      y += remLines.length * 11 + 12;
    }

    doc.save(`em-sentinel-report-${selectedAssessmentId.toLowerCase()}.pdf`);
  };

  const jsonExportUrl = websiteReport
    ? `/api/reports/website/${encodeURIComponent(selectedAssessmentId)}/export.json`
    : '/api/findings/export.json';
  const csvExportUrl = websiteReport
    ? `/api/reports/website/${encodeURIComponent(selectedAssessmentId)}/export.csv`
    : '/api/findings/export.csv';

  return (
    <div className="space-y-6">
      <Panel
        title="Cybersecurity & Website Security Report Generator"
        subtitle="Division 40 · Exports detailed evidence-backed reports in PDF, JSON, and CSV formats"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleDownloadPdf}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Download PDF Report
            </button>
            <a
              href={jsonExportUrl}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              JSON
            </a>
            <a
              href={csvExportUrl}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              CSV
            </a>
          </div>
        }
      >
        <div className="mb-5">
          <label htmlFor="report-scope" className="block text-xs font-medium text-slate-300">
            Select Assessment Scope
          </label>
          <select
            id="report-scope"
            value={selectedAssessmentId}
            onChange={(e) => setSelectedAssessmentId(e.target.value)}
            className="mt-1.5 w-full max-w-lg rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-sm text-slate-100"
          >
            <option value="ALL">All Stored Assessments ({findings.length} total findings)</option>
            {assessments.map((a) => (
              <option key={a.id} value={a.id}>
                {a.id} — {a.target} ({formatUtcTime(a.startedAt)})
              </option>
            ))}
          </select>
        </div>

        {loadingReport ? (
          <p className="text-xs text-slate-400">Loading structured Website Security Report...</p>
        ) : websiteReport ? (
          <div className="space-y-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 flex flex-wrap justify-between gap-3">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-100">
                  Website Security Report {websiteReport.reportId}
                </h3>
                <p className="text-slate-400 mt-0.5">
                  Target: {websiteReport.websiteIdentification.finalUrl} · Permission:{' '}
                  {websiteReport.assessmentScope.permissionId} ({websiteReport.assessmentScope.mode}) ·{' '}
                  {formatUtcTime(websiteReport.assessmentTimestamp)}
                </p>
              </div>
              <div className="font-mono text-slate-300 tabular-nums">
                Crit {websiteReport.severityDistribution.CRITICAL} · High {websiteReport.severityDistribution.HIGH} · Med{' '}
                {websiteReport.severityDistribution.MEDIUM} · Low {websiteReport.severityDistribution.LOW} · Info{' '}
                {websiteReport.severityDistribution.INFORMATIONAL}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                <p className="font-semibold text-slate-200">Availability & Transport</p>
                <p className="text-slate-300 font-mono">
                  HTTP: {websiteReport.websiteAvailability.httpAvailable ? websiteReport.websiteAvailability.httpStatus : 'Down'} ·
                  HTTPS: {websiteReport.websiteAvailability.httpsAvailable ? websiteReport.websiteAvailability.httpsStatus : 'Down'}
                </p>
                <p className="text-slate-400">
                  HTTPS Enforced: {websiteReport.websiteAvailability.httpsEnforced ? 'Yes' : 'No'} · robots.txt:{' '}
                  {websiteReport.websiteAvailability.robotsTxtPresent ? 'Yes' : 'No'} · security.txt:{' '}
                  {websiteReport.websiteAvailability.securityTxtPresent ? 'Yes' : 'No'}
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                <p className="font-semibold text-slate-200">TLS Verification</p>
                <p className="text-slate-300 font-mono">
                  Protocol: {websiteReport.tlsStatus.protocol || 'None'} · Expiry:{' '}
                  {websiteReport.tlsStatus.daysRemaining ?? '—'}d
                </p>
                <p className="text-slate-400">
                  Hostname Verified: {websiteReport.tlsStatus.hostnameVerified ? 'Yes' : 'No'} · Chain Trust:{' '}
                  {websiteReport.tlsStatus.chainVerified ? 'Yes' : 'No'}
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                <p className="font-semibold text-slate-200">DNS & Auth Posture</p>
                <p className="text-slate-300 font-mono">
                  A: {websiteReport.dnsInformation.a.length} · AAAA: {websiteReport.dnsInformation.aaaa.length} · NS:{' '}
                  {websiteReport.dnsInformation.ns.length}
                </p>
                <p className="text-slate-400">
                  SPF: {websiteReport.dnsInformation.spfPolicyQualifier} · DMARC:{' '}
                  {websiteReport.dnsInformation.dmarcPolicy} · CAA: {websiteReport.dnsInformation.hasCaa ? 'Yes' : 'No'}
                </p>
              </div>
            </div>

            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
              <p className="font-semibold text-slate-200">
                Security Headers ({websiteReport.securityHeaders.length}) & Cookies ({websiteReport.cookieConfiguration.length})
              </p>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {websiteReport.securityHeaders.map((h) => (
                  <div key={h.header} className="flex items-center justify-between border-b border-slate-800/70 pb-1.5">
                    <span className="text-slate-200">{h.displayName}</span>
                    <span
                      className={`font-mono ${
                        h.status === 'present_strong'
                          ? 'text-emerald-400'
                          : h.status === 'missing'
                            ? 'text-yellow-300'
                            : 'text-amber-300'
                      }`}
                    >
                      {h.status} ({h.severity})
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                <p className="font-semibold text-slate-200">
                  Evidence References ({websiteReport.evidenceReferences.length})
                </p>
                {websiteReport.evidenceReferences.map((ev) => (
                  <div key={ev.evidenceId} className="font-mono text-[11px] text-slate-400 truncate">
                    <span className="text-cyan-300">{ev.evidenceId}</span> ({ev.artifactType}) · {ev.sha256Hash}
                  </div>
                ))}
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                <p className="font-semibold text-slate-200">Assessment Limitations</p>
                <ul className="list-disc pl-4 space-y-1 text-slate-400">
                  {websiteReport.assessmentLimitations.map((lim) => (
                    <li key={lim}>{lim}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        ) : (
          <div className="rounded-lg border border-slate-800 bg-[#090D16] p-5 space-y-4 text-xs">
            <div className="flex flex-wrap justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <h3 className="font-display text-base font-semibold text-slate-100">
                  EM-SENTINEL Executive & Technical Report Preview
                </h3>
                <p className="text-slate-400 mt-0.5">
                  Target: {selectedAssessment ? selectedAssessment.target : 'All Authorised Targets'} · Mode:{' '}
                  {selectedAssessment ? selectedAssessment.mode : 'Passive / Static'}
                </p>
              </div>
              <div className="font-mono text-slate-300 tabular-nums">
                Crit {severityCounts.CRITICAL} · High {severityCounts.HIGH} · Med {severityCounts.MEDIUM} · Low{' '}
                {severityCounts.LOW} · Info {severityCounts.INFORMATIONAL}
              </div>
            </div>

            {scopedFindings.length === 0 ? (
              <p className="text-slate-400">No findings recorded for the selected scope yet.</p>
            ) : (
              <div className="space-y-2.5">
                {scopedFindings.slice(0, 8).map((f) => (
                  <div key={f.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/70 pb-2">
                    <div>
                      <span className="font-mono text-cyan-300 mr-2">{f.id}</span>
                      <span className="text-slate-200 font-medium">{f.title}</span>
                    </div>
                    <SeverityText severity={f.severity} />
                  </div>
                ))}
                {scopedFindings.length > 8 && (
                  <p className="text-slate-400">
                    + {scopedFindings.length - 8} additional findings included in PDF/JSON/CSV downloads.
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </Panel>

      <Panel
        title="Network Intelligence & Diagnostics Report"
        subtitle="Phase 3 · 12-section Network Health, Interface, DNS, Latency & Firewall Report (PDF, JSON, CSV)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!networkReport}
              onClick={() => {
                if (!networkReport) return;
                const doc = buildNetworkReportPdf(networkReport);
                doc.save(`em-sentinel-network-report-${networkReport.reportId.toLowerCase()}.pdf`);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Download Network PDF
            </button>
            <a
              href="/api/network/reports/export.json"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              JSON
            </a>
            <a
              href="/api/network/reports/export.csv"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              CSV
            </a>
          </div>
        }
      >
        {!networkReport ? (
          <p className="text-xs text-slate-400">Loading Network Intelligence report summary...</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Host & Interfaces</p>
              <p className="mt-1 font-semibold text-slate-100">{networkReport.interfaceObservations.hostPlatform}</p>
              <p className="mt-1 font-mono text-slate-400 tabular-nums">
                {networkReport.interfaceObservations.interfaces.length} interfaces
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Connectivity & DNS</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {networkReport.connectivityResults.length} Conn · {networkReport.dnsFindings.length} DNS
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Latency Runs: {networkReport.latencyMeasurements.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Packet Loss Honesty</p>
              <p className="mt-1 font-semibold text-amber-300">ICMP Unavailable</p>
              <p className="mt-1 text-slate-400">Never fabricated as 0%</p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Network Risk &amp; Evidence</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                Open: {networkReport.riskAssessment.openNetworkFindingsCount} · Max Risk: {networkReport.riskAssessment.maxRiskScore}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Evidence Items: {networkReport.evidenceReferences.length}
              </p>
            </div>
          </div>
        )}
      </Panel>

      <Panel
        title="Device Security & Endpoint Intelligence Report"
        subtitle="Phase 4 · Authenticated 14-section Windows Local Agent, Inventory, Posture & Risk Report (PDF, JSON, CSV)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!deviceReport}
              onClick={() => {
                if (!deviceReport) return;
                const doc = buildDeviceReportPdf(deviceReport);
                doc.save(`em-sentinel-device-report-${deviceReport.reportId.toLowerCase()}.pdf`);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Download Device PDF
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/device/reports/export.json');
                  triggerTextDownload('em-sentinel-device-report.json', text, 'application/json');
                } catch (err) {
                  setDeviceReportError(err instanceof Error ? err.message : 'Device JSON export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              JSON
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/device/reports/export.csv');
                  triggerTextDownload('em-sentinel-device-report.csv', text, 'text/csv;charset=utf-8');
                } catch (err) {
                  setDeviceReportError(err instanceof Error ? err.message : 'Device CSV export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              CSV
            </button>
          </div>
        }
      >
        {deviceReportError && (
          <div className="mb-3">
            <StatusNotice kind="error" message={deviceReportError} />
          </div>
        )}
        {!currentUser ? (
          <p className="text-xs text-slate-400">
            Operator authentication is required to access and export Device Security &amp; Endpoint Intelligence reports.
          </p>
        ) : !deviceReport ? (
          <p className="text-xs text-slate-400">Loading authenticated Device Security report summary...</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Device &amp; OS</p>
              <p className="mt-1 font-semibold text-slate-100">{deviceReport.deviceInformation.deviceLabel}</p>
              <p className="mt-1 font-mono text-slate-400 truncate">
                {deviceReport.deviceInformation.hostname} · {deviceReport.operatingSystemDetails.osBuild}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Software &amp; Processes</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {deviceReport.softwareInventory.length} Apps · {deviceReport.processObservations.length} Proc
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Startup Items: {deviceReport.startupObservations.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Security Posture</p>
              <p className="mt-1 font-semibold text-slate-200">
                Defender: {deviceReport.securityPosture?.defenderStatus ?? 'Unavailable'}
              </p>
              <p className="mt-1 text-slate-400">
                Consent Enforced: {deviceReport.assessmentScope.consentEnforced ? 'Yes' : 'No'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Device Risk &amp; Evidence</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                Open: {deviceReport.riskAssessment.openFindingsCount} · Max Risk: {deviceReport.riskAssessment.maxRiskScore}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Evidence Items: {deviceReport.evidenceReferences.length}
              </p>
            </div>
          </div>
        )}
      </Panel>

      <Panel
        title="Identity, Access, Privacy & Cryptographic Report"
        subtitle="Phase 6 · Authenticated Divisions 29–32 Compliance, MFA, Data Protection & Certificate Report (PDF, JSON, CSV)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!identityReport}
              onClick={() => {
                if (!identityReport) return;
                const doc = buildIdentityPrivacyCryptoReportPdf(identityReport);
                doc.save(`em-sentinel-phase6-report-${identityReport.reportId.toLowerCase()}.pdf`);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Download Phase 6 PDF
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/identity/reports/export.json');
                  triggerTextDownload('em-sentinel-identity-privacy-crypto-report.json', text, 'application/json');
                } catch (err) {
                  setIdentityReportError(err instanceof Error ? err.message : 'Phase 6 JSON export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              JSON
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/identity/reports/export.csv');
                  triggerTextDownload('em-sentinel-identity-privacy-crypto-report.csv', text, 'text/csv;charset=utf-8');
                } catch (err) {
                  setIdentityReportError(err instanceof Error ? err.message : 'Phase 6 CSV export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              CSV
            </button>
          </div>
        }
      >
        {identityReportError && (
          <div className="mb-3">
            <StatusNotice kind="error" message={identityReportError} />
          </div>
        )}
        {!currentUser ? (
          <p className="text-xs text-slate-400">
            Operator authentication is required to access and export Identity, Privacy &amp; Cryptographic reports.
          </p>
        ) : !identityReport ? (
          <p className="text-xs text-slate-400">Loading authenticated Phase 6 report summary...</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Accounts &amp; MFA</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {identityReport.overviewMetrics.accounts} Accounts · {identityReport.overviewMetrics.privilegedAccounts} Priv
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Unverified MFA: {identityReport.overviewMetrics.accountsWithoutMfa}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Auth &amp; Privacy</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {identityReport.overviewMetrics.authPolicies} Policies · {identityReport.overviewMetrics.dataAssets} Data Assets
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Secret Exclusion Verified: {String(identityReport.assessmentScope.secretExclusionVerified)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Crypto &amp; Certificates</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {identityReport.overviewMetrics.cryptoInventories} Configs · {identityReport.overviewMetrics.certificateAssessments} Certs
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Expiring/Weak: {identityReport.overviewMetrics.expiringOrWeakCerts}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Findings &amp; Evidence</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                Open: {identityReport.overviewMetrics.openFindings} · Crit/High: {identityReport.overviewMetrics.criticalAndHighFindings}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Evidence Items: {identityReport.evidenceReferences.length}
              </p>
            </div>
          </div>
        )}
      </Panel>

      <Panel
        title="Digital Forensics & Incident Response Report"
        subtitle="Phase 7 · Authenticated Divisions 33–34 Cases, SHA-256 Custody Ledger, Timeline & Incident Report (PDF, JSON, CSV)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!forensicsReport}
              onClick={() => {
                if (!forensicsReport) return;
                const doc = buildForensicsIncidentReportPdf(forensicsReport);
                doc.save(`em-sentinel-phase7-report-${forensicsReport.reportId.toLowerCase()}.pdf`);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Download Phase 7 PDF
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/forensics/reports/export.json');
                  triggerTextDownload('em-sentinel-forensics-incident-report.json', text, 'application/json');
                } catch (err) {
                  setForensicsReportError(err instanceof Error ? err.message : 'Phase 7 JSON export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              JSON
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/forensics/reports/export.csv');
                  triggerTextDownload('em-sentinel-forensics-incident-report.csv', text, 'text/csv;charset=utf-8');
                } catch (err) {
                  setForensicsReportError(err instanceof Error ? err.message : 'Phase 7 CSV export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              CSV
            </button>
          </div>
        }
      >
        {forensicsReportError && (
          <div className="mb-3">
            <StatusNotice kind="error" message={forensicsReportError} />
          </div>
        )}
        {!currentUser ? (
          <p className="text-xs text-slate-400">
            Operator authentication is required to access and export Digital Forensics &amp; Incident Response reports.
          </p>
        ) : !forensicsReport ? (
          <p className="text-xs text-slate-400">Loading authenticated Phase 7 report summary...</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Cases &amp; Evidence</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {forensicsReport.scopeSummary.totalCases} Cases · {forensicsReport.scopeSummary.totalEvidence} Evidence
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Custody Events: {forensicsReport.custodyHistory.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Incidents &amp; Reviews</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {forensicsReport.scopeSummary.totalIncidents} Incidents · {forensicsReport.postIncidentReviews.length} Reviews
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Notes: {forensicsReport.investigationNotes.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Timeline &amp; Links</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {forensicsReport.scopeSummary.totalTimelineEvents} Events · {forensicsReport.scopeSummary.totalCorrelations} Links
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Integrity Checks: {forensicsReport.integrityChecks.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Secret Redaction</p>
              <p className="mt-1 font-mono font-semibold text-emerald-400 tabular-nums">
                Verified: {String(forensicsReport.scopeSummary.secretExclusionVerified)}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Recommendations: {forensicsReport.recommendations.length}
              </p>
            </div>
          </div>
        )}
      </Panel>

      <Panel
        title="AI/ML Security & Predictive Intelligence Report"
        subtitle="Phase 8 · Authenticated Divisions 35–36 Models, Datasets, Drift & Predictive Risk Report (PDF, JSON, CSV)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!aiMlReport}
              onClick={() => {
                if (!aiMlReport) return;
                const doc = buildAiMlPredictiveReportPdf(aiMlReport);
                doc.save(`em-sentinel-phase8-report-${aiMlReport.reportId.toLowerCase()}.pdf`);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Download Phase 8 PDF
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/ai-ml/reports/export.json');
                  triggerTextDownload('em-sentinel-ai-ml-predictive-report.json', text, 'application/json');
                } catch (err) {
                  setAiMlReportError(err instanceof Error ? err.message : 'Phase 8 JSON export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              JSON
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/ai-ml/reports/export.csv');
                  triggerTextDownload('em-sentinel-ai-ml-predictive-report.csv', text, 'text/csv;charset=utf-8');
                } catch (err) {
                  setAiMlReportError(err instanceof Error ? err.message : 'Phase 8 CSV export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              CSV
            </button>
          </div>
        }
      >
        {aiMlReportError && (
          <div className="mb-3">
            <StatusNotice kind="error" message={aiMlReportError} />
          </div>
        )}
        {!currentUser ? (
          <p className="text-xs text-slate-400">
            Operator authentication is required to access and export AI/ML Security &amp; Predictive Intelligence reports.
          </p>
        ) : !aiMlReport ? (
          <p className="text-xs text-slate-400">Loading authenticated Phase 8 report summary...</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Models &amp; Datasets</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {aiMlReport.scopeSummary.totalModels} Models · {aiMlReport.scopeSummary.totalDatasets} Datasets
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                External AI Required: {String(aiMlReport.scopeSummary.externalAiRequired)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Evaluations &amp; Drift</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {aiMlReport.scopeSummary.totalEvaluations} Evals · {aiMlReport.scopeSummary.totalDriftObservations} Drift
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Predictions: {aiMlReport.scopeSummary.totalPredictions}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Predictive Forecasts</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {aiMlReport.scopeSummary.totalPredictiveRiskAssessments} Forecasts
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Findings: {aiMlReport.scopeSummary.totalFindings}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Secret Redaction</p>
              <p className="mt-1 font-mono font-semibold text-emerald-400 tabular-nums">
                Verified: {String(aiMlReport.scopeSummary.secretExclusionVerified)}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Integrity Checks: {aiMlReport.modelIntegrityRecords.length}
              </p>
            </div>
          </div>
        )}
      </Panel>

      <Panel
        title="Infrastructure, IoT, Hardware & Reliability Report"
        subtitle="Phase 9 · Authenticated Divisions 13–16 & 37–39 Infrastructure, Hardware, Firmware, EM & Reliability Report (PDF, JSON, CSV)"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!infraReport}
              onClick={() => {
                if (!infraReport) return;
                const doc = buildInfrastructureReportPdf(infraReport);
                doc.save(`em-sentinel-phase9-report-${infraReport.reportId.toLowerCase()}.pdf`);
              }}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Download Phase 9 PDF
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/infrastructure/reports/export.json');
                  triggerTextDownload('em-sentinel-infrastructure-iot-hardware-report.json', text, 'application/json');
                } catch (err) {
                  setInfraReportError(err instanceof Error ? err.message : 'Phase 9 JSON export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              JSON
            </button>
            <button
              type="button"
              disabled={!currentUser || !hasAuthToken()}
              onClick={async () => {
                try {
                  const text = await api.fetchAuthenticatedBlobText('/api/infrastructure/reports/export.csv');
                  triggerTextDownload('em-sentinel-infrastructure-iot-hardware-report.csv', text, 'text/csv;charset=utf-8');
                } catch (err) {
                  setInfraReportError(err instanceof Error ? err.message : 'Phase 9 CSV export failed.');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              CSV
            </button>
          </div>
        }
      >
        {infraReportError && (
          <div className="mb-3">
            <StatusNotice kind="error" message={infraReportError} />
          </div>
        )}
        {!currentUser ? (
          <p className="text-xs text-slate-400">
            Operator authentication is required to access and export Infrastructure, IoT, Hardware &amp; Reliability reports.
          </p>
        ) : !infraReport ? (
          <p className="text-xs text-slate-400">Loading authenticated Phase 9 report summary...</p>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-4 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Servers, Cloud &amp; Containers</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {infraReport.scopeSummary.totalServers} Servers · {infraReport.scopeSummary.totalCloudAssets} Cloud
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Containers: {infraReport.scopeSummary.totalContainers} · VMs: {infraReport.scopeSummary.totalVirtualMachines}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">IoT, Hardware &amp; Firmware</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {infraReport.scopeSummary.totalIotDevices} IoT · {infraReport.scopeSummary.totalFirmwareItems} Firmware
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                HW Observations: {infraReport.scopeSummary.totalHardwareObservations}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">EM Research &amp; Diagnostics</p>
              <p className="mt-1 font-mono font-semibold text-slate-100 tabular-nums">
                {infraReport.scopeSummary.totalEmDatasets} EM Datasets · {infraReport.scopeSummary.totalHealthObservations} Health
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Findings: {infraReport.scopeSummary.totalFindings}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
              <p className="text-slate-400">Safeguards &amp; Redaction</p>
              <p className="mt-1 font-mono font-semibold text-emerald-400 tabular-nums">
                Secrets Excluded: {String(infraReport.scopeSummary.secretExclusionVerified)}
              </p>
              <p className="mt-1 text-slate-400 tabular-nums">
                Non-Invasive EM: {String(infraReport.scopeSummary.nonInvasiveResearchVerified)}
              </p>
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}

export function DivisionsDirectoryView({
  findings,
  selectedDivisionId,
  onSelectDivision,
  onNavigate,
}: {
  findings: FindingRecord[];
  selectedDivisionId: number | null;
  onSelectDivision: (id: number | null) => void;
  onNavigate: (view: string) => void;
}) {
  const [groupFilter, setGroupFilter] = useState<'ALL' | 'A' | 'B' | 'C' | 'D' | 'E'>('ALL');
  const [search, setSearch] = useState('');

  if (selectedDivisionId !== null) {
    const div: DivisionDefinition | undefined = DIVISIONS.find((d) => d.id === selectedDivisionId);
    if (div) {
      const divFindings = findings.filter((f) => f.divisionId === div.id);
      return (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={() => onSelectDivision(null)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Back to All 40 Divisions
            </button>
            {div.workbenchRoute && (
              <button
                type="button"
                onClick={() => onNavigate(div.workbenchRoute!)}
                className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
              >
                Open Interactive Workbench
              </button>
            )}
          </div>

          <Panel
            title={`${div.code}: ${div.name}`}
            subtitle={`Group ${div.group} — ${div.groupTitle} · Status: ${div.status}`}
          >
            <p className="text-sm text-slate-300 leading-relaxed">{div.summary}</p>

            <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs">
                <p className="font-semibold text-slate-200">Required Inputs</p>
                <ul className="mt-2 list-disc pl-4 space-y-1 text-slate-300">
                  {div.inputs.map((inp) => (
                    <li key={inp}>{inp}</li>
                  ))}
                </ul>
              </div>
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs">
                <p className="font-semibold text-slate-200">Structured Outputs</p>
                <ul className="mt-2 list-disc pl-4 space-y-1 text-slate-300">
                  {div.outputs.map((out) => (
                    <li key={out}>{out}</li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="mt-5">
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Five Division Capabilities (Target 5 / Division)
              </h3>
              <div className="mt-3 space-y-2.5">
                {div.capabilities.map((cap, idx) => (
                  <div
                    key={cap.id}
                    className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-slate-400">0{idx + 1}</span>
                        <span className="font-semibold text-slate-100">{cap.name}</span>
                      </div>
                      <p className="mt-1 text-slate-400">{cap.description}</p>
                      {cap.notes && <p className="mt-1 text-[11px] text-amber-300/90">{cap.notes}</p>}
                    </div>
                    <div className="shrink-0 flex items-center gap-3">
                      <span className="font-mono text-[11px] text-slate-500">{cap.executionMode}</span>
                      <CapabilityStatusText status={cap.status} />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-5 rounded-lg border border-amber-500/25 bg-amber-950/15 p-4 text-xs">
              <p className="font-medium text-amber-300 flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5" /> Honest Technical Limitations
              </p>
              <ul className="mt-1.5 list-disc pl-4 space-y-1 text-slate-300">
                {div.limitations.map((lim) => (
                  <li key={lim}>{lim}</li>
                ))}
              </ul>
            </div>
          </Panel>

          <Panel
            title={`Evidence & Findings Linked to ${div.code} (${divFindings.length})`}
            subtitle="Actual findings recorded in SQLite for this division"
          >
            {divFindings.length === 0 ? (
              <EmptyState
                title="No Findings Logged in This Division Yet"
                description="Run the corresponding workbench assessment or static analyzer to record evidence-backed findings here."
              />
            ) : (
              <div className="space-y-2.5">
                {divFindings.map((f) => (
                  <div key={f.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300">{f.id}</span>
                      <SeverityText severity={f.severity} />
                    </div>
                    <p className="mt-1 font-medium text-slate-100">{f.title}</p>
                    <p className="mt-1 text-slate-400">{f.technicalDescription}</p>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      );
    }
  }

  const filtered = DIVISIONS.filter((d) => {
    if (groupFilter !== 'ALL' && d.group !== groupFilter) return false;
    if (search.trim()) {
      const q = search.trim().toLowerCase();
      return (
        d.name.toLowerCase().includes(q) ||
        d.code.toLowerCase().includes(q) ||
        d.summary.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <div className="space-y-6">
      <Panel
        title="All 40 Intelligence Divisions (200-Capability Architecture)"
        subtitle="Select any division to inspect its 5 capabilities, inputs, outputs, stored evidence, and transparent limitations"
        action={
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search 40 divisions..."
              className="rounded-lg border border-slate-700 bg-[#090D16] py-1.5 pl-8 pr-3 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        }
      >
        <div className="mb-5 flex flex-wrap gap-1.5">
          <button
            type="button"
            onClick={() => setGroupFilter('ALL')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
              groupFilter === 'ALL'
                ? 'bg-cyan-600 text-white'
                : 'border border-slate-800 bg-[#090D16] text-slate-300 hover:bg-slate-800'
            }`}
          >
            All Groups (40)
          </button>
          {DIVISION_GROUPS.map((g) => (
            <button
              key={g.code}
              type="button"
              onClick={() => setGroupFilter(g.code)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                groupFilter === g.code
                  ? 'bg-cyan-600 text-white'
                  : 'border border-slate-800 bg-[#090D16] text-slate-300 hover:bg-slate-800'
              }`}
            >
              Group {g.code}: {g.title}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((div) => {
            const implCount = div.capabilities.filter((c) => c.status === 'IMPLEMENTED').length;
            const partCount = div.capabilities.filter((c) => c.status === 'PARTIAL').length;
            return (
              <button
                key={div.id}
                type="button"
                onClick={() => onSelectDivision(div.id)}
                className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-left transition-colors hover:border-cyan-500/50 focus-visible:outline-2 focus-visible:outline-cyan-400 flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono text-cyan-300">
                      {div.code} · Group {div.group}
                    </span>
                    <span
                      className={
                        div.status === 'OPERATIONAL'
                          ? 'text-emerald-400 font-medium'
                          : div.status === 'PARTIAL'
                            ? 'text-cyan-300 font-medium'
                            : div.status === 'AGENT_REQUIRED'
                              ? 'text-amber-400 font-medium'
                              : 'text-slate-400 font-medium'
                      }
                    >
                      {div.status}
                    </span>
                  </div>
                  <h3 className="mt-1.5 font-display text-sm font-semibold text-slate-100">
                    {div.name}
                  </h3>
                  <p className="mt-1 text-xs text-slate-400 line-clamp-2">{div.summary}</p>
                </div>
                <div className="mt-3 flex items-center justify-between border-t border-slate-800/80 pt-2 text-[11px] font-mono text-slate-400 tabular-nums">
                  <span>Impl: {implCount}/5</span>
                  <span>Partial: {partCount}/5</span>
                  <span className="text-cyan-400">Open Details</span>
                </div>
              </button>
            );
          })}
        </div>
      </Panel>
    </div>
  );
}

export function SettingsView({
  currentUser,
  onOpenAuth,
}: {
  currentUser: AuthUser | null;
  onOpenAuth: () => void;
}) {
  const [settings, setSettings] = useState<Record<string, unknown> | null>(null);
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('analyst');
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const s = await api.getSettings();
      setSettings(s.settings);
      if (currentUser && (currentUser.role === 'admin' || currentUser.role === 'auditor')) {
        const u = await api.listUsers();
        setUsers(u.users);
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    load();
  }, [currentUser]);

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.updateSettings({
        offline_first_mode: Boolean(settings?.offline_first_mode),
        online_threat_updates_enabled: Boolean(settings?.online_threat_updates_enabled),
        request_timeout_ms: Number(settings?.request_timeout_ms || 8000),
        rate_limit_per_minute: Number(settings?.rate_limit_per_minute || 20),
        require_explicit_consent: Boolean(settings?.require_explicit_consent),
      });
      setNotice('System configuration saved to SQLite.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save settings.');
    }
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await api.createUser({
        username: newUsername,
        email: newEmail,
        password: newPassword,
        role: newRole,
      });
      setNewUsername('');
      setNewEmail('');
      setNewPassword('');
      setNotice(`Operator "${res.user.username}" (${res.user.role}) created.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create operator.');
    }
  };

  return (
    <div className="space-y-6">
      {error && <StatusNotice kind="error" message={error} />}
      {notice && <StatusNotice kind="success" message={notice} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Panel
          className="lg:col-span-6"
          title="Platform Privacy, Timeout & Consent Settings"
          subtitle="Persisted in SQLite system_settings table"
        >
          {settings ? (
            <form onSubmit={handleSaveSettings} className="space-y-4 text-xs">
              <label className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#090D16] p-3">
                <div>
                  <p className="font-medium text-slate-200">Offline-First Mode</p>
                  <p className="text-slate-400">Keep local static/statistical operations free of external dependencies.</p>
                </div>
                <input
                  type="checkbox"
                  checked={Boolean(settings.offline_first_mode)}
                  onChange={(e) =>
                    setSettings((s) => ({ ...s, offline_first_mode: e.target.checked }))
                  }
                  className="h-4 w-4 accent-cyan-500"
                />
              </label>

              <label className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#090D16] p-3">
                <div>
                  <p className="font-medium text-slate-200">Optional Online Threat Updates</p>
                  <p className="text-slate-400">Allow explicit operator-triggered advisory feed syncs (off by default).</p>
                </div>
                <input
                  type="checkbox"
                  checked={Boolean(settings.online_threat_updates_enabled)}
                  onChange={(e) =>
                    setSettings((s) => ({ ...s, online_threat_updates_enabled: e.target.checked }))
                  }
                  className="h-4 w-4 accent-cyan-500"
                />
              </label>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300">HTTP Request Timeout (ms)</label>
                  <input
                    type="number"
                    min={2000}
                    max={15000}
                    step={500}
                    value={Number(settings.request_timeout_ms || 8000)}
                    onChange={(e) =>
                      setSettings((s) => ({ ...s, request_timeout_ms: Number(e.target.value) }))
                    }
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-300">Rate Limit (/min)</label>
                  <input
                    type="number"
                    min={5}
                    max={60}
                    value={Number(settings.rate_limit_per_minute || 20)}
                    onChange={(e) =>
                      setSettings((s) => ({ ...s, rate_limit_per_minute: Number(e.target.value) }))
                    }
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  />
                </div>
              </div>

              <button
                type="submit"
                className="rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500"
              >
                Save Configuration
              </button>
            </form>
          ) : (
            <p className="text-xs text-slate-400">Loading settings...</p>
          )}
        </Panel>

        <Panel
          className="lg:col-span-6"
          title="Operator Accounts & RBAC Roles"
          subtitle="Admin, Analyst, Auditor, and Viewer accounts protected with scrypt hashes"
        >
          {!currentUser || (currentUser.role !== 'admin' && currentUser.role !== 'auditor') ? (
            <EmptyState
              title="Admin or Auditor Session Required"
              description="Sign in as an Administrator to view or provision operator accounts."
              action={
                <button
                  type="button"
                  onClick={onOpenAuth}
                  className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
                >
                  Open Operator Sign In
                </button>
              }
            />
          ) : (
            <div className="space-y-4 text-xs">
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Username</th>
                      <th className="py-2 pr-3 font-medium">Email</th>
                      <th className="py-2 font-medium">Role</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {users.map((u) => (
                      <tr key={u.id}>
                        <td className="py-2 pr-3 font-mono text-slate-200">{u.username}</td>
                        <td className="py-2 pr-3 text-slate-400">{u.email}</td>
                        <td className="py-2 font-medium text-cyan-300">{u.role}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {currentUser.role === 'admin' && (
                <form onSubmit={handleCreateUser} className="grid grid-cols-1 gap-2.5 border-t border-slate-800 pt-4 sm:grid-cols-2">
                  <input
                    type="text"
                    required
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                    placeholder="Username"
                    className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  />
                  <input
                    type="email"
                    required
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    placeholder="Email"
                    className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  />
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Password (min 8 chars)"
                    className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  />
                  <select
                    value={newRole}
                    onChange={(e) => setNewRole(e.target.value as UserRole)}
                    className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  >
                    <option value="analyst">Analyst</option>
                    <option value="auditor">Auditor</option>
                    <option value="viewer">Viewer</option>
                    <option value="admin">Admin</option>
                  </select>
                  <button
                    type="submit"
                    className="sm:col-span-2 rounded-lg border border-cyan-500/40 bg-cyan-950/30 py-2 font-semibold text-cyan-200 hover:bg-cyan-950/60"
                  >
                    Provision Operator Account
                  </button>
                </form>
              )}
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
