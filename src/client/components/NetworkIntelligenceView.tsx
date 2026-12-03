import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { jsPDF } from 'jspdf';
import {
  Activity,
  Download,
  Globe,
  HardDrive,
  History,
  Network,
  RefreshCw,
  Shield,
  ShieldAlert,
  Wifi,
} from 'lucide-react';
import { api, type AuthUser } from '../api';
import type {
  ConnectivityCheckResult,
  FirewallObservationResult,
  GatewayInfo,
  LatencyMeasurementResult,
  LocalDnsConfigInfo,
  NetworkAvailabilityHistoryItem,
  NetworkDnsDiagnosticResult,
  NetworkFindingRecord,
  NetworkIntelligenceReport,
  NetworkInterfaceObservation,
  NetworkStatusSummary,
  PermissionScopeRecord,
  VerificationStatus,
} from '../../shared/types';
import {
  CapabilityStatusText,
  ConfidenceText,
  EmptyState,
  Panel,
  SeverityText,
  StatusNotice,
  formatUtcTime,
} from './ui';

export type NetworkTabId =
  | 'overview'
  | 'interfaces'
  | 'connectivity'
  | 'dns'
  | 'latency'
  | 'firewall'
  | 'findings'
  | 'history'
  | 'reports';

export const NETWORK_TABS: Array<{ id: NetworkTabId; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'interfaces', label: 'Interfaces' },
  { id: 'connectivity', label: 'Connectivity' },
  { id: 'dns', label: 'DNS Diagnostics' },
  { id: 'latency', label: 'Latency and Quality' },
  { id: 'firewall', label: 'Firewall Intelligence' },
  { id: 'findings', label: 'Findings' },
  { id: 'history', label: 'History' },
  { id: 'reports', label: 'Reports' },
];

const DEMO_UFW_SAMPLE = `Status: active
Default: allow (incoming), allow (outgoing)
22/tcp ALLOW Anywhere
6379/tcp ALLOW 0.0.0.0/0
443/tcp ALLOW Anywhere`;

export function buildNetworkReportPdf(report: NetworkIntelligenceReport): jsPDF {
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
  doc.text('EM-SENTINEL Network Intelligence & Diagnostics Report', 40, y);
  y += 22;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  addWrapped(`Report ID: ${report.reportId} | Generated: ${report.assessmentTimestamp}`);
  addWrapped(
    `1. Assessment Scope: ${report.assessmentScope.scopeMode} | Filter: ${report.assessmentScope.targetFilter} | Active Scopes: ${report.assessmentScope.totalPermissionsEvaluated}`,
  );
  y += 6;

  addHeading('2. Interface, Gateway & DNS Configuration Observations');
  addWrapped(`Host Platform: ${report.interfaceObservations.hostPlatform}`);
  addWrapped(
    `Default Gateway: ${report.interfaceObservations.gateway.status} (${report.interfaceObservations.gateway.defaultGatewayIp ?? 'Unavailable'})`,
  );
  addWrapped(
    `DNS Resolvers Configured: ${report.interfaceObservations.dnsConfig.serverCount} (${report.interfaceObservations.dnsConfig.source})`,
  );
  for (const iface of report.interfaceObservations.interfaces.slice(0, 12)) {
    addWrapped(
      `- ${iface.interfaceName} [${iface.family} / ${iface.scope}]: ${iface.address} (${iface.cidr ?? iface.netmask})`,
    );
  }
  y += 6;

  addHeading(`3. Connectivity Results (${report.connectivityResults.length})`);
  if (report.connectivityResults.length === 0) {
    addWrapped('No connectivity diagnostics recorded for the selected filter.');
  } else {
    for (const c of report.connectivityResults.slice(0, 12)) {
      addWrapped(
        `- ${c.hostname}:${c.port} | Available=${c.available} (${c.errorCategory}) | DNS=${c.dnsMs ?? 'N/A'}ms | TCP=${c.tcpConnectMs ?? 'N/A'}ms | ${c.checkedAt}`,
      );
    }
  }
  y += 6;

  addHeading(`4. DNS Findings (${report.dnsFindings.length})`);
  for (const d of report.dnsFindings.slice(0, 8)) {
    addWrapped(
      `- ${d.hostname} (${d.lookupMs}ms): A=${d.records.a.join(', ') || 'None'} | AAAA=${d.records.aaaa.join(', ') || 'None'} | CAA=${d.records.caa.length} | SPF=${d.records.spfRecords.length}`,
    );
  }
  y += 6;

  addHeading(`5. Latency Measurements & 6. Packet Loss Status (${report.latencyMeasurements.length})`);
  addWrapped(`Packet Loss Status: ${report.packetLossStatus.explanation}`);
  for (const m of report.latencyMeasurements.slice(0, 10)) {
    addWrapped(
      `- ${m.hostname}:${m.port} [${m.qualityClass}]: Avg=${m.avgMs ?? 'N/A'}ms (Min=${m.minMs ?? 'N/A'} / Max=${m.maxMs ?? 'N/A'} / Jitter=${m.jitterMs ?? 'N/A'}ms) | TCP Probe Failures=${m.tcpFailureRatePercent}%`,
    );
  }
  y += 6;

  addHeading(`7. Firewall Observations (${report.firewallObservations.length})`);
  for (const fw of report.firewallObservations.slice(0, 6)) {
    addWrapped(
      `- ${fw.id} [${fw.source} | ${fw.firewallStatus}] (${fw.observedAt}): ${fw.staticAnalysisSummary || fw.limitations[0] || 'Agent required'}`,
    );
  }
  y += 6;

  addHeading('8. Risk Assessment & Network Findings');
  const dist = report.riskAssessment.severityDistribution;
  addWrapped(
    `Highest Severity: ${report.riskAssessment.highestSeverity} | Max Risk: ${report.riskAssessment.maxRiskScore} | Open Findings: ${report.riskAssessment.openNetworkFindingsCount}`,
  );
  addWrapped(
    `Distribution: Critical=${dist.CRITICAL}, High=${dist.HIGH}, Medium=${dist.MEDIUM}, Low=${dist.LOW}, Info=${dist.INFORMATIONAL}`,
  );
  for (const f of report.riskAssessment.findings.slice(0, 15)) {
    addWrapped(
      `- [${f.severity}] ${f.id} (${f.category}) ${f.affectedAssetOrInterface}: ${f.observedResult} | Remediation: ${f.recommendedRemediation}`,
    );
  }
  y += 6;

  addHeading(`9. Evidence References (${report.evidenceReferences.length})`);
  for (const ev of report.evidenceReferences.slice(0, 15)) {
    addWrapped(`- ${ev.evidenceId} (${ev.artifactType}) SHA-256: ${ev.sha256Hash}`);
  }
  y += 6;

  addHeading(`10. Recommendations (${report.recommendations.length})`);
  for (const rec of report.recommendations) {
    addWrapped(`${rec.priority} [${rec.severity}] ${rec.area}: ${rec.action}`);
  }
  y += 6;

  addHeading('11. Technical Limitations & 12. Methodological Disclosure');
  for (const lim of report.technicalLimitations) {
    addWrapped(`- ${lim}`);
  }

  return doc;
}

export function NetworkIntelligenceView({
  currentUser,
  scopes = [],
  onOpenAuth,
  onRefreshData,
  initialTab = 'overview',
}: {
  currentUser: AuthUser | null;
  scopes?: PermissionScopeRecord[];
  onOpenAuth: () => void;
  onRefreshData?: () => Promise<void>;
  initialTab?: NetworkTabId;
}) {
  const [activeTab, setActiveTab] = useState<NetworkTabId>(initialTab);
  const [statusData, setStatusData] = useState<NetworkStatusSummary | null>(null);
  const [interfacesData, setInterfacesData] = useState<{
    status: 'available' | 'empty';
    interfaces: NetworkInterfaceObservation[];
    gateway: GatewayInfo;
    dnsConfig: LocalDnsConfigInfo;
    explanation: string;
  } | null>(null);
  const [historyData, setHistoryData] = useState<{
    diagnostics: ConnectivityCheckResult[];
    measurements: LatencyMeasurementResult[];
    dnsRecords: NetworkDnsDiagnosticResult[];
    availabilityHistory: NetworkAvailabilityHistoryItem[];
  } | null>(null);
  const [findings, setFindings] = useState<NetworkFindingRecord[]>([]);
  const [findingsSeverity, setFindingsSeverity] = useState<string>('ALL');
  const [firewallData, setFirewallData] = useState<{
    current: FirewallObservationResult;
    observations: FirewallObservationResult[];
  } | null>(null);
  const [reportData, setReportData] = useState<NetworkIntelligenceReport | null>(null);
  const [reportTargetFilter, setReportTargetFilter] = useState<string>('ALL');

  const [loadingBase, setLoadingBase] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Target diagnostic inputs
  const activeScopes = useMemo(
    () => scopes.filter((s) => !s.revoked && new Date(s.expiresAt).getTime() > Date.now()),
    [scopes],
  );
  const [selectedScopeId, setSelectedScopeId] = useState<string>('');
  const [targetInput, setTargetInput] = useState<string>('example.com');
  const [portInput, setPortInput] = useState<string>('443');
  const [timeoutInput, setTimeoutInput] = useState<string>('5000');
  const [probeCountInput, setProbeCountInput] = useState<string>('4');
  const [modeInput, setModeInput] = useState<'passive' | 'authorised_active'>('passive');

  const [newScopeTarget, setNewScopeTarget] = useState<string>('example.com');
  const [newScopeConsent, setNewScopeConsent] = useState<string>(
    'I confirm I own or have explicit authorisation to run passive network diagnostics against this target.',
  );

  // Action states & latest outputs
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const [latestConnectivity, setLatestConnectivity] = useState<ConnectivityCheckResult | null>(null);
  const [latestFullHypotheses, setLatestFullHypotheses] = useState<
    Array<{
      statement: string;
      evidenceBasis: 'confirmed_observation' | 'possible_cause';
      confidence: 'HIGH' | 'MEDIUM' | 'LOW';
      confidenceScore: number;
      supportingFacts: string[];
      limitations: string;
    }>
  >([]);
  const [latestDns, setLatestDns] = useState<NetworkDnsDiagnosticResult | null>(null);
  const [latestLatency, setLatestLatency] = useState<LatencyMeasurementResult | null>(null);

  const [firewallRulesText, setFirewallRulesText] = useState<string>(DEMO_UFW_SAMPLE);
  const [isDemoFirewallText, setIsDemoFirewallText] = useState<boolean>(true);

  useEffect(() => {
    if (!selectedScopeId && activeScopes.length > 0) {
      setSelectedScopeId(activeScopes[0].id);
      setTargetInput(activeScopes[0].targetPattern);
    }
  }, [activeScopes, selectedScopeId]);

  const loadWorkspaceData = useCallback(async () => {
    setLoadError(null);
    try {
      const [statusRes, ifaceRes, histRes, findRes, fwRes, repRes] = await Promise.all([
        api.getNetworkStatus(),
        api.getNetworkInterfaces(),
        api.getNetworkHistory(60),
        api.getNetworkFindings(findingsSeverity),
        api.getNetworkFirewall(),
        api.getNetworkReport(reportTargetFilter),
      ]);
      setStatusData(statusRes);
      setInterfacesData(ifaceRes);
      setHistoryData(histRes);
      setFindings(findRes.findings);
      setFirewallData(fwRes);
      setReportData(repRes.report);
      if (histRes.diagnostics.length > 0 && !latestConnectivity) {
        setLatestConnectivity(histRes.diagnostics[0]);
      }
      if (histRes.dnsRecords.length > 0 && !latestDns) {
        setLatestDns(histRes.dnsRecords[0]);
      }
      if (histRes.measurements.length > 0 && !latestLatency) {
        setLatestLatency(histRes.measurements[0]);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load Network Intelligence telemetry.');
    } finally {
      setLoadingBase(false);
    }
  }, [findingsSeverity, reportTargetFilter, latestConnectivity, latestDns, latestLatency]);

  useEffect(() => {
    loadWorkspaceData();
  }, [loadWorkspaceData]);

  const requireSignedInScope = (): string | null => {
    setActionError(null);
    setActionSuccess(null);
    if (!currentUser) {
      onOpenAuth();
      return null;
    }
    if (!selectedScopeId) {
      setActionError('Select or grant an explicit authorised consent scope before running network probes.');
      return null;
    }
    return selectedScopeId;
  };

  const handleGrantScope = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setActionSuccess(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    setBusyAction('grant_scope');
    try {
      const res = await api.grantScope({
        targetPattern: newScopeTarget.trim(),
        assessmentMode: modeInput,
        consentText: newScopeConsent.trim(),
        scopeNotes: 'Phase 3 Network Intelligence diagnostic scope',
        ttlHours: 24,
      });
      setSelectedScopeId(res.scope.id);
      setTargetInput(res.scope.targetPattern);
      setActionSuccess(`Consent scope ${res.scope.id} granted for ${res.scope.targetPattern}.`);
      if (onRefreshData) await onRefreshData();
      await loadWorkspaceData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to grant consent scope.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunConnectivity = async (fullDiagnose: boolean) => {
    const scopeId = requireSignedInScope();
    if (!scopeId) return;
    const parsedPort = portInput.trim() ? Number(portInput) : undefined;
    const parsedTimeout = timeoutInput.trim() ? Number(timeoutInput) : 5000;
    const parsedProbes = probeCountInput.trim() ? Number(probeCountInput) : 4;

    setBusyAction(fullDiagnose ? 'full_diagnose' : 'connectivity');
    try {
      if (fullDiagnose) {
        const res = await api.runNetworkDiagnose({
          target: targetInput.trim(),
          port: parsedPort,
          probeCount: parsedProbes,
          permissionId: scopeId,
          mode: modeInput,
          timeoutMs: parsedTimeout,
        });
        setLatestConnectivity(res.connectivity);
        setLatestDns(res.dns);
        setLatestLatency(res.latency);
        setLatestFullHypotheses(res.hypotheses);
        setActionSuccess(`Full network diagnostic ${res.diagnosticSessionId} completed for ${res.connectivity.hostname}.`);
      } else {
        const res = await api.runNetworkConnectivity({
          target: targetInput.trim(),
          port: parsedPort,
          permissionId: scopeId,
          mode: modeInput,
          timeoutMs: parsedTimeout,
        });
        setLatestConnectivity(res.result);
        setLatestFullHypotheses([]);
        setActionSuccess(
          `Connectivity check ${res.result.id}: ${res.result.hostname}:${res.result.port} -> ${res.result.errorCategory}.`,
        );
      }
      if (onRefreshData) await onRefreshData();
      await loadWorkspaceData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Network connectivity probe failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunDns = async (e: FormEvent) => {
    e.preventDefault();
    const scopeId = requireSignedInScope();
    if (!scopeId) return;

    setBusyAction('dns');
    try {
      const res = await api.runNetworkDns({
        target: targetInput.trim(),
        permissionId: scopeId,
        mode: modeInput,
      });
      setLatestDns(res.result);
      setActionSuccess(`DNS diagnostic ${res.result.id} completed for ${res.result.hostname} in ${res.result.lookupMs}ms.`);
      if (onRefreshData) await onRefreshData();
      await loadWorkspaceData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'DNS diagnostic failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunLatency = async (e: FormEvent) => {
    e.preventDefault();
    const scopeId = requireSignedInScope();
    if (!scopeId) return;
    const parsedPort = portInput.trim() ? Number(portInput) : undefined;
    const parsedProbes = probeCountInput.trim() ? Number(probeCountInput) : 4;

    setBusyAction('latency');
    try {
      const res = await api.runNetworkLatency({
        target: targetInput.trim(),
        port: parsedPort,
        probeCount: parsedProbes,
        permissionId: scopeId,
        mode: modeInput,
        timeoutMs: 4000,
      });
      setLatestLatency(res.result);
      setActionSuccess(
        `Latency probe ${res.result.id} completed: ${res.result.successCount}/${res.result.probeCount} TCP probes succeeded (${res.result.qualityClass}).`,
      );
      if (onRefreshData) await onRefreshData();
      await loadWorkspaceData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Latency measurement failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleFirewallReview = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setActionSuccess(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    setBusyAction('firewall');
    try {
      const res = await api.reviewNetworkFirewall(firewallRulesText);
      setActionSuccess(`Firewall observation ${res.observation.id} recorded (${res.observation.staticFindings.length} finding(s)).`);
      await loadWorkspaceData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Firewall static review failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleUpdateFindingStatus = async (id: string, status: VerificationStatus) => {
    setActionError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.updateNetworkFindingStatus(id, status);
      await loadWorkspaceData();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to update finding status.');
    }
  };

  const uniqueHostnames = useMemo(() => {
    const set = new Set<string>();
    historyData?.diagnostics.forEach((d) => set.add(d.hostname));
    historyData?.dnsRecords.forEach((d) => set.add(d.hostname));
    historyData?.measurements.forEach((m) => set.add(m.hostname));
    return Array.from(set).sort();
  }, [historyData]);

  const renderScopeSelectorBar = () => (
    <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-xs font-semibold text-slate-200">Authorised Consent Scope & Target Controls</p>
          <p className="text-xs text-slate-400">
            Remote probes enforce SSRF filtering (blocking RFC1918/loopback/metadata IPs) and Engine 7 scope validation.
          </p>
        </div>
        <span className="font-mono text-xs text-slate-400 tabular-nums">
          Active Scopes: {activeScopes.length}
        </span>
      </div>

      {activeScopes.length === 0 ? (
        <form onSubmit={handleGrantScope} className="grid grid-cols-1 gap-2.5 sm:grid-cols-12 text-xs">
          <input
            type="text"
            required
            value={newScopeTarget}
            onChange={(e) => setNewScopeTarget(e.target.value)}
            placeholder="Authorised domain or public IP (e.g. example.com)"
            className="sm:col-span-4 rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 font-mono text-slate-100"
          />
          <input
            type="text"
            required
            value={newScopeConsent}
            onChange={(e) => setNewScopeConsent(e.target.value)}
            placeholder="Explicit consent confirmation"
            className="sm:col-span-6 rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-200"
          />
          <button
            type="submit"
            disabled={busyAction === 'grant_scope'}
            className="sm:col-span-2 rounded-lg bg-cyan-600 px-3 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {busyAction === 'grant_scope' ? 'Granting...' : 'Grant Scope'}
          </button>
        </form>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-12 text-xs">
          <div className="sm:col-span-5">
            <label className="block text-[11px] text-slate-400 mb-1">Active Consent Scope</label>
            <select
              value={selectedScopeId}
              onChange={(e) => {
                setSelectedScopeId(e.target.value);
                const found = activeScopes.find((s) => s.id === e.target.value);
                if (found) setTargetInput(found.targetPattern);
              }}
              className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
            >
              {activeScopes.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} — {s.targetPattern} ({s.assessmentMode})
                </option>
              ))}
            </select>
          </div>
          <div className="sm:col-span-4">
            <label className="block text-[11px] text-slate-400 mb-1">Authorised Target Host / URL / IP</label>
            <input
              type="text"
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="example.com or 93.184.216.34"
              className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 font-mono text-slate-100"
            />
          </div>
          <div className="sm:col-span-3">
            <label className="block text-[11px] text-slate-400 mb-1">Assessment Mode</label>
            <select
              value={modeInput}
              onChange={(e) => setModeInput(e.target.value as 'passive' | 'authorised_active')}
              className="w-full rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-slate-100"
            >
              <option value="passive">Passive (Default)</option>
              <option value="authorised_active">Authorised Active</option>
            </select>
          </div>
        </div>
      )}
    </div>
  );

  return (
    <div className="space-y-6">
      {/* 9-Tab Navigation Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
        <div role="tablist" aria-label="Network Intelligence Workspace Tabs" className="flex flex-wrap gap-1.5">
          {NETWORK_TABS.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-lg px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-cyan-600 text-white'
                    : 'border border-slate-800 bg-[#0F1624] text-slate-300 hover:bg-slate-800 hover:text-slate-100'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={loadWorkspaceData}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Refresh Telemetry
        </button>
      </div>

      {loadError && <StatusNotice kind="error" message={loadError} />}
      {actionError && <StatusNotice kind="error" message={actionError} />}
      {actionSuccess && <StatusNotice kind="success" message={actionSuccess} />}

      {/* TAB 1: OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* KPI Strip */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Host Environment</p>
              <p className="mt-1 font-display text-lg font-semibold text-slate-100">
                {statusData?.hostPlatform || 'Loading...'}
              </p>
              <p className="mt-1 font-mono text-xs text-slate-400 truncate">
                {statusData ? `${statusData.interfaceCount} active address bindings` : '—'}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Default Gateway & DNS</p>
              <p className="mt-1 font-display text-lg font-semibold text-slate-100 tabular-nums">
                {statusData?.gateway.status === 'available'
                  ? statusData.gateway.defaultGatewayIp
                  : statusData?.gateway.status === 'agent_required'
                    ? 'Agent Required'
                    : 'Unavailable'}
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                DNS Resolvers: {statusData?.dnsConfig.serverCount ?? 0} configured
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Diagnostics & Probes</p>
              <p className="mt-1 font-display text-lg font-semibold text-cyan-300 tabular-nums">
                {statusData
                  ? statusData.counts.diagnosticsRun + statusData.counts.measurementsRun + statusData.counts.dnsLookupsRun
                  : 0}
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                Conn: {statusData?.counts.diagnosticsRun ?? 0} · Lat: {statusData?.counts.measurementsRun ?? 0} · DNS:{' '}
                {statusData?.counts.dnsLookupsRun ?? 0}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Open Network Findings</p>
              <p className="mt-1 font-display text-lg font-semibold text-amber-300 tabular-nums">
                {statusData?.counts.openNetworkFindings ?? 0}
              </p>
              <p className="mt-1 text-xs text-slate-400">
                ICMP loss: Unavailable (never faked as 0%)
              </p>
            </div>
          </div>

          {/* Technical Boundaries */}
          {statusData && (
            <StatusNotice
              kind="info"
              message={statusData.technicalBoundaries[0] + ' ' + statusData.technicalBoundaries[3]}
            />
          )}

          {/* Universal Local Agent Connectors */}
          <Panel
            title="Universal Local Agent Connector Interface"
            subtitle="Read-only local OS inspection abstraction with explicit consent, permission gating, and honest capability boundaries"
          >
            {loadingBase && !statusData ? (
              <p className="text-xs text-slate-400">Loading connector status...</p>
            ) : !statusData ? (
              <EmptyState title="Status Unavailable" description="Backend network status did not load." />
            ) : (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                {statusData.agentConnectors.map((conn) => (
                  <div key={conn.platform} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display text-sm font-semibold text-slate-100 capitalize">
                        {conn.platform} Connector
                      </span>
                      <span
                        className={`font-medium whitespace-nowrap ${
                          conn.status === 'CONNECTED'
                            ? 'text-emerald-400'
                            : conn.status === 'LIMITED_LOCAL_RUNTIME'
                              ? 'text-cyan-300'
                              : 'text-amber-400'
                        }`}
                      >
                        {conn.status.replace(/_/g, ' ')}
                      </span>
                    </div>
                    <p className="text-slate-400 leading-relaxed">{conn.notes}</p>
                    <div className="border-t border-slate-800 pt-2 space-y-1 text-[11px]">
                      <p className="text-slate-300">
                        Auth: <span className="text-slate-400">{conn.authRequirement}</span>
                      </p>
                      <p className="text-slate-300">
                        Supported: <span className="text-emerald-300">{conn.supportedDiagnostics.length > 0 ? conn.supportedDiagnostics.join(', ') : 'None without local agent'}</span>
                      </p>
                      <p className="text-slate-300">
                        Unavailable / Requires Agent:{' '}
                        <span className="text-amber-300">{conn.unavailableDiagnostics.join('; ')}</span>
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          {/* 15 Network Intelligence Capabilities Status Matrix */}
          <Panel
            title="15 Network Intelligence Capabilities — Independent Status"
            subtitle="Transparent capability accounting separating live local/remote telemetry from agent-dependent features"
          >
            {!statusData ? (
              <p className="text-xs text-slate-400">Loading capability matrix...</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">#</th>
                      <th className="py-2 pr-3 font-medium">Capability</th>
                      <th className="py-2 pr-3 font-medium">Execution Mode</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 font-medium">Scope & Honest Limitation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {statusData.capabilities.map((cap) => (
                      <tr key={cap.id} className="hover:bg-slate-900/40">
                        <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">
                          {String(cap.number).padStart(2, '0')}
                        </td>
                        <td className="py-2.5 pr-3">
                          <p className="font-medium text-slate-100">{cap.name}</p>
                          <p className="text-slate-400">{cap.description}</p>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap">
                          {cap.executionMode}
                        </td>
                        <td className="py-2.5 pr-3">
                          <CapabilityStatusText status={cap.status} />
                        </td>
                        <td className="py-2.5 text-slate-300">{cap.limitation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 2: INTERFACES */}
      {activeTab === 'interfaces' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel
              title="Default Gateway Visibility"
              subtitle="Read-only host routing observation (distinguishes unavailable vs empty)"
            >
              {!interfacesData ? (
                <p className="text-xs text-slate-400">Loading gateway state...</p>
              ) : (
                <dl className="space-y-2.5 text-xs">
                  <div className="flex justify-between gap-4 border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Visibility Status</dt>
                    <dd
                      className={`font-medium ${
                        interfacesData.gateway.status === 'available'
                          ? 'text-emerald-400'
                          : 'text-amber-300'
                      }`}
                    >
                      {interfacesData.gateway.status}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Default Gateway IP</dt>
                    <dd className="font-mono text-slate-200 tabular-nums">
                      {interfacesData.gateway.defaultGatewayIp || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4 border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Egress Interface</dt>
                    <dd className="font-mono text-cyan-300">
                      {interfacesData.gateway.interfaceName || '—'}
                    </dd>
                  </div>
                  <div className="pt-1 text-slate-400">
                    {interfacesData.gateway.explanation} ({interfacesData.gateway.source})
                  </div>
                </dl>
              )}
            </Panel>

            <Panel
              title="Host DNS Resolver Configuration"
              subtitle="Configured system recursive resolvers with internal LAN IP privacy masking"
            >
              {!interfacesData ? (
                <p className="text-xs text-slate-400">Loading DNS configuration...</p>
              ) : interfacesData.dnsConfig.serversMaskedOrClassified.length === 0 ? (
                <EmptyState
                  title="No System DNS Resolvers Reported"
                  description={interfacesData.dnsConfig.privacyNote}
                />
              ) : (
                <div className="space-y-2.5 text-xs">
                  {interfacesData.dnsConfig.serversMaskedOrClassified.map((srv, idx) => (
                    <div
                      key={`${srv.displayValue}-${idx}`}
                      className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#090D16] px-3 py-2"
                    >
                      <span className="font-mono text-slate-200">{srv.displayValue}</span>
                      <span className="text-slate-400">
                        {srv.family} · {srv.classification.replace(/_/g, ' ')}
                      </span>
                    </div>
                  ))}
                  <p className="text-[11px] text-slate-400">{interfacesData.dnsConfig.privacyNote}</p>
                </div>
              )}
            </Panel>
          </div>

          <Panel
            title="Host Network Interface Inventory"
            subtitle={interfacesData?.explanation || 'Enumerated OS network interface bindings (IPv4 & IPv6)'}
          >
            {!interfacesData ? (
              <p className="text-xs text-slate-400">Loading interfaces...</p>
            ) : interfacesData.interfaces.length === 0 ? (
              <EmptyState
                title="Empty Interface Inventory"
                description="OS interface API returned zero active bindings in this environment."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Interface</th>
                      <th className="py-2 pr-3 font-medium">Type</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 pr-3 font-medium">Family</th>
                      <th className="py-2 pr-3 font-medium">Address</th>
                      <th className="py-2 pr-3 font-medium">CIDR</th>
                      <th className="py-2 pr-3 font-medium">Gateway</th>
                      <th className="py-2 font-medium text-right">Scope</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {interfacesData.interfaces.map((iface) => (
                      <tr key={iface.id} className="hover:bg-slate-900/40">
                        <td className="py-2.5 pr-3 font-mono text-cyan-300">{iface.interfaceName}</td>
                        <td className="py-2.5 pr-3 text-slate-300">{iface.interfaceType.replace(/_/g, ' ')}</td>
                        <td className="py-2.5 pr-3 text-emerald-400">{iface.operationalStatus}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-300">{iface.family}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-100 tabular-nums">{iface.address}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">{iface.cidr || iface.netmask}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-300 tabular-nums">{iface.gateway || '—'}</td>
                        <td className="py-2.5 text-right text-slate-300">{iface.scope.replace(/_/g, ' ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 3: CONNECTIVITY */}
      {activeTab === 'connectivity' && (
        <div className="space-y-6">
          <Panel
            title="Authorised Network Connectivity Diagnostics"
            subtitle="Measures DNS resolution, TCP handshake establishment, optional HTTP HEAD timing, and error classification"
          >
            <div className="space-y-4">
              {renderScopeSelectorBar()}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-12 text-xs items-end">
                <div className="sm:col-span-3">
                  <label className="block text-[11px] text-slate-400 mb-1">Target Port</label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={portInput}
                    onChange={(e) => setPortInput(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100 tabular-nums"
                  />
                </div>
                <div className="sm:col-span-3">
                  <label className="block text-[11px] text-slate-400 mb-1">Timeout (ms)</label>
                  <select
                    value={timeoutInput}
                    onChange={(e) => setTimeoutInput(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  >
                    <option value="2000">2000 ms</option>
                    <option value="5000">5000 ms</option>
                    <option value="8000">8000 ms</option>
                    <option value="12000">12000 ms</option>
                  </select>
                </div>
                <div className="sm:col-span-6 flex flex-wrap justify-end gap-2">
                  <button
                    type="button"
                    disabled={busyAction !== null}
                    onClick={() => handleRunConnectivity(false)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 font-semibold text-cyan-200 hover:bg-cyan-950/60 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Network className="h-3.5 w-3.5" />
                    {busyAction === 'connectivity' ? 'Checking...' : 'Check Connectivity'}
                  </button>
                  <button
                    type="button"
                    disabled={busyAction !== null}
                    onClick={() => handleRunConnectivity(true)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Activity className="h-3.5 w-3.5" />
                    {busyAction === 'full_diagnose' ? 'Running Full Diagnosis...' : 'Run Full Network Diagnosis'}
                  </button>
                </div>
              </div>
            </div>
          </Panel>

          {latestConnectivity ? (
            <Panel
              title={`Connectivity Diagnostic Result — ${latestConnectivity.hostname}:${latestConnectivity.port}`}
              subtitle={`Recorded ${formatUtcTime(latestConnectivity.checkedAt)} · Evidence ${latestConnectivity.evidenceId || 'None'}`}
            >
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4 text-xs">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Reachability & Error Class</p>
                  <p
                    className={`mt-1 font-display text-base font-semibold ${
                      latestConnectivity.available ? 'text-emerald-400' : 'text-rose-400'
                    }`}
                  >
                    {latestConnectivity.errorCategory}
                  </p>
                  <p className="mt-1 text-slate-400">
                    {latestConnectivity.available ? 'TCP connection succeeded' : latestConnectivity.errorMessage || 'Unreachable'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">DNS Resolution</p>
                  <p className="mt-1 font-mono text-base font-semibold text-slate-100 tabular-nums">
                    {latestConnectivity.dnsMs ?? '—'} ms
                  </p>
                  <p className="mt-1 font-mono text-slate-400 truncate">
                    {latestConnectivity.resolvedIps.join(', ') || latestConnectivity.dnsStatus}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">TCP Handshake Time</p>
                  <p className="mt-1 font-mono text-base font-semibold text-cyan-300 tabular-nums">
                    {latestConnectivity.tcpConnectMs ?? '—'} ms
                  </p>
                  <p className="mt-1 text-slate-400">
                    Timeout limit: {latestConnectivity.timeoutMs} ms
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">HTTP/HTTPS HEAD Probe</p>
                  <p className="mt-1 font-mono text-base font-semibold text-slate-100 tabular-nums">
                    {latestConnectivity.httpStatus ?? 'N/A'}
                  </p>
                  <p className="mt-1 text-slate-400 tabular-nums">
                    Response Time: {latestConnectivity.responseMs ?? '—'} ms
                  </p>
                </div>
              </div>

              {latestFullHypotheses.length > 0 && (
                <div className="mt-5 border-t border-slate-800 pt-4 space-y-2.5 text-xs">
                  <p className="font-semibold text-slate-200">Correlated Network Reasoning Hypotheses</p>
                  {latestFullHypotheses.map((h, i) => (
                    <div key={i} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-cyan-300">
                          {h.evidenceBasis === 'confirmed_observation' ? 'Confirmed Observation' : 'Possible Cause'}
                        </span>
                        <ConfidenceText confidence={h.confidence} score={h.confidenceScore} />
                      </div>
                      <p className="text-slate-100">{h.statement}</p>
                      <p className="text-slate-400">Facts: {h.supportingFacts.join(' · ')}</p>
                      <p className="text-amber-300/90 text-[11px]">Limitation: {h.limitations}</p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          ) : (
            <EmptyState
              title="No Connectivity Check Executed Yet"
              description="Grant or select an authorised scope above and run Check Connectivity or Full Network Diagnosis."
            />
          )}
        </div>
      )}

      {/* TAB 4: DNS DIAGNOSTICS */}
      {activeTab === 'dns' && (
        <div className="space-y-6">
          <Panel
            title="DNS Resolution Diagnostics (Division 5 Integration)"
            subtitle="Inspects A, AAAA, MX, NS, TXT, CAA, SPF, and DMARC records with timing, failure analysis, and recommendations"
          >
            <form onSubmit={handleRunDns} className="space-y-4">
              {renderScopeSelectorBar()}
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={busyAction !== null}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <Globe className="h-3.5 w-3.5" />
                  {busyAction === 'dns' ? 'Resolving DNS Records...' : 'Run DNS Diagnostics'}
                </button>
              </div>
            </form>
          </Panel>

          {latestDns ? (
            <Panel
              title={`DNS Record Diagnostic — ${latestDns.hostname}`}
              subtitle={`Lookup Duration: ${latestDns.lookupMs} ms · Checked ${formatUtcTime(latestDns.checkedAt)} · Evidence ${latestDns.evidenceId || 'None'}`}
            >
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Record</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 pr-3 font-medium">Observed Values / Meaning</th>
                      <th className="py-2 font-medium">Configuration Concern</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {latestDns.interpretations.map((item) => (
                      <tr key={item.recordType} className="hover:bg-slate-900/40">
                        <td className="py-2.5 pr-3 font-mono text-cyan-300 font-semibold">{item.recordType}</td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`font-medium ${
                              item.status === 'observed'
                                ? 'text-emerald-400'
                                : item.status === 'error'
                                  ? 'text-rose-400'
                                  : 'text-amber-300'
                            }`}
                          >
                            {item.status}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3">
                          <p className="font-mono text-[11px] text-slate-200 break-all">
                            {Array.isArray(item.evidence)
                              ? item.evidence.length > 0
                                ? item.evidence.map((e) => (typeof e === 'string' ? e : JSON.stringify(e))).join(', ')
                                : 'None'
                              : JSON.stringify(item.evidence)}
                          </p>
                          <p className="text-slate-400 mt-0.5">{item.meaning}</p>
                        </td>
                        <td className="py-2.5 text-slate-300">{item.concern || 'No issue observed'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {latestDns.recommendations.length > 0 && (
                <div className="mt-4 rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs space-y-1">
                  <p className="font-semibold text-slate-200">DNS Hardening Recommendations</p>
                  <ul className="list-disc pl-4 space-y-1 text-slate-300">
                    {latestDns.recommendations.map((rec) => (
                      <li key={rec}>{rec}</li>
                    ))}
                  </ul>
                </div>
              )}
            </Panel>
          ) : (
            <EmptyState
              title="No DNS Diagnostic Selected"
              description="Run a DNS diagnostic above to examine multi-record DNS responses and configuration interpretations."
            />
          )}
        </div>
      )}

      {/* TAB 5: LATENCY AND QUALITY */}
      {activeTab === 'latency' && (
        <div className="space-y-6">
          <Panel
            title="TCP Latency, Jitter & Connection Quality Measurement"
            subtitle="Bounded multi-probe TCP handshake timing. Raw ICMP packet loss is reported honestly when unavailable."
          >
            <form onSubmit={handleRunLatency} className="space-y-4">
              {renderScopeSelectorBar()}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-12 text-xs items-end">
                <div className="sm:col-span-3">
                  <label className="block text-[11px] text-slate-400 mb-1">Target Port</label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={portInput}
                    onChange={(e) => setPortInput(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100 tabular-nums"
                  />
                </div>
                <div className="sm:col-span-3">
                  <label className="block text-[11px] text-slate-400 mb-1">Bounded Probe Count (2–6)</label>
                  <select
                    value={probeCountInput}
                    onChange={(e) => setProbeCountInput(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                  >
                    <option value="2">2 probes</option>
                    <option value="4">4 probes (Default)</option>
                    <option value="6">6 probes</option>
                  </select>
                </div>
                <div className="sm:col-span-6 flex justify-end">
                  <button
                    type="submit"
                    disabled={busyAction !== null}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Wifi className="h-3.5 w-3.5" />
                    {busyAction === 'latency' ? 'Measuring RTT...' : 'Measure Latency & Jitter'}
                  </button>
                </div>
              </div>
            </form>
          </Panel>

          {latestLatency ? (
            <Panel
              title={`Latency & Quality Telemetry — ${latestLatency.hostname}:${latestLatency.port}`}
              subtitle={`${latestLatency.probeMethod} · Measured ${formatUtcTime(latestLatency.measuredAt)}`}
            >
              <div className="grid grid-cols-2 gap-4 lg:grid-cols-5 text-xs mb-4">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Quality Grade</p>
                  <p className="mt-1 font-display text-lg font-semibold text-cyan-300">
                    {latestLatency.qualityClass}
                  </p>
                  <p className="mt-1 text-slate-400 tabular-nums">
                    {latestLatency.successCount}/{latestLatency.probeCount} succeeded
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Average RTT</p>
                  <p className="mt-1 font-mono text-lg font-semibold text-slate-100 tabular-nums">
                    {latestLatency.avgMs !== null ? `${latestLatency.avgMs} ms` : 'Unavailable'}
                  </p>
                  <p className="mt-1 font-mono text-slate-400 tabular-nums">
                    Min {latestLatency.minMs ?? '—'} / Max {latestLatency.maxMs ?? '—'} ms
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">Estimated Jitter</p>
                  <p className="mt-1 font-mono text-lg font-semibold text-slate-100 tabular-nums">
                    {latestLatency.jitterMs !== null ? `${latestLatency.jitterMs} ms` : 'Unavailable'}
                  </p>
                  <p className="mt-1 text-slate-400">Mean sample delta</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5">
                  <p className="text-slate-400">TCP Probe Drop Rate</p>
                  <p className="mt-1 font-mono text-lg font-semibold text-slate-100 tabular-nums">
                    {latestLatency.tcpFailureRatePercent}%
                  </p>
                  <p className="mt-1 text-slate-400 tabular-nums">
                    Failed probes: {latestLatency.tcpFailedProbeCount}
                  </p>
                </div>
                <div className="rounded-lg border border-amber-500/30 bg-amber-950/15 p-3.5">
                  <p className="text-amber-300 font-medium">ICMP Packet Loss</p>
                  <p className="mt-1 font-display text-lg font-semibold text-amber-200">
                    Unavailable
                  </p>
                  <p className="mt-1 text-[11px] text-amber-300/90">
                    Never fabricated as 0%
                  </p>
                </div>
              </div>

              <StatusNotice kind="warning" message={latestLatency.packetLossNote} />

              <div className="mt-4 rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs">
                <p className="font-medium text-slate-200 mb-2">Individual Probe RTT Samples (ms)</p>
                {latestLatency.samplesMs.length === 0 ? (
                  <p className="text-slate-400">No probes completed successfully.</p>
                ) : (
                  <div className="flex flex-wrap gap-3 font-mono text-cyan-300 tabular-nums">
                    {latestLatency.samplesMs.map((s, idx) => (
                      <span key={idx}>
                        Probe {idx + 1}: {s} ms
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </Panel>
          ) : (
            <EmptyState
              title="No Latency Measurement Recorded Yet"
              description="Run Measure Latency & Jitter above to collect bounded TCP handshake RTT samples."
            />
          )}
        </div>
      )}

      {/* TAB 6: FIREWALL INTELLIGENCE */}
      {activeTab === 'firewall' && (
        <div className="space-y-6">
          <StatusNotice
            kind="warning"
            message={
              firewallData?.current.effectiveProtectionDisclaimer ||
              'Firewall "enabled" status alone does not verify effective inbound/outbound protection without rule inspection.'
            }
          />

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <Panel
              className="lg:col-span-5"
              title="Local OS Firewall Connector Status"
              subtitle="Read-only inspection via Universal Local Agent Connector"
            >
              {!firewallData ? (
                <p className="text-xs text-slate-400">Checking local OS connector...</p>
              ) : (
                <div className="space-y-3 text-xs">
                  <div className="flex justify-between gap-3 border-b border-slate-800 pb-2">
                    <span className="text-slate-400">Host Platform</span>
                    <span className="font-mono text-slate-200">{firewallData.current.platform}</span>
                  </div>
                  <div className="flex justify-between gap-3 border-b border-slate-800 pb-2">
                    <span className="text-slate-400">Live Firewall State</span>
                    <span className="font-medium text-amber-300">{firewallData.current.firewallStatus}</span>
                  </div>
                  <div className="space-y-1 text-slate-300">
                    <p className="font-medium text-slate-200">Boundary Limitations</p>
                    <ul className="list-disc pl-4 space-y-1 text-slate-400">
                      {firewallData.current.limitations.map((lim, i) => (
                        <li key={i}>{lim}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </Panel>

            <Panel
              className="lg:col-span-7"
              title="Read-Only Firewall Rule Configuration Reviewer"
              subtitle="Paste exported UFW, iptables, or Security Group rules for static exposure & default-policy audit"
              action={
                <button
                  type="button"
                  onClick={() => {
                    setFirewallRulesText(DEMO_UFW_SAMPLE);
                    setIsDemoFirewallText(true);
                  }}
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-amber-300 hover:bg-slate-800 whitespace-nowrap shrink-0"
                >
                  Load Sample Rules (DEMO DATA)
                </button>
              }
            >
              <form onSubmit={handleFirewallReview} className="space-y-3 text-xs">
                {isDemoFirewallText && (
                  <p className="text-amber-300 font-medium">
                    DEMO DATA — Sample UFW ruleset preloaded for static rule evaluation demonstration. Replace with your real exported firewall output.
                  </p>
                )}
                <textarea
                  rows={6}
                  value={firewallRulesText}
                  onChange={(e) => {
                    setFirewallRulesText(e.target.value);
                    setIsDemoFirewallText(false);
                  }}
                  className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={busyAction === 'firewall'}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Shield className="h-3.5 w-3.5" />
                    {busyAction === 'firewall' ? 'Inspecting Rules...' : 'Inspect Firewall Rules (Read-Only)'}
                  </button>
                </div>
              </form>
            </Panel>
          </div>

          <Panel
            title={`Persisted Firewall Observations (${firewallData?.observations.length ?? 0})`}
            subtitle="Read-only firewall posture observations and rule inconsistencies stored in SQLite"
          >
            {!firewallData || firewallData.observations.length === 0 ? (
              <EmptyState
                title="No Firewall Observations Yet"
                description="Submit exported firewall rules above or query the local agent connector."
              />
            ) : (
              <div className="space-y-3 text-xs">
                {firewallData.observations.map((obs) => (
                  <div key={obs.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-cyan-300">
                        {obs.id} · {obs.source} · status={obs.firewallStatus}
                      </span>
                      <span className="font-mono text-slate-400 tabular-nums">{formatUtcTime(obs.observedAt)}</span>
                    </div>
                    {obs.staticAnalysisSummary && <p className="text-slate-200">{obs.staticAnalysisSummary}</p>}
                    {obs.inconsistencies.map((inc, idx) => (
                      <p key={idx} className="text-amber-300 font-medium">
                        Inconsistency: {inc}
                      </p>
                    ))}
                    {obs.staticFindings.map((sf, idx) => (
                      <div key={idx} className="border-t border-slate-800 pt-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-slate-100">{sf.title}</span>
                          <SeverityText severity={sf.severity} />
                        </div>
                        <p className="font-mono text-[11px] text-amber-200 mt-1">{sf.evidenceLine}</p>
                        <p className="text-slate-400 mt-1">{sf.remediation}</p>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 7: FINDINGS */}
      {activeTab === 'findings' && (
        <Panel
          title={`Network Intelligence Findings (${findings.length})`}
          subtitle="Distinguishes observed network conditions and configuration concerns from confirmed vulnerabilities"
          action={
            <select
              value={findingsSeverity}
              onChange={(e) => setFindingsSeverity(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs text-slate-200"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFORMATIONAL">Informational</option>
            </select>
          }
        >
          {findings.length === 0 ? (
            <EmptyState
              title="No Network Findings Recorded"
              description="Run connectivity, DNS, latency, or static firewall inspections to generate evidence-backed findings."
            />
          ) : (
            <div className="space-y-3 text-xs">
              {findings.map((f) => (
                <div key={f.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-cyan-300">{f.id}</span>
                      <span className="text-slate-500">·</span>
                      <span className="font-mono text-slate-200">{f.affectedAssetOrInterface}</span>
                      <span className="text-slate-500">·</span>
                      <span className="text-amber-300">{f.category.replace(/_/g, ' ')}</span>
                    </div>
                    <div className="flex items-center gap-3">
                      <SeverityText severity={f.severity} />
                      <ConfidenceText confidence={f.confidence} score={f.confidenceScore} />
                      <span className="font-mono text-slate-300 tabular-nums">Risk {f.riskScore}</span>
                    </div>
                  </div>
                  <p className="font-medium text-slate-100">{f.observedResult}</p>
                  <p className="text-slate-300">Impact: {f.potentialImpact}</p>
                  <p className="text-slate-400">Remediation: {f.recommendedRemediation}</p>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-2">
                    <span className="text-[11px] text-slate-400">
                      Method: {f.detectionMethod} · Status: {f.verificationStatus} · {formatUtcTime(f.createdAt)}
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {(['verified_present', 'remediated', 'false_positive'] as VerificationStatus[]).map((st) => (
                        <button
                          key={st}
                          type="button"
                          onClick={() => handleUpdateFindingStatus(f.id, st)}
                          className={`rounded px-2.5 py-1 text-[11px] font-medium border transition-colors whitespace-nowrap shrink-0 ${
                            f.verificationStatus === st
                              ? 'border-cyan-500 bg-cyan-600/20 text-cyan-200'
                              : 'border-slate-700 text-slate-300 hover:bg-slate-800'
                          }`}
                        >
                          {st.replace(/_/g, ' ')}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {/* TAB 8: HISTORY */}
      {activeTab === 'history' && (
        <div className="space-y-6">
          <Panel
            title={`Network Availability & Diagnostic History (${historyData?.availabilityHistory.length ?? 0})`}
            subtitle="Chronological log of connectivity checks, latency probes, and DNS lookups persisted in SQLite"
          >
            {!historyData || historyData.availabilityHistory.length === 0 ? (
              <EmptyState
                title="No Diagnostic History Recorded"
                description="Run a connectivity check, latency probe, or DNS lookup to populate availability history."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Timestamp</th>
                      <th className="py-2 pr-3 font-medium">Target</th>
                      <th className="py-2 pr-3 font-medium">Check Type</th>
                      <th className="py-2 pr-3 font-medium">Availability</th>
                      <th className="py-2 pr-3 font-medium">Latency</th>
                      <th className="py-2 font-medium">Outcome Classification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {historyData.availabilityHistory.map((row) => (
                      <tr key={row.id} className="hover:bg-slate-900/40">
                        <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                          {formatUtcTime(row.checkedAt)}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-cyan-300">{row.target}</td>
                        <td className="py-2.5 pr-3 text-slate-300">{row.checkType.replace(/_/g, ' ')}</td>
                        <td className="py-2.5 pr-3">
                          <span className={row.available ? 'text-emerald-400 font-medium' : 'text-rose-400 font-medium'}>
                            {row.available ? 'Available' : 'Unreachable'}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-200 tabular-nums">
                          {row.latencyMs !== null ? `${row.latencyMs} ms` : '—'}
                        </td>
                        <td className="py-2.5 font-mono text-slate-300">{row.errorCategory}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel
            title={`Measurement & DNS History (${historyData?.measurements.length ?? 0} Latency · ${historyData?.dnsRecords.length ?? 0} DNS)`}
            subtitle="Detailed RTT sample statistics and DNS record lookup history"
          >
            {!historyData || (historyData.measurements.length === 0 && historyData.dnsRecords.length === 0) ? (
              <EmptyState
                title="No Measurement or DNS Records Yet"
                description="Measurement quality metrics and DNS diagnostics will appear here after execution."
              />
            ) : (
              <div className="space-y-3 text-xs">
                {historyData.measurements.map((m) => (
                  <div key={m.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <span className="font-mono text-cyan-300 mr-2">{m.id}</span>
                      <span className="font-mono text-slate-100">{m.hostname}:{m.port}</span>
                      <p className="text-slate-400 mt-1 tabular-nums">
                        Avg {m.avgMs ?? '—'}ms · Min {m.minMs ?? '—'}ms · Max {m.maxMs ?? '—'}ms · Jitter {m.jitterMs ?? '—'}ms · TCP Drops {m.tcpFailureRatePercent}% · ICMP loss: Unavailable
                      </p>
                    </div>
                    <div className="text-right">
                      <span className="font-semibold text-cyan-300">{m.qualityClass}</span>
                      <p className="font-mono text-slate-400 tabular-nums">{formatUtcTime(m.measuredAt)}</p>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 9: REPORTS */}
      {activeTab === 'reports' && (
        <Panel
          title="12-Section Network Intelligence Report"
          subtitle="Evidence-backed infrastructure and network health report exportable in PDF, JSON, and CSV formats"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!reportData}
                onClick={() => {
                  if (!reportData) return;
                  const doc = buildNetworkReportPdf(reportData);
                  doc.save(`em-sentinel-network-report-${reportData.reportId.toLowerCase()}.pdf`);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" /> Download PDF Report
              </button>
              <a
                href={`/api/network/reports/export.json?target=${encodeURIComponent(reportTargetFilter)}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                JSON
              </a>
              <a
                href={`/api/network/reports/export.csv?target=${encodeURIComponent(reportTargetFilter)}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                CSV
              </a>
            </div>
          }
        >
          <div className="mb-5">
            <label htmlFor="net-report-filter" className="block text-xs font-medium text-slate-300">
              Filter Report by Target Hostname
            </label>
            <select
              id="net-report-filter"
              value={reportTargetFilter}
              onChange={(e) => setReportTargetFilter(e.target.value)}
              className="mt-1.5 w-full max-w-md rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs text-slate-100"
            >
              <option value="ALL">All Network Targets & Host Telemetry</option>
              {uniqueHostnames.map((h) => (
                <option key={h} value={h}>
                  {h}
                </option>
              ))}
            </select>
          </div>

          {!reportData ? (
            <p className="text-xs text-slate-400">Building Network Intelligence report...</p>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="font-display text-base font-semibold text-slate-100">
                    Network Health & Risk Report {reportData.reportId}
                  </h3>
                  <p className="text-slate-400 mt-0.5 tabular-nums">
                    Generated {formatUtcTime(reportData.assessmentTimestamp)} · Scope Filter: {reportData.assessmentScope.targetFilter} · Active Scopes:{' '}
                    {reportData.assessmentScope.totalPermissionsEvaluated}
                  </p>
                </div>
                <div className="font-mono text-slate-300 tabular-nums">
                  Crit {reportData.riskAssessment.severityDistribution.CRITICAL} · High{' '}
                  {reportData.riskAssessment.severityDistribution.HIGH} · Med{' '}
                  {reportData.riskAssessment.severityDistribution.MEDIUM} · Low{' '}
                  {reportData.riskAssessment.severityDistribution.LOW}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                  <p className="font-semibold text-slate-200 flex items-center gap-1.5">
                    <HardDrive className="h-3.5 w-3.5 text-cyan-400" /> Host & Gateway
                  </p>
                  <p className="text-slate-300">{reportData.interfaceObservations.hostPlatform}</p>
                  <p className="text-slate-400 tabular-nums">
                    Interfaces: {reportData.interfaceObservations.interfaces.length} · Gateway:{' '}
                    {reportData.interfaceObservations.gateway.defaultGatewayIp || reportData.interfaceObservations.gateway.status}
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                  <p className="font-semibold text-slate-200 flex items-center gap-1.5">
                    <History className="h-3.5 w-3.5 text-cyan-400" /> Connectivity & Latency
                  </p>
                  <p className="text-slate-300 tabular-nums">
                    Connectivity Checks: {reportData.connectivityResults.length} · Latency Runs:{' '}
                    {reportData.latencyMeasurements.length}
                  </p>
                  <p className="text-amber-300">ICMP Packet Loss: Unavailable</p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                  <p className="font-semibold text-slate-200 flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5 text-amber-400" /> Risk & Evidence
                  </p>
                  <p className="text-slate-300 tabular-nums">
                    Max Risk: {reportData.riskAssessment.maxRiskScore} · Open Findings:{' '}
                    {reportData.riskAssessment.openNetworkFindingsCount}
                  </p>
                  <p className="text-slate-400 tabular-nums">
                    SHA-256 Evidence Items: {reportData.evidenceReferences.length}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                  <p className="font-semibold text-slate-200">
                    Prioritized Recommendations ({reportData.recommendations.length})
                  </p>
                  {reportData.recommendations.length === 0 ? (
                    <p className="text-slate-400">No remediation actions queued for this scope.</p>
                  ) : (
                    <ul className="space-y-1.5 text-slate-300">
                      {reportData.recommendations.slice(0, 8).map((rec, i) => (
                        <li key={i}>
                          <span className="font-mono text-cyan-300 mr-1.5">{rec.priority}</span>
                          <span className="font-medium text-slate-100">{rec.area}:</span> {rec.action}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                  <p className="font-semibold text-slate-200">Technical Limitations & Packet-Loss Disclosure</p>
                  <ul className="list-disc pl-4 space-y-1 text-slate-400">
                    <li>{reportData.packetLossStatus.explanation}</li>
                    {reportData.technicalLimitations.map((lim) => (
                      <li key={lim}>{lim}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}
