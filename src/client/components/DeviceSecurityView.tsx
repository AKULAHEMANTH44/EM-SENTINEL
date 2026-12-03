import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { jsPDF } from 'jspdf';
import {
  Archive,
  CheckCircle2,
  Download,
  HardDrive,
  KeyRound,
  Lock,
  Play,
  RefreshCw,
  Search,
  Terminal,
  Unplug,
  XCircle,
} from 'lucide-react';
import { api, hasAuthToken, type AuthUser } from '../api';
import type {
  DeviceAssessmentRecord,
  DeviceFindingRecord,
  DeviceHealthObservation,
  DeviceInventoryRecord,
  DeviceOperationId,
  DeviceProcessObservation,
  DeviceSecurityPostureRecord,
  DeviceSecurityReport,
  DeviceSoftwareItem,
  DeviceStartupObservation,
  DeviceStatusSummary,
  EvidenceItemRecord,
  LocalAgentAuditEventRecord,
  LocalAgentPairingRecord,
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

export type DeviceTabId =
  | 'overview'
  | 'agent'
  | 'inventory'
  | 'processes'
  | 'software'
  | 'startup'
  | 'posture'
  | 'health'
  | 'findings'
  | 'evidence'
  | 'history'
  | 'reports';

export const DEVICE_TABS: Array<{ id: DeviceTabId; label: string }> = [
  { id: 'overview', label: 'Overview' },
  { id: 'agent', label: 'Local Agent' },
  { id: 'inventory', label: 'Device Inventory' },
  { id: 'processes', label: 'Running Processes' },
  { id: 'software', label: 'Installed Software' },
  { id: 'startup', label: 'Startup Intelligence' },
  { id: 'posture', label: 'Security Posture' },
  { id: 'health', label: 'Device Health' },
  { id: 'findings', label: 'Findings' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'history', label: 'History' },
  { id: 'reports', label: 'Reports' },
];

const DEFAULT_AGENT_OPS: DeviceOperationId[] = [
  'device.inventory.read',
  'device.processes.read',
  'device.software.read',
  'device.startup.read',
  'device.security_posture.read',
  'device.health.read',
];

function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return 'Unavailable';
  if (bytes < 1024) return `${bytes} B`;
  const gb = bytes / (1024 ** 3);
  if (gb >= 1) return `${gb.toFixed(1)} GB`;
  const mb = bytes / (1024 ** 2);
  return `${mb.toFixed(0)} MB`;
}

function formatDurationSeconds(sec: number | null | undefined): string {
  if (sec === null || sec === undefined || !Number.isFinite(sec)) return 'Unavailable';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

export function triggerTextDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function buildDeviceReportPdf(report: DeviceSecurityReport): jsPDF {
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
  doc.text('EM-SENTINEL Device Security & Endpoint Intelligence Report', 40, y);
  y += 22;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  addWrapped(`Report ID: ${report.reportId} | Generated: ${report.generatedAt}`);
  addWrapped(`Assessment ID: ${report.assessmentId ?? 'None recorded'}`);
  y += 6;

  addHeading('1. Assessment Scope & Consent');
  addWrapped(
    `Device ID: ${report.assessmentScope.deviceId} | Platform: ${report.assessmentScope.platform} | Permission Scope: ${
      report.assessmentScope.permissionId ?? 'Unscoped'
    } | Consent Enforced: ${report.assessmentScope.consentEnforced ? 'Yes' : 'No'}`,
  );
  addWrapped(
    `Approved Operations (${report.assessmentScope.approvedOperations.length}): ${
      report.assessmentScope.approvedOperations.join(', ') || 'None'
    }`,
  );
  y += 6;

  addHeading('2. Device Information & 3. Operating System Details');
  addWrapped(
    `Label: ${report.deviceInformation.deviceLabel} | Hostname: ${report.deviceInformation.hostname} | Pairing: ${report.deviceInformation.pairingStatus}`,
  );
  addWrapped(
    `OS: ${report.operatingSystemDetails.osName} ${report.operatingSystemDetails.osVersion} (Build ${report.operatingSystemDetails.osBuild}) | Arch: ${report.operatingSystemDetails.architecture}`,
  );
  addWrapped(
    `Uptime: ${formatDurationSeconds(report.operatingSystemDetails.uptimeSeconds)} | Support Note: ${report.operatingSystemDetails.supportNote}`,
  );
  y += 6;

  addHeading('4. Hardware Inventory');
  addWrapped(
    `CPU: ${report.hardwareInventory.processorModel ?? 'Unavailable'} (${report.hardwareInventory.processorCores ?? 'N/A'} cores) | RAM: ${formatBytes(
      report.hardwareInventory.memoryUsedBytes,
    )} / ${formatBytes(report.hardwareInventory.memoryTotalBytes)} (${report.hardwareInventory.memoryUsagePercent ?? 'N/A'}%)`,
  );
  for (const vol of report.hardwareInventory.storageVolumes.slice(0, 8)) {
    addWrapped(
      `- Volume ${vol.volume} (${vol.fileSystem ?? 'N/A'}): Free ${formatBytes(vol.freeBytes)} / Total ${formatBytes(
        vol.capacityBytes,
      )} (${vol.usagePercent ?? 'N/A'}% used)`,
    );
  }
  y += 6;

  addHeading(
    `5. Software (${report.softwareInventory.length}), 6. Processes (${report.processObservations.length}) & 7. Startup (${report.startupObservations.length})`,
  );
  addWrapped(
    `Installed Software Items: ${report.softwareInventory.length} | Running Processes Recorded (no CLI args): ${
      report.processObservations.length
    } | Startup Entries: ${report.startupObservations.length}`,
  );
  for (const st of report.startupObservations.slice(0, 8)) {
    addWrapped(
      `- Startup [${st.classification}] ${st.itemName} (${st.sourceType}, sig=${st.signatureStatus}): ${st.executablePath ?? 'Path unavailable'}`,
    );
  }
  y += 6;

  addHeading('8. Security Posture & 9. Device Health');
  if (report.securityPosture) {
    const p = report.securityPosture;
    addWrapped(
      `Defender: ${p.defenderStatus} | Real-Time: ${p.realtimeProtection} | Secure Boot: ${p.secureBootStatus} | UAC: ${p.uacStatus.status}`,
    );
    addWrapped(
      `Firewall Profiles: ${
        p.firewallProfiles.map((fp) => `${fp.profile}=${fp.enabled ?? fp.status}`).join(', ') || 'Unavailable'
      }`,
    );
    addWrapped(
      `BitLocker: ${
        p.bitlockerVolumes.map((bv) => `${bv.mountPoint}=${bv.protectionStatus}`).join(', ') || 'Unavailable'
      } | Last Hotfix: ${p.windowsUpdateStatus.lastHotfixId ?? 'Unavailable'}`,
    );
  } else {
    addWrapped('No security posture observation recorded.');
  }
  if (report.deviceHealth) {
    const h = report.deviceHealth;
    addWrapped(
      `Health Telemetry: CPU=${h.cpuUtilizationPercent ?? 'N/A'}% | RAM=${h.memoryUtilizationPercent ?? 'N/A'}% | Max Disk=${
        h.storageMaxUtilizationPercent ?? 'N/A'
      }% | Note: ${h.distinctionNote}`,
    );
  }
  y += 6;

  addHeading(`10. Device Findings (${report.findings.length}) & 11. Risk Assessment`);
  const dist = report.riskAssessment.severityDistribution;
  addWrapped(
    `Highest Severity: ${report.riskAssessment.highestSeverity} | Max Risk: ${report.riskAssessment.maxRiskScore} | Open: ${report.riskAssessment.openFindingsCount}`,
  );
  addWrapped(
    `Distribution: Critical=${dist.CRITICAL}, High=${dist.HIGH}, Medium=${dist.MEDIUM}, Low=${dist.LOW}, Info=${dist.INFORMATIONAL}`,
  );
  for (const f of report.findings.slice(0, 15)) {
    addWrapped(
      `- [${f.severity}] ${f.id}: ${f.observation} (Risk ${f.riskScore}, Confidence ${f.confidence}) | Remediation: ${f.recommendedRemediation}`,
    );
  }
  y += 6;

  addHeading(`12. Evidence References (${report.evidenceReferences.length})`);
  for (const ev of report.evidenceReferences.slice(0, 10)) {
    addWrapped(`- ${ev.evidenceId} (${ev.artifactType}) SHA-256: ${ev.sha256Hash}`);
  }
  y += 6;

  addHeading(`13. Prioritized Recommendations (${report.recommendations.length})`);
  for (const rec of report.recommendations) {
    addWrapped(`${rec.priority} [${rec.severity}] ${rec.area}: ${rec.title} — ${rec.action}`);
  }
  y += 6;

  addHeading('14. Collection Limitations');
  for (const lim of report.collectionLimitations) {
    addWrapped(`- ${lim}`);
  }

  return doc;
}

export function DeviceSecurityView({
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
  initialTab?: DeviceTabId;
}) {
  const [activeTab, setActiveTab] = useState<DeviceTabId>(initialTab);
  const [statusData, setStatusData] = useState<DeviceStatusSummary | null>(null);
  const [agentStatus, setAgentStatus] = useState<{
    agentConnected: boolean;
    agentAuthenticated: boolean;
    activePairing: LocalAgentPairingRecord | null;
    pairings: LocalAgentPairingRecord[];
    auditEvents: LocalAgentAuditEventRecord[];
  } | null>(null);

  const [inventory, setInventory] = useState<DeviceInventoryRecord | null>(null);
  const [processes, setProcesses] = useState<DeviceProcessObservation[]>([]);
  const [processLimit, setProcessLimit] = useState<number>(100);
  const [processSearch, setProcessSearch] = useState<string>('');

  const [software, setSoftware] = useState<DeviceSoftwareItem[]>([]);
  const [softwareLimit, setSoftwareLimit] = useState<number>(200);
  const [softwareSearch, setSoftwareSearch] = useState<string>('');

  const [startup, setStartup] = useState<DeviceStartupObservation[]>([]);
  const [posture, setPosture] = useState<DeviceSecurityPostureRecord | null>(null);
  const [healthState, setHealthState] = useState<{
    latest: DeviceHealthObservation | null;
    history: DeviceHealthObservation[];
  }>({ latest: null, history: [] });

  const [findings, setFindings] = useState<DeviceFindingRecord[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  const [evidenceItems, setEvidenceItems] = useState<EvidenceItemRecord[]>([]);
  const [evidenceVerification, setEvidenceVerification] = useState<Record<string, { valid: boolean; checkedAt: string }>>({});

  const [historyData, setHistoryData] = useState<{
    assessments: DeviceAssessmentRecord[];
    healthHistory: DeviceHealthObservation[];
    auditEvents: LocalAgentAuditEventRecord[];
    softwareSnapshots: Array<{ assessmentId: string; deviceId: string; itemCount: number; observedAt: string }>;
  } | null>(null);

  const [report, setReport] = useState<DeviceSecurityReport | null>(null);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>('');

  const [loading, setLoading] = useState<boolean>(false);
  const [actionBusy, setActionBusy] = useState<boolean>(false);
  const [notice, setNotice] = useState<{ kind: 'error' | 'success' | 'info' | 'warning'; message: string } | null>(null);

  // Local Agent Pairing Form
  const [deviceLabel, setDeviceLabel] = useState('WORKSTATION-WIN11-01');
  const [agentUrl, setAgentUrl] = useState('http://127.0.0.1:47120');
  const [pairingSecret, setPairingSecret] = useState('');
  const [approvedOps, setApprovedOps] = useState<DeviceOperationId[]>([...DEFAULT_AGENT_OPS]);
  const [consentText, setConsentText] = useState(
    'Authorised read-only diagnostic inspection of local Windows endpoint owned/operated by administrator.',
  );
  const [ttlHours, setTtlHours] = useState<number>(2);

  // Quick assessment op selector
  const [selectedAssessOps, setSelectedAssessOps] = useState<DeviceOperationId[]>([...DEFAULT_AGENT_OPS]);

  const canOperate = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const loadAllDeviceData = useCallback(async () => {
    if (!currentUser || !hasAuthToken()) {
      return;
    }
    setLoading(true);
    try {
      const [
        st,
        agSt,
        invRes,
        procRes,
        swRes,
        startupRes,
        postureRes,
        healthRes,
        fndRes,
        evRes,
        histRes,
        repRes,
      ] = await Promise.all([
        api.getDeviceStatus(),
        api.getDeviceAgentStatus(),
        api.getDeviceInventory(),
        api.getDeviceProcesses(processLimit),
        api.getDeviceSoftware(softwareLimit),
        api.getDeviceStartup(),
        api.getDeviceSecurityPosture(),
        api.getDeviceHealth(),
        api.getDeviceFindings(severityFilter),
        api.listEvidence(),
        api.getDeviceHistory(40),
        api.getDeviceReport(selectedAssessmentId || undefined),
      ]);

      setStatusData(st);
      setAgentStatus({
        agentConnected: agSt.agentConnected,
        agentAuthenticated: agSt.agentAuthenticated,
        activePairing: agSt.activePairing,
        pairings: agSt.pairings,
        auditEvents: agSt.auditEvents,
      });
      setInventory(invRes.inventory);
      setProcesses(procRes.processes);
      setSoftware(swRes.software);
      setStartup(startupRes.startup);
      setPosture(postureRes.securityPosture);
      setHealthState(healthRes);
      setFindings(fndRes.findings);
      setEvidenceItems(
        evRes.evidence.filter(
          (e) =>
            e.artifactType.includes('device') ||
            e.source.toLowerCase().includes('windows') ||
            e.source.toLowerCase().includes('device'),
        ),
      );
      setHistoryData(histRes);
      setReport(repRes.report);
    } catch (err) {
      setNotice({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to synchronize device endpoint telemetry.',
      });
    } finally {
      setLoading(false);
    }
  }, [currentUser, processLimit, softwareLimit, severityFilter, selectedAssessmentId]);

  useEffect(() => {
    void loadAllDeviceData();
  }, [loadAllDeviceData]);

  const toggleOp = (list: DeviceOperationId[], op: DeviceOperationId, setter: (v: DeviceOperationId[]) => void) => {
    if (list.includes(op)) {
      setter(list.filter((item) => item !== op));
    } else {
      setter([...list, op]);
    }
  };

  const handlePairAgent = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    if (approvedOps.length === 0) {
      setNotice({ kind: 'error', message: 'Select at least one read-only operation scope before pairing.' });
      return;
    }
    setActionBusy(true);
    try {
      const res = await api.pairDeviceAgent({
        deviceLabel: deviceLabel.trim(),
        agentUrl: agentUrl.trim(),
        pairingSecret,
        approvedOperations: approvedOps,
        consentText: consentText.trim(),
        ttlHours,
      });
      setPairingSecret('');
      setSelectedAssessOps([...res.pairing.approvedOperations]);
      setNotice({
        kind: 'success',
        message: `Paired local Windows agent "${res.pairing.deviceLabel}" (${res.pairing.id}) with ${res.pairing.approvedOperations.length} approved read-only operations.`,
      });
      await loadAllDeviceData();
      if (onRefreshData) await onRefreshData();
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Agent pairing failed.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleDisconnectAgent = async () => {
    setNotice(null);
    setActionBusy(true);
    try {
      await api.disconnectDeviceAgent();
      setNotice({ kind: 'info', message: 'Local Windows agent session disconnected cleanly.' });
      await loadAllDeviceData();
      if (onRefreshData) await onRefreshData();
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Failed to disconnect agent.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleRevokeAgent = async () => {
    setNotice(null);
    setActionBusy(true);
    try {
      await api.revokeDeviceAgent();
      setNotice({ kind: 'warning', message: 'Agent pairing and consent scope revoked.' });
      await loadAllDeviceData();
      if (onRefreshData) await onRefreshData();
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Failed to revoke pairing.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleRunAssessment = async () => {
    setNotice(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    setActionBusy(true);
    try {
      const opsToRun =
        selectedAssessOps.length > 0
          ? selectedAssessOps
          : statusData?.activePairing?.approvedOperations || DEFAULT_AGENT_OPS;
      const res = await api.runDeviceAssessment({
        operations: opsToRun,
        processLimit,
        softwareLimit,
      });
      setNotice({
        kind: res.errors.length > 0 ? 'warning' : 'success',
        message:
          res.errors.length > 0
            ? `Assessment ${res.assessment.id} completed with ${res.errors.length} partial collection error(s) and ${res.findings.length} finding(s).`
            : `Device assessment ${res.assessment.id} completed (${res.findings.length} findings, SHA-256 evidence recorded).`,
      });
      await loadAllDeviceData();
      if (onRefreshData) await onRefreshData();
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Device assessment failed.' });
    } finally {
      setActionBusy(false);
    }
  };

  const handleUpdateFindingStatus = async (id: string, verificationStatus: VerificationStatus) => {
    setNotice(null);
    try {
      await api.updateDeviceFindingStatus(id, verificationStatus);
      await loadAllDeviceData();
      if (onRefreshData) await onRefreshData();
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Failed to update finding status.' });
    }
  };

  const handleVerifyEvidence = async (id: string) => {
    try {
      const res = await api.verifyEvidence(id);
      setEvidenceVerification((prev) => ({
        ...prev,
        [id]: { valid: res.valid, checkedAt: new Date().toISOString() },
      }));
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Evidence verification failed.' });
    }
  };

  const handleAuthenticatedExport = async (url: string, filename: string, mimeType: string) => {
    setNotice(null);
    try {
      const text = await api.fetchAuthenticatedBlobText(url);
      triggerTextDownload(filename, text, mimeType);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Export download failed.' });
    }
  };

  const filteredProcesses = useMemo(() => {
    const q = processSearch.trim().toLowerCase();
    if (!q) return processes;
    return processes.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        (p.executablePath || '').toLowerCase().includes(q),
    );
  }, [processes, processSearch]);

  const filteredSoftware = useMemo(() => {
    const q = softwareSearch.trim().toLowerCase();
    if (!q) return software;
    return software.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        (s.publisher || '').toLowerCase().includes(q) ||
        (s.version || '').toLowerCase().includes(q),
    );
  }, [software, softwareSearch]);

  const activeDeviceScopes = useMemo(
    () => scopes.filter((s) => !s.revoked && new Date(s.expiresAt).getTime() > Date.now()),
    [scopes],
  );

  return (
    <div className="space-y-6">
      {/* Header & Boundary Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="font-display text-lg font-semibold text-slate-100">
            Device Security &amp; Endpoint Intelligence
          </h1>
          <p className="mt-0.5 text-xs text-slate-400">
            Division 17 · Read-only local endpoint diagnostics via explicit loopback pairing (127.0.0.1) ·{' '}
            {statusData ? (
              <span className="font-mono text-slate-300">
                Status: {statusData.overallStatus}
              </span>
            ) : (
              <span>Unpaired / Awaiting Operator</span>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {currentUser && (
            <button
              type="button"
              onClick={() => void loadAllDeviceData()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          )}
          {canOperate && (
            <button
              type="button"
              onClick={() => void handleRunAssessment()}
              disabled={actionBusy || !statusData?.agentConnected}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Play className="h-3.5 w-3.5" />
              {actionBusy ? 'Inspecting Endpoint...' : 'Run Device Assessment'}
            </button>
          )}
        </div>
      </div>

      {/* Horizontal 12-Tab Strip */}
      <nav
        aria-label="Device Security Workspace Sections"
        className="flex items-center gap-1 overflow-x-auto rounded-lg border border-slate-800 bg-[#0B101B] p-1"
      >
        {DEVICE_TABS.map((tab) => {
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                isActive
                  ? 'bg-cyan-600 text-white'
                  : 'text-slate-300 hover:bg-slate-800/70 hover:text-slate-100'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </nav>

      {notice && <StatusNotice kind={notice.kind} message={notice.message} />}

      {!currentUser && (
        <Panel
          title="Operator Authentication Required"
          subtitle="All endpoint inspection, agent pairing, inventory, posture, and report endpoints require explicit operator sign-in and RBAC authorisation."
          action={
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 whitespace-nowrap"
            >
              <Lock className="h-3.5 w-3.5" /> Sign In
            </button>
          }
        >
          <p className="text-xs text-slate-300">
            Browser applications never inspect local host hardware, processes, registry hives, or OS security controls silently. Sign in to pair a local companion agent or review recorded endpoint assessments.
          </p>
        </Panel>
      )}

      {/* TAB 1: OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* KPI Strip */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Windows Local Agent</p>
              <p className="mt-1.5 font-display text-lg font-semibold text-slate-100">
                {statusData?.agentConnected ? 'Paired & Connected' : 'Agent Required'}
              </p>
              <p className="mt-1 text-xs text-slate-400">
                {statusData?.activePairing
                  ? `${statusData.activePairing.deviceLabel} · ${statusData.activePairing.status}`
                  : '127.0.0.1 loopback transport'}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Stored Assessments</p>
              <p className="mt-1.5 font-mono text-lg font-semibold text-slate-100 tabular-nums">
                {statusData?.counts.assessments ?? 0}
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Last run: {formatUtcTime(statusData?.lastAssessmentAt)}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Inventory Scope</p>
              <p className="mt-1.5 font-mono text-lg font-semibold text-slate-100 tabular-nums">
                {statusData?.counts.processes ?? 0} Proc · {statusData?.counts.software ?? 0} App
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                {statusData?.counts.startupItems ?? 0} startup entries · CLI args excluded
              </p>
            </div>

            <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Open Endpoint Findings</p>
              <p className="mt-1.5 font-mono text-lg font-semibold text-amber-300 tabular-nums">
                {statusData?.counts.openFindings ?? 0}
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                {statusData?.counts.auditEvents ?? 0} local agent audit events
              </p>
            </div>
          </div>

          {/* Platform Connectors */}
          <Panel
            title="Shared DeviceAgentConnector Registry"
            subtitle="Cross-platform endpoint connector status — never simulates unimplemented Linux or macOS agents"
          >
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
              {(statusData?.connectors || [
                {
                  platform: 'windows' as const,
                  connectorName: 'Windows Local Companion Agent (127.0.0.1)',
                  status: 'REQUIRES_AGENT' as const,
                  paired: false,
                  connected: false,
                  agentHostTested: false,
                  supportedOperations: DEFAULT_AGENT_OPS,
                  unavailableOperations: ['Arbitrary command execution (prohibited)'],
                  notes: 'Pair a running Windows Local Agent on 127.0.0.1 to execute read-only endpoint diagnostics.',
                },
                {
                  platform: 'linux' as const,
                  connectorName: 'Linux Endpoint Agent Connector (Shared Contract)',
                  status: 'REQUIRES_AGENT' as const,
                  paired: false,
                  connected: false,
                  agentHostTested: false,
                  supportedOperations: [],
                  unavailableOperations: ['Linux agent planned for next phase'],
                  notes: 'Shared DeviceAgentConnector prepared; live Linux agent not yet implemented.',
                },
                {
                  platform: 'macos' as const,
                  connectorName: 'macOS Endpoint Agent Connector (Shared Contract)',
                  status: 'PLANNED' as const,
                  paired: false,
                  connected: false,
                  agentHostTested: false,
                  supportedOperations: [],
                  unavailableOperations: ['macOS agent planned'],
                  notes: 'Shared DeviceAgentConnector prepared; macOS agent is PLANNED.',
                },
              ]).map((conn) => (
                <div key={conn.platform} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-semibold text-slate-100 capitalize">
                      {conn.platform}
                    </span>
                    <CapabilityStatusText status={conn.status} />
                  </div>
                  <p className="font-medium text-slate-300">{conn.connectorName}</p>
                  <p className="text-slate-400 leading-relaxed">{conn.notes}</p>
                  <p className="text-slate-500">
                    Ops: {conn.supportedOperations.length} · Physical Host Verified: {conn.agentHostTested ? 'Yes' : 'No'}
                  </p>
                </div>
              ))}
            </div>
          </Panel>

          {/* 8 Endpoint Capability Matrix */}
          <Panel
            title="Endpoint Diagnostic Capability Status"
            subtitle="Every capability distinguishes Implemented, Partial, Requires Agent, Planned, and Unavailable honestly"
          >
            {statusData?.capabilities && statusData.capabilities.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">ID</th>
                      <th className="py-2 pr-3 font-medium">Capability</th>
                      <th className="py-2 pr-3 font-medium">Platform Scope</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 font-medium">Limitation / Boundary</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {statusData.capabilities.map((cap) => (
                      <tr key={cap.id} className="hover:bg-slate-900/40">
                        <td className="py-2.5 pr-3 font-mono text-cyan-300 whitespace-nowrap">{cap.id}</td>
                        <td className="py-2.5 pr-3">
                          <p className="font-medium text-slate-200">{cap.name}</p>
                          <p className="text-slate-400">{cap.description}</p>
                        </td>
                        <td className="py-2.5 pr-3 text-slate-300 whitespace-nowrap">{cap.platformSupport}</td>
                        <td className="py-2.5 pr-3">
                          <CapabilityStatusText status={cap.status} />
                        </td>
                        <td className="py-2.5 text-slate-400">{cap.limitation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState
                title="Capability Matrix Awaits Authentication"
                description="Sign in as an EM-SENTINEL operator to view live connector states and pair the Windows Local Agent."
              />
            )}
          </Panel>

          {/* Selective Assessment Runner & Security Boundaries */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <Panel
              className="lg:col-span-7"
              title="Selective Read-Only Inspection Runner"
              subtitle="Only operations explicitly approved during agent pairing may execute"
            >
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {(statusData?.operationsCatalog || DEFAULT_AGENT_OPS.map((id) => ({ operationId: id, description: id, requiredPermission: id, elevationRequired: false, dataCategories: [], expectedExecutionMs: 1000, readOnly: true as const }))).map((op) => {
                    const checked = selectedAssessOps.includes(op.operationId);
                    return (
                      <label
                        key={op.operationId}
                        className="flex items-start gap-2.5 rounded-lg border border-slate-800 bg-[#090D16] p-3 cursor-pointer"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleOp(selectedAssessOps, op.operationId, setSelectedAssessOps)}
                          className="mt-0.5 rounded border-slate-600 bg-slate-900 text-cyan-500"
                        />
                        <span>
                          <span className="block font-mono font-medium text-slate-200">{op.operationId}</span>
                          <span className="block text-[11px] text-slate-400">{op.description}</span>
                        </span>
                      </label>
                    );
                  })}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                  <span className="text-slate-400">
                    Active Consent Scopes: {activeDeviceScopes.length} · Connected: {statusData?.agentConnected ? 'Yes' : 'No'}
                  </span>
                  <button
                    type="button"
                    disabled={!canOperate || actionBusy || !statusData?.agentConnected}
                    onClick={() => void handleRunAssessment()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                  >
                    <Play className="h-3.5 w-3.5" /> Execute Selected Inspections
                  </button>
                </div>
              </div>
            </Panel>

            <Panel
              className="lg:col-span-5"
              title="Strict Endpoint Security Boundaries"
              subtitle="Hard-enforced read-only and least-privilege constraints"
            >
              <ul className="space-y-2 text-xs text-slate-300 list-disc pl-4">
                {(statusData?.securityBoundaries || [
                  'Windows Local Agent binds strictly to 127.0.0.1 loopback only.',
                  'Zero arbitrary PowerShell, CMD, shell execution, or process termination.',
                  'Process command-line arguments excluded to avoid secret/token exposure.',
                  'Short-lived session tokens stored as SHA-256 hashes only.',
                  'No credential, browser secret, private key, or user file extraction.',
                ]).map((b) => (
                  <li key={b}>{b}</li>
                ))}
              </ul>
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 2: LOCAL AGENT */}
      {activeTab === 'agent' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <Panel
              className="lg:col-span-7"
              title="Pair Windows Local Companion Agent"
              subtitle="Connect EM-SENTINEL to an explicitly started local Windows agent on 127.0.0.1"
            >
              <form onSubmit={handlePairAgent} className="space-y-4 text-xs">
                <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-amber-200 space-y-1">
                  <p className="font-semibold flex items-center gap-1.5">
                    <Terminal className="h-3.5 w-3.5" /> DEMO DATA · Local Companion Launch Reference
                  </p>
                  <p className="text-amber-100/90">
                    Start the read-only companion agent locally on your authorised Windows workstation:
                  </p>
                  <pre className="mt-1 overflow-x-auto rounded bg-[#090D16] p-2 font-mono text-[11px] text-slate-200">
                    npx tsx src/agent/windows/cli.ts --port 47120
                  </pre>
                  <p className="text-[11px] text-amber-200/80">
                    Copy the one-time pairing secret printed by the local agent terminal and paste it below. Never expose the agent beyond 127.0.0.1.
                  </p>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="agent-device-label" className="block font-medium text-slate-300">
                      Device Label
                    </label>
                    <input
                      id="agent-device-label"
                      type="text"
                      required
                      value={deviceLabel}
                      onChange={(e) => setDeviceLabel(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                    />
                  </div>
                  <div>
                    <label htmlFor="agent-url" className="block font-medium text-slate-300">
                      Loopback Agent URL (127.0.0.1 / localhost only)
                    </label>
                    <input
                      id="agent-url"
                      type="url"
                      required
                      value={agentUrl}
                      onChange={(e) => setAgentUrl(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="sm:col-span-2">
                    <label htmlFor="agent-secret" className="block font-medium text-slate-300">
                      One-Time Pairing Secret (Never Persisted in DB)
                    </label>
                    <input
                      id="agent-secret"
                      type="password"
                      required
                      placeholder="Paste secret displayed by Windows agent CLI"
                      value={pairingSecret}
                      onChange={(e) => setPairingSecret(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                    />
                  </div>
                  <div>
                    <label htmlFor="agent-ttl" className="block font-medium text-slate-300">
                      Session TTL (Hours)
                    </label>
                    <input
                      id="agent-ttl"
                      type="number"
                      min={1}
                      max={168}
                      value={ttlHours}
                      onChange={(e) => setTtlHours(Number(e.target.value) || 2)}
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                    />
                  </div>
                </div>

                <div>
                  <p className="font-medium text-slate-300 mb-1.5">Approved Read-Only Operation Scopes</p>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {DEFAULT_AGENT_OPS.map((op) => (
                      <label
                        key={op}
                        className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#090D16] px-3 py-2 cursor-pointer"
                      >
                        <input
                          type="checkbox"
                          checked={approvedOps.includes(op)}
                          onChange={() => toggleOp(approvedOps, op, setApprovedOps)}
                          className="rounded border-slate-600 bg-slate-900 text-cyan-500"
                        />
                        <span className="font-mono text-slate-200">{op}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div>
                  <label htmlFor="agent-consent" className="block font-medium text-slate-300">
                    Authorisation &amp; Ownership Consent Statement
                  </label>
                  <input
                    id="agent-consent"
                    type="text"
                    required
                    value={consentText}
                    onChange={(e) => setConsentText(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                  />
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={!canOperate || actionBusy}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    {actionBusy ? 'Pairing Agent...' : 'Pair Local Windows Agent'}
                  </button>
                </div>
              </form>
            </Panel>

            <Panel
              className="lg:col-span-5"
              title="Active Agent Session & Lifecycle"
              subtitle="Disconnect or permanently revoke active local pairing scope"
            >
              {agentStatus?.activePairing ? (
                <div className="space-y-4 text-xs">
                  <dl className="space-y-2">
                    <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                      <dt className="text-slate-400">Pairing ID</dt>
                      <dd className="font-mono text-cyan-300">{agentStatus.activePairing.id}</dd>
                    </div>
                    <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                      <dt className="text-slate-400">Device Label</dt>
                      <dd className="text-slate-100 font-medium">{agentStatus.activePairing.deviceLabel}</dd>
                    </div>
                    <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                      <dt className="text-slate-400">Loopback Endpoint</dt>
                      <dd className="font-mono text-slate-200">{agentStatus.activePairing.agentUrl}</dd>
                    </div>
                    <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                      <dt className="text-slate-400">Session State</dt>
                      <dd className={agentStatus.agentConnected ? 'text-emerald-400 font-semibold' : 'text-amber-300 font-semibold'}>
                        {agentStatus.activePairing.status}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                      <dt className="text-slate-400">Token Expires</dt>
                      <dd className="font-mono text-slate-300 tabular-nums">
                        {formatUtcTime(agentStatus.activePairing.tokenExpiresAt)}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                      <dt className="text-slate-400">Permission Scope</dt>
                      <dd className="font-mono text-slate-300">{agentStatus.activePairing.permissionScopeId ?? 'None'}</dd>
                    </div>
                  </dl>

                  {canOperate && (
                    <div className="flex flex-wrap gap-2 pt-2">
                      <button
                        type="button"
                        disabled={actionBusy || agentStatus.activePairing.status !== 'paired_connected'}
                        onClick={() => void handleDisconnectAgent()}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                      >
                        <Unplug className="h-3.5 w-3.5" /> Disconnect Session
                      </button>
                      <button
                        type="button"
                        disabled={actionBusy || agentStatus.activePairing.status === 'revoked'}
                        onClick={() => void handleRevokeAgent()}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 px-3 py-2 font-medium text-rose-300 hover:bg-rose-950/40 disabled:opacity-50"
                      >
                        <XCircle className="h-3.5 w-3.5" /> Revoke Pairing
                      </button>
                    </div>
                  )}
                </div>
              ) : (
                <EmptyState
                  title="No Active Agent Pairing"
                  description="Start the Windows Local Agent CLI on 127.0.0.1 and complete pairing on the left."
                />
              )}
            </Panel>
          </div>

          <Panel
            title={`Local Agent Audit Events (${agentStatus?.auditEvents.length ?? 0})`}
            subtitle="Every agent pairing, allowed/denied operation, and disconnection is logged"
          >
            {!agentStatus?.auditEvents.length ? (
              <EmptyState title="No Agent Audit Events Yet" description="Pairing and diagnostic operations appear here." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Timestamp</th>
                      <th className="py-2 pr-3 font-medium">Operation</th>
                      <th className="py-2 pr-3 font-medium">Actor</th>
                      <th className="py-2 pr-3 font-medium">Outcome</th>
                      <th className="py-2 pr-3 font-medium text-right">Duration</th>
                      <th className="py-2 font-medium">Mode</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {agentStatus.auditEvents.map((ev) => (
                      <tr key={ev.id}>
                        <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap tabular-nums">
                          {formatUtcTime(ev.timestamp)}
                        </td>
                        <td className="py-2 pr-3 font-mono text-cyan-300">{ev.operationId}</td>
                        <td className="py-2 pr-3 text-slate-200">{ev.actor}</td>
                        <td className="py-2 pr-3">
                          <span className={ev.outcome === 'denied' || ev.outcome === 'failed' ? 'text-rose-400' : 'text-emerald-400'}>
                            {ev.outcome}
                          </span>
                        </td>
                        <td className="py-2 pr-3 text-right font-mono text-slate-300 tabular-nums">
                          {ev.durationMs !== null ? `${ev.durationMs}ms` : '—'}
                        </td>
                        <td className="py-2 text-slate-400">Read-Only</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 3: DEVICE INVENTORY */}
      {activeTab === 'inventory' && (
        <Panel
          title="Device Hardware & Operating System Inventory"
          subtitle="Read-only system configuration, storage volumes, and adapter metadata"
        >
          {!inventory ? (
            <EmptyState
              title="No Device Inventory Recorded"
              description="Pair the Windows Local Agent and execute device.inventory.read to inspect hardware, OS build, storage, and adapters."
              action={
                <button
                  type="button"
                  onClick={() => setActiveTab('agent')}
                  className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
                >
                  Open Local Agent Setup
                </button>
              }
            />
          ) : (
            <div className="space-y-6 text-xs">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <dl className="space-y-2 rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <div className="flex justify-between border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Hostname</dt>
                    <dd className="font-mono text-slate-100">{inventory.hostname}</dd>
                  </div>
                  <div className="flex justify-between border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Operating System</dt>
                    <dd className="text-slate-100">{inventory.osName} ({inventory.osVersion})</dd>
                  </div>
                  <div className="flex justify-between border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">OS Build &amp; Architecture</dt>
                    <dd className="font-mono text-slate-200">{inventory.osBuild} · {inventory.architecture}</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">System Uptime</dt>
                    <dd className="font-mono text-slate-200 tabular-nums">{formatDurationSeconds(inventory.uptimeSeconds)}</dd>
                  </div>
                </dl>

                <dl className="space-y-2 rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <div className="flex justify-between border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Processor Model</dt>
                    <dd className="text-slate-100 text-right max-w-[260px] truncate">{inventory.processorModel ?? 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Logical Cores</dt>
                    <dd className="font-mono text-slate-200 tabular-nums">{inventory.processorCores ?? 'Unavailable'}</dd>
                  </div>
                  <div className="flex justify-between border-b border-slate-800 pb-2">
                    <dt className="text-slate-400">Physical Memory</dt>
                    <dd className="font-mono text-slate-200 tabular-nums">
                      {formatBytes(inventory.memoryUsedBytes)} / {formatBytes(inventory.memoryTotalBytes)} ({inventory.memoryUsagePercent ?? '—'}%)
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Assessed At</dt>
                    <dd className="font-mono text-slate-300 tabular-nums">{formatUtcTime(inventory.assessedAt)}</dd>
                  </div>
                </dl>
              </div>

              <div>
                <h3 className="font-display text-sm font-semibold text-slate-100 mb-2 flex items-center gap-1.5">
                  <HardDrive className="h-4 w-4 text-cyan-400" /> Storage Volumes ({inventory.storageVolumes.length})
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Volume</th>
                        <th className="py-2 pr-3 font-medium">File System</th>
                        <th className="py-2 pr-3 font-medium text-right">Used</th>
                        <th className="py-2 pr-3 font-medium text-right">Free</th>
                        <th className="py-2 pr-3 font-medium text-right">Capacity</th>
                        <th className="py-2 font-medium text-right">Usage</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {inventory.storageVolumes.map((v) => (
                        <tr key={v.volume}>
                          <td className="py-2 pr-3 font-mono text-cyan-300">{v.volume}</td>
                          <td className="py-2 pr-3 font-mono text-slate-300">{v.fileSystem ?? 'Unavailable'}</td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-200">{formatBytes(v.usedBytes)}</td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-300">{formatBytes(v.freeBytes)}</td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-200">{formatBytes(v.capacityBytes)}</td>
                          <td className="py-2 text-right font-mono tabular-nums text-slate-200">
                            {v.usagePercent !== null ? `${v.usagePercent}%` : 'Unavailable'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div>
                <h3 className="font-display text-sm font-semibold text-slate-100 mb-2">
                  Network Adapter Summaries ({inventory.networkAdapters.length})
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Adapter</th>
                        <th className="py-2 pr-3 font-medium">Status</th>
                        <th className="py-2 pr-3 font-medium">Link Speed</th>
                        <th className="py-2 pr-3 font-medium">IPv4 Addresses</th>
                        <th className="py-2 font-medium">Masked MAC</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {inventory.networkAdapters.map((ad) => (
                        <tr key={ad.name}>
                          <td className="py-2 pr-3 font-medium text-slate-200">{ad.name}</td>
                          <td className="py-2 pr-3 text-slate-300">{ad.status}</td>
                          <td className="py-2 pr-3 font-mono text-slate-300">{ad.linkSpeed ?? 'Unavailable'}</td>
                          <td className="py-2 pr-3 font-mono text-cyan-300">{ad.ipv4.join(', ') || 'None'}</td>
                          <td className="py-2 font-mono text-slate-400">{ad.macMasked ?? 'Unavailable'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {inventory.unavailableFields.length > 0 && (
                <StatusNotice
                  kind="info"
                  message={`Unavailable hardware/OS fields omitted honestly: ${inventory.unavailableFields.join(', ')}`}
                />
              )}
            </div>
          )}
        </Panel>
      )}

      {/* TAB 4: RUNNING PROCESSES */}
      {activeTab === 'processes' && (
        <Panel
          title={`Running Processes (${filteredProcesses.length})`}
          subtitle="Bounded read-only snapshot · Command-line arguments strictly excluded by security design"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  placeholder="Filter name, PID, path..."
                  value={processSearch}
                  onChange={(e) => setProcessSearch(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#090D16] pl-8 pr-3 py-1.5 text-xs text-slate-100"
                />
              </div>
              <select
                value={processLimit}
                onChange={(e) => setProcessLimit(Number(e.target.value))}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value={25}>Top 25</option>
                <option value={50}>Top 50</option>
                <option value={100}>Top 100</option>
                <option value={200}>Top 200</option>
              </select>
            </div>
          }
        >
          {filteredProcesses.length === 0 ? (
            <EmptyState
              title="No Process Snapshot Loaded"
              description="Run a device assessment with device.processes.read approved to inspect running processes safely."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3 font-medium">PID</th>
                    <th className="py-2 pr-3 font-medium">Process Name</th>
                    <th className="py-2 pr-3 font-medium">Executable Path</th>
                    <th className="py-2 pr-3 font-medium text-right">Working Set</th>
                    <th className="py-2 pr-3 font-medium text-right">CPU (s)</th>
                    <th className="py-2 font-medium">Observation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredProcesses.map((p) => (
                    <tr key={p.id} className="hover:bg-slate-900/40">
                      <td className="py-2 pr-3 font-mono text-cyan-300 tabular-nums">{p.pid}</td>
                      <td className="py-2 pr-3 font-medium text-slate-100">{p.name}</td>
                      <td className="py-2 pr-3 font-mono text-slate-300 max-w-[280px] truncate">
                        {p.executablePath ?? `[${p.pathStatus}]`}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-slate-200 tabular-nums">
                        {p.workingSetMb !== null ? `${p.workingSetMb.toFixed(1)} MB` : '—'}
                      </td>
                      <td className="py-2 pr-3 text-right font-mono text-slate-300 tabular-nums">
                        {p.cpuSeconds !== null ? p.cpuSeconds.toFixed(1) : '—'}
                      </td>
                      <td className="py-2">
                        <span className={p.observationStatus === 'requires_review' ? 'text-amber-300 font-medium' : 'text-emerald-400'}>
                          {p.observationStatus === 'requires_review' ? 'Requires Review' : 'Normal'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 5: INSTALLED SOFTWARE */}
      {activeTab === 'software' && (
        <Panel
          title={`Installed Software Inventory (${filteredSoftware.length})`}
          subtitle="Read from standard Windows Uninstall registry hives · Missing metadata flagged transparently"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  placeholder="Filter name, publisher..."
                  value={softwareSearch}
                  onChange={(e) => setSoftwareSearch(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#090D16] pl-8 pr-3 py-1.5 text-xs text-slate-100"
                />
              </div>
              <select
                value={softwareLimit}
                onChange={(e) => setSoftwareLimit(Number(e.target.value))}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value={50}>50 items</option>
                <option value={100}>100 items</option>
                <option value={200}>200 items</option>
              </select>
              <button
                type="button"
                onClick={() =>
                  void handleAuthenticatedExport(
                    '/api/device/software/export.csv',
                    'em-sentinel-device-software.csv',
                    'text/csv;charset=utf-8',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" /> Export Software CSV
              </button>
            </div>
          }
        >
          {filteredSoftware.length === 0 ? (
            <EmptyState
              title="No Installed Software Recorded"
              description="Execute device.software.read via the paired Windows Local Agent to populate software inventory."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Application</th>
                    <th className="py-2 pr-3 font-medium">Publisher</th>
                    <th className="py-2 pr-3 font-medium">Version</th>
                    <th className="py-2 pr-3 font-medium">Install Date</th>
                    <th className="py-2 font-medium">Metadata Gaps</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredSoftware.map((sw) => (
                    <tr key={sw.id} className="hover:bg-slate-900/40">
                      <td className="py-2 pr-3 font-medium text-slate-100">{sw.name}</td>
                      <td className="py-2 pr-3 text-slate-300">{sw.publisher ?? 'Missing'}</td>
                      <td className="py-2 pr-3 font-mono text-cyan-300">{sw.version ?? 'Missing'}</td>
                      <td className="py-2 pr-3 font-mono text-slate-400 tabular-nums">{sw.installDate ?? 'Missing'}</td>
                      <td className="py-2 text-amber-300">
                        {sw.metadataMissing.length > 0 ? sw.metadataMissing.join(', ') : 'Complete'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 6: STARTUP INTELLIGENCE */}
      {activeTab === 'startup' && (
        <Panel
          title={`Startup & Persistence Metadata (${startup.length})`}
          subtitle="Registry Run keys, Startup folders & non-credential Scheduled Tasks · Unverified items flagged Requires Review (never presumed malicious)"
        >
          {startup.length === 0 ? (
            <EmptyState
              title="No Startup Entries Collected"
              description="Run device.startup.read via the paired Windows Local Agent to audit persistence locations."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Item Name</th>
                    <th className="py-2 pr-3 font-medium">Source Type</th>
                    <th className="py-2 pr-3 font-medium">Executable Path</th>
                    <th className="py-2 pr-3 font-medium">Publisher / Signature</th>
                    <th className="py-2 font-medium">Classification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {startup.map((st) => (
                    <tr key={st.id} className="hover:bg-slate-900/40">
                      <td className="py-2.5 pr-3">
                        <p className="font-medium text-slate-100">{st.itemName}</p>
                        <p className="font-mono text-[11px] text-slate-500">{st.location}</p>
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300">{st.sourceType.replace('_', ' ')}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300 max-w-[280px] truncate">
                        {st.executablePath ?? 'Unavailable'}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-300">
                        {st.publisher ?? 'Unknown'} · <span className="font-mono">{st.signatureStatus}</span>
                      </td>
                      <td className="py-2.5">
                        <span className={st.classification === 'requires_review' ? 'text-amber-300 font-semibold' : 'text-emerald-400'}>
                          {st.classification === 'requires_review' ? 'Requires Review' : 'Expected'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 7: SECURITY POSTURE */}
      {activeTab === 'posture' && (
        <Panel
          title="Windows Endpoint Security Posture Controls"
          subtitle="Read-only inspection of Defender, Firewall, Windows Update, Secure Boot, UAC, BitLocker, and OS Support"
        >
          {!posture ? (
            <EmptyState
              title="Security Posture Not Yet Inspected"
              description="Execute device.security_posture.read on an authorised paired Windows host to view control status."
            />
          ) : (
            <div className="space-y-5 text-xs">
              <StatusNotice kind="info" message={posture.disclaimer} />

              {posture.elevationRequiredFields.length > 0 && (
                <StatusNotice
                  kind="warning"
                  message={`Fields requiring elevated local privileges (not escalated automatically): ${posture.elevationRequiredFields.join(', ')}`}
                />
              )}

              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1.5">
                  <p className="text-slate-400">Microsoft Defender &amp; Real-Time</p>
                  <p className={`font-semibold ${posture.defenderStatus === 'enabled' ? 'text-emerald-400' : 'text-amber-300'}`}>
                    Defender: {posture.defenderStatus}
                  </p>
                  <p className="text-slate-300">Real-Time Protection: {posture.realtimeProtection}</p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1.5">
                  <p className="text-slate-400">Secure Boot &amp; UAC</p>
                  <p className={`font-semibold ${posture.secureBootStatus === 'enabled' ? 'text-emerald-400' : 'text-amber-300'}`}>
                    Secure Boot: {posture.secureBootStatus}
                  </p>
                  <p className="text-slate-300">
                    UAC: {posture.uacStatus.status} (Behavior: {posture.uacStatus.consentPromptBehaviorAdmin ?? 'N/A'})
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1.5">
                  <p className="text-slate-400">Windows Update &amp; OS Support</p>
                  <p className="font-mono text-slate-100">
                    Last Hotfix: {posture.windowsUpdateStatus.lastHotfixId ?? posture.windowsUpdateStatus.status}
                  </p>
                  <p className="text-slate-400">{posture.osSupportStatus.supportNote}</p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                  <p className="font-semibold text-slate-200">Firewall Profiles</p>
                  {posture.firewallProfiles.length === 0 ? (
                    <p className="text-slate-400">No firewall profile telemetry available.</p>
                  ) : (
                    posture.firewallProfiles.map((fp) => (
                      <div key={fp.profile} className="flex justify-between border-b border-slate-800/70 pb-1.5">
                        <span className="text-slate-300">{fp.profile}</span>
                        <span className={fp.enabled ? 'text-emerald-400 font-medium' : 'text-amber-300 font-medium'}>
                          {fp.enabled === true ? 'Enabled' : fp.enabled === false ? 'Disabled' : fp.status}
                        </span>
                      </div>
                    ))
                  )}
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                  <p className="font-semibold text-slate-200">BitLocker Volume Encryption</p>
                  {posture.bitlockerVolumes.length === 0 ? (
                    <p className="text-slate-400">No BitLocker volume state returned.</p>
                  ) : (
                    posture.bitlockerVolumes.map((bv) => (
                      <div key={bv.mountPoint} className="flex justify-between border-b border-slate-800/70 pb-1.5">
                        <span className="font-mono text-cyan-300">{bv.mountPoint}</span>
                        <span className={bv.protectionStatus === 'on' ? 'text-emerald-400 font-medium' : 'text-amber-300 font-medium'}>
                          {bv.protectionStatus}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </Panel>
      )}

      {/* TAB 8: DEVICE HEALTH */}
      {activeTab === 'health' && (
        <Panel
          title="Device Health & Resource Utilization Telemetry"
          subtitle="Explicitly separated from security posture — resource spikes indicate operational headroom, never security compromise"
        >
          {!healthState.latest ? (
            <EmptyState
              title="No Device Health Telemetry Recorded"
              description="Run device.health.read on the paired Windows Local Agent to inspect CPU, RAM, disk headroom, and uptime."
            />
          ) : (
            <div className="space-y-5 text-xs">
              <StatusNotice kind="info" message={healthState.latest.distinctionNote} />

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <p className="text-slate-400">CPU Utilization</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {healthState.latest.cpuUtilizationPercent !== null ? `${healthState.latest.cpuUtilizationPercent}%` : 'Unavailable'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <p className="text-slate-400">Memory Utilization</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {healthState.latest.memoryUtilizationPercent !== null ? `${healthState.latest.memoryUtilizationPercent}%` : 'Unavailable'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <p className="text-slate-400">Peak Storage Utilization</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {healthState.latest.storageMaxUtilizationPercent !== null
                      ? `${healthState.latest.storageMaxUtilizationPercent}%`
                      : 'Unavailable'}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <p className="text-slate-400">Uptime</p>
                  <p className="mt-1 font-mono text-xl font-semibold text-slate-100 tabular-nums">
                    {formatDurationSeconds(healthState.latest.uptimeSeconds)}
                  </p>
                </div>
              </div>

              {healthState.history.length > 1 && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Observed At</th>
                        <th className="py-2 pr-3 font-medium text-right">CPU %</th>
                        <th className="py-2 pr-3 font-medium text-right">RAM %</th>
                        <th className="py-2 pr-3 font-medium text-right">Max Disk %</th>
                        <th className="py-2 font-medium">Notes</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {healthState.history.map((h) => (
                        <tr key={h.id}>
                          <td className="py-2 pr-3 font-mono text-slate-400 tabular-nums">{formatUtcTime(h.observedAt)}</td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-200">{h.cpuUtilizationPercent ?? '—'}</td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-200">{h.memoryUtilizationPercent ?? '—'}</td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-200">{h.storageMaxUtilizationPercent ?? '—'}</td>
                          <td className="py-2 text-slate-400">{h.healthObservations.join(' · ') || 'Nominal'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </Panel>
      )}

      {/* TAB 9: FINDINGS */}
      {activeTab === 'findings' && (
        <Panel
          title={`Device Security & Review Findings (${findings.length})`}
          subtitle="Evidence-backed findings scored by RiskIntelligenceEngine with explicit verification workflow"
          action={
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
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
              title="No Device Findings Matching Filter"
              description="Run an assessment against a paired Windows Local Agent to record endpoint security findings."
            />
          ) : (
            <div className="space-y-3 text-xs">
              {findings.map((f) => (
                <div key={f.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <SeverityText severity={f.severity} />
                      <span className="text-slate-500">·</span>
                      <span className="font-mono text-cyan-300">{f.id}</span>
                      <span className="text-slate-500">·</span>
                      <ConfidenceText confidence={f.confidence} score={f.confidenceScore} />
                      <span className="text-slate-500">·</span>
                      <span className="font-mono text-slate-300 tabular-nums">Risk {f.riskScore}</span>
                    </div>

                    {canOperate ? (
                      <select
                        value={f.verificationStatus}
                        onChange={(e) => void handleUpdateFindingStatus(f.id, e.target.value as VerificationStatus)}
                        className="rounded border border-slate-700 bg-[#0F1624] px-2 py-1 text-slate-200"
                      >
                        <option value="unverified">unverified</option>
                        <option value="verified_present">verified_present</option>
                        <option value="remediated">remediated</option>
                        <option value="accepted_risk">accepted_risk</option>
                        <option value="false_positive">false_positive</option>
                      </select>
                    ) : (
                      <span className="text-slate-400">{f.verificationStatus}</span>
                    )}
                  </div>

                  <h3 className="font-display text-sm font-semibold text-slate-100">{f.observation}</h3>
                  <p className="text-slate-300">{f.potentialImpact}</p>
                  <p className="text-slate-400">
                    <span className="font-medium text-slate-200">Remediation:</span> {f.recommendedRemediation}
                  </p>
                  <p className="text-[11px] text-slate-500">
                    Method: {f.detectionMethod} · Limitations: {f.limitations}
                  </p>
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {/* TAB 10: EVIDENCE */}
      {activeTab === 'evidence' && (
        <Panel
          title={`Device Endpoint Evidence Artifacts (${evidenceItems.length})`}
          subtitle="Immutable SHA-256 hashed telemetry artifacts recorded by EvidenceIntelligenceEngine"
        >
          {evidenceItems.length === 0 ? (
            <EmptyState
              title="No Device Evidence Items Recorded"
              description="Each device assessment generates a SHA-256 verified telemetry bundle stored in the Evidence Centre."
            />
          ) : (
            <div className="space-y-3 text-xs">
              {evidenceItems.map((ev) => {
                const ver = evidenceVerification[ev.id];
                return (
                  <div key={ev.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-cyan-300">{ev.id}</span>
                        <span className="text-slate-500">·</span>
                        <span className="text-slate-300">{ev.artifactType}</span>
                        <span className="text-slate-500">·</span>
                        <span className="font-mono text-slate-400 tabular-nums">{formatUtcTime(ev.capturedAt)}</span>
                      </div>
                      <p className="font-mono text-[11px] text-slate-400 truncate">SHA-256: {ev.sha256Hash}</p>
                      <p className="text-slate-400">Source: {ev.source}</p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {ver && (
                        <span className={`inline-flex items-center gap-1 font-medium ${ver.valid ? 'text-emerald-400' : 'text-rose-400'}`}>
                          <CheckCircle2 className="h-3.5 w-3.5" /> {ver.valid ? 'Hash Verified' : 'Mismatch'}
                        </span>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleVerifyEvidence(ev.id)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-1.5 font-medium text-slate-200 hover:bg-slate-800"
                      >
                        <Archive className="h-3.5 w-3.5" /> Verify SHA-256
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      )}

      {/* TAB 11: HISTORY */}
      {activeTab === 'history' && (
        <div className="space-y-6">
          <Panel
            title={`Device Assessment Timeline (${historyData?.assessments.length ?? 0})`}
            subtitle="Historical device assessments, software inventory snapshot counts, and audit log"
          >
            {!historyData?.assessments.length ? (
              <EmptyState
                title="No Device Assessment History"
                description="Completed and partial device assessments are tracked chronologically here."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Assessment ID</th>
                      <th className="py-2 pr-3 font-medium">Started</th>
                      <th className="py-2 pr-3 font-medium">Actor</th>
                      <th className="py-2 pr-3 font-medium">Operations Executed</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 font-medium">Evidence ID</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {historyData.assessments.map((asm) => (
                      <tr key={asm.id}>
                        <td className="py-2.5 pr-3 font-mono text-cyan-300">{asm.id}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">{formatUtcTime(asm.startedAt)}</td>
                        <td className="py-2.5 pr-3 text-slate-200">{asm.actor}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-300">{asm.operationsExecuted.join(', ')}</td>
                        <td className="py-2.5 pr-3">
                          <span className={asm.status === 'completed' ? 'text-emerald-400' : 'text-amber-300'}>
                            {asm.status}
                          </span>
                        </td>
                        <td className="py-2.5 font-mono text-slate-400">{asm.evidenceId ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          {historyData?.softwareSnapshots && historyData.softwareSnapshots.length > 0 && (
            <Panel title="Software Inventory Snapshot Counts" subtitle="Recorded items per historical assessment">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
                {historyData.softwareSnapshots.map((snap) => (
                  <div key={snap.assessmentId} className="rounded-lg border border-slate-800 bg-[#090D16] p-3">
                    <p className="font-mono text-cyan-300">{snap.assessmentId}</p>
                    <p className="mt-1 font-mono text-base font-semibold text-slate-100 tabular-nums">
                      {snap.itemCount} applications
                    </p>
                    <p className="mt-0.5 font-mono text-slate-400 tabular-nums">{formatUtcTime(snap.observedAt)}</p>
                  </div>
                ))}
              </div>
            </Panel>
          )}
        </div>
      )}

      {/* TAB 12: REPORTS */}
      {activeTab === 'reports' && (
        <Panel
          title="Device Security & Endpoint Intelligence Report (14 Sections)"
          subtitle="Generates authenticated PDF, JSON, and formula-safe CSV reports from stored endpoint assessments"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!report}
                onClick={() => {
                  if (!report) return;
                  const doc = buildDeviceReportPdf(report);
                  doc.save(`em-sentinel-device-report-${report.reportId.toLowerCase()}.pdf`);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" /> Download PDF
              </button>
              <button
                type="button"
                disabled={!currentUser}
                onClick={() =>
                  void handleAuthenticatedExport(
                    `/api/device/reports/export.json${selectedAssessmentId ? `?assessmentId=${encodeURIComponent(selectedAssessmentId)}` : ''}`,
                    'em-sentinel-device-report.json',
                    'application/json',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
              >
                JSON
              </button>
              <button
                type="button"
                disabled={!currentUser}
                onClick={() =>
                  void handleAuthenticatedExport(
                    `/api/device/reports/export.csv${selectedAssessmentId ? `?assessmentId=${encodeURIComponent(selectedAssessmentId)}` : ''}`,
                    'em-sentinel-device-report.csv',
                    'text/csv;charset=utf-8',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
              >
                CSV
              </button>
            </div>
          }
        >
          {historyData && historyData.assessments.length > 0 && (
            <div className="mb-4">
              <label htmlFor="device-report-assessment" className="block text-xs font-medium text-slate-300">
                Report Assessment Scope
              </label>
              <select
                id="device-report-assessment"
                value={selectedAssessmentId}
                onChange={(e) => setSelectedAssessmentId(e.target.value)}
                className="mt-1 w-full max-w-md rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs text-slate-100"
              >
                <option value="">Latest Device Assessment</option>
                {historyData.assessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.id} — {formatUtcTime(a.startedAt)} ({a.status})
                  </option>
                ))}
              </select>
            </div>
          )}

          {!report ? (
            <EmptyState
              title="No Device Report Available"
              description="Sign in and inspect a paired Windows endpoint to generate the 14-section Device Security Report."
            />
          ) : (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1">
                  <p className="text-slate-400">Device &amp; OS</p>
                  <p className="font-semibold text-slate-100">{report.deviceInformation.deviceLabel}</p>
                  <p className="font-mono text-slate-300">{report.deviceInformation.hostname}</p>
                  <p className="text-slate-400">
                    {report.operatingSystemDetails.osName} ({report.operatingSystemDetails.osBuild})
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1">
                  <p className="text-slate-400">Telemetry Snapshot</p>
                  <p className="font-mono font-semibold text-slate-100 tabular-nums">
                    {report.softwareInventory.length} Software · {report.processObservations.length} Proc
                  </p>
                  <p className="font-mono text-slate-400 tabular-nums">
                    {report.startupObservations.length} Startup · {report.evidenceReferences.length} Evidence
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1">
                  <p className="text-slate-400">Risk Assessment</p>
                  <p className="font-mono font-semibold text-amber-300 tabular-nums">
                    {report.riskAssessment.highestSeverity} · Max Risk {report.riskAssessment.maxRiskScore}
                  </p>
                  <p className="text-slate-400 tabular-nums">
                    Open Findings: {report.riskAssessment.openFindingsCount}
                  </p>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-2">
                <p className="font-semibold text-slate-200">Prioritized Recommendations ({report.recommendations.length})</p>
                {report.recommendations.map((rec, idx) => (
                  <div key={`${rec.priority}-${idx}`} className="border-b border-slate-800/70 pb-2 last:border-0 last:pb-0">
                    <span className="font-mono text-cyan-300 mr-2">{rec.priority}</span>
                    <span className="font-medium text-slate-100">{rec.title}</span>
                    <p className="text-slate-400 mt-0.5">{rec.action}</p>
                  </div>
                ))}
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1.5">
                <p className="font-semibold text-slate-200">Collection Limitations</p>
                <ul className="list-disc pl-4 space-y-1 text-slate-400">
                  {report.collectionLimitations.map((lim) => (
                    <li key={lim}>{lim}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}
