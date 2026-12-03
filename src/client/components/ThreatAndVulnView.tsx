import { useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  ShieldAlert,
  Search,
  Database,
  Cpu,
  FileSearch,
  AlertTriangle,
  FileText,
  Activity,
  Download,
  Plus,
  Trash2,
  CheckCircle,
  Clock,
  Zap,
} from 'lucide-react';
import { api, type AuthUser } from '../api';
import type { SeverityLevel } from '../../shared/types';
import { EmptyState, Panel, SeverityText, StatusNotice } from './ui';

export function ThreatIntelligenceView({
  currentUser,
  onOpenAuth,
}: {
  currentUser: AuthUser | null;
  onOpenAuth: () => void;
}) {
  const [activeTab, setActiveTab] = useState<
    | 'overview'
    | 'vulnerabilities'
    | 'cves'
    | 'software_risk'
    | 'advisories'
    | 'threat_intelligence'
    | 'iocs'
    | 'file_analysis'
    | 'correlations'
    | 'datasets'
    | 'evidence'
    | 'history'
    | 'reports'
  >('overview');

  const [overview, setOverview] = useState<Record<string, unknown> | null>(null);
  const [datasets, setDatasets] = useState<any[]>([]);
  const [cves, setCves] = useState<any[]>([]);
  const [cveSearch, setCveSearch] = useState('');
  const [cveSeverity, setCveSeverity] = useState('ALL');
  const [advisories, setAdvisories] = useState<any[]>([]);
  const [threatActors, setThreatActors] = useState<any[]>([]);
  const [iocs, setIocs] = useState<any[]>([]);
  const [fileAnalyses, setFileAnalyses] = useState<any[]>([]);
  const [correlations, setCorrelations] = useState<any[]>([]);
  const [softwareAssessment, setSoftwareAssessment] = useState<any | null>(null);
  const [evidenceList, setEvidenceList] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [reportData, setReportData] = useState<any | null>(null);

  const [newIocType, setNewIocType] = useState('domain');
  const [newIocVal, setNewIocVal] = useState('');
  const [newIocConf, setNewIocConf] = useState('HIGH');
  const [newIocSource, setNewIocSource] = useState('Analyst Triage');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, ds, cv, adv, act, ioc, fa, corr, ev, aud] = await Promise.all([
        api.getThreatOverview(),
        api.getThreatDatasets(),
        api.getThreatCves(cveSearch, cveSeverity),
        api.getThreatAdvisories(),
        api.getThreatActors(),
        api.getThreatIocs(),
        api.getFileAnalyses(),
        api.getThreatCorrelations(),
        api.listEvidence(),
        api.listAuditLogs(),
      ]);
      setOverview(ov);
      setDatasets(ds.datasets || []);
      setCves(cv.vulnerabilities || []);
      setAdvisories(adv.advisories || []);
      setThreatActors(act.threatActors || []);
      setIocs(ioc.indicators || []);
      setFileAnalyses(fa.analyses || []);
      setCorrelations(corr.correlations || []);
      setEvidenceList(ev.evidence || []);
      setAuditLogs(aud.logs || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load threat intelligence data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [cveSearch, cveSeverity]);

  const handleCreateIoc = async (e: FormEvent) => {
    e.preventDefault();
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    if (!newIocVal.trim()) return;
    try {
      await api.createThreatIoc({
        indicatorType: newIocType,
        indicatorValue: newIocVal.trim(),
        confidence: newIocConf,
        source: newIocSource,
      });
      setNewIocVal('');
      setSuccessMsg('Indicator successfully recorded.');
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create IOC.');
    }
  };

  const handleDeleteIoc = async (id: string) => {
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.deleteThreatIoc(id);
      setSuccessMsg('Indicator deleted.');
      loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete IOC.');
    }
  };

  const handleRunSoftwareRisk = async () => {
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    setLoading(true);
    try {
      const res = await api.evaluateSoftwareRisk();
      setSoftwareAssessment(res);
      setSuccessMsg('Software vulnerability assessment completed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Software assessment failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    if (file.size > 512 * 1024) {
      setError('Static file triage is capped at 512 KB.');
      return;
    }
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const resultStr = String(reader.result || '');
        const base64Content = resultStr.includes(',') ? resultStr.split(',')[1] : '';
        await api.triageFile(file.name, base64Content);
        setSuccessMsg(`File "${file.name}" successfully triaged.`);
        loadData();
      } catch (err) {
        setError(err instanceof Error ? err.message : 'File triage failed.');
      }
    };
    reader.readAsDataURL(file);
  };

  const handleFetchReport = async (format: 'json' | 'csv') => {
    try {
      const res = await api.exportThreatReport(format);
      if (format === 'csv') {
        const blob = new Blob([res], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `emsentinel-threat-report.csv`;
        a.click();
        URL.revokeObjectURL(url);
      } else {
        setReportData(res.report);
      }
      setSuccessMsg(`Threat intelligence report exported as ${format.toUpperCase()}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    }
  };

  const tabs = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'vulnerabilities', label: 'Vulnerability Intel', icon: ShieldAlert },
    { id: 'cves', label: 'CVE Explorer', icon: Search },
    { id: 'software_risk', label: 'Software Risk', icon: Cpu },
    { id: 'advisories', label: 'Security Advisories', icon: FileText },
    { id: 'threat_intelligence', label: 'Threat Actors', icon: AlertTriangle },
    { id: 'iocs', label: 'IOC Manager', icon: Zap },
    { id: 'file_analysis', label: 'File Analysis', icon: FileSearch },
    { id: 'correlations', label: 'Threat Correlation', icon: Activity },
    { id: 'datasets', label: 'Datasets', icon: Database },
    { id: 'evidence', label: 'Evidence', icon: CheckCircle },
    { id: 'history', label: 'History', icon: Clock },
    { id: 'reports', label: 'Reports', icon: Download },
  ];

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="rounded-xl border border-cyan-500/30 bg-gradient-to-r from-slate-900 via-[#0F1624] to-slate-900 p-6 shadow-xl">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <span className="rounded bg-cyan-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-400">
                PHASE 5 ECOSYSTEM
              </span>
              <span className="rounded bg-emerald-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-400">
                Offline-First & Deterministic
              </span>
            </div>
            <h1 className="mt-2 text-2xl font-bold tracking-tight text-white">
              Threat & Vulnerability Intelligence Ecosystem
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Unified defensive intelligence workspace integrating CVE knowledge bases, software risk matching, IOC tracking, non-executing file triage, and cross-domain threat correlation.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={() => handleFetchReport('csv')}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-800 border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <Download className="h-4 w-4" /> Export CSV
            </button>
            <button
              onClick={() => handleFetchReport('json')}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500"
            >
              <FileText className="h-4 w-4" /> Generate Report
            </button>
          </div>
        </div>
      </div>

      {error && <StatusNotice kind="error" message={error} />}
      {successMsg && <StatusNotice kind="success" message={successMsg} />}

      {/* Tabs Navigation */}
      <div className="flex overflow-x-auto rounded-xl border border-slate-800 bg-[#090D16] p-1.5 scrollbar-none">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => {
                setActiveTab(tab.id as any);
                setSuccessMsg(null);
              }}
              className={`flex items-center gap-2 whitespace-nowrap rounded-lg px-3.5 py-2 text-xs font-medium transition-colors ${
                isActive
                  ? 'bg-cyan-600 text-white shadow-lg'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div className="space-y-6">
        {activeTab === 'overview' && (
          <div className="grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-5 shadow-lg">
              <p className="text-xs font-medium text-slate-400">Imported Datasets</p>
              <p className="mt-2 font-mono text-3xl font-bold text-white tabular-nums">
                {String(overview?.datasetsImported || 0)}
              </p>
              <p className="mt-1 text-xs text-cyan-400">Validated offline knowledge bundles</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-5 shadow-lg">
              <p className="text-xs font-medium text-slate-400">Total CVE Records</p>
              <p className="mt-2 font-mono text-3xl font-bold text-white tabular-nums">
                {String(overview?.totalCves || 0)}
              </p>
              <p className="mt-1 text-xs text-emerald-400">Indexed vulnerability intelligence</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-5 shadow-lg">
              <p className="text-xs font-medium text-slate-400">Active IOC Indicators</p>
              <p className="mt-2 font-mono text-3xl font-bold text-white tabular-nums">
                {String(overview?.totalIndicators || 0)}
              </p>
              <p className="mt-1 text-xs text-amber-400">Hashes, domains, IPs, URLs</p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-5 shadow-lg">
              <p className="text-xs font-medium text-slate-400">Correlated Threats</p>
              <p className="mt-2 font-mono text-3xl font-bold text-white tabular-nums">
                {String(overview?.correlationsCount || 0)}
              </p>
              <p className="mt-1 text-xs text-cyan-400">Cross-domain asset threat links</p>
            </div>

            {/* Severity Breakdown Panel */}
            <Panel
              className="lg:col-span-4"
              title="Vulnerability Severity Distribution"
              subtitle="Breakdown of indexed CVE records by NVD / CVSS severity rating"
            >
              <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
                {Object.entries((overview?.severityBreakdown as Record<string, number>) || {}).map(([sev, count]) => (
                  <div key={sev} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-center">
                    <SeverityText severity={sev as SeverityLevel} />
                    <p className="mt-2 font-mono text-2xl font-bold text-white tabular-nums">{count}</p>
                  </div>
                ))}
              </div>
            </Panel>
          </div>
        )}

        {activeTab === 'vulnerabilities' && (
          <Panel
            title="Vulnerability Intelligence Summary"
            subtitle="Curated offline vulnerability knowledge base and metadata provenance"
          >
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <p className="text-xs text-slate-400">Knowledge Base Source</p>
                  <p className="mt-1 text-sm font-semibold text-white">NVD / OSV Offline Sync Bundle</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <p className="text-xs text-slate-400">Verification Status</p>
                  <p className="mt-1 text-sm font-semibold text-emerald-400">Cryptographically Validated</p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4">
                  <p className="text-xs text-slate-400">External API Dependency</p>
                  <p className="mt-1 text-sm font-semibold text-cyan-400">Zero External Calls (Fully Offline)</p>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="border-b border-slate-800 bg-slate-900/50 uppercase text-slate-400 font-mono">
                    <tr>
                      <th className="p-3">Dataset ID</th>
                      <th className="p-3">Name</th>
                      <th className="p-3">Provenance</th>
                      <th className="p-3">Records</th>
                      <th className="p-3">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono">
                    {datasets.map((ds) => (
                      <tr key={ds.id} className="hover:bg-slate-800/30">
                        <td className="p-3 font-semibold text-cyan-400">{ds.id}</td>
                        <td className="p-3 text-slate-100">{ds.name}</td>
                        <td className="p-3 text-slate-400">{ds.sourceProvenance}</td>
                        <td className="p-3 tabular-nums">{ds.recordCount}</td>
                        <td className="p-3 text-emerald-400">{ds.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </Panel>
        )}

        {activeTab === 'cves' && (
          <Panel
            title="CVE Knowledge Explorer"
            subtitle="Search and inspect indexed CVE records, CVSS scores, CWE classifications, and remediation guidance"
          >
            <div className="space-y-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                  <input
                    type="text"
                    placeholder="Search by CVE ID, title, or keyword..."
                    value={cveSearch}
                    onChange={(e) => setCveSearch(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] pl-9 pr-4 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <select
                  value={cveSeverity}
                  onChange={(e) => setCveSeverity(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>

              <div className="space-y-3">
                {cves.length === 0 ? (
                  <EmptyState
                    title="No CVE records found matching query."
                    description="Try adjusting your search criteria or severity filters."
                  />
                ) : (
                  cves.map((cve) => (
                    <div key={cve.id} className="rounded-xl border border-slate-800 bg-[#090D16] p-4 shadow">
                      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                        <div className="flex items-center gap-3">
                          <span className="font-mono text-sm font-bold text-cyan-400">{cve.cveId}</span>
                          <SeverityText severity={cve.severity} />
                          {cve.cvssScore && (
                            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
                              CVSS {cve.cvssScore}
                            </span>
                          )}
                          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-400">
                            {cve.cweId}
                          </span>
                        </div>
                        <span className="text-xs text-slate-500">Published: {cve.publishedDate}</span>
                      </div>
                      <h3 className="mt-2 text-sm font-semibold text-white">{cve.title}</h3>
                      <p className="mt-1 text-xs text-slate-300">{cve.description}</p>
                      <div className="mt-3 rounded-lg border border-cyan-500/20 bg-cyan-950/20 p-3">
                        <p className="text-xs font-semibold text-cyan-300">Remediation Recommendation:</p>
                        <p className="mt-1 text-xs text-slate-200">{cve.remediation}</p>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </Panel>
        )}

        {activeTab === 'software_risk' && (
          <Panel
            title="Software Vulnerability Risk Assessment"
            subtitle="Match installed software inventories (from Phase 4 Device Agent) against local CVE and advisory catalogs"
          >
            <div className="space-y-4">
              <div className="flex justify-between items-center">
                <p className="text-xs text-slate-400">
                  Evaluates package versions against known vulnerable version ranges.
                </p>
                <button
                  onClick={handleRunSoftwareRisk}
                  disabled={loading}
                  className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  {loading ? 'Evaluating...' : 'Run Software Risk Assessment'}
                </button>
              </div>

              {softwareAssessment && (
                <div className="space-y-4 border-t border-slate-800 pt-4">
                  <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">
                    <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3">
                      <p className="text-xs text-slate-400">Scanned Packages</p>
                      <p className="mt-1 font-mono text-xl font-bold text-white tabular-nums">
                        {softwareAssessment.scannedItemsCount}
                      </p>
                    </div>
                    <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3">
                      <p className="text-xs text-slate-400">Vulnerability Matches</p>
                      <p className="mt-1 font-mono text-xl font-bold text-amber-400 tabular-nums">
                        {softwareAssessment.vulnerabilityMatchesCount}
                      </p>
                    </div>
                  </div>

                  <p className="text-xs text-slate-300 bg-[#090D16] p-3 rounded-lg border border-slate-800">
                    {softwareAssessment.summary}
                  </p>

                  <div className="space-y-3">
                    {softwareAssessment.matches.map((m: any, idx: number) => (
                      <div key={idx} className="rounded-lg border border-slate-800 bg-[#090D16] p-3 text-xs">
                        <div className="flex justify-between items-center">
                          <span className="font-mono font-semibold text-white">
                            {m.softwareName} (v{m.installedVersion || 'unknown'})
                          </span>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-cyan-400">{m.matchedCveId}</span>
                            <SeverityText severity={m.severity} />
                          </div>
                        </div>
                        <p className="mt-1 text-slate-300">{m.vulnerabilityTitle}</p>
                        <p className="mt-1 text-cyan-300">Remediation: {m.remediation}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </Panel>
        )}

        {activeTab === 'advisories' && (
          <Panel
            title="Security Advisory Intelligence"
            subtitle="Vendor and ecosystem security advisories with patch availability"
          >
            <div className="space-y-3">
              {advisories.map((adv) => (
                <div key={adv.id} className="rounded-xl border border-slate-800 bg-[#090D16] p-4 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-cyan-400">{adv.advisoryId}</span>
                    <SeverityText severity={adv.severity} />
                  </div>
                  <h3 className="mt-1.5 text-sm font-semibold text-white">{adv.title}</h3>
                  <p className="mt-1 text-slate-300">{adv.summary}</p>
                  <div className="mt-3 flex items-center justify-between text-slate-400">
                    <span>Published: {adv.publishedDate}</span>
                    <a
                      href={adv.referenceUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-cyan-400 hover:underline"
                    >
                      Reference Advisory &rarr;
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </Panel>
        )}

        {activeTab === 'threat_intelligence' && (
          <Panel
            title="Threat Actor & Campaign Intelligence"
            subtitle="Track known adversary groups, tactics, techniques, and malware families"
          >
            <div className="space-y-4">
              {threatActors.map((actor) => (
                <div key={actor.id} className="rounded-xl border border-slate-800 bg-[#090D16] p-4 text-xs space-y-2">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-bold text-white">{actor.threatName}</span>
                      <span className="rounded bg-cyan-500/10 px-2 py-0.5 font-mono text-cyan-400">
                        {actor.campaignName || 'Standalone Campaign'}
                      </span>
                    </div>
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-slate-300">
                      ATT&CK: {actor.attckTechniqueId || 'N/A'}
                    </span>
                  </div>
                  <p className="text-slate-300">{actor.description}</p>
                  <div className="rounded-lg bg-slate-900/60 p-3 border border-slate-800">
                    <p className="font-semibold text-slate-200">Mitigations & Defense Actions:</p>
                    <ul className="mt-1 list-disc list-inside space-y-1 text-slate-300">
                      {(actor.mitigations || []).map((m: string, i: number) => (
                        <li key={i}>{m}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              ))}
            </div>
          </Panel>
        )}

        {activeTab === 'iocs' && (
          <Panel
            title="IOC Manager & Observable Triage"
            subtitle="Manage indicators of compromise (file hashes, domains, IPs, URLs, emails) with expiration and confidence ratings"
          >
            <div className="space-y-6">
              <form onSubmit={handleCreateIoc} className="grid grid-cols-1 gap-3 sm:grid-cols-5 items-end rounded-xl border border-slate-800 bg-[#090D16] p-4">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Indicator Type</label>
                  <select
                    value={newIocType}
                    onChange={(e) => setNewIocType(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100"
                  >
                    <option value="domain">Domain</option>
                    <option value="file_hash">File Hash (SHA-256)</option>
                    <option value="ipv4">IPv4 Address</option>
                    <option value="url">URL</option>
                    <option value="email">Email Address</option>
                  </select>
                </div>
                <div className="sm:col-span-2">
                  <label className="block text-xs text-slate-400 mb-1">Indicator Value</label>
                  <input
                    type="text"
                    placeholder="e.g. malicious-domain.biz or hash..."
                    value={newIocVal}
                    onChange={(e) => setNewIocVal(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">Confidence</label>
                  <select
                    value={newIocConf}
                    onChange={(e) => setNewIocConf(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100"
                  >
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>
                <div>
                  <button
                    type="submit"
                    className="w-full rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
                  >
                    Add IOC
                  </button>
                </div>
              </form>

              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs text-slate-300">
                  <thead className="border-b border-slate-800 bg-slate-900/50 uppercase text-slate-400 font-mono">
                    <tr>
                      <th className="p-3">Type</th>
                      <th className="p-3">Indicator Value</th>
                      <th className="p-3">Confidence</th>
                      <th className="p-3">Source</th>
                      <th className="p-3">Created</th>
                      <th className="p-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono">
                    {iocs.map((ioc) => (
                      <tr key={ioc.id} className="hover:bg-slate-800/30">
                        <td className="p-3 font-semibold text-cyan-400">{ioc.indicatorType}</td>
                        <td className="p-3 text-slate-100 break-all">{ioc.indicatorValue}</td>
                        <td className="p-3 text-amber-400">{ioc.confidence}</td>
                        <td className="p-3 text-slate-400">{ioc.source}</td>
                        <td className="p-3 text-slate-500">{new Date(ioc.createdAt).toLocaleDateString()}</td>
                        <td className="p-3 text-right">
                          <button
                            onClick={() => handleDeleteIoc(ioc.id)}
                            className="rounded p-1 text-rose-400 hover:bg-rose-950/30"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </Panel>
        )}

        {activeTab === 'file_analysis' && (
          <Panel
            title="Non-Executing File Triage & Entropy Scanner"
            subtitle="Upload files up to 512 KB for static magic byte verification, extension mismatch detection, and Shannon byte entropy triage"
          >
            <div className="space-y-6">
              <div className="rounded-xl border border-dashed border-slate-700 bg-[#090D16] p-8 text-center">
                <FileSearch className="mx-auto h-10 w-10 text-cyan-400" />
                <p className="mt-3 text-sm font-semibold text-white">Upload Sample for Static Triage</p>
                <p className="mt-1 text-xs text-slate-400">Capped at 512 KB. No execution or detonation.</p>
                <label className="mt-4 inline-flex cursor-pointer items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500">
                  Select File
                  <input type="file" onChange={handleFileChange} className="hidden" />
                </label>
              </div>

              <div className="space-y-4">
                {fileAnalyses.map((fa) => (
                  <div key={fa.id} className="rounded-xl border border-slate-800 bg-[#090D16] p-4 text-xs space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-white">{fa.filename}</span>
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-cyan-400">
                        {fa.detectedMagicType}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 font-mono text-slate-300">
                      <div>Size: {fa.sizeBytes} bytes</div>
                      <div>Entropy: {fa.shannonEntropyBits} bits/byte</div>
                      <div className={fa.extensionMismatch ? 'text-rose-400 font-semibold' : 'text-emerald-400'}>
                        Mismatch: {fa.extensionMismatch ? 'YES' : 'None'}
                      </div>
                      <div>SHA-256: {fa.sha256Hash.slice(0, 12)}...</div>
                    </div>
                    <p className="text-slate-300 bg-slate-900/60 p-2.5 rounded border border-slate-800">
                      Assessment: {fa.entropyAssessment}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </Panel>
        )}

        {activeTab === 'correlations' && (
          <Panel
            title="Threat Correlation Engine"
            subtitle="Cross-domain reasoning linking CVEs, IOCs, device anomalies, and website findings into unified threat vectors"
          >
            <div className="space-y-4">
              {correlations.length === 0 ? (
                <EmptyState
                  title="No active threat correlations detected."
                  description="Run cross-domain assessments to build correlation vectors."
                />
              ) : (
                correlations.map((corr) => (
                  <div key={corr.id} className="rounded-xl border border-slate-800 bg-[#090D16] p-4 text-xs space-y-2">
                    <div className="flex items-center justify-between">
                      <SeverityText severity={corr.severity} />
                      <span className="font-mono text-cyan-400">Confidence: {corr.confidence}</span>
                    </div>
                    <p className="text-sm font-semibold text-white">{corr.reasoningExplanation}</p>
                    <div className="rounded-lg bg-cyan-950/20 border border-cyan-500/20 p-3">
                      <p className="font-semibold text-cyan-300">Recommended Response:</p>
                      <p className="mt-1 text-slate-200">{corr.recommendedResponse}</p>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Panel>
        )}

        {activeTab === 'datasets' && (
          <Panel
            title="Vulnerability Dataset Governance"
            subtitle="Verified dataset schemas, checksum integrity, and version control for offline threat feeds"
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-300">
                <thead className="border-b border-slate-800 bg-slate-900/50 uppercase text-slate-400 font-mono">
                  <tr>
                    <th className="p-3">ID</th>
                    <th className="p-3">Name</th>
                    <th className="p-3">Provenance</th>
                    <th className="p-3">Version</th>
                    <th className="p-3">Checksum</th>
                    <th className="p-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {datasets.map((ds) => (
                    <tr key={ds.id} className="hover:bg-slate-800/30">
                      <td className="p-3 font-semibold text-cyan-400">{ds.id}</td>
                      <td className="p-3 text-slate-100">{ds.name}</td>
                      <td className="p-3 text-slate-400">{ds.sourceProvenance}</td>
                      <td className="p-3 text-slate-300">{ds.version}</td>
                      <td className="p-3 text-slate-500 truncate max-w-[150px]">{ds.checksum}</td>
                      <td className="p-3 text-emerald-400">{ds.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )}

        {activeTab === 'evidence' && (
          <Panel
            title="Cryptographic Evidence Vault"
            subtitle="SHA-256 verified artifacts capturing threat indicators and vulnerability assessments"
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-300">
                <thead className="border-b border-slate-800 bg-slate-900/50 uppercase text-slate-400 font-mono">
                  <tr>
                    <th className="p-3">Evidence ID</th>
                    <th className="p-3">Artifact Type</th>
                    <th className="p-3">Source</th>
                    <th className="p-3">SHA-256 Hash</th>
                    <th className="p-3">Captured</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {evidenceList.map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-800/30">
                      <td className="p-3 font-semibold text-cyan-400">{ev.id}</td>
                      <td className="p-3 text-slate-100">{ev.artifactType}</td>
                      <td className="p-3 text-slate-400">{ev.source}</td>
                      <td className="p-3 text-slate-500 truncate max-w-[200px]">{ev.sha256Hash}</td>
                      <td className="p-3 text-slate-400">{new Date(ev.capturedAt).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )}

        {activeTab === 'history' && (
          <Panel
            title="Operator Audit Log & Assessment History"
            subtitle="Immutable record of authentication events, IOC creations, and threat evaluations"
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-300">
                <thead className="border-b border-slate-800 bg-slate-900/50 uppercase text-slate-400 font-mono">
                  <tr>
                    <th className="p-3">Timestamp</th>
                    <th className="p-3">Actor</th>
                    <th className="p-3">Action</th>
                    <th className="p-3">Resource</th>
                    <th className="p-3">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-800/30">
                      <td className="p-3 text-slate-400">{new Date(log.timestamp).toLocaleString()}</td>
                      <td className="p-3 font-semibold text-white">{log.actor}</td>
                      <td className="p-3 text-cyan-400">{log.action}</td>
                      <td className="p-3 text-slate-300">{log.resourceType}</td>
                      <td className="p-3 text-emerald-400">{log.outcome}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        )}

        {activeTab === 'reports' && (
          <Panel
            title="Threat & Vulnerability Intelligence Reports"
            subtitle="Structured executive summary and technical appendices ready for export"
          >
            <div className="space-y-6">
              <div className="flex gap-3">
                <button
                  onClick={() => handleFetchReport('csv')}
                  className="rounded-lg bg-slate-800 border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700"
                >
                  Download CSV Report
                </button>
                <button
                  onClick={() => handleFetchReport('json')}
                  className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
                >
                  Load JSON Report Model
                </button>
              </div>

              {reportData && (
                <div className="rounded-xl border border-slate-800 bg-[#090D16] p-6 space-y-4 font-mono text-xs">
                  <div className="flex justify-between items-center border-b border-slate-800 pb-3">
                    <span className="text-cyan-400 font-bold">{reportData.reportId}</span>
                    <span className="text-slate-400">Generated: {reportData.generatedAt}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                    <div>Total CVEs: {reportData.scopeSummary.totalCves}</div>
                    <div>Advisories: {reportData.scopeSummary.totalAdvisories}</div>
                    <div>Threat Actors: {reportData.scopeSummary.totalThreatRecords}</div>
                    <div>IOCs: {reportData.scopeSummary.totalIndicators}</div>
                  </div>
                  <div>
                    <p className="font-semibold text-slate-200 mb-2">Key Recommendations:</p>
                    <ul className="space-y-1 text-slate-300">
                      {reportData.recommendations.map((rec: any, idx: number) => (
                        <li key={idx}>
                          [{rec.priority}] {rec.title}: {rec.action}
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </div>
          </Panel>
        )}
      </div>
    </div>
  );
}

export function VulnerabilityIntelligenceView(props: { currentUser: AuthUser | null; onOpenAuth: () => void }) {
  return <ThreatIntelligenceView {...props} />;
}
