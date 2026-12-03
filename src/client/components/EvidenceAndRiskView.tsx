import { useState, type FormEvent } from 'react';
import { CheckCircle2, Download } from 'lucide-react';
import { api, type AuthUser } from '../api';
import type { EvidenceItemRecord, FindingRecord, SeverityLevel, VerificationStatus } from '../../shared/types';
import { ConfidenceText, EmptyState, Panel, SeverityText, StatusNotice, formatUtcTime } from './ui';

export function EvidenceCentreView({
  currentUser,
  findings,
  evidence,
  onOpenAuth,
  onRefreshData,
}: {
  currentUser: AuthUser | null;
  findings: FindingRecord[];
  evidence: EvidenceItemRecord[];
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
}) {
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const filtered =
    severityFilter === 'ALL'
      ? findings
      : findings.filter((f) => f.severity === severityFilter);

  const handleStatusChange = async (findingId: string, status: VerificationStatus) => {
    setError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.updateFindingStatus(findingId, status);
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update finding status.');
    }
  };

  const handleVerifyArtifact = async (id: string) => {
    setError(null);
    try {
      const res = await api.verifyEvidence(id);
      setVerifyMsg(
        res.valid
          ? `Artifact ${id} SHA-256 integrity verified (${res.computedHash.slice(0, 16)}...).`
          : `Artifact ${id} integrity mismatch detected!`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Integrity verification failed.');
    }
  };

  return (
    <div className="space-y-6">
      {error && <StatusNotice kind="error" message={error} />}
      {verifyMsg && <StatusNotice kind="success" message={verifyMsg} />}

      <Panel
        title={`Universal Security Findings (${filtered.length})`}
        subtitle="Structured findings with evidence, confidence, limitations, and JSON/CSV export"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <a
              href="/api/findings/export.json"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON
            </a>
            <a
              href="/api/findings/export.csv"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </a>
          </div>
        }
      >
        <div className="mb-4 flex flex-wrap gap-1.5">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'].map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                severityFilter === sev
                  ? 'bg-cyan-600 text-white'
                  : 'border border-slate-800 bg-[#090D16] text-slate-300 hover:bg-slate-800'
              }`}
            >
              {sev === 'ALL' ? 'All Severities' : sev}
            </button>
          ))}
        </div>

        {filtered.length === 0 ? (
          <EmptyState
            title="No Findings Matching Current Filter"
            description="Run a passive website assessment in Website Security to populate evidence-backed findings."
          />
        ) : (
          <div className="space-y-3">
            {filtered.map((f) => (
              <div key={f.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-cyan-300">{f.id}</span>
                    <SeverityText severity={f.severity} />
                    <span className="text-slate-500">·</span>
                    <span className="text-slate-300">{f.affectedAsset}</span>
                    <span className="text-slate-500">·</span>
                    <span className="text-slate-400">{f.divisionName}</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <ConfidenceText confidence={f.confidence} score={f.confidenceScore} />
                    <select
                      aria-label={`Verification status for ${f.id}`}
                      value={f.verificationStatus}
                      onChange={(e) =>
                        handleStatusChange(f.id, e.target.value as VerificationStatus)
                      }
                      className="rounded border border-slate-700 bg-[#0F1624] px-2 py-1 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
                    >
                      <option value="verified_present">Verified Present</option>
                      <option value="unverified">Unverified</option>
                      <option value="remediated">Remediated</option>
                      <option value="accepted_risk">Accepted Risk</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </div>
                </div>
                <h4 className="mt-2 font-display text-sm font-semibold text-slate-100">{f.title}</h4>
                <p className="mt-1 text-slate-300">{f.technicalDescription}</p>
                <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
                  <p className="text-slate-400">
                    <span className="text-slate-200 font-medium">Potential Impact:</span> {f.potentialImpact}
                  </p>
                  <p className="text-slate-400">
                    <span className="text-slate-200 font-medium">Remediation:</span> {f.recommendedRemediation}
                  </p>
                </div>
                <p className="mt-2 text-[11px] text-slate-500">
                  Limitations: {f.limitations} · Captured {formatUtcTime(f.createdAt)}
                </p>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title={`Collected Evidence Artifacts (${evidence.length})`}
        subtitle="SHA-256 hashed raw observations captured by Engine 3"
      >
        {evidence.length === 0 ? (
          <EmptyState
            title="No Evidence Artifacts Collected"
            description="Evidence artifacts are automatically created and SHA-256 hashed whenever assessments execute."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3 font-medium">Artifact ID</th>
                  <th className="py-2 pr-3 font-medium">Type</th>
                  <th className="py-2 pr-3 font-medium">Source</th>
                  <th className="py-2 pr-3 font-medium">SHA-256 Digest</th>
                  <th className="py-2 pr-3 font-medium">Captured</th>
                  <th className="py-2 text-right font-medium">Integrity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {evidence.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-900/50">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{ev.id}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{ev.artifactType}</td>
                    <td className="py-2.5 pr-3 text-slate-300 max-w-[200px] truncate">{ev.source}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{ev.sha256Hash.slice(0, 20)}...</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">
                      {formatUtcTime(ev.capturedAt)}
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => handleVerifyArtifact(ev.id)}
                        className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1 text-xs text-emerald-300 hover:bg-slate-800"
                      >
                        <CheckCircle2 className="h-3 w-3" /> Verify Hash
                      </button>
                    </td>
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

export function RiskIntelligenceView({
  findings,
}: {
  findings: FindingRecord[];
}) {
  const [baseImpact, setBaseImpact] = useState(65);
  const [confidenceScore, setConfidenceScore] = useState(0.9);
  const [criticality, setCriticality] = useState<'critical' | 'high' | 'medium' | 'low'>('high');
  const [exposureFactor, setExposureFactor] = useState(1.0);
  const [calcResult, setCalcResult] = useState<{
    riskScore: number;
    severity: string;
    confidence: string;
    priority: string;
    formulaExplanation: string;
  } | null>(null);

  const openFindings = findings.filter(
    (f) => f.verificationStatus !== 'remediated' && f.verificationStatus !== 'false_positive',
  );

  const handleCalculate = async (e: FormEvent) => {
    e.preventDefault();
    const res = await api.calculateRisk({
      baseImpact,
      confidenceScore,
      assetCriticality: criticality,
      exposureFactor,
    });
    setCalcResult(res);
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Panel
          className="lg:col-span-5"
          title="Engine 5 Risk Intelligence Simulator"
          subtitle="Transparent deterministic formula: Impact × Confidence × Asset Criticality × Exposure"
        >
          <form onSubmit={handleCalculate} className="space-y-4 text-xs">
            <div>
              <label className="flex justify-between text-slate-300">
                <span>Base Technical Impact (0–100)</span>
                <span className="font-mono tabular-nums">{baseImpact}</span>
              </label>
              <input
                type="range"
                min={5}
                max={100}
                value={baseImpact}
                onChange={(e) => setBaseImpact(Number(e.target.value))}
                className="mt-1.5 w-full accent-cyan-500"
              />
            </div>

            <div>
              <label className="flex justify-between text-slate-300">
                <span>Evidence Confidence (0.10–1.00)</span>
                <span className="font-mono tabular-nums">{confidenceScore.toFixed(2)}</span>
              </label>
              <input
                type="range"
                min={0.1}
                max={1.0}
                step={0.05}
                value={confidenceScore}
                onChange={(e) => setConfidenceScore(Number(e.target.value))}
                className="mt-1.5 w-full accent-cyan-500"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-300">Asset Criticality</label>
                <select
                  value={criticality}
                  onChange={(e) => setCriticality(e.target.value as typeof criticality)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100"
                >
                  <option value="critical">Critical (1.15x)</option>
                  <option value="high">High (1.00x)</option>
                  <option value="medium">Medium (0.90x)</option>
                  <option value="low">Low (0.75x)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-300">Exposure Factor</label>
                <input
                  type="number"
                  min={0.5}
                  max={1.2}
                  step={0.1}
                  value={exposureFactor}
                  onChange={(e) => setExposureFactor(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 font-mono text-slate-100"
                />
              </div>
            </div>

            <button
              type="submit"
              className="w-full rounded-lg bg-cyan-600 py-2 font-semibold text-white hover:bg-cyan-500"
            >
              Compute Risk & Remediation Priority
            </button>

            {calcResult && (
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                <div className="flex items-center justify-between">
                  <SeverityText severity={calcResult.severity as SeverityLevel} />
                  <span className="font-mono text-sm font-semibold text-slate-100 tabular-nums">
                    Score: {calcResult.riskScore} / 100
                  </span>
                </div>
                <p className="text-slate-300">Priority: {calcResult.priority}</p>
                <p className="font-mono text-[11px] text-slate-400">{calcResult.formulaExplanation}</p>
              </div>
            )}
          </form>
        </Panel>

        <Panel
          className="lg:col-span-7"
          title={`Prioritised Remediation Queue (${openFindings.length})`}
          subtitle="Open findings ordered by calculated Risk Intelligence score"
        >
          {openFindings.length === 0 ? (
            <EmptyState
              title="No Open Risk Items"
              description="Open findings from passive or static assessments will be ranked here automatically."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Finding</th>
                    <th className="py-2 pr-3 font-medium">Asset</th>
                    <th className="py-2 pr-3 font-medium">Severity</th>
                    <th className="py-2 pr-3 font-medium">Confidence</th>
                    <th className="py-2 text-right font-medium">Risk Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {openFindings.map((f) => (
                    <tr key={f.id}>
                      <td className="py-2.5 pr-3 text-slate-200 max-w-[260px] truncate">{f.title}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400 max-w-[160px] truncate">{f.affectedAsset}</td>
                      <td className="py-2.5 pr-3">
                        <SeverityText severity={f.severity} />
                      </td>
                      <td className="py-2.5 pr-3">
                        <ConfidenceText confidence={f.confidence} score={f.confidenceScore} />
                      </td>
                      <td className="py-2.5 text-right font-mono font-semibold text-slate-100 tabular-nums">
                        {f.riskScore}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
