import { ArrowRight, CheckCircle2, Cpu, ShieldCheck } from 'lucide-react';
import type { DashboardSummary } from '../../shared/types';
import { EmptyState, Panel, formatUtcTime } from './ui';

export function OverviewView({
  summary,
  loading,
  error,
  onNavigate,
}: {
  summary: DashboardSummary | null;
  loading: boolean;
  error: string | null;
  onNavigate: (view: string) => void;
}) {
  if (loading && !summary) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-28 animate-pulse rounded-xl border border-slate-800 bg-[#0F1624]" />
          ))}
        </div>
        <div className="h-64 animate-pulse rounded-xl border border-slate-800 bg-[#0F1624]" />
      </div>
    );
  }

  if (error || !summary) {
    return (
      <Panel title="System Telemetry Unavailable">
        <p className="text-sm text-rose-300">{error || 'Unable to load system summary from backend.'}</p>
      </Panel>
    );
  }

  const dp = summary.divisionProgress;
  const stats = [
    {
      label: 'Total Registered Assets',
      value: summary.counts.totalAssets,
      note: 'Tracked in Digital Reality Engine',
      route: 'live-intelligence',
    },
    {
      label: 'Assessments Performed',
      value: summary.counts.assessmentsPerformed,
      note: 'Consent-verified executions',
      route: 'website-security',
    },
    {
      label: 'Open Findings',
      value: summary.counts.openFindings,
      note: `${summary.counts.evidenceArtifacts} SHA-256 evidence artifacts`,
      route: 'evidence-centre',
    },
    {
      label: 'Critical & High Findings',
      value: summary.counts.criticalAndHighFindings,
      note: `${summary.counts.pendingActions} pending defensive actions`,
      route: 'risk-intelligence',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Platform Identity & Operational Summary */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0F1624] p-6">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div className="max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span className="font-medium text-cyan-300">EM-SENTINEL Ecosystem</span>
              <span aria-hidden="true">·</span>
              <span className="inline-flex items-center gap-1 text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" />
                System {summary.systemStatus}
              </span>
              <span aria-hidden="true">·</span>
              <span>{summary.databaseEngine}</span>
              <span aria-hidden="true">·</span>
              <span>Offline-First / Zero External AI Runtime Dependencies</span>
            </div>
            <h1 className="mt-2 font-display text-2xl font-bold tracking-tight text-slate-50 text-balance">
              Universal Digital Intelligence & Cybersecurity Engineering Platform
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">
              Every finding, diagnostic hypothesis, and risk score shown below is computed directly from stored SQLite state and verifiable passive or static evidence. No simulated scans or external LLM calls are performed.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('website-security')}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-cyan-500 transition-colors whitespace-nowrap"
            >
              <span>Run Website Assessment</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => onNavigate('divisions')}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#090D16] px-4 py-2.5 text-xs font-medium text-slate-200 hover:border-slate-600 hover:bg-slate-800/70 transition-colors whitespace-nowrap"
            >
              <span>Explore 40 Divisions</span>
            </button>
          </div>
        </div>
      </div>

      {/* Actual Application State KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {stats.map((item) => (
          <button
            key={item.label}
            type="button"
            onClick={() => onNavigate(item.route)}
            className="group rounded-xl border border-slate-800/80 bg-[#0F1624] p-5 text-left transition-colors hover:border-cyan-500/40 focus-visible:outline-2 focus-visible:outline-cyan-400"
          >
            <p className="text-xs font-medium text-slate-400">{item.label}</p>
            <p className="mt-2 font-mono text-3xl font-semibold tabular-nums text-slate-50">
              {item.value}
            </p>
            <p className="mt-2 text-xs text-slate-400 group-hover:text-cyan-300 transition-colors">
              {item.note}
            </p>
          </button>
        ))}
      </div>

      {/* Seven Central Intelligence Engines */}
      <Panel
        title="Seven Central Intelligence Engines"
        subtitle="Documented internal subsystems communicating over typed interfaces"
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          {summary.engines.map((eng) => (
            <div
              key={eng.id}
              className="rounded-lg border border-slate-800/80 bg-[#090D16] p-4 flex flex-col justify-between"
            >
              <div>
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-cyan-400">Engine {eng.number}</span>
                  <span className="text-emerald-400 font-medium">{eng.status}</span>
                </div>
                <h3 className="mt-1.5 font-display text-sm font-semibold text-slate-100">
                  {eng.name}
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">{eng.role}</p>
              </div>
              <div className="mt-3 pt-2.5 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 truncate">
                {eng.interfaces.join(' · ')}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      {/* Division Implementation Progress + Evidence & Activity */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Panel
          className="lg:col-span-5"
          title="40-Division Implementation Progress"
          subtitle="Honest capability accounting across the 200-capability target"
          action={
            <button
              type="button"
              onClick={() => onNavigate('divisions')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
            >
              View All 40
            </button>
          }
        >
          <div className="space-y-4">
            <div>
              <div className="flex items-center justify-between text-xs text-slate-300">
                <span>Capabilities Implemented or Partial</span>
                <span className="font-mono tabular-nums">
                  {dp.implementedCapabilities + dp.partialCapabilities} / {dp.totalCapabilities}
                </span>
              </div>
              <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full bg-cyan-500"
                  style={{
                    width: `${Math.round(
                      ((dp.implementedCapabilities + dp.partialCapabilities) / dp.totalCapabilities) * 100,
                    )}%`,
                  }}
                />
              </div>
            </div>

            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg border border-slate-800/80 bg-[#090D16] p-3">
                <dt className="text-slate-400">Implemented Capabilities</dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-emerald-400">
                  {dp.implementedCapabilities}
                </dd>
              </div>
              <div className="rounded-lg border border-slate-800/80 bg-[#090D16] p-3">
                <dt className="text-slate-400">Partial / Baseline</dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-cyan-300">
                  {dp.partialCapabilities}
                </dd>
              </div>
              <div className="rounded-lg border border-slate-800/80 bg-[#090D16] p-3">
                <dt className="text-slate-400">Requires Local Agent</dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-amber-400">
                  {dp.agentRequiredCapabilities}
                </dd>
              </div>
              <div className="rounded-lg border border-slate-800/80 bg-[#090D16] p-3">
                <dt className="text-slate-400">Planned Roadmap</dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-300">
                  {dp.plannedCapabilities}
                </dd>
              </div>
            </dl>

            <div className="flex items-center justify-between border-t border-slate-800 pt-3 text-xs text-slate-400">
              <span>Operational Divisions: {dp.operationalDivisions}</span>
              <span aria-hidden="true">·</span>
              <span>Partial: {dp.partialDivisions}</span>
              <span aria-hidden="true">·</span>
              <span>Planned/Agent: {dp.plannedOrAgentDivisions}</span>
            </div>
          </div>
        </Panel>

        <Panel
          className="lg:col-span-7"
          title="Recent Assessment & Diagnostic Activity"
          subtitle="Real executions and error investigations recorded in SQLite"
        >
          {summary.recentAssessments.length === 0 && summary.recentDiagnostics.length === 0 ? (
            <EmptyState
              title="No Assessments or Diagnostics Recorded Yet"
              description="Register an authorised target consent scope and run a passive website assessment, or submit an error message to Error Intelligence."
              action={
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => onNavigate('website-security')}
                    className="rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
                  >
                    Start Passive Web Assessment
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('error-intelligence')}
                    className="rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
                  >
                    Diagnose an Error
                  </button>
                </div>
              }
            />
          ) : (
            <div className="space-y-4">
              {summary.recentAssessments.length > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2 pr-3 font-medium">Assessment ID</th>
                        <th className="py-2 pr-3 font-medium">Target</th>
                        <th className="py-2 pr-3 font-medium">Status</th>
                        <th className="py-2 text-right font-medium">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {summary.recentAssessments.map((a) => (
                        <tr key={a.id} className="hover:bg-slate-900/50">
                          <td className="py-2.5 pr-3 font-mono text-cyan-300">{a.id}</td>
                          <td className="py-2.5 pr-3 text-slate-200 max-w-[220px] truncate">{a.target}</td>
                          <td className="py-2.5 pr-3 font-medium text-emerald-400">{a.status}</td>
                          <td className="py-2.5 text-right font-mono text-slate-400 tabular-nums">
                            {formatUtcTime(a.startedAt)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {summary.recentDiagnostics.length > 0 && (
                <div className="border-t border-slate-800 pt-3">
                  <p className="mb-2 text-xs font-medium text-slate-300">Recent Diagnostic Events</p>
                  <ul className="space-y-2">
                    {summary.recentDiagnostics.slice(0, 3).map((d) => (
                      <li
                        key={d.id}
                        className="flex items-center justify-between gap-3 rounded-lg border border-slate-800/80 bg-[#090D16] px-3 py-2 text-xs"
                      >
                        <div className="min-w-0">
                          <span className="font-mono text-cyan-300">{d.id}</span>
                          <span className="mx-2 text-slate-600">·</span>
                          <span className="text-slate-200">{d.classification}</span>
                        </div>
                        <span className="font-mono text-slate-400 shrink-0 tabular-nums">
                          {Math.round(d.confidenceScore * 100)}% conf.
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>

      {/* Evidence & Governance Strip */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">Evidence Integrity</p>
            <p className="mt-1 font-mono text-sm font-semibold text-slate-100 tabular-nums">
              {summary.counts.evidenceArtifacts} SHA-256 Artifacts
            </p>
          </div>
          <ShieldCheck className="h-5 w-5 text-emerald-400" />
        </div>
        <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">Audit Trail</p>
            <p className="mt-1 font-mono text-sm font-semibold text-slate-100 tabular-nums">
              {summary.counts.auditRecords} Immutable Records
            </p>
          </div>
          <CheckCircle2 className="h-5 w-5 text-cyan-400" />
        </div>
        <div className="rounded-xl border border-slate-800/80 bg-[#0F1624] p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">Local Intelligence Mode</p>
            <p className="mt-1 font-mono text-sm font-semibold text-slate-100">
              Deterministic + Statistical
            </p>
          </div>
          <Cpu className="h-5 w-5 text-blue-400" />
        </div>
      </div>
    </div>
  );
}
