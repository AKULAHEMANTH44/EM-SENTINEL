import { useEffect, useState, type FormEvent } from 'react';
import { Cpu, FlaskConical } from 'lucide-react';
import { api, type AuthUser } from '../api';
import type { MlDatasetRecord, MlExperimentRecord } from '../../shared/types';
import { Panel, StatusNotice, formatUtcTime } from './ui';

export function ResearchLabView({
  currentUser,
  onOpenAuth,
}: {
  currentUser: AuthUser | null;
  onOpenAuth: () => void;
}) {
  const [data, setData] = useState<{
    datasets: MlDatasetRecord[];
    experiments: MlExperimentRecord[];
    hardware: Record<string, unknown>;
    externalAiUsed: boolean;
    researchPolicy: string;
  } | null>(null);
  const [thresholdBits, setThresholdBits] = useState(3.65);
  const [evalMetrics, setEvalMetrics] = useState<Record<string, unknown> | null>(null);
  const [dsName, setDsName] = useState('');
  const [dsDomain, setDsDomain] = useState('Web Security Headers');
  const [dsLicense, setDsLicense] = useState('Apache-2.0');
  const [dsProvenance, setDsProvenance] = useState('Internal operator-verified passive header captures');
  const [dsCount, setDsCount] = useState(250);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await api.getResearchOverview();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load AI Research Lab.');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleEvaluateBaseline = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      const res = await api.evaluateBaseline(thresholdBits);
      setEvalMetrics(res.metrics);
      setNotice(`Baseline experiment ${res.experimentId} recorded locally.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Baseline evaluation failed.');
    }
  };

  const handleRegisterDataset = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      const res = await api.registerDataset({
        name: dsName,
        domain: dsDomain,
        license: dsLicense,
        sourceProvenance: dsProvenance,
        recordCount: dsCount,
        trainRatio: 0.7,
        valRatio: 0.15,
        testRatio: 0.15,
      });
      setDsName('');
      setNotice(`Registered dataset ${res.id} with 70/15/15 train/val/test split.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Dataset registration failed.');
    }
  };

  return (
    <div className="space-y-6">
      {data && <StatusNotice kind="info" message={data.researchPolicy} />}
      {error && <StatusNotice kind="error" message={error} />}
      {notice && <StatusNotice kind="success" message={notice} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <Panel
          className="lg:col-span-5"
          title="Local Compute & Baseline Evaluator"
          subtitle="Engine 2 · Runs transparent statistical/rule baselines (never claims neural training)"
        >
          {data?.hardware && (
            <dl className="mb-5 space-y-2 rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs">
              <div className="flex items-center gap-2 text-cyan-300 font-medium pb-1 border-b border-slate-800">
                <Cpu className="h-4 w-4" />
                <span>Detected Local Hardware</span>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-400">CPU Model</dt>
                <dd className="font-mono text-slate-200 truncate max-w-[200px]">
                  {String(data.hardware.cpuModel)}
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-400">Cores / Memory</dt>
                <dd className="font-mono text-slate-200 tabular-nums">
                  {String(data.hardware.cpuCores)} cores · {String(data.hardware.totalMemoryMb)} MB RAM
                </dd>
              </div>
              <div className="flex justify-between">
                <dt className="text-slate-400">External AI APIs</dt>
                <dd className="font-mono text-emerald-400">Disabled (Independent Local)</dd>
              </div>
            </dl>
          )}

          <form onSubmit={handleEvaluateBaseline} className="space-y-3 text-xs">
            <div>
              <label className="flex justify-between text-slate-300">
                <span>Shannon Entropy Threshold (bits)</span>
                <span className="font-mono tabular-nums">{thresholdBits.toFixed(2)}</span>
              </label>
              <input
                type="range"
                min={2.5}
                max={4.5}
                step={0.05}
                value={thresholdBits}
                onChange={(e) => setThresholdBits(Number(e.target.value))}
                className="mt-1.5 w-full accent-cyan-500"
              />
            </div>
            <button
              type="submit"
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 py-2 font-semibold text-white hover:bg-cyan-500"
            >
              <FlaskConical className="h-3.5 w-3.5" />
              <span>Run Statistical Baseline Evaluation</span>
            </button>
          </form>

          {evalMetrics && (
            <div className="mt-4 rounded-lg border border-slate-800 bg-[#090D16] p-3.5 text-xs space-y-2">
              <div className="grid grid-cols-2 gap-2 font-mono">
                <div>Accuracy: {String(evalMetrics.accuracy)}</div>
                <div>F1 Score: {String(evalMetrics.f1Score)}</div>
                <div>Precision: {String(evalMetrics.precision)}</div>
                <div>Recall: {String(evalMetrics.recall)}</div>
              </div>
              <p className="text-slate-400">{String(evalMetrics.note)}</p>
            </div>
          )}
        </Panel>

        <Panel
          className="lg:col-span-7"
          title="Dataset Governance & Licensing Registry"
          subtitle="Provenance, open-source license compliance, and train/validation/test split records"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-3 font-medium">ID</th>
                  <th className="py-2 pr-3 font-medium">Dataset</th>
                  <th className="py-2 pr-3 font-medium">License</th>
                  <th className="py-2 pr-3 font-medium">Split (T/V/Te)</th>
                  <th className="py-2 text-right font-medium">Records</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {(data?.datasets || []).map((ds) => (
                  <tr key={ds.id}>
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{ds.id}</td>
                    <td className="py-2.5 pr-3">
                      <p className="font-medium text-slate-200">{ds.name}</p>
                      <p className="text-[11px] text-slate-400">{ds.sourceProvenance}</p>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ds.license}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">
                      {Math.round(ds.splitConfig.train * 100)}/{Math.round(ds.splitConfig.validation * 100)}/
                      {Math.round(ds.splitConfig.test * 100)}
                    </td>
                    <td className="py-2.5 text-right font-mono text-slate-200 tabular-nums">
                      {ds.recordCount}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <form onSubmit={handleRegisterDataset} className="mt-5 grid grid-cols-1 gap-3 border-t border-slate-800 pt-4 sm:grid-cols-2 text-xs">
            <input
              type="text"
              required
              value={dsName}
              onChange={(e) => setDsName(e.target.value)}
              placeholder="New dataset schema name"
              className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
            />
            <input
              type="text"
              required
              value={dsDomain}
              onChange={(e) => setDsDomain(e.target.value)}
              placeholder="Domain"
              className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
            />
            <input
              type="text"
              required
              value={dsLicense}
              onChange={(e) => setDsLicense(e.target.value)}
              placeholder="License (e.g. Apache-2.0, MIT)"
              className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
            />
            <div className="flex gap-2">
              <input
                type="number"
                min={1}
                value={dsCount}
                onChange={(e) => setDsCount(Number(e.target.value))}
                className="w-24 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <button
                type="submit"
                className="flex-1 rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-3 py-2 font-medium text-cyan-200 hover:bg-cyan-950/60"
              >
                Register Dataset
              </button>
            </div>
            <input
              type="text"
              required
              value={dsProvenance}
              onChange={(e) => setDsProvenance(e.target.value)}
              placeholder="Source provenance"
              className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
            />
          </form>
        </Panel>
      </div>

      <Panel
        title="Experiment History & Model Architecture Documentation"
        subtitle="Separates deterministic/statistical baselines from future local model training phases"
      >
        <div className="space-y-3">
          {(data?.experiments || []).map((exp) => (
            <div key={exp.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-cyan-300">{exp.id}</span>
                  <span className="text-slate-500">·</span>
                  <span className="font-semibold text-slate-100">{exp.modelName}</span>
                  <span className="text-slate-500">·</span>
                  <span className="font-mono text-slate-400">v{exp.version}</span>
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-amber-300">{exp.algorithmType}</span>
                  <span className="text-slate-400">{exp.status}</span>
                </div>
              </div>
              <p className="mt-1.5 text-slate-300">{exp.architectureDoc}</p>
              <p className="mt-1.5 font-mono text-[11px] text-slate-400">
                Metrics: {JSON.stringify(exp.metrics)} · Recorded {formatUtcTime(exp.createdAt)}
              </p>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
