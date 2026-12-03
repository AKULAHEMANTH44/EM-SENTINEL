import { useState, type FormEvent } from 'react';
import { CheckCircle2, Stethoscope } from 'lucide-react';
import { api, type AuthUser } from '../api';
import type { ErrorDiagnosticRecord } from '../../shared/types';
import { ConfidenceText, EmptyState, Panel, StatusNotice, formatUtcTime } from './ui';

export function ErrorIntelligenceView({
  currentUser,
  diagnostics,
  onOpenAuth,
  onRefreshData,
}: {
  currentUser: AuthUser | null;
  diagnostics: ErrorDiagnosticRecord[];
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
}) {
  const [sourceType, setSourceType] = useState('http_error');
  const [statusCode, setStatusCode] = useState('502');
  const [rawMessage, setRawMessage] = useState(
    '502 Bad Gateway: connect() failed (111: Connection refused) while connecting to upstream http://127.0.0.1:8000',
  );
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleDiagnose = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    setSubmitting(true);
    try {
      await api.diagnoseError({
        sourceType,
        rawMessage,
        statusCode: statusCode ? Number(statusCode) : null,
      });
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Diagnostic analysis failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerify = async (id: string, status: 'resolved' | 'persisting') => {
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    try {
      await api.verifyDiagnostic(id, status);
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update verification.');
    }
  };

  return (
    <div className="space-y-6">
      <Panel
        title="Shared Error Intelligence Diagnostic System"
        subtitle="Division 39 · Classifies error signals, estimates confidence, and distinguishes possible causes from proven facts"
      >
        <form onSubmit={handleDiagnose} className="space-y-4">
          {error && <StatusNotice kind="error" message={error} />}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="err-source" className="block text-xs font-medium text-slate-300">
                Error Domain
              </label>
              <select
                id="err-source"
                value={sourceType}
                onChange={(e) => setSourceType(e.target.value)}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="http_error">HTTP Error</option>
                <option value="website_failure">Website / TLS Failure</option>
                <option value="application_error">Application Exception / Stack Trace</option>
                <option value="server_error">Server / Reverse Proxy Error</option>
                <option value="config_error">Configuration Error</option>
                <option value="dependency_error">Software Dependency Error</option>
                <option value="network_error">Network / DNS Connection Error</option>
                <option value="os_diagnostic">Operating-System Diagnostic Message</option>
              </select>
            </div>
            <div>
              <label htmlFor="err-code" className="block text-xs font-medium text-slate-300">
                HTTP / Exit Status Code (Optional)
              </label>
              <input
                id="err-code"
                type="number"
                min={100}
                max={599}
                value={statusCode}
                onChange={(e) => setStatusCode(e.target.value)}
                placeholder="e.g. 502"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label htmlFor="err-msg" className="block text-xs font-medium text-slate-300">
              Diagnostic Log, Error Message, or Stack Trace
            </label>
            <textarea
              id="err-msg"
              rows={4}
              required
              value={rawMessage}
              onChange={(e) => setRawMessage(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-2 text-xs">
              <button
                type="button"
                onClick={() => {
                  setSourceType('website_failure');
                  setStatusCode('');
                  setRawMessage('Error: CERT_HAS_EXPIRED during TLS handshake to api.example.org');
                }}
                className="rounded border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800"
              >
                Sample TLS Error
              </button>
              <button
                type="button"
                onClick={() => {
                  setSourceType('network_error');
                  setStatusCode('');
                  setRawMessage('getaddrinfo ENOTFOUND internal-gateway.example.net');
                }}
                className="rounded border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800"
              >
                Sample DNS Error
              </button>
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Stethoscope className="h-3.5 w-3.5" />
              <span>{submitting ? 'Analysing...' : 'Analyse Error'}</span>
            </button>
          </div>
        </form>
      </Panel>

      <Panel title={`Diagnostic Records (${diagnostics.length})`} subtitle="Stored error investigations with causal hypotheses and verification state">
        {diagnostics.length === 0 ? (
          <EmptyState
            title="No Error Diagnostics Recorded"
            description="Submit an HTTP, TLS, DNS, dependency, or server error message above to generate structured root-cause hypotheses."
          />
        ) : (
          <div className="space-y-4">
            {diagnostics.map((d) => (
              <div key={d.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-cyan-300">{d.id}</span>
                    <span className="text-slate-500">·</span>
                    <span className="font-medium text-slate-200">{d.classification}</span>
                    <span className="text-slate-500">·</span>
                    <span className="font-mono text-slate-400">{formatUtcTime(d.createdAt)}</span>
                  </div>
                  <div className="flex items-center gap-3">
                    <ConfidenceText confidence={d.confidenceLevel} score={d.confidenceScore} />
                    <span
                      className={`text-xs font-medium ${
                        d.verificationStatus === 'resolved'
                          ? 'text-emerald-400'
                          : d.verificationStatus === 'persisting'
                            ? 'text-rose-400'
                            : 'text-slate-400'
                      }`}
                    >
                      {d.verificationStatus}
                    </span>
                  </div>
                </div>

                <pre className="overflow-x-auto rounded border border-slate-800/80 bg-[#0F1624] p-2.5 font-mono text-[11px] text-slate-300">
                  {d.rawMessage}
                </pre>

                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div>
                    <p className="text-xs font-medium text-slate-300">Candidate Root Causes (Hypotheses)</p>
                    <ul className="mt-1.5 space-y-2 text-xs">
                      {d.possibleCauses.map((c, idx) => (
                        <li key={idx} className="rounded border border-slate-800/70 bg-[#0F1624] p-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-slate-200">{c.cause}</span>
                            <ConfidenceText confidence={c.likelihood} />
                          </div>
                          <p className="mt-1 text-slate-400">{c.rationale}</p>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <p className="text-xs font-medium text-slate-300">Recommended Corrective Actions</p>
                    <ul className="mt-1.5 space-y-2 text-xs">
                      {d.recommendedActions.map((a, idx) => (
                        <li key={idx} className="rounded border border-slate-800/70 bg-[#0F1624] p-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-cyan-300">{a.title}</span>
                            <span className="text-[11px] text-slate-400">
                              {a.requiresApproval ? 'Queued in Defensive Actions' : 'Advisory'}
                            </span>
                          </div>
                          <p className="mt-1 text-slate-300">{a.steps}</p>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-2.5 text-xs">
                  <span className="text-slate-400">
                    Evidence Note: {String(d.supportingEvidence.epistemicNote || '')}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleVerify(d.id, 'resolved')}
                      className="inline-flex items-center gap-1 rounded border border-emerald-500/40 px-2.5 py-1 text-emerald-300 hover:bg-emerald-950/40"
                    >
                      <CheckCircle2 className="h-3 w-3" /> Mark Resolved
                    </button>
                    <button
                      type="button"
                      onClick={() => handleVerify(d.id, 'persisting')}
                      className="rounded border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800"
                    >
                      Still Persisting
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
