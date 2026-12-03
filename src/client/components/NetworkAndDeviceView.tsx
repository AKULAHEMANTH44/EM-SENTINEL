import { useState, type FormEvent } from 'react';
import { api, type AuthUser } from '../api';
import { Panel, SeverityText, StatusNotice } from './ui';
import { NetworkIntelligenceView } from './NetworkIntelligenceView';
import { DeviceSecurityView } from './DeviceSecurityView';
import type { PermissionScopeRecord, SeverityLevel } from '../../shared/types';

const CONFIG_SAMPLES: Record<string, { label: string; sample: string }> = {
  firewall_rules: {
    label: 'Firewall Rules (UFW / iptables)',
    sample: `Status: active\nDefault: allow (incoming), allow (outgoing)\n22/tcp ALLOW Anywhere\n6379/tcp ALLOW 0.0.0.0/0\n443/tcp ALLOW Anywhere`,
  },
  sshd_config: {
    label: 'SSH Daemon (sshd_config)',
    sample: `Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords no\nX11Forwarding yes`,
  },
  nginx_config: {
    label: 'Nginx Server Config (nginx.conf)',
    sample: `server {\n  listen 443 ssl;\n  server_tokens on;\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n  autoindex on;\n}`,
  },
  dockerfile: {
    label: 'Dockerfile',
    sample: `FROM node:latest\nWORKDIR /app\nCOPY . .\nRUN curl -fsSL https://example.com/install.sh | sh\nCMD ["node", "server.js"]`,
  },
  docker_compose: {
    label: 'Docker Compose (docker-compose.yml)',
    sample: `services:\n  api:\n    image: myapp:1.0\n    privileged: true\n    network_mode: host\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock`,
  },
  iam_policy: {
    label: 'Cloud IAM Policy JSON',
    sample: `{\n  "Version": "2012-10-17",\n  "Statement": [{\n    "Effect": "Allow",\n    "Action": "*",\n    "Resource": "*"\n  }]\n}`,
  },
  android_manifest: {
    label: 'AndroidManifest.xml',
    sample: `<application\n  android:debuggable="true"\n  android:usesCleartextTraffic="true"\n  android:allowBackup="true">\n</application>`,
  },
};

export function NetworkAndDeviceView({
  mode,
  currentUser,
  scopes = [],
  onOpenAuth,
  onRefreshData,
}: {
  mode: 'network' | 'device';
  currentUser: AuthUser | null;
  scopes?: PermissionScopeRecord[];
  onOpenAuth: () => void;
  onRefreshData?: () => Promise<void>;
}) {
  if (mode === 'network') {
    return (
      <NetworkIntelligenceView
        currentUser={currentUser}
        scopes={scopes}
        onOpenAuth={onOpenAuth}
        onRefreshData={onRefreshData}
      />
    );
  }

  return (
    <div className="space-y-6">
      <DeviceSecurityView
        currentUser={currentUser}
        scopes={scopes}
        onOpenAuth={onOpenAuth}
        onRefreshData={onRefreshData}
      />
      <StaticConfigReviewerCard currentUser={currentUser} onOpenAuth={onOpenAuth} />
    </div>
  );
}

function StaticConfigReviewerCard({
  currentUser,
  onOpenAuth,
}: {
  currentUser: AuthUser | null;
  onOpenAuth: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const [kind, setKind] = useState<string>('android_manifest');
  const [content, setContent] = useState<string>(CONFIG_SAMPLES.android_manifest.sample);
  const [isDemoSnippet, setIsDemoSnippet] = useState<boolean>(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<{
    analysisId: string;
    summary: string;
    findings: Array<{
      title: string;
      severity: SeverityLevel;
      divisionName: string;
      evidenceLine: string;
      impact: string;
      remediation: string;
    }>;
    limitations: string[];
  } | null>(null);

  const handleAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!currentUser) {
      onOpenAuth();
      return;
    }
    setLoading(true);
    try {
      const res = await api.analyzeConfig(kind, content);
      setReport(res as typeof report);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Configuration analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Panel
      title="Static Infrastructure, Server, Container & Manifest Reviewer"
      subtitle="Analyses firewall rules, sshd_config, nginx.conf, Dockerfiles, Docker Compose, IAM policies, and AndroidManifest.xml locally"
      action={
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
        >
          {expanded ? 'Hide Static Reviewer' : 'Open Static Reviewer'}
        </button>
      }
    >
      {!expanded ? (
        <p className="text-xs text-slate-400">
          Offline static rule evaluator for server configurations, container manifests, IAM policies, and Android/iOS manifest files.
        </p>
      ) : (
        <div className="space-y-4">
          <form onSubmit={handleAnalyze} className="space-y-4">
            {error && <StatusNotice kind="error" message={error} />}

            <div className="flex flex-wrap items-center gap-2">
              {Object.entries(CONFIG_SAMPLES).map(([key, meta]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => {
                    setKind(key);
                    setContent(meta.sample);
                    setIsDemoSnippet(true);
                    setReport(null);
                  }}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    kind === key
                      ? 'bg-cyan-600 text-white'
                      : 'border border-slate-700 bg-[#090D16] text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  {meta.label}
                </button>
              ))}
            </div>

            {isDemoSnippet && (
              <p className="text-xs font-medium text-amber-300">
                DEMO DATA — Preloaded sample configuration snippet for static rule evaluation. Paste your own configuration to inspect real files.
              </p>
            )}

            <div>
              <label htmlFor="config-textarea" className="block text-xs font-medium text-slate-300">
                Configuration Content ({CONFIG_SAMPLES[kind]?.label || kind})
              </label>
              <textarea
                id="config-textarea"
                rows={7}
                value={content}
                onChange={(e) => {
                  setContent(e.target.value);
                  setIsDemoSnippet(false);
                }}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={loading}
                className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap"
              >
                {loading ? 'Analysing Configuration...' : 'Run Static Configuration Review'}
              </button>
            </div>
          </form>

          {report && (
            <div className="mt-6 space-y-3 border-t border-slate-800 pt-5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono text-cyan-300">{report.analysisId}</span>
                <span className="text-slate-300">{report.summary}</span>
              </div>

              {report.findings.map((f, i) => (
                <div key={i} className="rounded-lg border border-slate-800 bg-[#090D16] p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <SeverityText severity={f.severity} />
                    <span className="text-slate-400">{f.divisionName}</span>
                  </div>
                  <h4 className="mt-1.5 font-display text-sm font-semibold text-slate-100">{f.title}</h4>
                  <p className="mt-1 font-mono text-[11px] text-amber-200 bg-slate-900/80 rounded px-2 py-1">
                    Matched: {f.evidenceLine}
                  </p>
                  <p className="mt-2 text-slate-300">{f.impact}</p>
                  <p className="mt-1 text-slate-400">
                    <span className="text-slate-200 font-medium">Remediation:</span> {f.remediation}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}
