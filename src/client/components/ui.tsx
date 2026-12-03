import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert, XCircle } from 'lucide-react';
import type { CapabilityStatus, ConfidenceLevel, SeverityLevel } from '../../shared/types';

export function Panel({
  title,
  subtitle,
  action,
  children,
  className = '',
}: {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-xl border border-slate-800/80 bg-[#0F1624] p-5 ${className}`}
    >
      {(title || action) && (
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            {title && (
              <h2 className="font-display text-base font-semibold tracking-tight text-slate-100">
                {title}
              </h2>
            )}
            {subtitle && <p className="mt-0.5 text-sm text-slate-400">{subtitle}</p>}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function SeverityText({ severity }: { severity: SeverityLevel }) {
  const config: Record<SeverityLevel, { color: string; icon: ReactNode; label: string }> = {
    CRITICAL: {
      color: 'text-rose-400',
      icon: <ShieldAlert className="h-3.5 w-3.5 shrink-0" />,
      label: 'Critical',
    },
    HIGH: {
      color: 'text-amber-400',
      icon: <AlertTriangle className="h-3.5 w-3.5 shrink-0" />,
      label: 'High',
    },
    MEDIUM: {
      color: 'text-yellow-300',
      icon: <AlertTriangle className="h-3.5 w-3.5 shrink-0" />,
      label: 'Medium',
    },
    LOW: {
      color: 'text-cyan-300',
      icon: <Info className="h-3.5 w-3.5 shrink-0" />,
      label: 'Low',
    },
    INFORMATIONAL: {
      color: 'text-slate-400',
      icon: <Info className="h-3.5 w-3.5 shrink-0" />,
      label: 'Informational',
    },
  };
  const item = config[severity] || config.INFORMATIONAL;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${item.color}`}>
      {item.icon}
      <span>{item.label}</span>
    </span>
  );
}

export function ConfidenceText({
  confidence,
  score,
}: {
  confidence: ConfidenceLevel;
  score?: number;
}) {
  const color =
    confidence === 'HIGH'
      ? 'text-emerald-400'
      : confidence === 'MEDIUM'
        ? 'text-cyan-300'
        : 'text-slate-400';
  return (
    <span className={`font-mono text-xs tabular-nums ${color}`}>
      {confidence}
      {score !== undefined ? ` (${Math.round(score * 100)}%)` : ''}
    </span>
  );
}

export function CapabilityStatusText({ status }: { status: CapabilityStatus }) {
  const map: Record<CapabilityStatus, { label: string; cls: string }> = {
    IMPLEMENTED: { label: 'Implemented', cls: 'text-emerald-400' },
    PARTIAL: { label: 'Partial', cls: 'text-cyan-300' },
    PLANNED: { label: 'Planned', cls: 'text-slate-400' },
    REQUIRES_AGENT: { label: 'Requires Agent', cls: 'text-amber-400' },
    UNAVAILABLE: { label: 'Unavailable', cls: 'text-rose-400' },
  };
  const cfg = map[status];
  return <span className={`text-xs font-medium whitespace-nowrap ${cfg.cls}`}>{cfg.label}</span>;
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-[#0B111D] px-6 py-10 text-center">
      <p className="font-display text-sm font-semibold text-slate-200">{title}</p>
      <p className="mt-1.5 max-w-md text-sm text-slate-400">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function StatusNotice({
  kind,
  message,
}: {
  kind: 'error' | 'success' | 'info' | 'warning';
  message: string;
}) {
  const styles = {
    error: 'border-rose-500/30 bg-rose-950/30 text-rose-200',
    success: 'border-emerald-500/30 bg-emerald-950/30 text-emerald-200',
    warning: 'border-amber-500/30 bg-amber-950/30 text-amber-200',
    info: 'border-cyan-500/30 bg-cyan-950/25 text-cyan-100',
  };
  const icons = {
    error: <XCircle className="h-4 w-4 shrink-0 text-rose-400" />,
    success: <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />,
    warning: <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />,
    info: <Info className="h-4 w-4 shrink-0 text-cyan-400" />,
  };
  return (
    <div className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-sm ${styles[kind]}`}>
      <span className="mt-0.5">{icons[kind]}</span>
      <span>{message}</span>
    </div>
  );
}

export function formatUtcTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}
