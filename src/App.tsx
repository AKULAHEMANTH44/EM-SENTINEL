/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState, type ReactNode } from 'react';
import {
  Activity,
  AlertTriangle,
  Archive,
  Bug,
  CheckSquare,
  Cpu,
  FileSearch,
  FileText,
  FlaskConical,
  Globe,
  Grid,
  History,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Network,
  Scale,
  Server,
  Settings,
  Shield,
  Smartphone,
  X,
} from 'lucide-react';
import { api, setAuthToken, type AuthStatusResponse, type AuthUser } from './client/api';
import { AuthModal } from './client/components/AuthModal';
import { ErrorIntelligenceView } from './client/components/ErrorIntelligenceView';
import { EvidenceCentreView, RiskIntelligenceView } from './client/components/EvidenceAndRiskView';
import {
  AuditHistoryView,
  DefensiveActionsView,
  DivisionsDirectoryView,
  LiveIntelligenceView,
  ReportsView,
  SettingsView,
} from './client/components/GovernanceViews';
import { NetworkAndDeviceView } from './client/components/NetworkAndDeviceView';
import { IdentityPrivacyCryptoView } from './client/components/IdentityPrivacyCryptoView';
import { DigitalForensicsIncidentView } from './client/components/DigitalForensicsIncidentView';
import { AiMlPredictiveView } from './client/components/AiMlPredictiveView';
import { InfrastructureIotHardwareView } from './client/components/InfrastructureIotHardwareView';
import { OverviewView } from './client/components/OverviewView';
import { ResearchLabView } from './client/components/ResearchLabView';
import { ThreatIntelligenceView, VulnerabilityIntelligenceView } from './client/components/ThreatAndVulnView';
import { WebsiteSecurityView } from './client/components/WebsiteSecurityView';
import type {
  AssessmentRecord,
  AuditLogRecord,
  DashboardSummary,
  DefensiveActionRecord,
  ErrorDiagnosticRecord,
  EvidenceItemRecord,
  FindingRecord,
  PermissionScopeRecord,
} from './shared/types';

interface NavItem {
  id: string;
  label: string;
  icon: ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard className="h-4 w-4 shrink-0" /> },
  { id: 'live-intelligence', label: 'Live Intelligence', icon: <Activity className="h-4 w-4 shrink-0" /> },
  { id: 'website-security', label: 'Website Security', icon: <Globe className="h-4 w-4 shrink-0" /> },
  { id: 'network-intelligence', label: 'Network Intelligence', icon: <Network className="h-4 w-4 shrink-0" /> },
  { id: 'device-security', label: 'Device Security', icon: <Smartphone className="h-4 w-4 shrink-0" /> },
  { id: 'threat-intelligence', label: 'Threat Intelligence', icon: <Shield className="h-4 w-4 shrink-0" /> },
  { id: 'vulnerability-intelligence', label: 'Vulnerability Intelligence', icon: <Bug className="h-4 w-4 shrink-0" /> },
  { id: 'identity-privacy-crypto', label: 'Identity, Privacy & Crypto', icon: <KeyRound className="h-4 w-4 shrink-0" /> },
  { id: 'forensics-incident', label: 'Forensics & Incident Response', icon: <FileSearch className="h-4 w-4 shrink-0" /> },
  { id: 'ai-ml-intelligence', label: 'AI/ML & Predictive Intel', icon: <Cpu className="h-4 w-4 shrink-0" /> },
  { id: 'infrastructure-security', label: 'Infrastructure, IoT & Hardware', icon: <Server className="h-4 w-4 shrink-0" /> },
  { id: 'error-intelligence', label: 'Error Intelligence', icon: <AlertTriangle className="h-4 w-4 shrink-0" /> },
  { id: 'evidence-centre', label: 'Evidence Centre', icon: <Archive className="h-4 w-4 shrink-0" /> },
  { id: 'risk-intelligence', label: 'Risk Intelligence', icon: <Scale className="h-4 w-4 shrink-0" /> },
  { id: 'ai-research-lab', label: 'AI Research Lab', icon: <FlaskConical className="h-4 w-4 shrink-0" /> },
  { id: 'defensive-actions', label: 'Defensive Actions', icon: <CheckSquare className="h-4 w-4 shrink-0" /> },
  { id: 'audit-history', label: 'Audit History', icon: <History className="h-4 w-4 shrink-0" /> },
  { id: 'reports', label: 'Reports', icon: <FileText className="h-4 w-4 shrink-0" /> },
  { id: 'divisions', label: 'All 40 Divisions', icon: <Grid className="h-4 w-4 shrink-0" /> },
  { id: 'settings', label: 'Settings', icon: <Settings className="h-4 w-4 shrink-0" /> },
];

export default function App() {
  const [activeView, setActiveView] = useState<string>('overview');
  const [selectedDivisionId, setSelectedDivisionId] = useState<number | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [scopes, setScopes] = useState<PermissionScopeRecord[]>([]);
  const [assessments, setAssessments] = useState<AssessmentRecord[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItemRecord[]>([]);
  const [diagnostics, setDiagnostics] = useState<ErrorDiagnosticRecord[]>([]);
  const [actions, setActions] = useState<DefensiveActionRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    setLoadError(null);
    try {
      const [
        authSt,
        dashRes,
        scopesRes,
        asmRes,
        fndRes,
        evdRes,
        diagRes,
        actRes,
        audRes,
      ] = await Promise.all([
        api.getAuthStatus(),
        api.getDashboardSummary(),
        api.listScopes(),
        api.listAssessments(),
        api.listFindings(),
        api.listEvidence(),
        api.listDiagnostics(),
        api.listActions(),
        api.listAuditLogs(),
      ]);

      setAuthStatus(authSt);
      setSummary(dashRes);
      setScopes(scopesRes.scopes);
      setAssessments(asmRes.assessments);
      setFindings(fndRes.findings);
      setEvidence(evdRes.evidence);
      setDiagnostics(diagRes.diagnostics);
      setActions(actRes.actions);
      setAuditLogs(audRes.logs);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to synchronize with EM-SENTINEL backend.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handleNavigate = (view: string) => {
    setActiveView(view);
    if (view !== 'divisions') {
      setSelectedDivisionId(null);
    }
    setMobileMenuOpen(false);
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    setAuthToken(null);
    setCurrentUser(null);
    await refreshAll();
  };

  const activeNav = NAV_ITEMS.find((n) => n.id === activeView) || NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-sentinel-grid text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-[260px] lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-800/80 bg-[#0B101B]">
        <div className="flex h-16 items-center px-5 border-b border-slate-800/80">
          <button
            type="button"
            onClick={() => handleNavigate('overview')}
            className="font-display text-lg font-bold tracking-tight text-slate-50 whitespace-nowrap"
          >
            EM-SENTINEL
          </button>
        </div>

        <nav aria-label="Primary navigation" className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavigate(item.id)}
                className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-300 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent'
                }`}
              >
                {item.icon}
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 p-3.5 text-xs">
          {currentUser ? (
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="font-medium text-slate-200 truncate">{currentUser.username}</p>
                <p className="text-[11px] text-cyan-400 capitalize">{currentUser.role}</p>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800"
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setAuthModalOpen(true)}
              className="flex w-full items-center justify-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-3 py-2 font-medium text-cyan-200 hover:bg-cyan-950/60 whitespace-nowrap"
            >
              <Lock className="h-3.5 w-3.5" />
              <span>
                {authStatus?.needsInitialSetup ? 'Claim Admin Access' : 'Operator Sign In'}
              </span>
            </button>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-50 flex w-72 flex-col border-r border-slate-800 bg-[#0B101B]">
            <div className="flex h-16 items-center justify-between px-5 border-b border-slate-800">
              <span className="font-display text-lg font-bold text-slate-50">EM-SENTINEL</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800"
                aria-label="Close navigation menu"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
              {NAV_ITEMS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavigate(item.id)}
                  className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-left text-sm font-medium ${
                    activeView === item.id
                      ? 'bg-cyan-500/15 text-cyan-300'
                      : 'text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              ))}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex flex-1 flex-col lg:pl-[260px] min-w-0">
        {/* Top Bar Contract: Breadcrumb / Context on left + Primary Action on right */}
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-8 border-b border-slate-800/80 bg-[#090D16]/90 px-4 sm:px-6 backdrop-blur-md">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg border border-slate-800 p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 hidden sm:inline whitespace-nowrap">EM-SENTINEL</span>
              <span className="text-slate-600 hidden sm:inline" aria-hidden="true">/</span>
              <span className="font-display font-semibold text-slate-100 truncate">
                {activeNav.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {!currentUser && (
              <button
                type="button"
                onClick={() => setAuthModalOpen(true)}
                className="rounded-lg border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
              >
                {authStatus?.needsInitialSetup ? 'Setup Admin' : 'Sign In'}
              </button>
            )}
            <button
              type="button"
              onClick={() => handleNavigate('website-security')}
              className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 transition-colors whitespace-nowrap"
            >
              New Assessment
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {activeView === 'overview' && (
            <OverviewView
              summary={summary}
              loading={loading}
              error={loadError}
              onNavigate={handleNavigate}
            />
          )}

          {activeView === 'live-intelligence' && (
            <LiveIntelligenceView
              currentUser={currentUser}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'website-security' && (
            <WebsiteSecurityView
              currentUser={currentUser}
              scopes={scopes}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'network-intelligence' && (
            <NetworkAndDeviceView
              mode="network"
              currentUser={currentUser}
              scopes={scopes}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'device-security' && (
            <NetworkAndDeviceView
              mode="device"
              currentUser={currentUser}
              scopes={scopes}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'threat-intelligence' && (
            <ThreatIntelligenceView
              currentUser={currentUser}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          )}

          {activeView === 'vulnerability-intelligence' && (
            <VulnerabilityIntelligenceView
              currentUser={currentUser}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          )}

          {activeView === 'identity-privacy-crypto' && (
            <IdentityPrivacyCryptoView
              currentUser={currentUser}
              scopes={scopes}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'forensics-incident' && (
            <DigitalForensicsIncidentView
              currentUser={currentUser}
              scopes={scopes}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'ai-ml-intelligence' && (
            <AiMlPredictiveView
              currentUser={currentUser}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'infrastructure-security' && (
            <InfrastructureIotHardwareView
              currentUser={currentUser}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'error-intelligence' && (
            <ErrorIntelligenceView
              currentUser={currentUser}
              diagnostics={diagnostics}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'evidence-centre' && (
            <EvidenceCentreView
              currentUser={currentUser}
              findings={findings}
              evidence={evidence}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'risk-intelligence' && <RiskIntelligenceView findings={findings} />}

          {activeView === 'ai-research-lab' && (
            <ResearchLabView
              currentUser={currentUser}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          )}

          {activeView === 'defensive-actions' && (
            <DefensiveActionsView
              currentUser={currentUser}
              actions={actions}
              onOpenAuth={() => setAuthModalOpen(true)}
              onRefreshData={refreshAll}
            />
          )}

          {activeView === 'audit-history' && <AuditHistoryView logs={auditLogs} />}

          {activeView === 'reports' && (
            <ReportsView
              assessments={assessments}
              findings={findings}
              currentUser={currentUser}
            />
          )}

          {activeView === 'divisions' && (
            <DivisionsDirectoryView
              findings={findings}
              selectedDivisionId={selectedDivisionId}
              onSelectDivision={setSelectedDivisionId}
              onNavigate={handleNavigate}
            />
          )}

          {activeView === 'settings' && (
            <SettingsView
              currentUser={currentUser}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          )}
        </main>
      </div>

      <AuthModal
        open={authModalOpen}
        authStatus={authStatus}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={(user) => {
          setCurrentUser(user);
          refreshAll();
        }}
      />
    </div>
  );
}
