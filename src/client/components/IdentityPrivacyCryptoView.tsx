import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { jsPDF } from 'jspdf';
import {
  Archive,
  CheckCircle2,
  Download,
  FileKey2,
  KeyRound,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { api, hasAuthToken, type AuthUser } from '../api';
import type {
  AccessReviewRecord,
  AuthObservationRecord,
  AuthPolicyRecord,
  CertificateAssessmentRecord,
  CryptoInventoryRecord,
  DataAssetRecord,
  DataProtectionPolicyRecord,
  EncryptionObservationRecord,
  IdentityAccountRecord,
  IdentityPrivacyCryptoOverview,
  IdentityPrivacyCryptoReport,
  IdentityPrivacyFindingRecord,
  PermissionScopeRecord,
  Phase6AssessmentRecord,
  PrivacyAssessmentRecord,
  RolePermissionRecord,
  SessionSecurityObservationRecord,
  VerificationStatus,
} from '../../shared/types';
import { triggerTextDownload } from './DeviceSecurityView';
import {
  ConfidenceText,
  EmptyState,
  Panel,
  SeverityText,
  StatusNotice,
  formatUtcTime,
} from './ui';

export type IdentityTabId =
  | 'overview'
  | 'accounts'
  | 'access'
  | 'permissions'
  | 'authentication'
  | 'sessions'
  | 'privacy'
  | 'data-assets'
  | 'data-protection'
  | 'cryptography'
  | 'certificates'
  | 'evidence'
  | 'reports';

export const IDENTITY_TABS: Array<{ id: IdentityTabId; label: string }> = [
  { id: 'overview', label: 'Identity Overview' },
  { id: 'accounts', label: 'Account Inventory' },
  { id: 'access', label: 'Access Control' },
  { id: 'permissions', label: 'Permission Analysis' },
  { id: 'authentication', label: 'Authentication Security' },
  { id: 'sessions', label: 'Session Security' },
  { id: 'privacy', label: 'Privacy Intelligence' },
  { id: 'data-assets', label: 'Data Asset Inventory' },
  { id: 'data-protection', label: 'Data Protection' },
  { id: 'cryptography', label: 'Cryptographic Intelligence' },
  { id: 'certificates', label: 'Certificate & TLS Review' },
  { id: 'evidence', label: 'Evidence & History' },
  { id: 'reports', label: 'Reports' },
];

export function buildIdentityPrivacyCryptoReportPdf(report: IdentityPrivacyCryptoReport): jsPDF {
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
  doc.setFontSize(16);
  doc.text('EM-SENTINEL Identity, Privacy & Cryptographic Report', 40, y);
  y += 22;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  addWrapped(`Report ID: ${report.reportId} | Generated: ${report.generatedAt}`);
  addWrapped(
    `Divisions Covered: ${report.assessmentScope.divisionsCovered.join(', ')} | Secret Exclusion Verified: ${report.assessmentScope.secretExclusionVerified}`,
  );
  addWrapped(report.summary);
  y += 8;

  addHeading('1. Severity & Coverage Metrics');
  addWrapped(
    `Critical=${report.severityDistribution.CRITICAL}, High=${report.severityDistribution.HIGH}, Medium=${report.severityDistribution.MEDIUM}, Low=${report.severityDistribution.LOW}, Info=${report.severityDistribution.INFORMATIONAL}`,
  );
  addWrapped(
    `Accounts=${report.overviewMetrics.accounts} (Privileged=${report.overviewMetrics.privilegedAccounts}, NoVerifiedMFA=${report.overviewMetrics.accountsWithoutMfa}) | DataAssets=${report.overviewMetrics.dataAssets} | CryptoTargets=${report.overviewMetrics.cryptoInventories} | Certs=${report.overviewMetrics.certificateAssessments}`,
  );
  y += 6;

  addHeading(`2. Cross-Division Correlations (${report.correlations.length})`);
  if (report.correlations.length === 0) {
    addWrapped('No cross-division correlation hypotheses triggered yet.');
  } else {
    for (const corr of report.correlations) {
      addWrapped(`[${corr.evidenceBasis.toUpperCase()} | ${corr.confidence}] ${corr.statement}`);
      addWrapped(`  Limitations: ${corr.limitations}`);
    }
  }
  y += 6;

  addHeading(`3. Findings (${report.findings.length})`);
  for (const f of report.findings.slice(0, 40)) {
    addWrapped(
      `[${f.severity} | Div ${f.divisionId}] ${f.id} — ${f.findingTitle} (Risk ${f.riskScore}, Status: ${f.verificationStatus})`,
    );
    addWrapped(`  Action: ${f.recommendedAction}`);
  }
  y += 6;

  addHeading(`4. Evidence References (${report.evidenceReferences.length})`);
  for (const ev of report.evidenceReferences.slice(0, 25)) {
    addWrapped(`- ${ev.evidenceId} (${ev.artifactType}) SHA-256: ${ev.sha256Hash}`);
  }
  y += 6;

  addHeading('5. Technical Limitations & Privacy Guarantees');
  for (const lim of report.technicalLimitations) {
    addWrapped(`- ${lim}`);
  }

  return doc;
}

export function IdentityPrivacyCryptoView({
  currentUser,
  scopes,
  onOpenAuth,
  onRefreshData,
}: {
  currentUser: AuthUser | null;
  scopes: PermissionScopeRecord[];
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
}) {
  const [activeTab, setActiveTab] = useState<IdentityTabId>('overview');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [overview, setOverview] = useState<IdentityPrivacyCryptoOverview | null>(null);
  const [accounts, setAccounts] = useState<IdentityAccountRecord[]>([]);
  const [roles, setRoles] = useState<RolePermissionRecord[]>([]);
  const [reviews, setReviews] = useState<AccessReviewRecord[]>([]);
  const [authPolicies, setAuthPolicies] = useState<AuthPolicyRecord[]>([]);
  const [authObservations, setAuthObservations] = useState<AuthObservationRecord[]>([]);
  const [sessionObservations, setSessionObservations] = useState<SessionSecurityObservationRecord[]>([]);
  const [localAuthPosture, setLocalAuthPosture] = useState<Record<string, unknown> | null>(null);
  const [dataAssets, setDataAssets] = useState<DataAssetRecord[]>([]);
  const [privacyAssessments, setPrivacyAssessments] = useState<PrivacyAssessmentRecord[]>([]);
  const [dataPolicies, setDataPolicies] = useState<DataProtectionPolicyRecord[]>([]);
  const [cryptoInventories, setCryptoInventories] = useState<CryptoInventoryRecord[]>([]);
  const [certificates, setCertificates] = useState<CertificateAssessmentRecord[]>([]);
  const [encryptionObs, setEncryptionObs] = useState<EncryptionObservationRecord[]>([]);
  const [findings, setFindings] = useState<IdentityPrivacyFindingRecord[]>([]);
  const [historyAssessments, setHistoryAssessments] = useState<Phase6AssessmentRecord[]>([]);
  const [historyEvidence, setHistoryEvidence] = useState<
    Array<{ id: string; assessmentId: string; artifactType: string; source: string; sha256Hash: string; capturedAt: string }>
  >([]);
  const [report, setReport] = useState<IdentityPrivacyCryptoReport | null>(null);

  // Filters
  const [findingDivFilter, setFindingDivFilter] = useState<string>('ALL');
  const [findingSevFilter, setFindingSevFilter] = useState<string>('ALL');

  // Forms — Account Inventory
  const [accIdent, setAccIdent] = useState('');
  const [accName, setAccName] = useState('');
  const [accType, setAccType] = useState<IdentityAccountRecord['accountType']>('human');
  const [accRole, setAccRole] = useState('analyst');
  const [accPriv, setAccPriv] = useState<IdentityAccountRecord['privilegeLevel']>('elevated');
  const [accMfa, setAccMfa] = useState<'yes' | 'no' | 'unknown'>('no');
  const [accStatus, setAccStatus] = useState<IdentityAccountRecord['status']>('active');
  const [accLastActivity, setAccLastActivity] = useState('');
  const [accReliable, setAccReliable] = useState(false);

  // Forms — Access Control & Permission Review
  const [accessScopeLabel, setAccessScopeLabel] = useState('EM-SENTINEL RBAC & Identity Inventory');
  const [staleDays, setStaleDays] = useState(90);
  const [iamPolicyJson, setIamPolicyJson] = useState('');
  const [permRoleName, setPermRoleName] = useState('');
  const [permScopeList, setPermScopeList] = useState('');
  const [permResourcePattern, setPermResourcePattern] = useState('/api/*');
  const [permTier, setPermTier] = useState<RolePermissionRecord['privilegeTier']>('elevated');

  // Forms — Authentication & Session Security
  const [polName, setPolName] = useState('Production Identity Policy');
  const [polMinLen, setPolMinLen] = useState(12);
  const [polComplex, setPolComplex] = useState(true);
  const [polMfaAll, setPolMfaAll] = useState(true);
  const [polMfaAdmins, setPolMfaAdmins] = useState(true);
  const [polSessionTtl, setPolSessionTtl] = useState(480);
  const [polIdleTimeout, setPolIdleTimeout] = useState(60);
  const [polLockoutThreshold, setPolLockoutThreshold] = useState(5);
  const [polLockoutDuration, setPolLockoutDuration] = useState(15);
  const [polRecoveryMode, setPolRecoveryMode] = useState('signed_time_limited_with_mfa');
  const [polTokenHash, setPolTokenHash] = useState('Argon2id + SHA-256 session tokens');

  const [authEventsJson, setAuthEventsJson] = useState(
    JSON.stringify(
      [
        { eventCategory: 'login_failure', actorLabel: 'ops-user-01', sourceContext: 'web-portal' },
        { eventCategory: 'login_failure', actorLabel: 'ops-user-01', sourceContext: 'web-portal' },
        { eventCategory: 'login_failure', actorLabel: 'ops-user-01', sourceContext: 'web-portal' },
        { eventCategory: 'login_failure', actorLabel: 'ops-user-01', sourceContext: 'web-portal' },
        { eventCategory: 'login_failure', actorLabel: 'ops-user-01', sourceContext: 'web-portal' },
        { eventCategory: 'login_success', actorLabel: 'analyst-02', sourceContext: 'sso-gateway' },
      ],
      null,
      2,
    ),
  );

  const [sessSurface, setSessSurface] = useState('EM-SENTINEL Operator Portal');
  const [sessMech, setSessMech] = useState('Bearer Session Cookie + SHA-256 Token Hash');
  const [sessHttpOnly, setSessHttpOnly] = useState(true);
  const [sessSecure, setSessSecure] = useState(true);
  const [sessSameSite, setSessSameSite] = useState('Strict');
  const [sessRevocation, setSessRevocation] = useState(true);
  const [sessExpiration, setSessExpiration] = useState(true);
  const [sessProbeUrl, setSessProbeUrl] = useState('');
  const [selectedPermissionId, setSelectedPermissionId] = useState('');

  // Forms — Privacy & Data Assets & Data Protection
  const [daName, setDaName] = useState('');
  const [daCategory, setDaCategory] = useState<DataAssetRecord['dataCategory']>('pii');
  const [daLocation, setDaLocation] = useState('sqlite-encrypted-volume');
  const [daOwner, setDaOwner] = useState('Security Engineering');
  const [daBasis, setDaBasis] = useState<DataAssetRecord['classificationBasis']>('declared');
  const [daRetention, setDaRetention] = useState(180);
  const [daEncryption, setDaEncryption] = useState<DataAssetRecord['encryptionAtRestState']>('enabled');
  const [daBackup, setDaBackup] = useState<DataAssetRecord['backupPolicyState']>('configured');
  const [daSharing, setDaSharing] = useState<DataAssetRecord['sharingScope']>('restricted');

  const [privAssetId, setPrivAssetId] = useState('');
  const [privScope, setPrivScope] = useState('Authorized Data Storage & Export Review');
  const [privFilenames, setPrivFilenames] = useState('customer_export_metadata.csv');
  const [privSample, setPrivSample] = useState('');
  const [privUnnecessary, setPrivUnnecessary] = useState('');
  const [lastRedactedPreview, setLastRedactedPreview] = useState<string | null>(null);

  const [dpName, setDpName] = useState('Enterprise Data Minimization Standard');
  const [dpRetentionLimit, setDpRetentionLimit] = useState(365);
  const [dpMinimization, setDpMinimization] = useState(true);
  const [dpBackupEnc, setDpBackupEnc] = useState(true);
  const [dpBackupHours, setDpBackupHours] = useState(24);
  const [dpAccessAudit, setDpAccessAudit] = useState(true);
  const [dpSharingLevel, setDpSharingLevel] =
    useState<DataProtectionPolicyRecord['sharingRestrictionLevel']>('strict_least_privilege');

  // Forms — Cryptography & Certificates
  const [cryTarget, setCryTarget] = useState('');
  const [cryType, setCryType] = useState<CryptoInventoryRecord['componentType']>('tls_endpoint');
  const [cryAlgo, setCryAlgo] = useState('TLS 1.3 / TLS_AES_256_GCM_SHA384');
  const [cryKeySize, setCryKeySize] = useState('256');
  const [cryInTransit, setCryInTransit] = useState<CryptoInventoryRecord['encryptionInTransit']>('enforced');
  const [cryAtRest, setCryAtRest] = useState<CryptoInventoryRecord['encryptionAtRest']>('enforced');
  const [cryRotation, setCryRotation] = useState('90');
  const [crySnippet, setCrySnippet] = useState('');
  const [cryProbeUrl, setCryProbeUrl] = useState('');

  const [certPem, setCertPem] = useState('');
  const [certHost, setCertHost] = useState('');

  const isPrivilegedOperator = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const loadWorkspace = useCallback(async () => {
    if (!currentUser || !hasAuthToken()) return;
    setLoading(true);
    try {
      const divNum = findingDivFilter === 'ALL' ? undefined : Number(findingDivFilter);
      const [ov, acc, rp, rev, authSec, priv, cry, fnd, hist, rep] = await Promise.all([
        api.getIdentityOverview(),
        api.getIdentityAccounts(),
        api.getRolesPermissions(),
        api.getPermissionReviews(),
        api.getAuthSecurity(),
        api.getPrivacyOverview(),
        api.getCryptographyOverview(),
        api.getIdentityFindings(divNum, findingSevFilter),
        api.getIdentityHistory(60),
        api.getIdentityReport(),
      ]);
      setOverview(ov);
      setAccounts(acc.accounts);
      setRoles(rp.roles);
      setReviews(rev.reviews);
      setAuthPolicies(authSec.policies);
      setAuthObservations(authSec.observations);
      setSessionObservations(authSec.sessionObservations);
      setLocalAuthPosture(authSec.localPlatformAuthPosture);
      setDataAssets(priv.dataAssets);
      setPrivacyAssessments(priv.assessments);
      setDataPolicies(priv.policies);
      setCryptoInventories(cry.inventories);
      setCertificates(cry.certificates);
      setEncryptionObs(cry.observations);
      setFindings(fnd.findings);
      setHistoryAssessments(hist.assessments);
      setHistoryEvidence(hist.evidence);
      setReport(rep.report);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Identity, Privacy & Crypto workspace.');
    } finally {
      setLoading(false);
    }
  }, [currentUser, findingDivFilter, findingSevFilter]);

  useEffect(() => {
    loadWorkspace();
  }, [loadWorkspace]);

  useEffect(() => {
    if (!selectedPermissionId && scopes.length > 0) {
      setSelectedPermissionId(scopes[0].id);
    }
  }, [scopes, selectedPermissionId]);

  if (!currentUser) {
    return (
      <Panel
        title="Identity, Access, Privacy & Cryptographic Intelligence (Divisions 29–32)"
        subtitle="Authenticated workspace · Least privilege, authentication hygiene, data protection, and cryptographic review"
      >
        <div className="space-y-4 text-xs">
          <StatusNotice
            kind="info"
            message="Operator authentication is required to inspect identity inventories, privacy controls, and cryptographic assessments."
          />
          <button
            type="button"
            onClick={onOpenAuth}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 whitespace-nowrap"
          >
            <Lock className="h-3.5 w-3.5" /> Sign In as Operator
          </button>
        </div>
      </Panel>
    );
  }

  const handleAction = async (fn: () => Promise<void>, successMessage: string) => {
    setError(null);
    setNotice(null);
    try {
      await fn();
      setNotice(successMessage);
      await loadWorkspace();
      await onRefreshData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Operation failed.');
    }
  };

  const handleRegisterAccount = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.registerIdentityAccount({
        accountIdentifier: accIdent,
        displayName: accName,
        accountType: accType,
        sourceProvenance: 'operator_registered_inventory',
        roleName: accRole,
        mfaEnrolled: accMfa === 'yes' ? true : accMfa === 'no' ? false : null,
        status: accStatus,
        lastActivityAt: accLastActivity.trim() ? accLastActivity.trim() : null,
        activityEvidenceReliable: accReliable,
        privilegeLevel: accPriv,
      });
      setAccIdent('');
      setAccName('');
    }, 'Account registered in identity inventory (secret fields excluded).');
  };

  const handleRunAccessReview = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.runAccessAssessment({
        targetScope: accessScopeLabel,
        staleThresholdDays: staleDays,
        iamPolicyJson: iamPolicyJson.trim() ? iamPolicyJson.trim() : undefined,
      });
    }, 'Division 29 Identity & Access review completed with SHA-256 evidence.');
  };

  const handleAddRolePerm = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.recordPermissionReview({
        roleName: permRoleName,
        permissionScope: permScopeList,
        resourcePattern: permResourcePattern,
        privilegeTier: permTier,
        provenance: 'operator_permission_matrix',
      });
      setPermRoleName('');
      setPermScopeList('');
    }, 'Role permission evaluated and logged in access review history.');
  };

  const handleAssessAuthPolicy = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.assessAuthPolicy({
        policyName: polName,
        minPasswordLength: polMinLen,
        requiresComplexity: polComplex,
        mfaRequiredAll: polMfaAll,
        mfaRequiredAdmins: polMfaAdmins,
        maxSessionTtlMinutes: polSessionTtl,
        idleTimeoutMinutes: polIdleTimeout,
        lockoutThreshold: polLockoutThreshold,
        lockoutDurationMinutes: polLockoutDuration,
        recoveryPolicyMode: polRecoveryMode,
        tokenHashingAlgorithm: polTokenHash,
        provenance: 'operator_auth_policy_review',
      });
    }, 'Authentication policy scored and stored.');
  };

  const handleAnalyzeAuthEvents = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      const parsed = JSON.parse(authEventsJson);
      if (!Array.isArray(parsed)) throw new Error('Provide a JSON array of sanitized auth events.');
      await api.analyzeAuthEvents({
        provenance: 'operator_sanitized_auth_events',
        events: parsed,
      });
    }, 'Sanitized authentication event baseline analysis completed.');
  };

  const handleAssessSession = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.assessSessionSecurity({
        targetSurface: sessSurface,
        sessionMechanism: sessMech,
        httpOnly: sessHttpOnly,
        secureFlag: sessSecure,
        sameSite: sessSameSite,
        revocationSupported: sessRevocation,
        expirationEnforced: sessExpiration,
        probeUrl: sessProbeUrl.trim() || undefined,
        permissionId: sessProbeUrl.trim() ? selectedPermissionId || undefined : undefined,
        provenance: sessProbeUrl.trim() ? 'scoped_http_cookie_probe' : 'declared_session_review',
      });
    }, 'Session security posture audited (raw cookie values never stored).');
  };

  const handleRegisterDataAsset = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.registerDataAsset({
        assetName: daName,
        dataCategory: daCategory,
        storageLocation: daLocation,
        owner: daOwner,
        classificationBasis: daBasis,
        retentionDays: daRetention,
        encryptionAtRestState: daEncryption,
        backupPolicyState: daBackup,
        sharingScope: daSharing,
      });
      setDaName('');
    }, 'Data asset registered in privacy inventory.');
  };

  const handleAssessPrivacy = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      const res = await api.assessPrivacy({
        assetId: privAssetId || null,
        assessmentScope: privScope,
        metadataOrFilenames: privFilenames
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        authorizedSampleText: privSample.trim() || undefined,
        unnecessaryFieldsCollected: privUnnecessary
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        provenance: 'privacy_intelligence_review',
      });
      setLastRedactedPreview(res.redactedSamplePreview);
      setPrivSample('');
    }, 'Privacy assessment completed with automatic redaction.');
  };

  const handleSaveDataPolicy = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.saveDataProtectionPolicy({
        policyName: dpName,
        retentionLimitDays: dpRetentionLimit,
        minimizationEnforced: dpMinimization,
        backupEncryptionRequired: dpBackupEnc,
        backupFrequencyHours: dpBackupHours,
        accessAuditEnabled: dpAccessAudit,
        sharingRestrictionLevel: dpSharingLevel,
        provenance: 'operator_data_protection_policy',
      });
    }, 'Data protection policy saved.');
  };

  const handleAssessCrypto = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.assessCryptography({
        targetName: cryTarget,
        componentType: cryType,
        protocolOrAlgorithm: cryAlgo,
        keySizeBits: cryKeySize.trim() ? Number(cryKeySize) : null,
        encryptionInTransit: cryInTransit,
        encryptionAtRest: cryAtRest,
        keyRotationDays: cryRotation.trim() ? Number(cryRotation) : null,
        configSnippet: crySnippet.trim() || undefined,
        tlsProbeUrl: cryProbeUrl.trim() || undefined,
        permissionId: cryProbeUrl.trim() ? selectedPermissionId || undefined : undefined,
        provenance: cryProbeUrl.trim() ? 'scoped_tls_endpoint_probe' : 'cryptographic_config_review',
      });
      setCryTarget('');
    }, 'Cryptographic assessment recorded.');
  };

  const handleReviewCert = (e: FormEvent) => {
    e.preventDefault();
    handleAction(async () => {
      await api.reviewCertificate({
        pemCertificate: certPem.trim() || undefined,
        hostname: certHost.trim() || undefined,
        permissionId: certHost.trim() ? selectedPermissionId || undefined : undefined,
        provenance: certPem.trim() ? 'submitted_x509_pem' : 'scoped_tls_certificate_probe',
      });
    }, 'X.509 certificate inspected and stored.');
  };

  const handleStatusUpdate = (findingId: string, verificationStatus: VerificationStatus) => {
    handleAction(async () => {
      await api.updateIdentityFindingStatus(findingId, verificationStatus);
    }, `Finding ${findingId} marked ${verificationStatus.replace('_', ' ')}.`);
  };

  return (
    <div className="space-y-6">
      {/* Workspace Header & Tab Bar */}
      <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-lg font-bold text-slate-50">
              Identity, Access, Privacy &amp; Cryptographic Intelligence
            </h2>
            <p className="text-xs text-slate-400">
              Divisions 29–32 · Least Privilege · Authentication Hygiene · Data Minimization · Defensive Cryptography (Secret-Free)
            </p>
          </div>
          <button
            type="button"
            onClick={() => loadWorkspace()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>

        <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
          {IDENTITY_TABS.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'bg-[#090D16] text-slate-300 border border-slate-800 hover:bg-slate-800/70'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        {error && <StatusNotice kind="error" message={error} />}
        {notice && <StatusNotice kind="success" message={notice} />}
      </div>

      {/* TAB 1: Identity Overview */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Accounts Inventory</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-50 tabular-nums">
                {overview?.counts.accounts ?? 0}
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                Privileged: {overview?.counts.privilegedAccounts ?? 0} · Unverified MFA: {overview?.counts.accountsWithoutMfa ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Auth &amp; Session Posture</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-50 tabular-nums">
                {overview?.averageScores.authPolicyRisk ?? 0}
                <span className="text-sm font-normal text-slate-400">/100</span>
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                Auth Anomalies: {overview?.counts.authAnomalies ?? 0} · Sessions: {overview?.counts.sessionObservations ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Privacy &amp; Data Assets</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-50 tabular-nums">
                {overview?.counts.dataAssets ?? 0}
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                Avg Exposure: {overview?.averageScores.privacyExposure ?? 0}/100 · Reviews: {overview?.counts.privacyAssessments ?? 0}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
              <p className="text-xs text-slate-400">Crypto &amp; Certificates</p>
              <p className="mt-1 font-mono text-2xl font-bold text-slate-50 tabular-nums">
                {(overview?.counts.cryptoInventories ?? 0) + (overview?.counts.certificateAssessments ?? 0)}
              </p>
              <p className="mt-1 text-xs text-slate-400 tabular-nums">
                Expiring/Weak Certs: {overview?.counts.expiringOrWeakCerts ?? 0} · Open Findings: {overview?.counts.openFindings ?? 0}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel
              title="Division Coverage (Divisions 29–32)"
              subtitle="Operational status and findings across Identity, Authentication, Privacy & Cryptography"
            >
              <div className="space-y-3 text-xs">
                {(overview?.divisionCoverage ?? []).map((d) => (
                  <div key={d.divisionId} className="flex items-center justify-between border-b border-slate-800 pb-2.5 last:border-0">
                    <div>
                      <span className="font-mono text-cyan-300 mr-2">DIV-{d.divisionId}</span>
                      <span className="font-medium text-slate-100">{d.name}</span>
                    </div>
                    <div className="flex items-center gap-3 font-mono tabular-nums">
                      <span className="text-emerald-400">{d.status}</span>
                      <span className="text-slate-400">·</span>
                      <span className="text-slate-200">{d.findingCount} findings</span>
                    </div>
                  </div>
                ))}
              </div>
            </Panel>

            <Panel
              title="Cross-Division Reasoning Correlations"
              subtitle="Engine 4 · Distinguishes verified facts from possible causes with explicit limitations"
            >
              {!overview || overview.correlations.length === 0 ? (
                <EmptyState
                  title="No Cross-Division Risk Correlations Yet"
                  description="Run access control, authentication policy, privacy, or cryptographic assessments to generate cross-domain correlation hypotheses."
                />
              ) : (
                <div className="space-y-3 text-xs">
                  {overview.correlations.map((c, idx) => (
                    <div key={idx} className="border-b border-slate-800 pb-3 last:border-0 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className={c.evidenceBasis === 'confirmed_observation' ? 'text-cyan-300 font-medium' : 'text-amber-300 font-medium'}>
                          {c.evidenceBasis === 'confirmed_observation' ? 'Confirmed Observation' : 'Possible Cause'}
                        </span>
                        <ConfidenceText confidence={c.confidence} score={c.confidenceScore} />
                      </div>
                      <p className="text-slate-100 leading-relaxed">{c.statement}</p>
                      <p className="text-slate-400">Facts: {c.supportingFacts.join(' · ')}</p>
                      <p className="text-slate-500">Limitations: {c.limitations}</p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 2: Account Inventory */}
      {activeTab === 'accounts' && (
        <div className="space-y-6">
          <Panel
            title="Register Identity or Service Account"
            subtitle="Division 29 · Strictly excludes passwords, hashes, and tokens; stale detection requires reliable timestamps"
          >
            <form onSubmit={handleRegisterAccount} className="grid grid-cols-1 gap-3 sm:grid-cols-4 text-xs">
              <input
                type="text"
                required
                value={accIdent}
                onChange={(e) => setAccIdent(e.target.value)}
                placeholder="Account Identifier (e.g. svc:backup-runner)"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <input
                type="text"
                required
                value={accName}
                onChange={(e) => setAccName(e.target.value)}
                placeholder="Display Name"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <select
                value={accType}
                onChange={(e) => setAccType(e.target.value as IdentityAccountRecord['accountType'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="human">Human</option>
                <option value="service">Service</option>
                <option value="admin">Admin</option>
                <option value="operator">Operator</option>
              </select>
              <input
                type="text"
                required
                value={accRole}
                onChange={(e) => setAccRole(e.target.value)}
                placeholder="Role Name"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <select
                value={accPriv}
                onChange={(e) => setAccPriv(e.target.value as IdentityAccountRecord['privilegeLevel'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="standard">Standard Privilege</option>
                <option value="elevated">Elevated Privilege</option>
                <option value="privileged">Privileged</option>
              </select>
              <select
                value={accMfa}
                onChange={(e) => setAccMfa(e.target.value as 'yes' | 'no' | 'unknown')}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="yes">MFA Enrolled</option>
                <option value="no">MFA Missing</option>
                <option value="unknown">MFA Unknown</option>
              </select>
              <select
                value={accStatus}
                onChange={(e) => setAccStatus(e.target.value as IdentityAccountRecord['status'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="active">Active</option>
                <option value="inactive">Inactive</option>
                <option value="disabled">Disabled</option>
                <option value="unknown">Unknown</option>
              </select>
              <input
                type="text"
                value={accLastActivity}
                onChange={(e) => setAccLastActivity(e.target.value)}
                placeholder="Last Activity ISO (optional)"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <label className="sm:col-span-3 flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={accReliable}
                  onChange={(e) => setAccReliable(e.target.checked)}
                />
                <span>Last-activity timestamp comes from a reliable source (required before flagging stale accounts)</span>
              </label>
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Plus className="h-3.5 w-3.5" /> Register Account
              </button>
            </form>
          </Panel>

          <Panel
            title={`Account Inventory (${accounts.length})`}
            subtitle="Safely synchronized local operator accounts + registered service/human accounts (zero password hashes)"
          >
            {accounts.length === 0 ? (
              <EmptyState title="No Accounts Loaded" description="Register an account or sign in to sync local operator accounts." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Identifier</th>
                      <th className="py-2 pr-3 font-medium">Role / Privilege</th>
                      <th className="py-2 pr-3 font-medium">MFA</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 pr-3 font-medium">Last Activity</th>
                      <th className="py-2 pr-3 font-medium">Risk</th>
                      <th className="py-2 font-medium">Provenance</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {accounts.map((a) => (
                      <tr key={a.id} className="hover:bg-slate-900/40">
                        <td className="py-2.5 pr-3">
                          <div className="font-mono text-cyan-300">{a.accountIdentifier}</div>
                          <div className="text-slate-400">{a.displayName}</div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <span className="text-slate-200">{a.roleName}</span>
                          <span className="text-slate-500 mx-1">·</span>
                          <span className={a.privilegeLevel === 'privileged' ? 'text-rose-400' : 'text-slate-300'}>
                            {a.privilegeLevel}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono">
                          {a.mfaEnrolled === true ? (
                            <span className="text-emerald-400">Enrolled</span>
                          ) : a.mfaEnrolled === false ? (
                            <span className="text-rose-400">Missing</span>
                          ) : (
                            <span className="text-amber-300">Unverified</span>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 text-slate-300">{a.status}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400 tabular-nums">
                          {a.activityEvidenceReliable && a.lastActivityAt
                            ? formatUtcTime(a.lastActivityAt)
                            : 'Unverified telemetry'}
                        </td>
                        <td className="py-2.5 pr-3 font-mono tabular-nums text-slate-200">{a.riskScore}</td>
                        <td className="py-2.5 font-mono text-[11px] text-slate-400">{a.sourceProvenance}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 3: Access Control */}
      {activeTab === 'access' && (
        <div className="space-y-6">
          <Panel
            title="Run Least-Privilege & IAM Policy Access Assessment"
            subtitle="Division 29 · Audits MFA coverage, separation-of-duty conflicts, reliable stale accounts, and optional IAM policy JSON"
          >
            <form onSubmit={handleRunAccessReview} className="space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <input
                  type="text"
                  required
                  value={accessScopeLabel}
                  onChange={(e) => setAccessScopeLabel(e.target.value)}
                  placeholder="Target Scope Label"
                  className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
                <input
                  type="number"
                  min={7}
                  max={730}
                  value={staleDays}
                  onChange={(e) => setStaleDays(Number(e.target.value))}
                  placeholder="Stale threshold (days)"
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <textarea
                rows={4}
                value={iamPolicyJson}
                onChange={(e) => setIamPolicyJson(e.target.value)}
                placeholder='Optional IAM Policy JSON (e.g. {"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]})'
                className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-slate-100"
              />
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Play className="h-3.5 w-3.5" /> Run Access Control Review
              </button>
            </form>
          </Panel>

          <Panel title={`Identity & Access Findings (${findings.filter((f) => f.divisionId === 29).length})`}>
            <FindingsTable
              findings={findings.filter((f) => f.divisionId === 29)}
              canMutate={isPrivilegedOperator}
              onUpdateStatus={handleStatusUpdate}
            />
          </Panel>
        </div>
      )}

      {/* TAB 4: Permission Analysis */}
      {activeTab === 'permissions' && (
        <div className="space-y-6">
          <Panel
            title="Submit Role Permission Scope for Least-Privilege & Conflict Analysis"
            subtitle="Detects wildcard permissions and separation-of-duty conflicts (e.g. admin execution + audit approval)"
          >
            <form onSubmit={handleAddRolePerm} className="grid grid-cols-1 gap-3 sm:grid-cols-4 text-xs">
              <input
                type="text"
                required
                value={permRoleName}
                onChange={(e) => setPermRoleName(e.target.value)}
                placeholder="Role Name (e.g. deploy_auditor)"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <input
                type="text"
                required
                value={permScopeList}
                onChange={(e) => setPermScopeList(e.target.value)}
                placeholder="Comma scopes (e.g. users:manage,audit:approve)"
                className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <select
                value={permTier}
                onChange={(e) => setPermTier(e.target.value as RolePermissionRecord['privilegeTier'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="standard">Standard</option>
                <option value="elevated">Elevated</option>
                <option value="privileged">Privileged</option>
              </select>
              <input
                type="text"
                required
                value={permResourcePattern}
                onChange={(e) => setPermResourcePattern(e.target.value)}
                placeholder="Resource Pattern (e.g. /api/identity/* or *)"
                className="sm:col-span-3 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <UserCheck className="h-3.5 w-3.5" /> Evaluate Role
              </button>
            </form>
          </Panel>

          <Panel title={`Role & Permission Matrix (${roles.length})`}>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Role</th>
                    <th className="py-2 pr-3 font-medium">Scopes</th>
                    <th className="py-2 pr-3 font-medium">Resource</th>
                    <th className="py-2 pr-3 font-medium">Least-Privilege Status</th>
                    <th className="py-2 font-medium">Conflict / Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {roles.map((r) => (
                    <tr key={r.id}>
                      <td className="py-2.5 pr-3 font-medium text-slate-100">
                        {r.roleName} <span className="text-slate-500">({r.privilegeTier})</span>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300 max-w-xs truncate">{r.permissionScope}</td>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">{r.resourcePattern}</td>
                      <td className="py-2.5 pr-3 font-mono">
                        <span
                          className={
                            r.leastPrivilegeStatus === 'compliant'
                              ? 'text-emerald-400'
                              : r.leastPrivilegeStatus === 'needs_review'
                                ? 'text-amber-300'
                                : 'text-rose-400'
                          }
                        >
                          {r.leastPrivilegeStatus}
                        </span>
                      </td>
                      <td className="py-2.5 text-slate-400">{r.conflictingWith || r.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel title={`Permission Change & Review History (${reviews.length})`}>
            {reviews.length === 0 ? (
              <EmptyState title="No Access Reviews Recorded" description="Run an Access Control review or evaluate a role permission above." />
            ) : (
              <div className="space-y-2.5 text-xs">
                {reviews.map((rev) => (
                  <div key={rev.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
                    <div>
                      <span className="font-mono text-cyan-300 mr-2">{rev.id}</span>
                      <span className="text-slate-100 font-medium">{rev.summary}</span>
                      <span className="text-slate-500 ml-2">by {rev.reviewer}</span>
                    </div>
                    <span className="font-mono text-slate-400 tabular-nums">{formatUtcTime(rev.reviewedAt)}</span>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 5: Authentication Security */}
      {activeTab === 'authentication' && (
        <div className="space-y-6">
          {localAuthPosture && (
            <Panel
              title="EM-SENTINEL Local Authentication Architecture Posture"
              subtitle="Division 30 · Verified local platform cryptographic credential & session controls"
            >
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3 text-xs">
                <div>
                  <span className="text-slate-400">Password Hashing:</span>{' '}
                  <span className="font-mono text-emerald-400">{String(localAuthPosture.passwordHashing)}</span>
                </div>
                <div>
                  <span className="text-slate-400">Session Storage:</span>{' '}
                  <span className="font-mono text-emerald-400">{String(localAuthPosture.sessionTokenHashing)}</span>
                </div>
                <div>
                  <span className="text-slate-400">Secret Boundary:</span>{' '}
                  <span className="text-cyan-300">{String(localAuthPosture.secretExposurePrevention)}</span>
                </div>
              </div>
            </Panel>
          )}

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel title="Authentication Policy Risk Assessment" subtitle="Scores password length, MFA coverage, lockouts, TTL & recovery">
              <form onSubmit={handleAssessAuthPolicy} className="grid grid-cols-2 gap-3 text-xs">
                <input
                  type="text"
                  required
                  value={polName}
                  onChange={(e) => setPolName(e.target.value)}
                  placeholder="Policy Name"
                  className="col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
                <label className="space-y-1">
                  <span className="text-slate-400">Min Password Length</span>
                  <input
                    type="number"
                    min={1}
                    max={128}
                    value={polMinLen}
                    onChange={(e) => setPolMinLen(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Lockout Threshold (0=off)</span>
                  <input
                    type="number"
                    min={0}
                    max={100}
                    value={polLockoutThreshold}
                    onChange={(e) => setPolLockoutThreshold(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Max Session TTL (min)</span>
                  <input
                    type="number"
                    min={1}
                    value={polSessionTtl}
                    onChange={(e) => setPolSessionTtl(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 font-mono text-slate-100"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-slate-400">Idle Timeout (min)</span>
                  <input
                    type="number"
                    min={1}
                    value={polIdleTimeout}
                    onChange={(e) => setPolIdleTimeout(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 font-mono text-slate-100"
                  />
                </label>
                <input
                  type="text"
                  value={polRecoveryMode}
                  onChange={(e) => setPolRecoveryMode(e.target.value)}
                  placeholder="Recovery mode"
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-slate-100"
                />
                <input
                  type="text"
                  value={polTokenHash}
                  onChange={(e) => setPolTokenHash(e.target.value)}
                  placeholder="Password/Token hashing"
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-slate-100"
                />
                <label className="flex items-center gap-2 text-slate-300">
                  <input type="checkbox" checked={polMfaAdmins} onChange={(e) => setPolMfaAdmins(e.target.checked)} />
                  MFA for Admins
                </label>
                <label className="flex items-center gap-2 text-slate-300">
                  <input type="checkbox" checked={polMfaAll} onChange={(e) => setPolMfaAll(e.target.checked)} />
                  MFA for All Users
                </label>
                <button
                  type="submit"
                  disabled={!isPrivilegedOperator}
                  className="col-span-2 inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <ShieldCheck className="h-3.5 w-3.5" /> Assess Authentication Policy
                </button>
              </form>
            </Panel>

            <Panel
              title="Sanitized Auth Event Anomaly Baseline"
              subtitle="Engine 2 Z-score + deterministic failure-burst rules (no secrets stored)"
            >
              <form onSubmit={handleAnalyzeAuthEvents} className="space-y-3 text-xs">
                <textarea
                  rows={8}
                  value={authEventsJson}
                  onChange={(e) => setAuthEventsJson(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-[11px] text-slate-100"
                />
                <button
                  type="submit"
                  disabled={!isPrivilegedOperator}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <Play className="h-3.5 w-3.5" /> Analyze Sanitized Events
                </button>
              </form>
            </Panel>
          </div>

          <Panel title={`Assessed Auth Policies (${authPolicies.length}) & Event Observations (${authObservations.length})`}>
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2 text-xs">
              <div className="space-y-2">
                {authPolicies.map((p) => (
                  <div key={p.id} className="border-b border-slate-800 pb-2 flex items-center justify-between gap-2">
                    <div>
                      <p className="font-semibold text-slate-100">{p.policyName}</p>
                      <p className="text-slate-400 font-mono">
                        MinLen {p.minPasswordLength} · AdminMFA {String(p.mfaRequiredAdmins)} · Lockout {p.lockoutThreshold}
                      </p>
                    </div>
                    <span className="font-mono text-amber-300 tabular-nums">Risk {p.riskScore}</span>
                  </div>
                ))}
              </div>
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {authObservations.length === 0 ? (
                  <p className="text-slate-400">No sanitized auth events analyzed yet.</p>
                ) : (
                  authObservations.map((o) => (
                    <div key={o.id} className="border-b border-slate-800 pb-2 flex items-center justify-between gap-2">
                      <div>
                        <span className="font-mono text-cyan-300 mr-2">{o.eventCategory}</span>
                        <span className="text-slate-200">{o.actorLabel}</span>
                        <p className="text-slate-400">{o.explanation}</p>
                      </div>
                      <SeverityText severity={o.severity} />
                    </div>
                  ))
                )}
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 6: Session Security */}
      {activeTab === 'sessions' && (
        <div className="space-y-6">
          <Panel
            title="Session & Cookie Security Audit"
            subtitle="Division 30 · Verifies HttpOnly, Secure, SameSite, TTL & revocation; raw cookie values are discarded"
          >
            <form onSubmit={handleAssessSession} className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
              <input
                type="text"
                required
                value={sessSurface}
                onChange={(e) => setSessSurface(e.target.value)}
                placeholder="Target Surface"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <input
                type="text"
                required
                value={sessMech}
                onChange={(e) => setSessMech(e.target.value)}
                placeholder="Session Mechanism"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <select
                value={sessSameSite}
                onChange={(e) => setSessSameSite(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="Strict">SameSite=Strict</option>
                <option value="Lax">SameSite=Lax</option>
                <option value="None">SameSite=None</option>
              </select>
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={sessHttpOnly} onChange={(e) => setSessHttpOnly(e.target.checked)} />
                HttpOnly Flag
              </label>
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={sessSecure} onChange={(e) => setSessSecure(e.target.checked)} />
                Secure Flag
              </label>
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={sessRevocation} onChange={(e) => setSessRevocation(e.target.checked)} />
                Revocation &amp; Expiry Enforced
              </label>
              <input
                type="text"
                value={sessProbeUrl}
                onChange={(e) => setSessProbeUrl(e.target.value)}
                placeholder="Optional Scoped HTTPS Probe URL (requires Scope)"
                className="sm:col-span-2 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <select
                value={selectedPermissionId}
                onChange={(e) => setSelectedPermissionId(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              >
                <option value="">No external scope</option>
                {scopes.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.id} · {s.targetPattern}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <KeyRound className="h-3.5 w-3.5" /> Audit Session Controls
              </button>
            </form>
          </Panel>

          <Panel title={`Session Security Observations (${sessionObservations.length})`}>
            {sessionObservations.length === 0 ? (
              <EmptyState title="No Session Observations" description="Submit a session audit above to verify cookie flags, expiry, and revocation." />
            ) : (
              <div className="space-y-3 text-xs">
                {sessionObservations.map((s) => (
                  <div key={s.id} className="border-b border-slate-800 pb-3 flex flex-wrap justify-between gap-2">
                    <div>
                      <p className="font-semibold text-slate-100">{s.targetSurface}</p>
                      <p className="font-mono text-slate-400">
                        HttpOnly={String(s.httpOnly)} · Secure={String(s.secureFlag)} · SameSite={s.sameSite ?? 'Unset'} · Revocation={String(s.revocationSupported)}
                      </p>
                      <p className="text-slate-300 mt-0.5">{s.explanation}</p>
                    </div>
                    <SeverityText severity={s.severity} />
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 7: Privacy Intelligence */}
      {activeTab === 'privacy' && (
        <div className="space-y-6">
          <Panel
            title="Privacy & Exposure Intelligence Scanner"
            subtitle="Division 31 · Distinguishes unconfirmed metadata indicators from confirmed sample matches; always redacts before storage"
          >
            <form onSubmit={handleAssessPrivacy} className="space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <select
                  value={privAssetId}
                  onChange={(e) => setPrivAssetId(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                >
                  <option value="">General Scope (no linked data asset)</option>
                  {dataAssets.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.assetName} ({d.dataCategory})
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  required
                  value={privScope}
                  onChange={(e) => setPrivScope(e.target.value)}
                  placeholder="Assessment Scope"
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
                />
              </div>
              <input
                type="text"
                value={privFilenames}
                onChange={(e) => setPrivFilenames(e.target.value)}
                placeholder="Metadata/Filenames (comma-separated — flagged as possible indicators only)"
                className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <textarea
                rows={3}
                value={privSample}
                onChange={(e) => setPrivSample(e.target.value)}
                placeholder="Optional Authorised Sample Excerpt (emails, phones, API keys are counted & redacted immediately; never stored raw)"
                className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-slate-100"
              />
              <input
                type="text"
                value={privUnnecessary}
                onChange={(e) => setPrivUnnecessary(e.target.value)}
                placeholder="Unnecessary personal fields collected (optional comma list for minimization audit)"
                className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Play className="h-3.5 w-3.5" /> Run Privacy Assessment
              </button>
            </form>
            {lastRedactedPreview && (
              <div className="mt-4 rounded-lg border border-slate-800 bg-[#090D16] p-3 text-xs">
                <p className="text-cyan-300 font-medium mb-1">Redacted Sample Preview (Only sanitized text persisted):</p>
                <pre className="font-mono text-slate-300 whitespace-pre-wrap">{lastRedactedPreview}</pre>
              </div>
            )}
          </Panel>

          <Panel title={`Privacy Assessment History (${privacyAssessments.length})`}>
            {privacyAssessments.length === 0 ? (
              <EmptyState title="No Privacy Assessments Yet" description="Run a privacy review above to compare confirmed vs metadata-only indicators." />
            ) : (
              <div className="space-y-3 text-xs">
                {privacyAssessments.map((pa) => (
                  <div key={pa.id} className="border-b border-slate-800 pb-2.5 flex flex-wrap justify-between gap-2">
                    <div className="space-y-0.5">
                      <p className="font-semibold text-slate-100">{pa.assessmentScope}</p>
                      <p className="text-slate-300">{pa.explanation}</p>
                      <p className="text-slate-500">{pa.limitations}</p>
                    </div>
                    <div className="text-right font-mono tabular-nums">
                      <div className="text-amber-300">Exposure {pa.exposureScore}/100</div>
                      <div className="text-slate-400">
                        Confirmed {pa.confirmedIndicatorsCount} · Possible {pa.possibleIndicatorsCount}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 8: Data Asset Inventory */}
      {activeTab === 'data-assets' && (
        <div className="space-y-6">
          <Panel title="Register Sensitive Data Asset" subtitle="Division 31 · Tracks encryption-at-rest, backup status, retention, and sharing scope">
            <form onSubmit={handleRegisterDataAsset} className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
              <input
                type="text"
                required
                value={daName}
                onChange={(e) => setDaName(e.target.value)}
                placeholder="Data Asset Name (e.g. Customer Billing Ledger)"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <select
                value={daCategory}
                onChange={(e) => setDaCategory(e.target.value as DataAssetRecord['dataCategory'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="pii">PII</option>
                <option value="financial">Financial</option>
                <option value="health">Health</option>
                <option value="credentials_metadata">Credentials Metadata</option>
                <option value="operational">Operational</option>
                <option value="public">Public</option>
              </select>
              <input
                type="text"
                required
                value={daLocation}
                onChange={(e) => setDaLocation(e.target.value)}
                placeholder="Storage Location"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <input
                type="text"
                required
                value={daOwner}
                onChange={(e) => setDaOwner(e.target.value)}
                placeholder="Asset Owner"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <select
                value={daEncryption}
                onChange={(e) => setDaEncryption(e.target.value as DataAssetRecord['encryptionAtRestState'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="enabled">At-Rest Encryption: Enabled</option>
                <option value="disabled">At-Rest Encryption: Disabled</option>
                <option value="unknown">At-Rest Encryption: Unknown</option>
              </select>
              <select
                value={daSharing}
                onChange={(e) => setDaSharing(e.target.value as DataAssetRecord['sharingScope'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="restricted">Sharing: Restricted</option>
                <option value="internal">Sharing: Internal</option>
                <option value="public">Sharing: Public</option>
                <option value="unknown">Sharing: Unknown</option>
              </select>
              <select
                value={daBackup}
                onChange={(e) => setDaBackup(e.target.value as DataAssetRecord['backupPolicyState'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="configured">Backup: Configured</option>
                <option value="unconfigured">Backup: Unconfigured</option>
                <option value="unknown">Backup: Unknown</option>
              </select>
              <input
                type="number"
                min={1}
                value={daRetention}
                onChange={(e) => setDaRetention(Number(e.target.value))}
                placeholder="Retention Days"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Plus className="h-3.5 w-3.5" /> Register Data Asset
              </button>
            </form>
          </Panel>

          <Panel title={`Registered Data Assets (${dataAssets.length})`}>
            {dataAssets.length === 0 ? (
              <EmptyState title="No Data Assets Registered" description="Register sensitive storage locations above to monitor encryption-at-rest and retention." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Asset</th>
                      <th className="py-2 pr-3 font-medium">Category</th>
                      <th className="py-2 pr-3 font-medium">At-Rest Encryption</th>
                      <th className="py-2 pr-3 font-medium">Sharing</th>
                      <th className="py-2 pr-3 font-medium">Backup</th>
                      <th className="py-2 font-medium">Retention</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {dataAssets.map((d) => (
                      <tr key={d.id}>
                        <td className="py-2.5 pr-3 font-medium text-slate-100">
                          {d.assetName}
                          <div className="font-mono text-[11px] text-slate-400">{d.storageLocation}</div>
                        </td>
                        <td className="py-2.5 pr-3 uppercase font-mono text-cyan-300">{d.dataCategory}</td>
                        <td className="py-2.5 pr-3 font-mono">
                          <span className={d.encryptionAtRestState === 'enabled' ? 'text-emerald-400' : 'text-rose-400'}>
                            {d.encryptionAtRestState}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono">{d.sharingScope}</td>
                        <td className="py-2.5 pr-3 font-mono">{d.backupPolicyState}</td>
                        <td className="py-2.5 font-mono tabular-nums">{d.retentionDays ?? '—'}d</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 9: Data Protection */}
      {activeTab === 'data-protection' && (
        <div className="space-y-6">
          <Panel
            title="Data Protection, Retention & Backup Policy Governance"
            subtitle="Division 31 · Defines organizational retention caps, backup encryption, and access audit posture"
          >
            <form onSubmit={handleSaveDataPolicy} className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
              <input
                type="text"
                required
                value={dpName}
                onChange={(e) => setDpName(e.target.value)}
                placeholder="Policy Name"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <input
                type="number"
                min={1}
                value={dpRetentionLimit}
                onChange={(e) => setDpRetentionLimit(Number(e.target.value))}
                placeholder="Retention Limit Days"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <select
                value={dpSharingLevel}
                onChange={(e) => setDpSharingLevel(e.target.value as DataProtectionPolicyRecord['sharingRestrictionLevel'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="strict_least_privilege">Strict Least Privilege</option>
                <option value="internal_only">Internal Only</option>
                <option value="permissive">Permissive</option>
              </select>
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={dpMinimization} onChange={(e) => setDpMinimization(e.target.checked)} />
                Minimization Enforced
              </label>
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={dpBackupEnc} onChange={(e) => setDpBackupEnc(e.target.checked)} />
                Backup Encryption Required
              </label>
              <label className="flex items-center gap-2 text-slate-300">
                <input type="checkbox" checked={dpAccessAudit} onChange={(e) => setDpAccessAudit(e.target.checked)} />
                Access Audit Logging Enabled
              </label>
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <CheckCircle2 className="h-3.5 w-3.5" /> Save Governance Policy
              </button>
            </form>
          </Panel>

          <Panel title={`Active & Historical Data Protection Policies (${dataPolicies.length})`}>
            <div className="space-y-3 text-xs">
              {dataPolicies.map((pol) => (
                <div key={pol.id} className="border-b border-slate-800 pb-2.5 flex flex-wrap justify-between gap-2">
                  <div>
                    <p className="font-semibold text-slate-100">{pol.policyName}</p>
                    <p className="font-mono text-slate-400">
                      Retention &lt;= {pol.retentionLimitDays}d · Minimization: {String(pol.minimizationEnforced)} · Backup Enc: {String(pol.backupEncryptionRequired)} · Sharing: {pol.sharingRestrictionLevel}
                    </p>
                  </div>
                  <span className="font-mono text-slate-400 tabular-nums">{formatUtcTime(pol.updatedAt)}</span>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 10: Cryptographic Intelligence */}
      {activeTab === 'cryptography' && (
        <div className="space-y-6">
          <Panel
            title="Cryptographic Protocol, Cipher, Hash & Key Management Assessment"
            subtitle="Division 32 · Defensive algorithm & posture classifier (never attempts decryption or key recovery)"
          >
            <form onSubmit={handleAssessCrypto} className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
              <input
                type="text"
                required
                value={cryTarget}
                onChange={(e) => setCryTarget(e.target.value)}
                placeholder="Target Name (e.g. Internal Auth API)"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              />
              <select
                value={cryType}
                onChange={(e) => setCryType(e.target.value as CryptoInventoryRecord['componentType'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="tls_endpoint">TLS Endpoint</option>
                <option value="storage_volume">Storage Volume</option>
                <option value="hash_usage">Hash Usage</option>
                <option value="key_management">Key Management</option>
                <option value="config_snippet">Config Snippet</option>
              </select>
              <input
                type="text"
                required
                value={cryAlgo}
                onChange={(e) => setCryAlgo(e.target.value)}
                placeholder="Protocol / Algorithm (e.g. TLS 1.3 / AES-256-GCM or MD5)"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <input
                type="text"
                value={cryKeySize}
                onChange={(e) => setCryKeySize(e.target.value)}
                placeholder="Key Size Bits (e.g. 256 or 2048)"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <select
                value={cryInTransit}
                onChange={(e) => setCryInTransit(e.target.value as CryptoInventoryRecord['encryptionInTransit'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="enforced">In-Transit: Enforced</option>
                <option value="partial">In-Transit: Partial</option>
                <option value="absent">In-Transit: Absent</option>
                <option value="unknown">In-Transit: Unknown</option>
              </select>
              <select
                value={cryAtRest}
                onChange={(e) => setCryAtRest(e.target.value as CryptoInventoryRecord['encryptionAtRest'])}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100"
              >
                <option value="enforced">At-Rest: Enforced</option>
                <option value="absent">At-Rest: Absent</option>
                <option value="unknown">At-Rest: Unknown</option>
              </select>
              <input
                type="text"
                value={cryRotation}
                onChange={(e) => setCryRotation(e.target.value)}
                placeholder="Key Rotation Days"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <input
                type="text"
                value={cryProbeUrl}
                onChange={(e) => setCryProbeUrl(e.target.value)}
                placeholder="Optional Scoped HTTPS URL for live TLS inspection"
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              />
              <select
                value={selectedPermissionId}
                onChange={(e) => setSelectedPermissionId(e.target.value)}
                className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
              >
                <option value="">No external scope</option>
                {scopes.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.id} · {s.targetPattern}
                  </option>
                ))}
              </select>
              <textarea
                rows={2}
                value={crySnippet}
                onChange={(e) => setCrySnippet(e.target.value)}
                placeholder="Optional TLS/crypto config snippet (private keys strictly rejected)"
                className="sm:col-span-3 rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-slate-100"
              />
              <button
                type="submit"
                disabled={!isPrivilegedOperator}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <FileKey2 className="h-3.5 w-3.5" /> Assess Cryptography
              </button>
            </form>
          </Panel>

          <Panel title={`Cryptographic Inventory (${cryptoInventories.length}) & Observations (${encryptionObs.length})`}>
            <div className="space-y-3 text-xs">
              {cryptoInventories.map((c) => (
                <div key={c.id} className="border-b border-slate-800 pb-2.5 flex flex-wrap justify-between gap-2">
                  <div>
                    <p className="font-semibold text-slate-100">
                      {c.targetName} <span className="font-mono text-slate-400">({c.componentType})</span>
                    </p>
                    <p className="font-mono text-slate-300">
                      {c.protocolOrAlgorithm} · Key {c.keySizeBits ?? '—'}b · Rotation {c.keyRotationDays ?? '—'}d
                    </p>
                  </div>
                  <span
                    className={`font-mono font-semibold ${
                      c.status === 'strong'
                        ? 'text-emerald-400'
                        : c.status === 'acceptable'
                          ? 'text-cyan-300'
                          : 'text-rose-400'
                    }`}
                  >
                    {c.status.toUpperCase()}
                  </span>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 11: Certificate & TLS Review */}
      {activeTab === 'certificates' && (
        <div className="space-y-6">
          <Panel
            title="Public X.509 Certificate & TLS Chain Review"
            subtitle="Division 32 · Uses Node crypto.X509Certificate for PEM or scoped TLS handshake inspection (private keys blocked)"
          >
            <form onSubmit={handleReviewCert} className="space-y-3 text-xs">
              <textarea
                rows={4}
                value={certPem}
                onChange={(e) => setCertPem(e.target.value)}
                placeholder="Paste Public X.509 PEM Certificate (-----BEGIN CERTIFICATE----- ...)"
                className="w-full rounded-lg border border-slate-700 bg-[#090D16] p-3 font-mono text-slate-100"
              />
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <input
                  type="text"
                  value={certHost}
                  onChange={(e) => setCertHost(e.target.value)}
                  placeholder="OR Scoped Hostname (e.g. example.com)"
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                />
                <select
                  value={selectedPermissionId}
                  onChange={(e) => setSelectedPermissionId(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100"
                >
                  <option value="">Select consent scope for host probe</option>
                  {scopes.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id} · {s.targetPattern}
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  disabled={!isPrivilegedOperator}
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <ShieldCheck className="h-3.5 w-3.5" /> Inspect Certificate
                </button>
              </div>
            </form>
          </Panel>

          <Panel title={`Certificate Assessments (${certificates.length})`}>
            {certificates.length === 0 ? (
              <EmptyState title="No Certificates Assessed" description="Paste a public PEM certificate or inspect a scoped HTTPS host above." />
            ) : (
              <div className="space-y-3 text-xs">
                {certificates.map((c) => (
                  <div key={c.id} className="border-b border-slate-800 pb-3 flex flex-wrap justify-between gap-2">
                    <div className="space-y-0.5">
                      <p className="font-semibold text-slate-100">
                        {c.subjectCn} · <span className="font-mono text-slate-400">{c.keyType} {c.keySizeBits ?? '?'}b</span>
                      </p>
                      <p className="text-slate-400">Issuer: {c.issuer}</p>
                      <p className="font-mono text-slate-400 tabular-nums">
                        Expires: {formatUtcTime(c.validTo)} ({c.daysRemaining ?? '—'}d remaining)
                      </p>
                    </div>
                    <span
                      className={`font-mono font-semibold ${
                        c.renewalStatus === 'healthy'
                          ? 'text-emerald-400'
                          : c.renewalStatus === 'expiring_soon'
                            ? 'text-amber-300'
                            : 'text-rose-400'
                      }`}
                    >
                      {c.renewalStatus.toUpperCase()}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {/* TAB 12: Evidence & History */}
      {activeTab === 'evidence' && (
        <div className="space-y-6">
          <Panel
            title={`Identity, Privacy & Crypto Findings (${findings.length})`}
            action={
              <div className="flex items-center gap-2 text-xs">
                <select
                  value={findingDivFilter}
                  onChange={(e) => setFindingDivFilter(e.target.value)}
                  className="rounded border border-slate-700 bg-[#090D16] px-2.5 py-1 text-slate-200"
                >
                  <option value="ALL">All Divisions (29–32)</option>
                  <option value="29">Div 29: Identity &amp; Access</option>
                  <option value="30">Div 30: Auth &amp; Sessions</option>
                  <option value="31">Div 31: Privacy &amp; Data</option>
                  <option value="32">Div 32: Cryptography</option>
                </select>
                <select
                  value={findingSevFilter}
                  onChange={(e) => setFindingSevFilter(e.target.value)}
                  className="rounded border border-slate-700 bg-[#090D16] px-2.5 py-1 text-slate-200"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
            }
          >
            <FindingsTable
              findings={findings}
              canMutate={isPrivilegedOperator}
              onUpdateStatus={handleStatusUpdate}
            />
          </Panel>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel title={`Assessment Timeline (${historyAssessments.length})`}>
              {historyAssessments.length === 0 ? (
                <EmptyState title="No Assessment History" description="Completed Phase 6 assessments appear here." />
              ) : (
                <div className="space-y-2.5 text-xs">
                  {historyAssessments.map((a) => (
                    <div key={a.id} className="border-b border-slate-800 pb-2">
                      <div className="flex justify-between gap-2">
                        <span className="font-mono text-cyan-300">{a.id} · {a.assessmentType}</span>
                        <span className="font-mono text-slate-400 tabular-nums">{formatUtcTime(a.completedAt)}</span>
                      </div>
                      <p className="text-slate-200 mt-0.5">{a.summary}</p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>

            <Panel title={`SHA-256 Evidence Ledger (${historyEvidence.length})`}>
              {historyEvidence.length === 0 ? (
                <EmptyState title="No Evidence Items" description="All Phase 6 assessments record SHA-256 hashed evidence artifacts." />
              ) : (
                <div className="space-y-2.5 text-xs">
                  {historyEvidence.map((ev) => (
                    <div key={ev.id} className="border-b border-slate-800 pb-2">
                      <div className="flex justify-between gap-2">
                        <span className="font-mono text-cyan-300">{ev.id} · {ev.artifactType}</span>
                        <span className="font-mono text-slate-400 tabular-nums">{formatUtcTime(ev.capturedAt)}</span>
                      </div>
                      <p className="font-mono text-[11px] text-slate-400 truncate mt-0.5">SHA-256: {ev.sha256Hash}</p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 13: Reports */}
      {activeTab === 'reports' && (
        <Panel
          title="Identity, Privacy & Cryptographic Intelligence Report"
          subtitle="Authenticated multi-format export (PDF, JSON, CSV) with strict secret exclusion verified"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={!report}
                onClick={() => {
                  if (!report) return;
                  const doc = buildIdentityPrivacyCryptoReportPdf(report);
                  doc.save(`em-sentinel-phase6-report-${report.reportId.toLowerCase()}.pdf`);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" /> Download PDF
              </button>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const text = await api.fetchAuthenticatedBlobText('/api/identity/reports/export.json');
                    triggerTextDownload('em-sentinel-identity-privacy-crypto-report.json', text, 'application/json');
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'JSON export failed.');
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                JSON
              </button>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const text = await api.fetchAuthenticatedBlobText('/api/identity/reports/export.csv');
                    triggerTextDownload('em-sentinel-identity-privacy-crypto-report.csv', text, 'text/csv;charset=utf-8');
                  } catch (err) {
                    setError(err instanceof Error ? err.message : 'CSV export failed.');
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                CSV
              </button>
            </div>
          }
        >
          {!report ? (
            <EmptyState title="Report Not Loaded" description="Sign in and load workspace metrics to preview the Phase 6 report." />
          ) : (
            <div className="space-y-4 text-xs">
              <div className="rounded-lg border border-slate-800 bg-[#090D16] p-4 space-y-1">
                <p className="font-mono text-cyan-300">{report.reportId} · Generated {formatUtcTime(report.generatedAt)}</p>
                <p className="text-slate-100 leading-relaxed">{report.summary}</p>
                <p className="text-slate-400">
                  Secret Exclusion Verified: {String(report.assessmentScope.secretExclusionVerified)} · Evidence Items: {report.evidenceReferences.length}
                </p>
              </div>
              <div className="space-y-2">
                <p className="font-semibold text-slate-200">Technical Limitations &amp; Safety Boundaries</p>
                <ul className="list-disc pl-4 space-y-1 text-slate-400">
                  {report.technicalLimitations.map((lim) => (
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

function FindingsTable({
  findings,
  canMutate,
  onUpdateStatus,
}: {
  findings: IdentityPrivacyFindingRecord[];
  canMutate: boolean;
  onUpdateStatus: (id: string, status: VerificationStatus) => void;
}) {
  if (findings.length === 0) {
    return (
      <EmptyState
        title="No Findings Recorded"
        description="Run assessments across Identity, Authentication, Privacy, or Cryptography to inspect evidence-backed findings."
      />
    );
  }
  return (
    <div className="space-y-3 text-xs">
      {findings.map((f) => (
        <div key={f.id} className="border-b border-slate-800 pb-3 space-y-1.5 last:border-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <SeverityText severity={f.severity} />
              <span className="text-slate-500">·</span>
              <span className="font-mono text-cyan-300">{f.id}</span>
              <span className="text-slate-500">·</span>
              <span className="text-slate-400">Div {f.divisionId}</span>
            </div>
            <div className="flex items-center gap-2">
              <ConfidenceText confidence={f.confidence} score={f.confidenceScore} />
              <span className="font-mono text-slate-400 tabular-nums">Risk {f.riskScore}</span>
            </div>
          </div>
          <p className="font-semibold text-slate-100">{f.findingTitle}</p>
          <p className="text-slate-300">{f.explanation}</p>
          <p className="text-slate-400">
            <span className="text-slate-200">Recommended Action:</span> {f.recommendedAction}
          </p>
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <span className="text-slate-500">
              Provenance: {f.sourceProvenance} · Limitations: {f.limitations}
            </span>
            {canMutate && (
              <select
                value={f.verificationStatus}
                onChange={(e) => onUpdateStatus(f.id, e.target.value as VerificationStatus)}
                aria-label={`Verification status for ${f.id}`}
                className="rounded border border-slate-700 bg-[#090D16] px-2 py-1 font-mono text-[11px] text-slate-200"
              >
                <option value="unverified">unverified</option>
                <option value="verified_present">verified_present</option>
                <option value="remediated">remediated</option>
                <option value="accepted_risk">accepted_risk</option>
                <option value="false_positive">false_positive</option>
              </select>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}
