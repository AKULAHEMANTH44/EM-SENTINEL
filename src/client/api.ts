import type {
  AssetRecord,
  AssessmentRecord,
  AuditLogRecord,
  ConnectivityCheckResult,
  DashboardSummary,
  DefensiveActionRecord,
  DeviceAssessmentRecord,
  DeviceConnectorSummary,
  DeviceFindingRecord,
  DeviceHealthObservation,
  DeviceInventoryRecord,
  DeviceOperationDescriptor,
  DeviceOperationId,
  DeviceProcessObservation,
  DeviceSecurityPostureRecord,
  DeviceSecurityReport,
  DeviceSoftwareItem,
  DeviceStartupObservation,
  DeviceStatusSummary,
  DivisionDefinition,
  ErrorDiagnosticRecord,
  EvidenceItemRecord,
  FindingRecord,
  FirewallObservationResult,
  GatewayInfo,
  LatencyMeasurementResult,
  LocalAgentAuditEventRecord,
  LocalAgentPairingRecord,
  LocalDnsConfigInfo,
  MlDatasetRecord,
  MlExperimentRecord,
  NetworkAvailabilityHistoryItem,
  NetworkDnsDiagnosticResult,
  NetworkFindingRecord,
  NetworkIntelligenceReport,
  NetworkInterfaceObservation,
  NetworkStatusSummary,
  PermissionScopeRecord,
  Phase6AssessmentRecord,
  PrivacyAssessmentRecord,
  RolePermissionRecord,
  SessionSecurityObservationRecord,
  UserRole,
  VerificationStatus,
  WebsiteAvailabilityRecord,
  WebsiteSecurityReport,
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
  ChainOfCustodyEventRecord,
  ConfidenceLevel,
  EventRelationshipRecord,
  EvidenceIntegrityCheckRecord,
  ForensicAnalysisRecord,
  ForensicArtifactRole,
  ForensicCaseRecord,
  ForensicEvidenceRecord,
  ForensicFileExaminationResult,
  ForensicObservationRecord,
  ForensicsIncidentOverview,
  ForensicsIncidentReport,
  IncidentClassificationRecord,
  IncidentDetailBundle,
  IncidentEvidenceAssociationRecord,
  IncidentLifecycleStatus,
  IncidentNoteRecord,
  IncidentRecord,
  IncidentResponseRecommendationRecord,
  IncidentStatusHistoryRecord,
  PostIncidentReviewRecord,
  TimelineEventRecord,
  AiMlPredictiveOverview,
  AiMlPredictiveReport,
  AiMlSecurityFindingRecord,
  MlArtifactFormat,
  MlDatasetInventoryRecord,
  MlDatasetQualityAssessmentRecord,
  MlDriftObservationRecord,
  MlEvaluationAlgorithm,
  MlEvaluationMetricRecord,
  MlEvaluationRunRecord,
  MlModelAssessmentRecord,
  MlModelDependencyObservation,
  MlModelIntegrityRecord,
  MlModelInventoryRecord,
  MlModelVersionRecord,
  MlPredictionRecord,
  PredictiveRiskAssessmentRecord,
  SeverityLevel,
  ServerInventoryRecord,
  ServerConfigurationObservationRecord,
  CloudAssetInventoryRecord,
  CloudSecurityAssessmentRecord,
  ContainerInventoryRecord,
  ContainerConfigurationAssessmentRecord,
  VirtualisationObservationRecord,
  IotDeviceInventoryRecord,
  IotSecurityAssessmentRecord,
  FirmwareInventoryRecord,
  HardwareSecurityObservationRecord,
  ElectromagneticResearchDatasetRecord,
  MeasurementQualityAssessmentRecord,
  SystemHealthObservationRecord,
  ReliabilityHistoryRecord,
  InfrastructureSecurityFindingRecord,
  InfrastructureOverview,
  InfrastructureIotHardwareReport,
} from '../shared/types';

export interface AuthUser {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  createdAt: string;
}

export interface AuthStatusResponse {
  needsInitialSetup: boolean;
  envPasscodeConfigured: boolean;
  userCount: number;
}

// Keep bearer token strictly in JS memory (never localStorage/sessionStorage)
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null) {
  inMemoryToken = token;
}

export function hasAuthToken(): boolean {
  return inMemoryToken !== null;
}

async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers || {});
  if (!headers.has('Content-Type') && init?.body && typeof init.body === 'string') {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemoryToken) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }

  const res = await fetch(url, { ...init, headers });
  const text = await res.text();
  let data: unknown = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }

  if (!res.ok) {
    const errMsg =
      typeof data === 'object' && data !== null && 'error' in data
        ? String((data as { error: unknown }).error)
        : `Request failed (${res.status})`;
    throw new Error(errMsg);
  }
  return data as T;
}

export const api = {
  getHealth: () => apiFetch<Record<string, unknown>>('/api/health'),
  getAuthStatus: () => apiFetch<AuthStatusResponse>('/api/auth/status'),
  setupAdmin: (payload: { username: string; email: string; password: string }) =>
    apiFetch<{ user: AuthUser; token: string }>('/api/auth/setup-admin', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  login: (payload: { username: string; password: string }) =>
    apiFetch<{ user: AuthUser; token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  logout: () => apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  getMe: () => apiFetch<{ user: AuthUser }>('/api/auth/me'),
  listUsers: () => apiFetch<{ users: AuthUser[] }>('/api/users'),
  createUser: (payload: { username: string; email: string; password: string; role: UserRole }) =>
    apiFetch<{ user: AuthUser }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getDashboardSummary: () => apiFetch<DashboardSummary>('/api/dashboard/summary'),
  getDivisions: () =>
    apiFetch<{ divisions: DivisionDefinition[]; progress: DashboardSummary['divisionProgress'] }>('/api/divisions'),

  listAssets: () => apiFetch<{ assets: AssetRecord[] }>('/api/assets'),
  getRealityGraph: () =>
    apiFetch<{
      nodes: Array<{
        asset: AssetRecord;
        openFindingCount: number;
        criticalOrHighCount: number;
        divisionsAssessed: number[];
      }>;
    }>('/api/reality/graph'),
  createAsset: (payload: {
    name: string;
    assetType: AssetRecord['assetType'];
    target: string;
    owner: string;
    environment: string;
    criticality: AssetRecord['criticality'];
  }) =>
    apiFetch<{ asset: AssetRecord }>('/api/assets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAsset: (id: string) => apiFetch<{ ok: boolean }>(`/api/assets/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listScopes: () => apiFetch<{ scopes: PermissionScopeRecord[] }>('/api/scopes'),
  grantScope: (payload: {
    assetId?: string | null;
    targetPattern: string;
    assessmentMode: 'passive' | 'authorised_active';
    consentText: string;
    scopeNotes: string;
    ttlHours?: number;
  }) =>
    apiFetch<{ scope: PermissionScopeRecord }>('/api/scopes', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeScope: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/scopes/${encodeURIComponent(id)}/revoke`, { method: 'POST' }),

  runWebsiteAssessment: (payload: {
    target: string;
    permissionId: string;
    mode: 'passive' | 'authorised_active';
  }) =>
    apiFetch<{
      assessment: AssessmentRecord;
      findings: FindingRecord[];
      report: WebsiteSecurityReport;
      availabilityHistory: WebsiteAvailabilityRecord[];
      telemetry: Record<string, unknown>;
    }>('/api/assessments/website', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listAssessments: () => apiFetch<{ assessments: AssessmentRecord[] }>('/api/assessments'),
  listWebsiteAvailability: (hostname?: string) =>
    apiFetch<{ history: WebsiteAvailabilityRecord[] }>(
      `/api/assessments/availability${hostname ? `?hostname=${encodeURIComponent(hostname)}` : ''}`,
    ),
  listWebsiteReports: () =>
    apiFetch<{ reports: Array<{ reportId: string; assessmentId: string; targetUrl: string; createdAt: string }> }>(
      '/api/reports/website',
    ),
  getWebsiteReport: (assessmentId: string) =>
    apiFetch<{ report: WebsiteSecurityReport }>(`/api/reports/website/${encodeURIComponent(assessmentId)}`),

  listFindings: (params?: { severity?: string; status?: string }) => {
    const q = new URLSearchParams();
    if (params?.severity && params.severity !== 'ALL') q.set('severity', params.severity);
    if (params?.status && params.status !== 'ALL') q.set('status', params.status);
    const qs = q.toString();
    return apiFetch<{ findings: FindingRecord[] }>(`/api/findings${qs ? `?${qs}` : ''}`);
  },
  updateFindingStatus: (id: string, verificationStatus: VerificationStatus) =>
    apiFetch<{ finding: FindingRecord }>(`/api/findings/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ verificationStatus }),
    }),

  listEvidence: () => apiFetch<{ evidence: EvidenceItemRecord[] }>('/api/evidence'),
  verifyEvidence: (id: string) =>
    apiFetch<{ valid: boolean; storedHash: string; computedHash: string }>(
      `/api/evidence/${encodeURIComponent(id)}/verify`,
    ),

  listDiagnostics: () => apiFetch<{ diagnostics: ErrorDiagnosticRecord[] }>('/api/diagnostics'),
  diagnoseError: (payload: { sourceType: string; rawMessage: string; statusCode?: number | null }) =>
    apiFetch<{ diagnostic: ErrorDiagnosticRecord }>('/api/diagnostics', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verifyDiagnostic: (id: string, verificationStatus: 'resolved' | 'persisting') =>
    apiFetch<{ diagnostic: ErrorDiagnosticRecord }>(`/api/diagnostics/${encodeURIComponent(id)}/verify`, {
      method: 'PATCH',
      body: JSON.stringify({ verificationStatus }),
    }),

  listActions: () => apiFetch<{ actions: DefensiveActionRecord[] }>('/api/actions'),
  decideAction: (id: string, decision: 'approved' | 'rejected') =>
    apiFetch<{ action: DefensiveActionRecord }>(`/api/actions/${encodeURIComponent(id)}/decision`, {
      method: 'POST',
      body: JSON.stringify({ decision }),
    }),
  verifyAction: (id: string, verified: boolean, notes: string) =>
    apiFetch<{ action: DefensiveActionRecord }>(`/api/actions/${encodeURIComponent(id)}/verify`, {
      method: 'POST',
      body: JSON.stringify({ verified, notes }),
    }),

  listAuditLogs: () => apiFetch<{ logs: AuditLogRecord[] }>('/api/audit-logs'),

  getHostTelemetry: () => apiFetch<Record<string, unknown>>('/api/network/host-telemetry'),
  getNetworkStatus: () => apiFetch<NetworkStatusSummary>('/api/network/status'),
  getNetworkInterfaces: () =>
    apiFetch<{
      status: 'available' | 'empty';
      interfaces: NetworkInterfaceObservation[];
      gateway: GatewayInfo;
      dnsConfig: LocalDnsConfigInfo;
      explanation: string;
    }>('/api/network/interfaces'),
  runNetworkDiagnose: (payload: {
    target: string;
    port?: number;
    probeCount?: number;
    permissionId: string;
    mode: 'passive' | 'authorised_active';
    timeoutMs?: number;
  }) =>
    apiFetch<{
      diagnosticSessionId: string;
      connectivity: ConnectivityCheckResult;
      latency: LatencyMeasurementResult;
      dns: NetworkDnsDiagnosticResult;
      hypotheses: Array<{
        statement: string;
        evidenceBasis: 'confirmed_observation' | 'possible_cause';
        confidence: 'HIGH' | 'MEDIUM' | 'LOW';
        confidenceScore: number;
        supportingFacts: string[];
        limitations: string;
      }>;
      findings: NetworkFindingRecord[];
    }>('/api/network/diagnose', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runNetworkConnectivity: (payload: {
    target: string;
    port?: number;
    permissionId: string;
    mode: 'passive' | 'authorised_active';
    timeoutMs?: number;
  }) =>
    apiFetch<{ result: ConnectivityCheckResult }>('/api/network/connectivity', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runNetworkLatency: (payload: {
    target: string;
    port?: number;
    probeCount?: number;
    permissionId: string;
    mode: 'passive' | 'authorised_active';
    timeoutMs?: number;
  }) =>
    apiFetch<{ result: LatencyMeasurementResult }>('/api/network/latency', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runNetworkDns: (payload: {
    target: string;
    permissionId: string;
    mode: 'passive' | 'authorised_active';
  }) =>
    apiFetch<{ result: NetworkDnsDiagnosticResult }>('/api/network/dns', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getNetworkHistory: (limit = 60) =>
    apiFetch<{
      diagnostics: ConnectivityCheckResult[];
      measurements: LatencyMeasurementResult[];
      dnsRecords: NetworkDnsDiagnosticResult[];
      availabilityHistory: NetworkAvailabilityHistoryItem[];
    }>(`/api/network/history?limit=${limit}`),
  getNetworkFindings: (severity?: string) =>
    apiFetch<{ findings: NetworkFindingRecord[] }>(
      `/api/network/findings${severity && severity !== 'ALL' ? `?severity=${encodeURIComponent(severity)}` : ''}`,
    ),
  updateNetworkFindingStatus: (id: string, verificationStatus: VerificationStatus) =>
    apiFetch<{ ok: boolean }>(`/api/network/findings/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ verificationStatus }),
    }),
  getNetworkFirewall: () =>
    apiFetch<{
      current: FirewallObservationResult;
      observations: FirewallObservationResult[];
    }>('/api/network/firewall'),
  reviewNetworkFirewall: (staticRulesText: string) =>
    apiFetch<{ observation: FirewallObservationResult }>('/api/network/firewall/review', {
      method: 'POST',
      body: JSON.stringify({ staticRulesText }),
    }),
  getNetworkReport: (target = 'ALL') =>
    apiFetch<{ report: NetworkIntelligenceReport }>(
      `/api/network/reports?target=${encodeURIComponent(target)}`,
    ),

  // --- Phase 4: Device Security & Windows Local Agent ---
  getDeviceStatus: () => apiFetch<DeviceStatusSummary>('/api/device/status'),
  getDeviceAgentStatus: () =>
    apiFetch<{
      agentConnected: boolean;
      agentAuthenticated: boolean;
      activePairing: LocalAgentPairingRecord | null;
      pairings: LocalAgentPairingRecord[];
      connectors: DeviceConnectorSummary[];
      operationsCatalog: DeviceOperationDescriptor[];
      auditEvents: LocalAgentAuditEventRecord[];
    }>('/api/device/agent/status'),
  pairDeviceAgent: (payload: {
    deviceLabel: string;
    agentUrl: string;
    pairingSecret: string;
    approvedOperations: DeviceOperationId[];
    consentText?: string;
    ttlHours?: number;
  }) =>
    apiFetch<{ pairing: LocalAgentPairingRecord }>('/api/device/agent/pair', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  disconnectDeviceAgent: (pairingId?: string) =>
    apiFetch<{ pairing: LocalAgentPairingRecord }>('/api/device/agent/disconnect', {
      method: 'POST',
      body: JSON.stringify(pairingId ? { pairingId } : {}),
    }),
  revokeDeviceAgent: (pairingId?: string) =>
    apiFetch<{ pairing: LocalAgentPairingRecord }>('/api/device/agent/revoke', {
      method: 'POST',
      body: JSON.stringify(pairingId ? { pairingId } : {}),
    }),
  runDeviceAssessment: (payload: {
    pairingId?: string;
    operations?: DeviceOperationId[];
    processLimit?: number;
    softwareLimit?: number;
    timeoutMs?: number;
  }) =>
    apiFetch<{
      assessment: DeviceAssessmentRecord;
      inventory: DeviceInventoryRecord | null;
      processes: DeviceProcessObservation[];
      software: DeviceSoftwareItem[];
      startup: DeviceStartupObservation[];
      securityPosture: DeviceSecurityPostureRecord | null;
      health: DeviceHealthObservation | null;
      findings: DeviceFindingRecord[];
      hypotheses: Array<{
        statement: string;
        evidenceBasis: 'confirmed_observation' | 'possible_cause';
        confidence: 'HIGH' | 'MEDIUM' | 'LOW';
        confidenceScore: number;
        supportingFacts: string[];
        limitations: string;
      }>;
      errors: Array<{ operationId: DeviceOperationId; error: string }>;
    }>('/api/device/assess', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getDeviceInventory: () => apiFetch<{ inventory: DeviceInventoryRecord | null }>('/api/device/inventory'),
  getDeviceProcesses: (limit = 100) =>
    apiFetch<{ commandLineExcluded: true; processes: DeviceProcessObservation[] }>(
      `/api/device/processes?limit=${limit}`,
    ),
  getDeviceSoftware: (limit = 200) =>
    apiFetch<{ software: DeviceSoftwareItem[] }>(`/api/device/software?limit=${limit}`),
  getDeviceStartup: () =>
    apiFetch<{ startup: DeviceStartupObservation[] }>('/api/device/startup'),
  getDeviceSecurityPosture: () =>
    apiFetch<{ securityPosture: DeviceSecurityPostureRecord | null }>('/api/device/security-posture'),
  getDeviceHealth: () =>
    apiFetch<{ latest: DeviceHealthObservation | null; history: DeviceHealthObservation[] }>('/api/device/health'),
  getDeviceFindings: (severity?: string) =>
    apiFetch<{ findings: DeviceFindingRecord[] }>(
      `/api/device/findings${severity && severity !== 'ALL' ? `?severity=${encodeURIComponent(severity)}` : ''}`,
    ),
  updateDeviceFindingStatus: (id: string, verificationStatus: VerificationStatus) =>
    apiFetch<{ ok: boolean }>(`/api/device/findings/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ verificationStatus }),
    }),
  getDeviceHistory: (limit = 40) =>
    apiFetch<{
      assessments: DeviceAssessmentRecord[];
      healthHistory: DeviceHealthObservation[];
      auditEvents: LocalAgentAuditEventRecord[];
      softwareSnapshots: Array<{ assessmentId: string; deviceId: string; itemCount: number; observedAt: string }>;
    }>(`/api/device/history?limit=${limit}`),
  getDeviceReport: (assessmentId?: string) =>
    apiFetch<{ report: DeviceSecurityReport }>(
      `/api/device/reports${assessmentId ? `?assessmentId=${encodeURIComponent(assessmentId)}` : ''}`,
    ),
  fetchAuthenticatedBlobText: async (url: string): Promise<string> => {
    const headers = new Headers();
    if (inMemoryToken) {
      headers.set('Authorization', `Bearer ${inMemoryToken}`);
    }
    const res = await fetch(url, { headers });
    if (!res.ok) {
      throw new Error(`Export failed (${res.status})`);
    }
    return res.text();
  },

  analyzeConfig: (kind: string, content: string) =>
    apiFetch<Record<string, unknown>>('/api/analyzers/config', {
      method: 'POST',
      body: JSON.stringify({ kind, content }),
    }),
  listAdvisories: (q?: string) =>
    apiFetch<{ advisories: Array<Record<string, unknown>> }>(
      `/api/advisories${q ? `?q=${encodeURIComponent(q)}` : ''}`,
    ),

  extractIocs: (text: string) =>
    apiFetch<Record<string, unknown>>('/api/threat/extract-iocs', {
      method: 'POST',
      body: JSON.stringify({ text }),
    }),
  triageFile: (filename: string, contentBase64: string) =>
    apiFetch<Record<string, unknown>>('/api/threat/triage-file', {
      method: 'POST',
      body: JSON.stringify({ filename, contentBase64 }),
    }),

  calculateRisk: (payload: {
    baseImpact: number;
    confidenceScore: number;
    assetCriticality?: AssetRecord['criticality'];
    exposureFactor?: number;
  }) =>
    apiFetch<{
      riskScore: number;
      severity: string;
      confidence: string;
      priority: string;
      formulaExplanation: string;
    }>('/api/risk/calculate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getResearchOverview: () =>
    apiFetch<{
      datasets: MlDatasetRecord[];
      experiments: MlExperimentRecord[];
      hardware: Record<string, unknown>;
      externalAiUsed: boolean;
      researchPolicy: string;
    }>('/api/research/overview'),
  registerDataset: (payload: {
    name: string;
    domain: string;
    license: string;
    sourceProvenance: string;
    recordCount: number;
    trainRatio: number;
    valRatio: number;
    testRatio: number;
  }) =>
    apiFetch<{ id: string }>('/api/research/datasets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  evaluateBaseline: (thresholdBits: number) =>
    apiFetch<{ experimentId: string; metrics: Record<string, unknown> }>(
      '/api/research/evaluate-baseline',
      {
        method: 'POST',
        body: JSON.stringify({ thresholdBits }),
      },
    ),

  getThreatOverview: () => apiFetch<Record<string, unknown>>('/api/threat/overview'),
  getThreatDatasets: () => apiFetch<{ datasets: any[] }>('/api/threat/datasets'),
  getThreatCves: (search?: string, severity?: string) => {
    const q = new URLSearchParams();
    if (search) q.set('search', search);
    if (severity && severity !== 'ALL') q.set('severity', severity);
    const qs = q.toString();
    return apiFetch<{ vulnerabilities: any[] }>(`/api/threat/cves${qs ? `?${qs}` : ''}`);
  },
  getThreatAdvisories: () => apiFetch<{ advisories: any[] }>('/api/threat/advisories'),
  getThreatActors: () => apiFetch<{ threatActors: any[] }>('/api/threat/actors'),
  getThreatIocs: () => apiFetch<{ indicators: any[] }>('/api/threat/iocs'),
  createThreatIoc: (payload: { indicatorType: string; indicatorValue: string; confidence: string; source: string }) =>
    apiFetch<any>('/api/threat/iocs', { method: 'POST', body: JSON.stringify(payload) }),
  deleteThreatIoc: (id: string) => apiFetch<{ ok: boolean }>(`/api/threat/iocs/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  getFileAnalyses: () => apiFetch<{ analyses: any[] }>('/api/threat/file-analysis'),
  getThreatCorrelations: () => apiFetch<{ correlations: any[] }>('/api/threat/correlations'),
  evaluateSoftwareRisk: () => apiFetch<any>('/api/threat/software-risk', { method: 'POST' }),
  exportThreatReport: (format: 'json' | 'csv') =>
    apiFetch<any>(`/api/threat/report?format=${format}`),

  getSettings: () => apiFetch<{ settings: Record<string, unknown> }>('/api/settings'),
  updateSettings: (settings: Record<string, unknown>) =>
    apiFetch<{ ok: boolean }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(settings),
    }),

  // --- Phase 6: Identity, Access, Privacy & Cryptographic Intelligence ---
  getIdentityOverview: () => apiFetch<IdentityPrivacyCryptoOverview>('/api/identity/overview'),
  getIdentityAccounts: () => apiFetch<{ accounts: IdentityAccountRecord[] }>('/api/identity/accounts'),
  registerIdentityAccount: (payload: {
    accountIdentifier: string;
    displayName: string;
    accountType: IdentityAccountRecord['accountType'];
    sourceProvenance: string;
    roleName: string;
    mfaEnrolled: boolean | null;
    status: IdentityAccountRecord['status'];
    lastActivityAt?: string | null;
    activityEvidenceReliable: boolean;
    privilegeLevel: IdentityAccountRecord['privilegeLevel'];
  }) =>
    apiFetch<{ account: IdentityAccountRecord }>('/api/identity/accounts', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runAccessAssessment: (payload: {
    targetScope: string;
    iamPolicyJson?: string;
    staleThresholdDays?: number;
  }) =>
    apiFetch<{
      assessment: Phase6AssessmentRecord;
      review: AccessReviewRecord;
      findings: IdentityPrivacyFindingRecord[];
      evidenceId: string;
    }>('/api/identity/access-assessment', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getRolesPermissions: () => apiFetch<{ roles: RolePermissionRecord[] }>('/api/identity/roles-permissions'),
  getPermissionReviews: () => apiFetch<{ reviews: AccessReviewRecord[] }>('/api/identity/permission-reviews'),
  recordPermissionReview: (payload: {
    roleName: string;
    permissionScope: string;
    resourcePattern: string;
    privilegeTier: RolePermissionRecord['privilegeTier'];
    provenance: string;
    notes?: string;
  }) =>
    apiFetch<{ rolePermission: RolePermissionRecord; review: AccessReviewRecord }>(
      '/api/identity/permission-reviews',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  getAuthSecurity: () =>
    apiFetch<{
      policies: AuthPolicyRecord[];
      observations: AuthObservationRecord[];
      sessionObservations: SessionSecurityObservationRecord[];
      localPlatformAuthPosture: Record<string, unknown>;
    }>('/api/identity/auth-security'),
  assessAuthPolicy: (payload: {
    policyName: string;
    minPasswordLength: number;
    requiresComplexity: boolean;
    mfaRequiredAll: boolean;
    mfaRequiredAdmins: boolean;
    maxSessionTtlMinutes: number;
    idleTimeoutMinutes: number;
    lockoutThreshold: number;
    lockoutDurationMinutes: number;
    recoveryPolicyMode: string;
    tokenHashingAlgorithm: string;
    provenance: string;
  }) =>
    apiFetch<{
      policy: AuthPolicyRecord;
      assessment: Phase6AssessmentRecord;
      findings: IdentityPrivacyFindingRecord[];
      evidenceId: string;
    }>('/api/identity/auth-policy-assessment', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  analyzeAuthEvents: (payload: {
    provenance: string;
    events: Array<{
      eventCategory: AuthObservationRecord['eventCategory'];
      actorLabel: string;
      sourceContext: string;
      observedAt?: string;
    }>;
  }) =>
    apiFetch<{
      assessment: Phase6AssessmentRecord;
      observations: AuthObservationRecord[];
      findings: IdentityPrivacyFindingRecord[];
      evidenceId: string;
    }>('/api/identity/auth-events/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  assessSessionSecurity: (payload: {
    targetSurface: string;
    sessionMechanism: string;
    httpOnly?: boolean | null;
    secureFlag?: boolean | null;
    sameSite?: string | null;
    maxAgeSeconds?: number | null;
    revocationSupported: boolean;
    expirationEnforced: boolean;
    permissionId?: string;
    probeUrl?: string;
    provenance: string;
  }) =>
    apiFetch<{
      observation: SessionSecurityObservationRecord;
      assessment: Phase6AssessmentRecord;
      findings: IdentityPrivacyFindingRecord[];
      evidenceId: string;
    }>('/api/identity/session-assessment', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getPrivacyOverview: () =>
    apiFetch<{
      dataAssets: DataAssetRecord[];
      assessments: PrivacyAssessmentRecord[];
      policies: DataProtectionPolicyRecord[];
    }>('/api/identity/privacy'),
  registerDataAsset: (payload: {
    assetName: string;
    dataCategory: DataAssetRecord['dataCategory'];
    storageLocation: string;
    owner: string;
    classificationBasis: DataAssetRecord['classificationBasis'];
    retentionDays: number | null;
    encryptionAtRestState: DataAssetRecord['encryptionAtRestState'];
    backupPolicyState: DataAssetRecord['backupPolicyState'];
    sharingScope: DataAssetRecord['sharingScope'];
  }) =>
    apiFetch<{ asset: DataAssetRecord }>('/api/identity/data-assets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  saveDataProtectionPolicy: (payload: {
    policyName: string;
    retentionLimitDays: number;
    minimizationEnforced: boolean;
    backupEncryptionRequired: boolean;
    backupFrequencyHours: number;
    accessAuditEnabled: boolean;
    sharingRestrictionLevel: DataProtectionPolicyRecord['sharingRestrictionLevel'];
    provenance: string;
  }) =>
    apiFetch<{ policy: DataProtectionPolicyRecord }>('/api/identity/data-protection-policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  assessPrivacy: (payload: {
    assetId?: string | null;
    assessmentScope: string;
    metadataOrFilenames?: string[];
    authorizedSampleText?: string;
    unnecessaryFieldsCollected?: string[];
    provenance: string;
  }) =>
    apiFetch<{
      privacyAssessment: PrivacyAssessmentRecord;
      assessment: Phase6AssessmentRecord;
      findings: IdentityPrivacyFindingRecord[];
      redactedSamplePreview: string | null;
      evidenceId: string;
    }>('/api/identity/privacy-assessment', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getCryptographyOverview: () =>
    apiFetch<{
      inventories: CryptoInventoryRecord[];
      certificates: CertificateAssessmentRecord[];
      observations: EncryptionObservationRecord[];
    }>('/api/identity/cryptography'),
  assessCryptography: (payload: {
    targetName: string;
    componentType: CryptoInventoryRecord['componentType'];
    protocolOrAlgorithm: string;
    keySizeBits?: number | null;
    encryptionInTransit: CryptoInventoryRecord['encryptionInTransit'];
    encryptionAtRest: CryptoInventoryRecord['encryptionAtRest'];
    keyRotationDays?: number | null;
    configSnippet?: string;
    tlsProbeUrl?: string;
    permissionId?: string;
    provenance: string;
  }) =>
    apiFetch<{
      inventory: CryptoInventoryRecord;
      observation: EncryptionObservationRecord;
      certificateAssessment: CertificateAssessmentRecord | null;
      assessment: Phase6AssessmentRecord;
      findings: IdentityPrivacyFindingRecord[];
      evidenceId: string;
    }>('/api/identity/cryptography/assess', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  reviewCertificate: (payload: {
    pemCertificate?: string;
    hostname?: string;
    permissionId?: string;
    provenance: string;
  }) =>
    apiFetch<{
      certificate: CertificateAssessmentRecord;
      assessment: Phase6AssessmentRecord;
      findings: IdentityPrivacyFindingRecord[];
      evidenceId: string;
    }>('/api/identity/certificates/review', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getIdentityFindings: (divisionId?: number, severity?: string) => {
    const q = new URLSearchParams();
    if (divisionId) q.set('divisionId', String(divisionId));
    if (severity && severity !== 'ALL') q.set('severity', severity);
    const qs = q.toString();
    return apiFetch<{ findings: IdentityPrivacyFindingRecord[] }>(
      `/api/identity/findings${qs ? `?${qs}` : ''}`,
    );
  },
  updateIdentityFindingStatus: (id: string, verificationStatus: VerificationStatus) =>
    apiFetch<{ ok: boolean }>(`/api/identity/findings/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ verificationStatus }),
    }),
  getIdentityHistory: (limit = 60) =>
    apiFetch<{
      assessments: Phase6AssessmentRecord[];
      evidence: Array<{
        id: string;
        assessmentId: string;
        artifactType: string;
        source: string;
        sha256Hash: string;
        capturedAt: string;
      }>;
    }>(`/api/identity/history?limit=${limit}`),
  getIdentityReport: () => apiFetch<{ report: IdentityPrivacyCryptoReport }>('/api/identity/reports'),

  // --- Phase 7: Digital Forensics & Incident Response ---
  getForensicsOverview: () => apiFetch<ForensicsIncidentOverview>('/api/forensics/overview'),
  listForensicCases: () => apiFetch<{ cases: ForensicCaseRecord[] }>('/api/forensics/cases'),
  createForensicCase: (payload: {
    title: string;
    description: string;
    priority: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
    authorizationScopeId?: string | null;
    sourceProvenance?: string;
    limitations?: string[];
  }) =>
    apiFetch<{ caseRecord: ForensicCaseRecord }>('/api/forensics/cases', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getForensicCase: (caseId: string) =>
    apiFetch<{
      caseRecord: ForensicCaseRecord;
      evidence: ForensicEvidenceRecord[];
      observations: ForensicObservationRecord[];
      analyses: ForensicAnalysisRecord[];
      custodyHistory: ChainOfCustodyEventRecord[];
    }>(`/api/forensics/cases/${encodeURIComponent(caseId)}`),
  listForensicEvidence: (caseId?: string) =>
    apiFetch<{ evidence: ForensicEvidenceRecord[] }>(
      `/api/forensics/evidence${caseId ? `?caseId=${encodeURIComponent(caseId)}` : ''}`,
    ),
  registerForensicEvidence: (payload: {
    caseId: string;
    assetId?: string | null;
    evidenceTitle: string;
    artifactType: ForensicEvidenceRecord['artifactType'];
    artifactRole?: ForensicArtifactRole;
    parentEvidenceId?: string | null;
    sourcePathOrOrigin: string;
    custodianOwner: string;
    contentBase64?: string;
    submittedSha256?: string;
    sizeBytes?: number;
    isComplete?: boolean;
    reliability?: ConfidenceLevel;
    reliabilityNote?: string;
    handlingNotes?: string;
    metadata?: Record<string, unknown>;
  }) =>
    apiFetch<{
      evidence: ForensicEvidenceRecord;
      custodyEvent: ChainOfCustodyEventRecord;
      integrityCheck: EvidenceIntegrityCheckRecord;
      engineEvidenceId: string;
    }>('/api/forensics/evidence', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verifyForensicEvidence: (
    evidenceId: string,
    payload: { contentBase64?: string; submittedSha256?: string; notes?: string },
  ) =>
    apiFetch<{
      evidence: ForensicEvidenceRecord;
      check: EvidenceIntegrityCheckRecord;
      custodyEvent: ChainOfCustodyEventRecord;
    }>(`/api/forensics/evidence/${encodeURIComponent(evidenceId)}/verify`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getEvidenceCustody: (evidenceId: string) =>
    apiFetch<{
      evidence: ForensicEvidenceRecord;
      custodyHistory: ChainOfCustodyEventRecord[];
      integrityChecks: EvidenceIntegrityCheckRecord[];
    }>(`/api/forensics/evidence/${encodeURIComponent(evidenceId)}/custody`),
  transferEvidenceCustody: (
    evidenceId: string,
    payload: { toCustodian: string; purpose: string; notes?: string },
  ) =>
    apiFetch<{
      evidence: ForensicEvidenceRecord;
      custodyEvent: ChainOfCustodyEventRecord;
    }>(`/api/forensics/evidence/${encodeURIComponent(evidenceId)}/custody`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  examineForensicFile: (payload: {
    filename: string;
    contentBase64: string;
    caseId?: string | null;
    evidenceId?: string | null;
    declaredCreatedAt?: string | null;
    declaredModifiedAt?: string | null;
  }) =>
    apiFetch<{
      examination: ForensicFileExaminationResult;
      analysisRecord: ForensicAnalysisRecord | null;
      observations: ForensicObservationRecord[];
      engineEvidenceId: string;
    }>('/api/forensics/files/examine', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  analyzeForensicLogs: (payload: {
    caseId: string;
    evidenceId?: string | null;
    sourceSystem: string;
    reliability?: ConfidenceLevel;
    rawLogLines: string[];
    analystNotes?: string;
  }) =>
    apiFetch<{
      analysis: ForensicAnalysisRecord;
      observations: ForensicObservationRecord[];
      timelineEventsCreated: TimelineEventRecord[];
      outliersDetected: number;
    }>('/api/forensics/logs/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listForensicAnalyses: (caseId?: string) =>
    apiFetch<{ analyses: ForensicAnalysisRecord[] }>(
      `/api/forensics/analyses${caseId ? `?caseId=${encodeURIComponent(caseId)}` : ''}`,
    ),
  getForensicTimeline: (filters?: {
    caseId?: string;
    incidentId?: string;
    sourcePhase?: string;
    sourceReliability?: string;
    hideDuplicates?: boolean;
  }) => {
    const q = new URLSearchParams();
    if (filters?.caseId) q.set('caseId', filters.caseId);
    if (filters?.incidentId) q.set('incidentId', filters.incidentId);
    if (filters?.sourcePhase && filters.sourcePhase !== 'ALL') q.set('sourcePhase', filters.sourcePhase);
    if (filters?.sourceReliability && filters.sourceReliability !== 'ALL') {
      q.set('sourceReliability', filters.sourceReliability);
    }
    if (filters?.hideDuplicates) q.set('hideDuplicates', 'true');
    const qs = q.toString();
    return apiFetch<{ timeline: TimelineEventRecord[] }>(`/api/forensics/timeline${qs ? `?${qs}` : ''}`);
  },
  generateForensicTimeline: (payload: {
    caseId?: string | null;
    incidentId?: string | null;
    includeSystemSources?: boolean;
    events?: Array<{
      sourcePhase?: string;
      sourceSystem: string;
      sourceReliability?: ConfidenceLevel;
      originalTimestamp: string;
      eventType: string;
      title: string;
      description: string;
      evidenceRef?: string | null;
      actorOrAsset?: string;
    }>;
  }) =>
    apiFetch<{
      created: TimelineEventRecord[];
      duplicatesFlagged: number;
      timeline: TimelineEventRecord[];
    }>('/api/forensics/timeline/generate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listForensicCorrelations: (filters?: { caseId?: string; incidentId?: string }) => {
    const q = new URLSearchParams();
    if (filters?.caseId) q.set('caseId', filters.caseId);
    if (filters?.incidentId) q.set('incidentId', filters.incidentId);
    const qs = q.toString();
    return apiFetch<{ correlations: EventRelationshipRecord[] }>(
      `/api/forensics/correlations${qs ? `?${qs}` : ''}`,
    );
  },
  runForensicCorrelation: (payload?: { caseId?: string | null; incidentId?: string | null }) =>
    apiFetch<{
      signalsEvaluated: number;
      correlationsCreated: EventRelationshipRecord[];
      uncorrelatedSignalsCount: number;
    }>('/api/forensics/correlations/run', {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),
  getForensicsHistory: (limit = 60) =>
    apiFetch<{
      analyses: ForensicAnalysisRecord[];
      integrityChecks: EvidenceIntegrityCheckRecord[];
      custodyEvents: ChainOfCustodyEventRecord[];
      statusHistory: IncidentStatusHistoryRecord[];
    }>(`/api/forensics/history?limit=${limit}`),
  getForensicsReport: () => apiFetch<{ report: ForensicsIncidentReport }>('/api/forensics/reports'),

  // --- Phase 7: Incidents ---
  listIncidents: () => apiFetch<{ incidents: IncidentRecord[] }>('/api/incidents'),
  createIncident: (payload: {
    caseId?: string | null;
    title: string;
    summary: string;
    category: IncidentClassificationRecord['category'];
    attackVectorOrSource: string;
    baseImpact: number;
    confidenceScore: number;
    affectedAssets: string[];
    impactAssessment: string;
    sourceReliability?: ConfidenceLevel;
    limitations?: string[];
  }) =>
    apiFetch<IncidentDetailBundle>('/api/incidents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getIncidentBundle: (incidentId: string) =>
    apiFetch<IncidentDetailBundle>(`/api/incidents/${encodeURIComponent(incidentId)}`),
  updateIncidentLifecycle: (
    incidentId: string,
    payload: { newStatus: IncidentLifecycleStatus; reason: string },
  ) =>
    apiFetch<IncidentDetailBundle>(`/api/incidents/${encodeURIComponent(incidentId)}/lifecycle`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  associateIncidentEvidence: (
    incidentId: string,
    payload: { evidenceId: string; relevanceNote: string },
  ) =>
    apiFetch<{ association: IncidentEvidenceAssociationRecord }>(
      `/api/incidents/${encodeURIComponent(incidentId)}/evidence`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  addIncidentNote: (
    incidentId: string,
    payload: {
      noteType: IncidentNoteRecord['noteType'];
      content: string;
      evidenceRefs?: string[];
    },
  ) =>
    apiFetch<{ note: IncidentNoteRecord }>(
      `/api/incidents/${encodeURIComponent(incidentId)}/notes`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  addIncidentRecommendation: (
    incidentId: string,
    payload: {
      title: string;
      actionSummary: string;
      riskLevel: 'low' | 'medium' | 'high';
    },
  ) =>
    apiFetch<{ recommendation: IncidentResponseRecommendationRecord }>(
      `/api/incidents/${encodeURIComponent(incidentId)}/recommendations`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  submitPostIncidentReview: (
    incidentId: string,
    payload: {
      rootCauseSummary: string;
      impactSummary: string;
      whatWorkedWell: string;
      lessonsLearned: string[];
      preventiveRecommendations: string[];
      limitations?: string;
    },
  ) =>
    apiFetch<{ review: PostIncidentReviewRecord }>(
      `/api/incidents/${encodeURIComponent(incidentId)}/review`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  getIncidentsReport: () => apiFetch<{ report: ForensicsIncidentReport }>('/api/incidents/reports'),

  // --- Phase 8: AI/ML Security & Predictive Intelligence ---
  getAiMlOverview: () => apiFetch<AiMlPredictiveOverview>('/api/ai-ml/overview'),
  listAiMlModels: () =>
    apiFetch<{
      models: MlModelInventoryRecord[];
      versions: MlModelVersionRecord[];
      assessments: MlModelAssessmentRecord[];
      integrityRecords: MlModelIntegrityRecord[];
      dependencies: MlModelDependencyObservation[];
    }>('/api/ai-ml/models'),
  registerAndAssessModel: (payload: {
    assetId?: string | null;
    modelName: string;
    modelFamily: string;
    architecture: string;
    artifactFormat: MlArtifactFormat;
    framework: string;
    purpose: string;
    sourceOrigin: string;
    provenanceStatus: MlModelInventoryRecord['provenanceStatus'];
    license: string;
    currentVersion: string;
    inputSchemaSummary: string;
    outputSchemaSummary: string;
    inputValidationConfigured?: boolean;
    resourceLimitsConfigured?: boolean;
    artifactBase64?: string;
    manifestJson?: Record<string, unknown>;
    dependencies?: Array<{
      packageName: string;
      declaredVersion: string;
      ecosystem: MlModelDependencyObservation['ecosystem'];
    }>;
  }) =>
    apiFetch<{
      model: MlModelInventoryRecord;
      versionRecord: MlModelVersionRecord;
      assessment: MlModelAssessmentRecord;
      integrityRecord: MlModelIntegrityRecord | null;
      dependencies: MlModelDependencyObservation[];
      findings: AiMlSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/ai-ml/models', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verifyModelIntegrity: (
    modelId: string,
    payload: { artifactBase64?: string; submittedSha256?: string; notes?: string },
  ) =>
    apiFetch<{
      model: MlModelInventoryRecord;
      integrityRecord: MlModelIntegrityRecord;
      finding: AiMlSecurityFindingRecord | null;
    }>(`/api/ai-ml/models/${encodeURIComponent(modelId)}/verify-integrity`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  scanAiMlInputSafety: (payload: { modelId?: string | null; sampleInputs: string[] }) =>
    apiFetch<{
      scannedCount: number;
      flaggedCount: number;
      results: Array<{
        index: number;
        preview: string;
        flagged: boolean;
        matchedPatterns: string[];
        severity: SeverityLevel;
      }>;
      note: string;
    }>('/api/ai-ml/input-safety/scan', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listAiMlDatasets: () =>
    apiFetch<{
      datasets: MlDatasetInventoryRecord[];
      qualityAssessments: MlDatasetQualityAssessmentRecord[];
    }>('/api/ai-ml/datasets'),
  registerAndAssessDataset: (payload: {
    datasetName: string;
    domain: string;
    sourceProvenance: string;
    provenanceType: MlDatasetInventoryRecord['provenanceType'];
    license: string;
    format: MlDatasetInventoryRecord['format'];
    versionTag: string;
    trainRatio: number;
    validationRatio: number;
    testRatio: number;
    labelColumn?: string;
    splitColumn?: string;
    rows?: Array<Record<string, unknown>>;
    csvContent?: string;
  }) =>
    apiFetch<{
      dataset: MlDatasetInventoryRecord;
      qualityAssessment: MlDatasetQualityAssessmentRecord;
      findings: AiMlSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/ai-ml/datasets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listAiMlEvaluations: () =>
    apiFetch<{
      evaluationRuns: MlEvaluationRunRecord[];
      metrics: MlEvaluationMetricRecord[];
      predictions: MlPredictionRecord[];
    }>('/api/ai-ml/evaluations'),
  runAiMlEvaluation: (payload: {
    modelId: string;
    datasetId?: string | null;
    algorithm: MlEvaluationAlgorithm;
    rows?: Array<Record<string, number>>;
    featureNames?: string[];
    numericSeries?: number[];
    yTrue?: number[];
    yPred?: number[];
    anomalyThreshold?: number;
  }) =>
    apiFetch<{
      evaluationRun: MlEvaluationRunRecord;
      metrics: MlEvaluationMetricRecord[];
      prediction: MlPredictionRecord;
      anomalyResult: Record<string, unknown> | null;
      evidenceId: string;
    }>('/api/ai-ml/evaluate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listAiMlDrift: () =>
    apiFetch<{ driftObservations: MlDriftObservationRecord[] }>('/api/ai-ml/drift'),
  analyzeAiMlDrift: (payload: {
    modelId?: string | null;
    datasetId?: string | null;
    driftType: MlDriftObservationRecord['driftType'];
    featureName: string;
    baselineValues: number[];
    currentValues: number[];
  }) =>
    apiFetch<{
      observation: MlDriftObservationRecord;
      finding: AiMlSecurityFindingRecord | null;
      evidenceId: string;
    }>('/api/ai-ml/drift', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listPredictiveRisk: () =>
    apiFetch<{ predictiveRiskAssessments: PredictiveRiskAssessmentRecord[] }>('/api/ai-ml/predictive-risk'),
  runPredictiveRisk: (payload?: {
    targetScope?: string;
    horizonDays?: number;
    historicalRiskSeries?: number[];
  }) =>
    apiFetch<{
      predictiveRisk: PredictiveRiskAssessmentRecord;
      evidenceId: string;
      proposedActionsCount: number;
    }>('/api/ai-ml/predictive-risk', {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),
  listAiMlFindings: (divisionId?: number, severity?: string) => {
    const q = new URLSearchParams();
    if (divisionId) q.set('divisionId', String(divisionId));
    if (severity && severity !== 'ALL') q.set('severity', severity);
    const qs = q.toString();
    return apiFetch<{ findings: AiMlSecurityFindingRecord[] }>(`/api/ai-ml/findings${qs ? `?${qs}` : ''}`);
  },
  updateAiMlFindingStatus: (id: string, verificationStatus: VerificationStatus) =>
    apiFetch<{ ok: boolean }>(`/api/ai-ml/findings/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ verificationStatus }),
    }),
  getAiMlHistory: (limit = 60) =>
    apiFetch<{
      models: MlModelInventoryRecord[];
      modelAssessments: MlModelAssessmentRecord[];
      evaluationRuns: MlEvaluationRunRecord[];
      driftObservations: MlDriftObservationRecord[];
      predictiveRisks: PredictiveRiskAssessmentRecord[];
      evidence: Array<{
        id: string;
        assessmentId: string;
        artifactType: string;
        source: string;
        sha256Hash: string;
        capturedAt: string;
      }>;
    }>(`/api/ai-ml/history?limit=${limit}`),
  getAiMlReport: () => apiFetch<{ report: AiMlPredictiveReport }>('/api/ai-ml/reports'),

  // --- Phase 9: Advanced Infrastructure, IoT & Hardware Security ---
  getInfrastructureOverview: () => apiFetch<InfrastructureOverview>('/api/infrastructure/overview'),
  listInfrastructureServers: () =>
    apiFetch<{ servers: ServerInventoryRecord[]; observations: ServerConfigurationObservationRecord[] }>(
      '/api/infrastructure/servers',
    ),
  registerAndAssessServer: (payload: {
    hostname: string;
    environment: string;
    owner: string;
    osName: string;
    osVersion: string;
    architecture: string;
    provenance: string;
    collectionMethod: ServerInventoryRecord['collectionMethod'];
    patchStatus: ServerInventoryRecord['patchStatus'];
    tlsStatus: ServerInventoryRecord['tlsStatus'];
    healthStatus: ServerInventoryRecord['healthStatus'];
    configType: ServerConfigurationObservationRecord['configType'];
    configSnippet?: string;
    exposedServices?: Array<{ service: string; port: number; protocol: string; bindScope: string }>;
    tlsProtocol?: string | null;
    tlsExpiryDays?: number | null;
  }) =>
    apiFetch<{
      server: ServerInventoryRecord;
      observation: ServerConfigurationObservationRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/infrastructure/servers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  reassessServer: (
    serverId: string,
    payload: {
      configType: ServerConfigurationObservationRecord['configType'];
      configSnippet?: string;
      exposedServices?: Array<{ service: string; port: number; protocol: string; bindScope: string }>;
      tlsProtocol?: string | null;
      tlsExpiryDays?: number | null;
    },
  ) =>
    apiFetch<{
      server: ServerInventoryRecord;
      observation: ServerConfigurationObservationRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>(`/api/infrastructure/servers/${encodeURIComponent(serverId)}/assess`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listCloudAssets: () =>
    apiFetch<{
      assets: CloudAssetInventoryRecord[];
      assessments: CloudSecurityAssessmentRecord[];
      connectorBoundary: string;
    }>('/api/infrastructure/cloud'),
  importAndAssessCloud: (payload: {
    importFormat: 'offline_json' | 'offline_csv' | 'manual_authorized';
    provenance: string;
    csvContent?: string;
    iamPolicyJson?: string;
    assets?: Array<{
      provider: CloudAssetInventoryRecord['provider'];
      accountOrProject: string;
      region: string;
      resourceType: CloudAssetInventoryRecord['resourceType'];
      resourceName: string;
      publicExposure: boolean;
      encryptionAtRest: CloudAssetInventoryRecord['encryptionAtRest'];
      encryptionInTransit: CloudAssetInventoryRecord['encryptionInTransit'];
      loggingEnabled: CloudAssetInventoryRecord['loggingEnabled'];
      backupConfigured: CloudAssetInventoryRecord['backupConfigured'];
      iamPosture: CloudAssetInventoryRecord['iamPosture'];
    }>;
  }) =>
    apiFetch<{
      importedAssets: CloudAssetInventoryRecord[];
      assessments: CloudSecurityAssessmentRecord[];
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/infrastructure/cloud/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listContainers: () =>
    apiFetch<{
      containers: ContainerInventoryRecord[];
      assessments: ContainerConfigurationAssessmentRecord[];
    }>('/api/infrastructure/containers'),
  registerAndAssessContainer: (payload: {
    imageName: string;
    imageTag: string;
    imageDigestSha256?: string | null;
    registrySource: string;
    provenanceStatus: ContainerInventoryRecord['provenanceStatus'];
    baseOs: string;
    manifestType: 'dockerfile' | 'docker_compose' | 'metadata_only';
    manifestContent?: string;
    privilegedFlag?: boolean;
    rootUserFlag?: boolean;
    resourceLimitsConfigured?: boolean;
    networkIsolationStatus?: ContainerConfigurationAssessmentRecord['networkIsolationStatus'];
    mountPaths?: string[];
    packages?: Array<{ name: string; version: string }>;
  }) =>
    apiFetch<{
      container: ContainerInventoryRecord;
      assessment: ContainerConfigurationAssessmentRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/infrastructure/containers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listVirtualMachines: () =>
    apiFetch<{ virtualMachines: VirtualisationObservationRecord[] }>('/api/infrastructure/virtualisation'),
  assessVirtualMachine: (payload: {
    vmName: string;
    hypervisor: VirtualisationObservationRecord['hypervisor'];
    hostIdentifier: string;
    guestOs: string;
    vcpuCount?: number | null;
    memoryMb?: number | null;
    storageGb?: number | null;
    isolationStatus: VirtualisationObservationRecord['isolationStatus'];
    snapshotBackupConfigured: VirtualisationObservationRecord['snapshotBackupConfigured'];
    healthStatus: VirtualisationObservationRecord['healthStatus'];
    provenance: string;
  }) =>
    apiFetch<{
      observation: VirtualisationObservationRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/infrastructure/virtualisation', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listIotDevices: () =>
    apiFetch<{ devices: IotDeviceInventoryRecord[]; assessments: IotSecurityAssessmentRecord[] }>('/api/iot/devices'),
  registerAndAssessIotDevice: (payload: {
    deviceName: string;
    deviceClass: IotDeviceInventoryRecord['deviceClass'];
    manufacturer: string;
    model: string;
    firmwareVersion: string;
    provenance: string;
    lifecycleStatus: IotDeviceInventoryRecord['lifecycleStatus'];
    networkSegment: string;
    communicationProtocols: string[];
    networkExposureLevel: IotSecurityAssessmentRecord['networkExposureLevel'];
    defaultConfigRisk: IotSecurityAssessmentRecord['defaultConfigRisk'];
    authPosture: IotSecurityAssessmentRecord['authPosture'];
    encryptionPosture: IotSecurityAssessmentRecord['encryptionPosture'];
  }) =>
    apiFetch<{
      device: IotDeviceInventoryRecord;
      assessment: IotSecurityAssessmentRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/iot/devices', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listHardwareInventory: () =>
    apiFetch<{
      hardwareObservations: HardwareSecurityObservationRecord[];
      firmwareInventory: FirmwareInventoryRecord[];
    }>('/api/hardware/inventory'),
  recordHardwareObservation: (payload: {
    systemName: string;
    manufacturer: string;
    model: string;
    serialNumber?: string;
    cpuArchitecture: string;
    tpmAvailable: HardwareSecurityObservationRecord['tpmAvailable'];
    tpmVersion?: string | null;
    secureBootState: HardwareSecurityObservationRecord['secureBootState'];
    uefiMode: HardwareSecurityObservationRecord['uefiMode'];
    iommuOrDmaProtection?: HardwareSecurityObservationRecord['iommuOrDmaProtection'];
    hardwareFeatures?: string[];
    provenance: string;
    collectionMethod: HardwareSecurityObservationRecord['collectionMethod'];
  }) =>
    apiFetch<{
      observation: HardwareSecurityObservationRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/hardware/observations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  inspectFirmware: (payload: {
    hardwareId?: string | null;
    iotDeviceId?: string | null;
    componentName: string;
    vendor: string;
    version: string;
    releaseDate?: string | null;
    expectedSha256?: string | null;
    submittedSha256?: string | null;
    firmwareBytesBase64?: string;
    signatureStatus: FirmwareInventoryRecord['signatureStatus'];
    provenance: string;
    lifecycleStatus: FirmwareInventoryRecord['lifecycleStatus'];
  }) =>
    apiFetch<{
      firmware: FirmwareInventoryRecord;
      inspectionDetails: {
        detectedHeaderType: string;
        entropyBits: number | null;
        signatureMarkersDetected: string[];
        byteLength: number;
        executedOrFlashed: false;
      };
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/hardware/firmware/inspect', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listEmResearch: () =>
    apiFetch<{
      datasets: ElectromagneticResearchDatasetRecord[];
      assessments: MeasurementQualityAssessmentRecord[];
    }>('/api/research/electromagnetic'),
  registerAndAnalyzeEmDataset: (payload: {
    datasetName: string;
    experimentDomain: ElectromagneticResearchDatasetRecord['experimentDomain'];
    sensorOrInstrument: string;
    calibrationStatus: ElectromagneticResearchDatasetRecord['calibrationStatus'];
    instrumentModel: string;
    calibratedAt?: string | null;
    uncertaintyMarginDb?: number | null;
    referenceStandard: string;
    sampleRateHz?: number | null;
    provenance: string;
    methodologyDoc: string;
    nonInvasiveConfirmed: boolean;
    samples: number[];
    baselineSamples?: number[];
  }) =>
    apiFetch<{
      dataset: ElectromagneticResearchDatasetRecord;
      qualityAssessment: MeasurementQualityAssessmentRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/research/electromagnetic', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listReliabilityHealth: () =>
    apiFetch<{
      healthObservations: SystemHealthObservationRecord[];
      reliabilityHistory: ReliabilityHistoryRecord[];
    }>('/api/reliability/health'),
  collectAndEvaluateHealth: (payload: {
    sourceMode: SystemHealthObservationRecord['sourceMode'];
    targetHost?: string;
    cpuUtilizationPct?: number | null;
    memoryTotalMb?: number | null;
    memoryUsedMb?: number | null;
    storageTotalGb?: number | null;
    storageUsedGb?: number | null;
    uptimeSeconds?: number | null;
    serviceHealth?: Array<{ service: string; status: 'healthy' | 'degraded' | 'down' | 'unknown'; detail: string }>;
    errorMessage?: string | null;
    historicalReliabilityScores?: number[];
    forecastHorizonDays?: number;
  }) =>
    apiFetch<{
      healthObservation: SystemHealthObservationRecord;
      reliabilityRecord: ReliabilityHistoryRecord;
      findings: InfrastructureSecurityFindingRecord[];
      evidenceId: string;
    }>('/api/reliability/health', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listInfrastructureFindings: (divisionId?: number, severity?: string) => {
    const q = new URLSearchParams();
    if (divisionId) q.set('divisionId', String(divisionId));
    if (severity && severity !== 'ALL') q.set('severity', severity);
    const qs = q.toString();
    return apiFetch<{ findings: InfrastructureSecurityFindingRecord[] }>(
      `/api/infrastructure/findings${qs ? `?${qs}` : ''}`,
    );
  },
  updateInfrastructureFindingStatus: (id: string, verificationStatus: VerificationStatus) =>
    apiFetch<{ ok: boolean }>(`/api/infrastructure/findings/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ verificationStatus }),
    }),
  getInfrastructureHistory: (limit = 60) =>
    apiFetch<{
      assessments: Array<{
        id: string;
        target: string;
        divisionId: number;
        divisionName: string;
        mode: string;
        status: string;
        startedAt: string;
        completedAt: string | null;
      }>;
      evidence: Array<{
        id: string;
        assessmentId: string;
        artifactType: string;
        source: string;
        sha256Hash: string;
        capturedAt: string;
      }>;
    }>(`/api/infrastructure/history?limit=${limit}`),
  getInfrastructureReport: () => apiFetch<{ report: InfrastructureIotHardwareReport }>('/api/infrastructure/reports'),
};
