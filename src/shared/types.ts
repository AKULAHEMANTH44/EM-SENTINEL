export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';
export type VerificationStatus = 'unverified' | 'verified_present' | 'remediated' | 'accepted_risk' | 'false_positive';
export type AssessmentMode = 'passive' | 'authorised_active';
export type AssetType = 'website' | 'domain' | 'api' | 'network' | 'server' | 'device' | 'container' | 'application';
export type CapabilityStatus = 'IMPLEMENTED' | 'PARTIAL' | 'PLANNED' | 'REQUIRES_AGENT' | 'UNAVAILABLE';
export type DivisionGroupCode = 'A' | 'B' | 'C' | 'D' | 'E';
export type UserRole = 'admin' | 'analyst' | 'auditor' | 'viewer';

export interface DivisionCapability {
  id: string;
  name: string;
  description: string;
  status: CapabilityStatus;
  executionMode: 'passive' | 'local_static_analysis' | 'local_agent' | 'planned';
  notes?: string;
}

export interface DivisionDefinition {
  id: number;
  code: string;
  name: string;
  group: DivisionGroupCode;
  groupTitle: string;
  summary: string;
  status: 'OPERATIONAL' | 'PARTIAL' | 'PLANNED' | 'AGENT_REQUIRED';
  workbenchRoute?: string;
  inputs: string[];
  outputs: string[];
  limitations: string[];
  capabilities: [
    DivisionCapability,
    DivisionCapability,
    DivisionCapability,
    DivisionCapability,
    DivisionCapability,
  ];
}

export interface EngineDescriptor {
  id: string;
  number: number;
  name: string;
  role: string;
  status: 'OPERATIONAL' | 'READY' | 'ARCHITECTURE_ONLY';
  executionLocality: 'local_deterministic' | 'local_rule_based' | 'server_enforced';
  interfaces: string[];
  lastActivityAt: string | null;
}

export interface AssetRecord {
  id: string;
  name: string;
  assetType: AssetType;
  target: string;
  owner: string;
  environment: string;
  criticality: 'critical' | 'high' | 'medium' | 'low';
  metadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface PermissionScopeRecord {
  id: string;
  assetId: string | null;
  targetPattern: string;
  assessmentMode: AssessmentMode;
  consentGrantedBy: string;
  consentText: string;
  scopeNotes: string;
  expiresAt: string;
  revoked: boolean;
  createdAt: string;
}

export interface FindingRecord {
  id: string;
  assessmentId: string;
  assetId: string | null;
  affectedAsset: string;
  divisionId: number;
  divisionName: string;
  title: string;
  technicalDescription: string;
  evidence: Record<string, unknown>;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  riskScore: number;
  potentialImpact: string;
  recommendedRemediation: string;
  verificationStatus: VerificationStatus;
  limitations: string;
  createdAt: string;
  updatedAt: string;
}

export interface EvidenceItemRecord {
  id: string;
  findingId: string | null;
  assessmentId: string;
  artifactType: string;
  source: string;
  capturedAt: string;
  sha256Hash: string;
  payload: Record<string, unknown>;
  validationStatus: 'verified_integrity' | 'raw_captured';
}

export interface AssessmentRecord {
  id: string;
  assetId: string | null;
  target: string;
  permissionId: string;
  divisionId: number;
  divisionName: string;
  mode: AssessmentMode;
  status: 'running' | 'completed' | 'failed' | 'blocked';
  startedAt: string;
  completedAt: string | null;
  durationMs: number | null;
  summary: Record<string, unknown>;
  limitations: string[];
  errorMessage: string | null;
}

export interface ErrorDiagnosticRecord {
  id: string;
  sourceType: string;
  rawMessage: string;
  statusCode: number | null;
  classification: string;
  possibleCauses: Array<{
    cause: string;
    likelihood: ConfidenceLevel;
    rationale: string;
  }>;
  supportingEvidence: Record<string, unknown>;
  confidenceLevel: ConfidenceLevel;
  confidenceScore: number;
  recommendedActions: Array<{
    title: string;
    riskLevel: 'low' | 'medium' | 'high';
    requiresApproval: boolean;
    steps: string;
  }>;
  approvalStatus: 'pending' | 'approved' | 'rejected';
  verificationStatus: 'unverified' | 'resolved' | 'persisting';
  createdAt: string;
}

export interface DefensiveActionRecord {
  id: string;
  findingId: string | null;
  diagnosticId: string | null;
  title: string;
  actionType: string;
  commandOrGuidance: string;
  riskLevel: 'low' | 'medium' | 'high';
  approvalStatus: 'pending_approval' | 'approved' | 'rejected' | 'executed' | 'verified';
  approvedBy: string | null;
  approvedAt: string | null;
  executionResult: Record<string, unknown> | null;
  createdAt: string;
}

export interface AuditLogRecord {
  id: string;
  actor: string;
  action: string;
  resourceType: string;
  resourceId: string;
  scopeId: string | null;
  outcome: 'allowed' | 'denied' | 'completed' | 'failed';
  details: Record<string, unknown>;
  timestamp: string;
}

export interface MlDatasetRecord {
  id: string;
  name: string;
  domain: string;
  license: string;
  sourceProvenance: string;
  recordCount: number;
  preprocessingStatus: string;
  splitConfig: { train: number; validation: number; test: number };
  createdAt: string;
}

export interface MlExperimentRecord {
  id: string;
  datasetId: string | null;
  modelName: string;
  architectureDoc: string;
  algorithmType: 'rule_based' | 'statistical_baseline' | 'future_ml_pipeline';
  hyperparameters: Record<string, unknown>;
  metrics: Record<string, unknown>;
  status: 'documented' | 'baseline_evaluated' | 'planned_training';
  version: string;
  hardwareInfo: Record<string, unknown>;
  createdAt: string;
}

export interface DashboardSummary {
  systemStatus: 'OPERATIONAL' | 'DEGRADED';
  databaseEngine: string;
  engines: EngineDescriptor[];
  counts: {
    totalAssets: number;
    assessmentsPerformed: number;
    openFindings: number;
    criticalAndHighFindings: number;
    evidenceArtifacts: number;
    pendingActions: number;
    diagnosticsLogged: number;
    auditRecords: number;
  };
  divisionProgress: {
    totalDivisions: number;
    operationalDivisions: number;
    partialDivisions: number;
    plannedOrAgentDivisions: number;
    totalCapabilities: number;
    implementedCapabilities: number;
    partialCapabilities: number;
    plannedCapabilities: number;
    agentRequiredCapabilities: number;
  };
  severityBreakdown: Record<SeverityLevel, number>;
  recentAssessments: AssessmentRecord[];
  recentDiagnostics: ErrorDiagnosticRecord[];
}

export interface SecurityHeaderAnalysis {
  header: string;
  displayName: string;
  status: 'present_strong' | 'present_weak' | 'missing' | 'not_applicable';
  observedHeader: string | null;
  expectedConfiguration: string;
  findingDescription: string;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  supportingEvidence: Record<string, unknown>;
  remediationRecommendation: string;
}

export interface CookieAnalysisItem {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: string | null;
  path: string | null;
  domain: string | null;
  maxAgeOrExpires: string | null;
  issues: string[];
  severity: SeverityLevel;
}

export interface DnsRecordInterpretation {
  recordType: 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT' | 'CAA' | 'SPF' | 'DMARC';
  status: 'observed' | 'missing' | 'error';
  meaning: string;
  concern: string | null;
  evidence: unknown;
}

export interface DnsSummary {
  a: string[];
  aaaa: string[];
  mx: Array<{ exchange: string; priority: number }>;
  ns: string[];
  txt: string[];
  caa: Array<Record<string, unknown>>;
  dmarcTxt: string[];
  spfRecords: string[];
  spfPolicyQualifier: '-all' | '~all' | '?all' | '+all' | 'missing' | 'other';
  dmarcPolicy: 'reject' | 'quarantine' | 'none' | 'missing' | 'other';
  hasSpf: boolean;
  hasDmarc: boolean;
  hasCaa: boolean;
  errors: Record<string, string>;
  interpretations: DnsRecordInterpretation[];
  lookupMs: number;
}

export interface TlsSummary {
  connected: boolean;
  authorized: boolean;
  chainVerified: boolean;
  hostnameVerified: boolean;
  hostnameVerificationError: string | null;
  authorizationError: string | null;
  failureExplanation: string | null;
  protocol: string | null;
  cipherName: string | null;
  cipherVersion: string | null;
  subject: Record<string, unknown> | null;
  issuer: Record<string, unknown> | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  fingerprint256: string | null;
  subjectAltName: string | null;
  error: string | null;
}

export interface RedirectHop {
  url: string;
  status: number;
  location: string | null;
  durationMs: number;
}

export interface WebsiteAvailabilityRecord {
  id: string;
  assessmentId: string;
  assetId: string | null;
  targetUrl: string;
  hostname: string;
  httpReachable: boolean;
  httpStatus: number | null;
  httpsReachable: boolean;
  httpsStatus: number | null;
  httpsEnforced: boolean;
  ttfbMs: number | null;
  totalDurationMs: number;
  tlsConnected: boolean;
  checkedAt: string;
}

export interface WebsiteSecurityReport {
  reportId: string;
  assessmentId: string;
  websiteIdentification: {
    targetUrl: string;
    finalUrl: string;
    hostname: string;
    assetId: string | null;
    assetName: string;
    environment: string;
    criticality: string;
  };
  assessmentScope: {
    permissionId: string;
    mode: AssessmentMode;
    divisionId: number;
    divisionName: string;
    targetPattern: string;
    consentGrantedBy: string;
  };
  assessmentTimestamp: string;
  completedAt: string;
  durationMs: number;
  websiteAvailability: {
    reachable: boolean;
    httpAvailable: boolean;
    httpStatus: number | null;
    httpLatencyMs: number | null;
    httpError: string | null;
    httpsAvailable: boolean;
    httpsStatus: number | null;
    httpsLatencyMs: number | null;
    httpsError: string | null;
    httpsEnforced: boolean;
    ttfbMs: number | null;
    contentLengthBytes: number;
    responseTruncated: boolean;
    maxBytesLimit: number;
    redirectChain: RedirectHop[];
    robotsTxtPresent: boolean;
    securityTxtPresent: boolean;
    securityTxtLocation: string | null;
    exposedTechnologies: string[];
    mixedContentLinks: string[];
    scriptsMissingSri: number;
    insecureFormActions: string[];
  };
  tlsStatus: TlsSummary;
  dnsInformation: DnsSummary;
  securityHeaders: SecurityHeaderAnalysis[];
  cookieConfiguration: CookieAnalysisItem[];
  observedIssues: Array<{
    findingId: string;
    title: string;
    severity: SeverityLevel;
    confidence: ConfidenceLevel;
    confidenceScore: number;
    riskScore: number;
    technicalDescription: string;
    recommendedRemediation: string;
    limitations: string;
  }>;
  severityDistribution: Record<SeverityLevel, number>;
  evidenceReferences: Array<{
    evidenceId: string;
    artifactType: string;
    source: string;
    sha256Hash: string;
    capturedAt: string;
  }>;
  recommendations: Array<{
    priority: string;
    severity: SeverityLevel;
    title: string;
    action: string;
    sourceArea: string;
  }>;
  assessmentLimitations: string[];
  correlatedHypotheses: Array<{
    statement: string;
    evidenceBasis: 'confirmed_observation' | 'possible_cause';
    confidence: ConfidenceLevel;
    confidenceScore: number;
    supportingFacts: string[];
    limitations: string;
  }>;
}

// --- Phase 3: Network Intelligence & Infrastructure Diagnostics ---

export type UniversalAgentPlatform = 'windows' | 'linux' | 'macos';

export interface NetworkCapabilityStatusItem {
  id: string;
  number: number;
  name: string;
  description: string;
  status: CapabilityStatus;
  executionMode: 'local_host_api' | 'passive_remote_probe' | 'local_static_analysis' | 'local_agent';
  limitation: string;
}

export interface LocalAgentConnectorSummary {
  platform: UniversalAgentPlatform;
  connectorName: string;
  status: 'CONNECTED' | 'LIMITED_LOCAL_RUNTIME' | 'AGENT_REQUIRED' | 'UNAVAILABLE';
  authRequirement: string;
  consentRequired: boolean;
  readOnlyOnly: boolean;
  supportedDiagnostics: string[];
  unavailableDiagnostics: string[];
  notes: string;
}

export interface LocalAgentDiagnosticRequest {
  requestId: string;
  platform: UniversalAgentPlatform;
  diagnosticType: 'interfaces' | 'gateway' | 'dns_config' | 'firewall_status' | 'routing_table';
  consentGranted: boolean;
  permissionId?: string | null;
  actor: string;
  timeoutMs: number;
}

export interface LocalAgentDiagnosticResponse {
  requestId: string;
  platform: UniversalAgentPlatform;
  diagnosticType: LocalAgentDiagnosticRequest['diagnosticType'];
  status: 'completed' | 'agent_required' | 'unavailable' | 'denied' | 'error';
  readOnly: true;
  capturedAt: string;
  durationMs: number;
  data: Record<string, unknown> | null;
  explanation: string;
  limitations: string[];
}

export interface NetworkInterfaceObservation {
  id: string;
  interfaceName: string;
  interfaceType: 'loopback' | 'ethernet_or_virtual' | 'wireless' | 'tunnel_or_vpn' | 'unknown';
  operationalStatus: 'up' | 'unknown';
  address: string;
  family: 'IPv4' | 'IPv6';
  netmask: string;
  cidr: string | null;
  scope: 'loopback' | 'private_lan' | 'link_local' | 'public_unicast';
  isInternal: boolean;
  gateway: string | null;
  capturedAt: string;
}

export interface GatewayInfo {
  status: 'available' | 'unavailable' | 'agent_required';
  defaultGatewayIp: string | null;
  interfaceName: string | null;
  source: string;
  explanation: string;
}

export interface LocalDnsConfigInfo {
  status: 'available' | 'unavailable';
  serverCount: number;
  serversMaskedOrClassified: Array<{
    classification: 'loopback_stub' | 'private_lan_resolver' | 'public_resolver' | 'link_local_resolver';
    family: 'IPv4' | 'IPv6';
    displayValue: string;
  }>;
  source: string;
  privacyNote: string;
}

export interface NetworkStatusSummary {
  overallStatus: 'OPERATIONAL' | 'PARTIAL';
  hostPlatform: string;
  hostArch: string;
  hostRelease: string;
  collectedAt: string;
  interfaceCount: number;
  gateway: GatewayInfo;
  dnsConfig: LocalDnsConfigInfo;
  firewallConnectorSummary: {
    status: 'agent_required' | 'partial_static_or_unprivileged' | 'available';
    explanation: string;
  };
  agentConnectors: LocalAgentConnectorSummary[];
  capabilities: NetworkCapabilityStatusItem[];
  counts: {
    diagnosticsRun: number;
    measurementsRun: number;
    dnsLookupsRun: number;
    firewallObservations: number;
    openNetworkFindings: number;
  };
  technicalBoundaries: string[];
}

export type ConnectivityErrorCategory =
  | 'REACHABLE'
  | 'DNS_FAILURE'
  | 'CONNECTION_TIMEOUT'
  | 'CONNECTION_REFUSED'
  | 'TLS_ERROR'
  | 'NETWORK_UNREACHABLE'
  | 'SSRF_BLOCKED'
  | 'UNKNOWN_ERROR';

export interface ConnectivityCheckResult {
  id: string;
  targetInput: string;
  hostname: string;
  port: number;
  resolvedIps: string[];
  available: boolean;
  dnsStatus: 'resolved' | 'failed' | 'ip_literal';
  dnsMs: number | null;
  tcpConnectMs: number | null;
  httpStatus: number | null;
  responseMs: number | null;
  timeoutMs: number;
  timedOut: boolean;
  errorCategory: ConnectivityErrorCategory;
  errorMessage: string | null;
  permissionId: string;
  actor: string;
  evidenceId: string | null;
  checkedAt: string;
}

export type LatencyQualityClass = 'EXCELLENT' | 'GOOD' | 'FAIR' | 'POOR' | 'UNAVAILABLE';

export interface LatencyMeasurementResult {
  id: string;
  targetInput: string;
  hostname: string;
  port: number;
  probeMethod: string;
  probeCount: number;
  successCount: number;
  tcpFailedProbeCount: number;
  tcpFailureRatePercent: number;
  samplesMs: number[];
  minMs: number | null;
  maxMs: number | null;
  avgMs: number | null;
  jitterMs: number | null;
  icmpPacketLossPercent: number | null;
  packetLossAvailable: false;
  packetLossNote: string;
  qualityClass: LatencyQualityClass;
  limitations: string[];
  permissionId: string;
  actor: string;
  evidenceId: string | null;
  measuredAt: string;
}

export interface NetworkDnsDiagnosticResult {
  id: string;
  hostname: string;
  lookupMs: number;
  records: {
    a: string[];
    aaaa: string[];
    mx: Array<{ exchange: string; priority: number }>;
    ns: string[];
    txt: string[];
    caa: Array<Record<string, unknown>>;
    dmarcTxt: string[];
    spfRecords: string[];
  };
  errors: Record<string, string>;
  interpretations: DnsRecordInterpretation[];
  recommendations: string[];
  permissionId: string;
  actor: string;
  evidenceId: string | null;
  checkedAt: string;
}

export interface NetworkAvailabilityHistoryItem {
  id: string;
  target: string;
  hostname: string;
  port: number;
  checkType: 'connectivity' | 'latency_probe' | 'full_diagnose';
  available: boolean;
  latencyMs: number | null;
  errorCategory: ConnectivityErrorCategory | 'COMPLETED';
  checkedAt: string;
}

export interface FirewallObservationResult {
  id: string;
  source: 'local_os_connector' | 'static_rule_review';
  platform: string;
  firewallStatus: 'enabled' | 'disabled' | 'unknown' | 'agent_required';
  profilesChecked: string[];
  staticAnalysisSummary: string | null;
  inconsistencies: string[];
  staticFindings: Array<{
    title: string;
    severity: SeverityLevel;
    evidenceLine: string;
    impact: string;
    remediation: string;
  }>;
  limitations: string[];
  effectiveProtectionDisclaimer: string;
  observedAt: string;
}

export type NetworkFindingCategory = 'observation' | 'configuration_concern' | 'confirmed_vulnerability';

export interface NetworkFindingRecord {
  id: string;
  diagnosticId: string | null;
  affectedAssetOrInterface: string;
  category: NetworkFindingCategory;
  detectionMethod: string;
  observedResult: string;
  evidence: Record<string, unknown>;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  riskScore: number;
  potentialImpact: string;
  recommendedRemediation: string;
  verificationStatus: VerificationStatus;
  limitations: string;
  createdAt: string;
}

export interface NetworkIntelligenceReport {
  reportId: string;
  assessmentScope: {
    scopeMode: 'host_and_authorised_network_diagnostics';
    targetFilter: string;
    consentEnforced: boolean;
    totalPermissionsEvaluated: number;
  };
  assessmentTimestamp: string;
  interfaceObservations: {
    hostPlatform: string;
    gateway: GatewayInfo;
    dnsConfig: LocalDnsConfigInfo;
    interfaces: NetworkInterfaceObservation[];
  };
  connectivityResults: ConnectivityCheckResult[];
  dnsFindings: NetworkDnsDiagnosticResult[];
  latencyMeasurements: LatencyMeasurementResult[];
  packetLossStatus: {
    icmpPacketLossAvailable: false;
    explanation: string;
    recentTcpProbeFailureRates: Array<{
      target: string;
      tcpFailureRatePercent: number;
      measuredAt: string;
    }>;
  };
  firewallObservations: FirewallObservationResult[];
  riskAssessment: {
    highestSeverity: SeverityLevel;
    maxRiskScore: number;
    averageRiskScore: number;
    severityDistribution: Record<SeverityLevel, number>;
    openNetworkFindingsCount: number;
    findings: NetworkFindingRecord[];
  };
  evidenceReferences: Array<{
    evidenceId: string;
    artifactType: string;
    source: string;
    sha256Hash: string;
    capturedAt: string;
  }>;
  recommendations: Array<{
    priority: string;
    severity: SeverityLevel;
    area: string;
    title: string;
    action: string;
  }>;
  technicalLimitations: string[];
}

// --- Phase 4: Device Security & Endpoint Intelligence ---

export type DevicePlatform = 'windows' | 'linux' | 'macos';

export type DeviceOperationId =
  | 'device.inventory.read'
  | 'device.processes.read'
  | 'device.software.read'
  | 'device.startup.read'
  | 'device.security_posture.read'
  | 'device.health.read';

export interface DeviceOperationDescriptor {
  operationId: DeviceOperationId;
  description: string;
  requiredPermission: string;
  elevationRequired: boolean;
  dataCategories: string[];
  expectedExecutionMs: number;
  readOnly: true;
}

export interface DeviceCapabilityStatusItem {
  id: string;
  name: string;
  description: string;
  status: CapabilityStatus;
  platformSupport: string;
  limitation: string;
}

export interface DeviceConnectorSummary {
  platform: DevicePlatform;
  connectorName: string;
  status: CapabilityStatus;
  paired: boolean;
  connected: boolean;
  agentHostTested: boolean;
  supportedOperations: DeviceOperationId[];
  unavailableOperations: string[];
  notes: string;
}

export interface StorageVolumeObservation {
  volume: string;
  fileSystem: string | null;
  capacityBytes: number | null;
  freeBytes: number | null;
  usedBytes: number | null;
  usagePercent: number | null;
  status: 'available' | 'unavailable';
}

export interface DeviceNetworkAdapterSummary {
  name: string;
  status: string;
  linkSpeed: string | null;
  ipv4: string[];
  macMasked: string | null;
}

export interface DeviceInventoryRecord {
  id: string;
  assessmentId: string;
  deviceId: string;
  hostname: string;
  osName: string;
  osVersion: string;
  osBuild: string;
  architecture: string;
  uptimeSeconds: number | null;
  processorModel: string | null;
  processorCores: number | null;
  memoryTotalBytes: number | null;
  memoryUsedBytes: number | null;
  memoryUsagePercent: number | null;
  storageVolumes: StorageVolumeObservation[];
  networkAdapters: DeviceNetworkAdapterSummary[];
  unavailableFields: string[];
  permissionId: string;
  assessedAt: string;
}

export interface DeviceProcessObservation {
  id: string;
  assessmentId: string;
  deviceId: string;
  pid: number;
  name: string;
  executablePath: string | null;
  pathStatus: 'available' | 'access_denied' | 'unavailable';
  startTime: string | null;
  cpuSeconds: number | null;
  workingSetMb: number | null;
  observationStatus: 'normal' | 'requires_review';
  evidenceNote: string | null;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  observedAt: string;
}

export interface DeviceSoftwareItem {
  id: string;
  assessmentId: string;
  deviceId: string;
  name: string;
  publisher: string | null;
  version: string | null;
  installDate: string | null;
  registryLocation: string | null;
  metadataMissing: string[];
  observedAt: string;
}

export interface DeviceStartupObservation {
  id: string;
  assessmentId: string;
  deviceId: string;
  sourceType: 'registry_run' | 'startup_folder' | 'scheduled_task';
  location: string;
  itemName: string;
  executablePath: string | null;
  publisher: string | null;
  signatureStatus: 'signed_valid' | 'unsigned' | 'unknown' | 'unavailable';
  classification: 'expected' | 'requires_review';
  observedAt: string;
}

export interface DeviceFirewallProfileStatus {
  profile: string;
  enabled: boolean | null;
  status: 'available' | 'unavailable' | 'requires_elevation';
}

export interface DeviceSecurityPostureRecord {
  id: string;
  assessmentId: string;
  deviceId: string;
  defenderStatus: 'enabled' | 'disabled' | 'unavailable' | 'requires_elevation';
  realtimeProtection: 'enabled' | 'disabled' | 'unavailable' | 'requires_elevation';
  firewallProfiles: DeviceFirewallProfileStatus[];
  windowsUpdateStatus: {
    status: 'available' | 'unavailable' | 'requires_elevation';
    lastHotfixId: string | null;
    lastInstalledOn: string | null;
    pendingReboot: boolean | null;
  };
  secureBootStatus: 'enabled' | 'disabled' | 'unsupported' | 'unavailable' | 'requires_elevation';
  uacStatus: {
    status: 'enabled' | 'disabled' | 'unavailable' | 'requires_elevation';
    consentPromptBehaviorAdmin: number | null;
  };
  bitlockerVolumes: Array<{
    mountPoint: string;
    protectionStatus: 'on' | 'off' | 'unknown' | 'requires_elevation';
  }>;
  osSupportStatus: {
    osName: string;
    version: string;
    build: string;
    supportNote: string;
  };
  elevationRequiredFields: string[];
  disclaimer: string;
  observedAt: string;
}

export interface DeviceHealthObservation {
  id: string;
  assessmentId: string;
  deviceId: string;
  cpuUtilizationPercent: number | null;
  memoryUtilizationPercent: number | null;
  storageMaxUtilizationPercent: number | null;
  uptimeSeconds: number | null;
  healthObservations: string[];
  collectionFailures: string[];
  distinctionNote: string;
  observedAt: string;
}

export interface DeviceFindingRecord {
  id: string;
  assessmentId: string;
  deviceId: string;
  observation: string;
  detectionMethod: string;
  evidenceReference: string | null;
  evidenceDetails: Record<string, unknown>;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  riskScore: number;
  potentialImpact: string;
  recommendedRemediation: string;
  verificationStatus: VerificationStatus;
  limitations: string;
  createdAt: string;
}

export interface LocalAgentPairingRecord {
  id: string;
  deviceId: string;
  platform: DevicePlatform;
  deviceLabel: string;
  agentUrl: string;
  status: 'paired_connected' | 'paired_disconnected' | 'revoked';
  approvedOperations: DeviceOperationId[];
  permissionScopeId: string | null;
  tokenExpiresAt: string;
  pairedBy: string;
  lastHeartbeatAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface LocalAgentAuditEventRecord {
  id: string;
  pairingId: string | null;
  deviceId: string;
  operationId: string;
  actor: string;
  outcome: 'allowed' | 'denied' | 'completed' | 'failed';
  readOnly: true;
  durationMs: number | null;
  details: Record<string, unknown>;
  timestamp: string;
}

export interface DeviceAssessmentRecord {
  id: string;
  assetId: string | null;
  deviceId: string;
  pairingId: string | null;
  platform: DevicePlatform;
  permissionId: string;
  actor: string;
  status: 'running' | 'completed' | 'partial' | 'failed' | 'denied';
  operationsExecuted: DeviceOperationId[];
  limitations: string[];
  evidenceId: string | null;
  startedAt: string;
  completedAt: string | null;
}

export interface DeviceStatusSummary {
  overallStatus: 'OPERATIONAL' | 'PARTIAL' | 'AGENT_REQUIRED';
  activePairing: LocalAgentPairingRecord | null;
  agentConnected: boolean;
  agentAuthenticated: boolean;
  lastAssessmentAt: string | null;
  connectors: DeviceConnectorSummary[];
  operationsCatalog: DeviceOperationDescriptor[];
  capabilities: DeviceCapabilityStatusItem[];
  counts: {
    assessments: number;
    processes: number;
    software: number;
    startupItems: number;
    openFindings: number;
    auditEvents: number;
  };
  securityBoundaries: string[];
}

export interface DeviceSecurityReport {
  reportId: string;
  assessmentId: string | null;
  generatedAt: string;
  assessmentScope: {
    deviceId: string;
    platform: string;
    permissionId: string | null;
    approvedOperations: DeviceOperationId[];
    consentEnforced: boolean;
  };
  deviceInformation: {
    deviceId: string;
    deviceLabel: string;
    hostname: string;
    pairingStatus: string;
    lastAssessmentAt: string | null;
  };
  operatingSystemDetails: {
    osName: string;
    osVersion: string;
    osBuild: string;
    architecture: string;
    uptimeSeconds: number | null;
    supportNote: string;
  };
  hardwareInventory: {
    processorModel: string | null;
    processorCores: number | null;
    memoryTotalBytes: number | null;
    memoryUsedBytes: number | null;
    memoryUsagePercent: number | null;
    storageVolumes: StorageVolumeObservation[];
    networkAdapters: DeviceNetworkAdapterSummary[];
    unavailableFields: string[];
  };
  softwareInventory: DeviceSoftwareItem[];
  processObservations: DeviceProcessObservation[];
  startupObservations: DeviceStartupObservation[];
  securityPosture: DeviceSecurityPostureRecord | null;
  deviceHealth: DeviceHealthObservation | null;
  findings: DeviceFindingRecord[];
  riskAssessment: {
    highestSeverity: SeverityLevel;
    maxRiskScore: number;
    averageRiskScore: number;
    openFindingsCount: number;
    severityDistribution: Record<SeverityLevel, number>;
  };
  evidenceReferences: Array<{
    evidenceId: string;
    artifactType: string;
    source: string;
    sha256Hash: string;
    capturedAt: string;
  }>;
  recommendations: Array<{
    priority: string;
    severity: SeverityLevel;
    area: string;
    title: string;
    action: string;
  }>;
  collectionLimitations: string[];
}

// --- Phase 5: Threat & Vulnerability Intelligence Ecosystem ---

export interface VulnerabilityDatasetRecord {
  id: string;
  name: string;
  sourceProvenance: string;
  recordCount: number;
  version: string;
  importedAt: string;
  checksum: string;
  status: 'validated' | 'pending' | 'flagged';
}

export interface VulnerabilityProductItem {
  id: string;
  vulnerabilityId: string;
  productName: string;
  vendor: string | null;
  affectedVersionRange: string;
  vulnerableFlag: boolean;
}

export interface VulnerabilityRecord {
  id: string;
  cveId: string;
  datasetId: string;
  title: string;
  description: string;
  cvssScore: number | null;
  severity: SeverityLevel;
  cweId: string;
  publishedDate: string;
  modifiedDate: string;
  remediation: string;
  patchAvailable: boolean;
  references: string[];
  products: VulnerabilityProductItem[];
}

export interface SecurityAdvisoryRecord {
  id: string;
  advisoryId: string;
  source: string;
  title: string;
  severity: SeverityLevel;
  summary: string;
  affectedProducts: string[];
  publishedDate: string;
  referenceUrl: string;
}

export interface ThreatRecord {
  id: string;
  threatName: string;
  threatType: 'actor' | 'campaign' | 'malware' | 'technique' | 'phish';
  campaignName: string | null;
  malwareFamily: string | null;
  attckTechniqueId: string | null;
  description: string;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  source: string;
  mitigations: string[];
  createdAt: string;
}

export interface ThreatIndicatorRecord {
  id: string;
  indicatorType: 'file_hash' | 'domain' | 'ipv4' | 'url' | 'email';
  indicatorValue: string;
  confidence: ConfidenceLevel;
  source: string;
  expiresAt: string | null;
  context: Record<string, unknown>;
  createdAt: string;
}

export interface FileAnalysisRecord {
  id: string;
  filename: string;
  sizeBytes: number;
  sha256Hash: string;
  detectedMagicType: string;
  extensionMismatch: boolean;
  shannonEntropyBits: number;
  entropyAssessment: string;
  suspiciousStrings: string[];
  limitations: string[];
  assessedAt: string;
}

export interface ThreatCorrelationRecord {
  id: string;
  relatedAssetId: string | null;
  relatedIndicators: string[];
  supportingEvidence: string[];
  reasoningExplanation: string;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  severity: SeverityLevel;
  potentialImpact: string;
  recommendedResponse: string;
  createdAt: string;
}

export interface VulnerabilityAssessmentMatch {
  softwareName: string;
  installedVersion: string | null;
  matchedCveId: string;
  vulnerabilityTitle: string;
  severity: SeverityLevel;
  cvssScore: number | null;
  status: 'vulnerable' | 'needs_review' | 'patched';
  remediation: string;
}

export interface VulnerabilityAssessmentRecord {
  id: string;
  softwareInventoryId: string | null;
  scannedItemsCount: number;
  vulnerabilityMatchesCount: number;
  matches: VulnerabilityAssessmentMatch[];
  summary: string;
  createdAt: string;
}

export interface ThreatIntelligenceReport {
  reportId: string;
  generatedAt: string;
  scopeSummary: {
    datasetsImported: number;
    totalCves: number;
    totalAdvisories: number;
    totalThreatRecords: number;
    totalIndicators: number;
    totalCorrelations: number;
  };
  severityDistribution: Record<SeverityLevel, number>;
  vulnerabilities: VulnerabilityRecord[];
  advisories: SecurityAdvisoryRecord[];
  threats: ThreatRecord[];
  indicators: ThreatIndicatorRecord[];
  correlations: ThreatCorrelationRecord[];
  evidenceReferences: Array<{
    evidenceId: string;
    artifactType: string;
    source: string;
    sha256Hash: string;
    capturedAt: string;
  }>;
  recommendations: Array<{
    priority: string;
    severity: SeverityLevel;
    area: string;
    title: string;
    action: string;
  }>;
  technicalLimitations: string[];
}

// --- Phase 6: Identity, Access, Privacy & Cryptographic Intelligence Ecosystem ---

export type PrivilegeLevel = 'standard' | 'elevated' | 'privileged';
export type AccountStatusType = 'active' | 'inactive' | 'disabled' | 'unknown';

export interface IdentityAccountRecord {
  id: string;
  accountIdentifier: string;
  displayName: string;
  accountType: 'human' | 'service' | 'admin' | 'operator';
  sourceProvenance: string;
  roleName: string;
  mfaEnrolled: boolean | null;
  status: AccountStatusType;
  lastActivityAt: string | null;
  activityEvidenceReliable: boolean;
  privilegeLevel: PrivilegeLevel;
  riskScore: number;
  metadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface RolePermissionRecord {
  id: string;
  roleName: string;
  permissionScope: string;
  resourcePattern: string;
  privilegeTier: PrivilegeLevel;
  leastPrivilegeStatus: 'compliant' | 'excessive' | 'conflicting' | 'needs_review';
  conflictingWith: string | null;
  provenance: string;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface AccessReviewRecord {
  id: string;
  targetScope: string;
  reviewer: string;
  reviewType:
    | 'least_privilege'
    | 'excessive_permission'
    | 'conflict_check'
    | 'stale_account'
    | 'permission_change';
  summary: string;
  findingsCount: number;
  status: 'completed' | 'requires_action';
  provenance: string;
  details: Record<string, unknown>;
  reviewedAt: string;
}

export interface AuthPolicyRecord {
  id: string;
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
  riskScore: number;
  assessedAt: string;
}

export interface AuthObservationRecord {
  id: string;
  assessmentId: string | null;
  eventCategory:
    | 'login_success'
    | 'login_failure'
    | 'mfa_challenge'
    | 'session_created'
    | 'session_revoked'
    | 'lockout_triggered'
    | 'policy_change';
  actorLabel: string;
  sourceContext: string;
  anomalyFlag: boolean;
  ruleTriggered: string | null;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  explanation: string;
  observedAt: string;
  provenance: string;
}

export interface SessionSecurityObservationRecord {
  id: string;
  assessmentId: string | null;
  targetSurface: string;
  sessionMechanism: string;
  httpOnly: boolean | null;
  secureFlag: boolean | null;
  sameSite: string | null;
  maxAgeSeconds: number | null;
  revocationSupported: boolean;
  expirationEnforced: boolean;
  riskScore: number;
  severity: SeverityLevel;
  explanation: string;
  provenance: string;
  observedAt: string;
}

export interface DataAssetRecord {
  id: string;
  assetName: string;
  dataCategory: 'pii' | 'financial' | 'health' | 'credentials_metadata' | 'operational' | 'public';
  storageLocation: string;
  owner: string;
  classificationBasis: 'metadata_only' | 'authorized_sample' | 'declared';
  retentionDays: number | null;
  encryptionAtRestState: 'enabled' | 'disabled' | 'unknown';
  backupPolicyState: 'configured' | 'unconfigured' | 'unknown';
  sharingScope: 'internal' | 'restricted' | 'public' | 'unknown';
  metadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface PrivacyAssessmentRecord {
  id: string;
  assetId: string | null;
  assessmentScope: string;
  exposureScore: number;
  confirmedIndicatorsCount: number;
  possibleIndicatorsCount: number;
  retentionCompliant: boolean | null;
  minimizationCompliant: boolean | null;
  explanation: string;
  limitations: string;
  provenance: string;
  assessedAt: string;
}

export interface DataProtectionPolicyRecord {
  id: string;
  policyName: string;
  retentionLimitDays: number;
  minimizationEnforced: boolean;
  backupEncryptionRequired: boolean;
  backupFrequencyHours: number;
  accessAuditEnabled: boolean;
  sharingRestrictionLevel: 'strict_least_privilege' | 'internal_only' | 'permissive';
  provenance: string;
  updatedAt: string;
}

export interface CryptoInventoryRecord {
  id: string;
  targetName: string;
  componentType: 'tls_endpoint' | 'storage_volume' | 'hash_usage' | 'key_management' | 'config_snippet';
  protocolOrAlgorithm: string;
  keySizeBits: number | null;
  encryptionInTransit: 'enforced' | 'partial' | 'absent' | 'unknown';
  encryptionAtRest: 'enforced' | 'absent' | 'unknown';
  keyRotationDays: number | null;
  status: 'strong' | 'acceptable' | 'weak' | 'deprecated' | 'unknown';
  provenance: string;
  assessedAt: string;
}

export interface CertificateAssessmentRecord {
  id: string;
  subjectCn: string;
  sanList: string[];
  issuer: string;
  signatureAlgorithm: string;
  keyType: string;
  keySizeBits: number | null;
  validFrom: string;
  validTo: string;
  daysRemaining: number | null;
  chainVerified: boolean | null;
  hostnameVerified: boolean | null;
  renewalStatus: 'healthy' | 'expiring_soon' | 'expired' | 'untrusted' | 'unknown';
  provenance: string;
  assessedAt: string;
}

export interface EncryptionObservationRecord {
  id: string;
  inventoryId: string | null;
  assessmentId: string | null;
  observationTitle: string;
  algorithmClassification: 'recommended' | 'legacy' | 'weak' | 'broken';
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  explanation: string;
  recommendation: string;
  provenance: string;
  observedAt: string;
}

export interface IdentityPrivacyFindingRecord {
  id: string;
  assessmentId: string;
  divisionId: 29 | 30 | 31 | 32;
  divisionName: string;
  findingTitle: string;
  category: 'identity_access' | 'authentication' | 'privacy_data' | 'cryptography';
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  riskScore: number;
  supportingEvidence: Record<string, unknown>;
  detectionMethod: string;
  explanation: string;
  recommendedAction: string;
  verificationStatus: VerificationStatus;
  sourceProvenance: string;
  limitations: string;
  createdAt: string;
  updatedAt: string;
}

export interface Phase6AssessmentRecord {
  id: string;
  assessmentType: string;
  targetScope: string;
  divisionIds: number[];
  permissionId: string | null;
  actor: string;
  status: 'completed' | 'blocked' | 'failed';
  overallRiskScore: number;
  findingsCount: number;
  summary: string;
  limitations: string[];
  provenance: string;
  startedAt: string;
  completedAt: string;
}

export interface IdentityPrivacyCryptoOverview {
  counts: {
    accounts: number;
    privilegedAccounts: number;
    accountsWithoutMfa: number;
    rolesPermissions: number;
    excessiveOrConflictingPermissions: number;
    accessReviews: number;
    authPolicies: number;
    authAnomalies: number;
    sessionObservations: number;
    dataAssets: number;
    privacyAssessments: number;
    cryptoInventories: number;
    certificateAssessments: number;
    expiringOrWeakCerts: number;
    openFindings: number;
    criticalAndHighFindings: number;
    phase6Assessments: number;
  };
  averageScores: {
    identityRisk: number;
    authPolicyRisk: number;
    privacyExposure: number;
  };
  divisionCoverage: Array<{
    divisionId: number;
    name: string;
    status: string;
    findingCount: number;
  }>;
  severityBreakdown: Record<SeverityLevel, number>;
  correlations: Array<{
    statement: string;
    evidenceBasis: 'confirmed_observation' | 'possible_cause';
    confidence: ConfidenceLevel;
    confidenceScore: number;
    supportingFacts: string[];
    limitations: string;
  }>;
}

export interface IdentityPrivacyCryptoReport {
  reportId: string;
  generatedAt: string;
  assessmentScope: {
    divisionsCovered: number[];
    totalAssessments: number;
    totalAccounts: number;
    totalDataAssets: number;
    totalCryptoTargets: number;
    secretExclusionVerified: boolean;
  };
  summary: string;
  severityDistribution: Record<SeverityLevel, number>;
  overviewMetrics: IdentityPrivacyCryptoOverview['counts'];
  findings: IdentityPrivacyFindingRecord[];
  accessReviews: AccessReviewRecord[];
  authPolicies: AuthPolicyRecord[];
  sessionObservations: SessionSecurityObservationRecord[];
  privacyAssessments: PrivacyAssessmentRecord[];
  certificateAssessments: CertificateAssessmentRecord[];
  encryptionObservations: EncryptionObservationRecord[];
  correlations: IdentityPrivacyCryptoOverview['correlations'];
  evidenceReferences: Array<{
    evidenceId: string;
    artifactType: string;
    source: string;
    sha256Hash: string;
    capturedAt: string;
  }>;
  recommendations: Array<{
    priority: string;
    severity: SeverityLevel;
    division: string;
    title: string;
    action: string;
  }>;
  sourceProvenance: string[];
  technicalLimitations: string[];
}

// --- Phase 7: Digital Forensics & Incident Response Intelligence Ecosystem ---

export type IncidentLifecycleStatus =
  | 'DETECTED'
  | 'TRIAGED'
  | 'INVESTIGATING'
  | 'RESPONSE_RECOMMENDED'
  | 'UNDER_REVIEW'
  | 'RESOLVED'
  | 'CLOSED';

export type ForensicIntegrityStatus =
  | 'verified'
  | 'unverified'
  | 'mismatch_tampered'
  | 'incomplete';

export type ForensicArtifactRole = 'original_reference' | 'forensic_copy' | 'derived_analysis';

export interface ForensicCaseRecord {
  id: string;
  caseNumber: string;
  title: string;
  description: string;
  status: 'open' | 'active_investigation' | 'under_review' | 'closed';
  priority: SeverityLevel;
  leadInvestigator: string;
  authorizationScopeId: string | null;
  sourceProvenance: string;
  limitations: string[];
  createdAt: string;
  updatedAt: string;
}

export interface ForensicEvidenceRecord {
  id: string;
  caseId: string;
  assetId: string | null;
  evidenceTitle: string;
  artifactType:
    | 'file_artifact'
    | 'directory_manifest'
    | 'log_export'
    | 'archive_package'
    | 'document_artifact'
    | 'metadata_snapshot';
  artifactRole: ForensicArtifactRole;
  parentEvidenceId: string | null;
  sourcePathOrOrigin: string;
  custodianOwner: string;
  acquiredBy: string;
  acquiredAt: string;
  sizeBytes: number;
  sha256Hash: string;
  integrityStatus: ForensicIntegrityStatus;
  versionNumber: number;
  isComplete: boolean;
  reliability: ConfidenceLevel;
  reliabilityNote: string;
  handlingNotes: string;
  metadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface EvidenceIntegrityCheckRecord {
  id: string;
  evidenceId: string;
  expectedSha256: string;
  computedSha256: string;
  matched: boolean;
  status: ForensicIntegrityStatus;
  checkedBy: string;
  verificationMethod: 'stored_sha256_recheck' | 're_submitted_digest' | 're_submitted_bytes';
  notes: string;
  checkedAt: string;
}

export interface ChainOfCustodyEventRecord {
  id: string;
  evidenceId: string;
  caseId: string;
  actionType:
    | 'acquired'
    | 'custody_transferred'
    | 'integrity_checked'
    | 'examined_static'
    | 'forensic_copy_created'
    | 'associated_to_incident'
    | 'exported';
  actor: string;
  fromCustodian: string | null;
  toCustodian: string | null;
  purpose: string;
  integrityVerified: boolean;
  sha256AtEvent: string;
  notes: string;
  occurredAt: string;
}

export interface ArchiveEntryMetadata {
  entryName: string;
  compressedBytes: number;
  uncompressedBytes: number;
  compressionMethod: number;
  isDirectory: boolean;
  compressionRatio: number | null;
  nestedArchiveDetected: boolean;
}

export interface ForensicFileExaminationResult {
  analysisId: string;
  caseId: string | null;
  evidenceId: string | null;
  filename: string;
  declaredExtension: string;
  detectedMagicType: string;
  mimeType: string;
  extensionConsistent: boolean;
  sizeBytes: number;
  sha256Hash: string;
  shannonEntropyBits: number;
  entropyClassification: string;
  fileTimestamps: {
    declaredCreatedAt: string | null;
    declaredModifiedAt: string | null;
    examinedAt: string;
  };
  archiveInspection: {
    isArchive: boolean;
    archiveFormat: string | null;
    entryCount: number;
    entries: ArchiveEntryMetadata[];
    maxNestingDepthObserved: number;
    nestingLimitEnforced: number;
    sizeLimitBytes: number;
    limitTriggered: boolean;
    limitReason: string | null;
  };
  documentMetadata: {
    format: string | null;
    fields: Record<string, string>;
    activeContentIndicators: string[];
  };
  suspiciousIndicators: string[];
  provenanceNote: string;
  limitations: string[];
  executedCode: false;
}

export interface ForensicObservationRecord {
  id: string;
  caseId: string;
  evidenceId: string | null;
  observationType:
    | 'file_signature_mismatch'
    | 'archive_limit_or_nesting'
    | 'document_active_marker'
    | 'log_anomaly'
    | 'integrity_mismatch'
    | 'static_indicator'
    | 'system_event';
  source: string;
  summary: string;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  severity: SeverityLevel;
  reliability: ConfidenceLevel;
  details: Record<string, unknown>;
  limitations: string;
  observedAt: string;
}

export interface ForensicAnalysisRecord {
  id: string;
  caseId: string;
  evidenceId: string | null;
  analysisType: 'file_metadata_exam' | 'log_correlation' | 'provenance_review' | 'timeline_analysis';
  reproducibleParams: Record<string, unknown>;
  findingsSummary: string;
  suspiciousIndicators: string[];
  evidenceLinks: string[];
  analystNotes: string;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  limitations: string[];
  createdBy: string;
  createdAt: string;
}

export interface TimelineEventRecord {
  id: string;
  caseId: string | null;
  incidentId: string | null;
  sourcePhase: string;
  sourceSystem: string;
  sourceReliability: ConfidenceLevel;
  normalizedTimestamp: string;
  originalTimestamp: string;
  eventType: string;
  title: string;
  description: string;
  evidenceRef: string | null;
  isDuplicate: boolean;
  duplicateOfId: string | null;
  actorOrAsset: string;
  createdAt: string;
}

export interface EventRelationshipRecord {
  id: string;
  caseId: string | null;
  incidentId: string | null;
  sourceEventId: string;
  targetEventId: string;
  relationshipType: 'cross_phase_correlation' | 'temporal_proximity' | 'shared_asset_or_indicator' | 'evidence_chain';
  explanation: string;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  severity: SeverityLevel;
  supportingEvidenceRefs: string[];
  sourceReliability: ConfidenceLevel;
  limitations: string;
  createdAt: string;
}

export interface IncidentClassificationRecord {
  id: string;
  incidentId: string;
  category:
    | 'unauthorized_access'
    | 'suspicious_artifact'
    | 'configuration_exposure'
    | 'availability_disruption'
    | 'data_privacy_risk'
    | 'integrity_violation'
    | 'multi_signal_investigation';
  attackVectorOrSource: string;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  classifiedBy: string;
  rationale: string;
  classifiedAt: string;
}

export interface IncidentEvidenceAssociationRecord {
  id: string;
  incidentId: string;
  evidenceId: string;
  associatedBy: string;
  relevanceNote: string;
  associatedAt: string;
}

export interface IncidentNoteRecord {
  id: string;
  incidentId: string;
  author: string;
  noteType: 'investigation' | 'triage' | 'evidence_review' | 'impact_assessment';
  content: string;
  evidenceRefs: string[];
  createdAt: string;
}

export interface IncidentResponseRecommendationRecord {
  id: string;
  incidentId: string;
  defensiveActionId: string | null;
  title: string;
  actionSummary: string;
  riskLevel: 'low' | 'medium' | 'high';
  requiresApproval: boolean;
  approvalStatus: 'pending_approval' | 'approved' | 'rejected' | 'executed' | 'verified';
  approvedBy: string | null;
  recommendedBy: string;
  createdAt: string;
}

export interface IncidentStatusHistoryRecord {
  id: string;
  incidentId: string;
  previousStatus: IncidentLifecycleStatus | null;
  newStatus: IncidentLifecycleStatus;
  changedBy: string;
  reason: string;
  changedAt: string;
}

export interface PostIncidentReviewRecord {
  id: string;
  incidentId: string;
  reviewer: string;
  rootCauseSummary: string;
  impactSummary: string;
  whatWorkedWell: string;
  lessonsLearned: string[];
  preventiveRecommendations: string[];
  limitations: string;
  reviewedAt: string;
}

export interface IncidentRecord {
  id: string;
  caseId: string | null;
  title: string;
  summary: string;
  lifecycleStatus: IncidentLifecycleStatus;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  impactScore: number;
  impactAssessment: string;
  affectedAssets: string[];
  leadResponder: string;
  sourceReliability: ConfidenceLevel;
  limitations: string[];
  detectedAt: string;
  updatedAt: string;
  closedAt: string | null;
}

export interface IncidentDetailBundle {
  incident: IncidentRecord;
  classification: IncidentClassificationRecord | null;
  evidenceAssociations: Array<IncidentEvidenceAssociationRecord & { evidenceTitle?: string; sha256Hash?: string; integrityStatus?: string }>;
  notes: IncidentNoteRecord[];
  recommendations: IncidentResponseRecommendationRecord[];
  statusHistory: IncidentStatusHistoryRecord[];
  timelineEvents: TimelineEventRecord[];
  relationships: EventRelationshipRecord[];
  postIncidentReview: PostIncidentReviewRecord | null;
}

export interface ForensicsIncidentOverview {
  counts: {
    cases: number;
    openCases: number;
    evidenceItems: number;
    integrityVerified: number;
    integrityMismatches: number;
    custodyEvents: number;
    fileExaminations: number;
    observations: number;
    timelineEvents: number;
    duplicateTimelineEvents: number;
    correlations: number;
    incidents: number;
    openIncidents: number;
    closedIncidents: number;
    pendingRecommendations: number;
    postIncidentReviews: number;
  };
  lifecycleBreakdown: Record<IncidentLifecycleStatus, number>;
  severityBreakdown: Record<SeverityLevel, number>;
  recentCases: ForensicCaseRecord[];
  recentIncidents: IncidentRecord[];
  recentCorrelations: EventRelationshipRecord[];
  capabilityBoundaries: string[];
}

export interface ForensicsIncidentReport {
  reportId: string;
  generatedAt: string;
  scopeSummary: {
    divisionsCovered: number[];
    totalCases: number;
    totalEvidence: number;
    totalIncidents: number;
    totalTimelineEvents: number;
    totalCorrelations: number;
    secretExclusionVerified: boolean;
  };
  summary: string;
  severityDistribution: Record<SeverityLevel, number>;
  lifecycleDistribution: Record<IncidentLifecycleStatus, number>;
  cases: ForensicCaseRecord[];
  evidenceInventory: ForensicEvidenceRecord[];
  integrityChecks: EvidenceIntegrityCheckRecord[];
  custodyHistory: ChainOfCustodyEventRecord[];
  timelineObservations: TimelineEventRecord[];
  correlations: EventRelationshipRecord[];
  incidents: IncidentRecord[];
  investigationNotes: IncidentNoteRecord[];
  recommendations: IncidentResponseRecommendationRecord[];
  postIncidentReviews: PostIncidentReviewRecord[];
  provenanceAndLimitations: string[];
}

// --- Phase 8: AI/ML Security & Predictive Intelligence (Divisions 35-36) ---

export type MlModelInspectionMode =
  | 'metadata_only'
  | 'manifest_parsed'
  | 'evaluated_locally'
  | 'unsupported_execution';

export type MlModelRiskTier = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type MlArtifactFormat =
  | 'json_model_spec'
  | 'onnx'
  | 'safetensors'
  | 'tflite'
  | 'pytorch_pt'
  | 'pickle_pkl'
  | 'keras_h5'
  | 'gguf'
  | 'statistical_ts'
  | 'other';

export interface MlModelInventoryRecord {
  id: string;
  assetId: string | null;
  modelName: string;
  modelFamily: string;
  architecture: string;
  artifactFormat: MlArtifactFormat;
  framework: string;
  purpose: string;
  sourceOrigin: string;
  provenanceStatus: 'verified_internal' | 'verified_vendor' | 'unverified_external' | 'synthetic_test';
  license: string;
  inspectionMode: MlModelInspectionMode;
  lifecycleStatus: 'registered' | 'assessed' | 'active_monitoring' | 'deprecated' | 'quarantined';
  currentVersion: string;
  sha256Hash: string | null;
  fileSizeBytes: number;
  inputSchemaSummary: string;
  outputSchemaSummary: string;
  riskTier: MlModelRiskTier;
  securityScore: number;
  limitations: string[];
  registeredBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface MlModelVersionRecord {
  id: string;
  modelId: string;
  versionTag: string;
  sha256Hash: string | null;
  changelog: string;
  trainingClaimStatus: 'not_trained_locally' | 'statistical_fitted_locally' | 'external_pretrained_artifact';
  parameterSummary: Record<string, unknown>;
  createdBy: string;
  createdAt: string;
}

export interface MlModelIntegrityRecord {
  id: string;
  modelId: string;
  versionTag: string;
  expectedSha256: string | null;
  computedSha256: string;
  integrityStatus: 'VERIFIED' | 'MISMATCH' | 'MISSING_BASELINE' | 'METADATA_ONLY';
  checkedBy: string;
  notes: string;
  checkedAt: string;
}

export interface MlModelDependencyObservation {
  id: string;
  modelId: string;
  packageName: string;
  declaredVersion: string;
  ecosystem: 'python' | 'nodejs' | 'cpp_runtime' | 'container' | 'unknown';
  riskLevel: SeverityLevel;
  observationNote: string;
  observedAt: string;
}

export interface MlModelAssessmentRecord {
  id: string;
  modelId: string;
  assessmentId: string;
  inspectionMode: MlModelInspectionMode;
  deserializationSafety: 'safe_static_format' | 'unsafe_deserialization_risk' | 'requires_sandbox_verification';
  provenanceVerified: boolean;
  inputOutputValidationStatus: 'validated' | 'partial' | 'missing';
  resourceControlStatus: 'bounded' | 'unbounded' | 'unknown';
  securityScore: number;
  riskTier: MlModelRiskTier;
  summary: string;
  checks: Array<{
    checkId: string;
    label: string;
    status: 'PASS' | 'WARN' | 'FAIL' | 'UNAVAILABLE';
    detail: string;
  }>;
  limitations: string[];
  assessedBy: string;
  assessedAt: string;
}

export interface MlDatasetInventoryRecord {
  id: string;
  datasetName: string;
  domain: string;
  sourceProvenance: string;
  provenanceType: 'authorized_internal_export' | 'open_verified' | 'synthetic_benchmark' | 'unverified_external';
  license: string;
  format: 'json' | 'csv' | 'manifest';
  currentVersion: string;
  recordCount: number;
  featureCount: number;
  sha256Hash: string | null;
  splitPolicy: {
    trainRatio: number;
    validationRatio: number;
    testRatio: number;
    splitEnforced: boolean;
    overlapDetected: boolean;
  };
  qualityScore: number | null;
  status: 'registered' | 'validated' | 'quarantined';
  limitations: string[];
  registeredBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface MlDatasetVersionRecord {
  id: string;
  datasetId: string;
  versionTag: string;
  recordCount: number;
  sha256Hash: string | null;
  schemaFields: Array<{ name: string; inferredType: 'number' | 'string' | 'boolean' | 'mixed' | 'null' }>;
  notes: string;
  createdBy: string;
  createdAt: string;
}

export interface MlDatasetQualityAssessmentRecord {
  id: string;
  datasetId: string;
  versionTag: string;
  assessmentId: string;
  totalRows: number;
  totalColumns: number;
  missingValueRate: number;
  duplicateRowCount: number;
  schemaValid: boolean;
  classBalanceSummary: Record<string, number>;
  imbalanceRatio: number | null;
  trainValidationOverlapCount: number;
  leakageRisk: 'NONE_OBSERVED' | 'POTENTIAL_LEAKAGE' | 'UNVERIFIED_SPLIT';
  qualityScore: number;
  columnStats: Array<{
    column: string;
    type: string;
    missingCount: number;
    uniqueCount: number;
    mean: number | null;
    stdDev: number | null;
    min: number | null;
    max: number | null;
  }>;
  warnings: string[];
  limitations: string[];
  assessedBy: string;
  assessedAt: string;
}

export type MlEvaluationAlgorithm =
  | 'zscore_mad_anomaly'
  | 'isolation_forest'
  | 'linear_trend_forecast'
  | 'classification_baseline'
  | 'regression_baseline';

export interface MlEvaluationRunRecord {
  id: string;
  modelId: string;
  datasetId: string | null;
  assessmentId: string;
  algorithm: MlEvaluationAlgorithm;
  taskType: 'anomaly_detection' | 'time_series_forecast' | 'classification' | 'regression';
  sampleCount: number;
  inferenceLatencyMs: number;
  trainingStatusNote: string;
  status: 'COMPLETED' | 'INSUFFICIENT_DATA';
  degradationFlag: boolean;
  degradationReason: string | null;
  limitations: string[];
  executedBy: string;
  executedAt: string;
}

export interface MlEvaluationMetricRecord {
  id: string;
  evaluationRunId: string;
  metricName: string;
  metricValue: number | null;
  status: 'COMPUTED' | 'UNAVAILABLE';
  unit: string;
  note: string;
}

export interface MlDriftObservationRecord {
  id: string;
  modelId: string | null;
  datasetId: string | null;
  assessmentId: string;
  driftType: 'data_distribution' | 'feature_shift' | 'prediction_shift';
  featureName: string;
  baselineSampleCount: number;
  currentSampleCount: number;
  psiScore: number | null;
  meanShiftZ: number | null;
  ksStatistic: number | null;
  driftSeverity: 'STABLE' | 'MODERATE_SHIFT' | 'SIGNIFICANT_DRIFT' | 'INSUFFICIENT_DATA';
  driftDetected: boolean;
  explanation: string;
  limitations: string[];
  observedBy: string;
  observedAt: string;
}

export interface MlFeatureContributionRecord {
  id: string;
  predictionId: string | null;
  predictiveRiskId: string | null;
  featureName: string;
  featureValueSummary: string;
  contributionWeight: number;
  direction: 'increases_risk' | 'decreases_risk' | 'neutral';
  rationale: string;
}

export interface MlPredictionRecord {
  id: string;
  modelId: string;
  modelVersion: string;
  datasetId: string | null;
  assessmentId: string;
  algorithmUsed: string;
  inputSummary: Record<string, unknown>;
  outputPrediction: string;
  numericScore: number;
  confidenceScore: number;
  confidenceLabel: ConfidenceLevel;
  uncertaintyInterval: { lower: number; upper: number; unit: string } | null;
  explanationSummary: string;
  importantFeatures: Array<{
    featureName: string;
    valueSummary: string;
    contributionWeight: number;
    direction: 'increases_risk' | 'decreases_risk' | 'neutral';
  }>;
  limitations: string[];
  generatedBy: string;
  createdAt: string;
}

export interface PredictiveRiskAssessmentRecord {
  id: string;
  targetScope: string;
  assessmentId: string;
  horizonDays: number;
  currentCompositeRisk: number;
  predictedRiskScore: number;
  confidenceLower: number;
  confidenceUpper: number;
  confidenceLevel: ConfidenceLevel;
  trendDirection: 'RISING' | 'STABLE' | 'DECLINING' | 'INSUFFICIENT_HISTORY';
  methodology: string;
  causationBoundaryNote: string;
  correlatedSignals: Array<{
    phase: string;
    source: string;
    correlationStrength: number;
    evidenceCount: number;
    note: string;
  }>;
  contributingFactors: Array<{
    factor: string;
    weight: number;
    direction: 'increases_risk' | 'decreases_risk' | 'neutral';
    evidenceBacked: boolean;
    detail: string;
  }>;
  recommendations: Array<{
    title: string;
    rationale: string;
    requiresApproval: boolean;
    defensiveActionId: string | null;
  }>;
  scenarioComparisons: Array<{
    scenarioName: string;
    syntheticScenario: boolean;
    projectedRiskScore: number;
    deltaFromBaseline: number;
    assumptions: string;
  }>;
  limitations: string[];
  assessedBy: string;
  assessedAt: string;
}

export interface AiMlSecurityFindingRecord {
  id: string;
  assessmentId: string;
  divisionId: number;
  divisionName: string;
  targetType: 'model' | 'dataset' | 'prediction_pipeline' | 'predictive_risk';
  targetId: string;
  targetName: string;
  category:
    | 'unsafe_deserialization'
    | 'unverified_provenance'
    | 'integrity_mismatch'
    | 'data_leakage_risk'
    | 'drift_degradation'
    | 'input_output_validation'
    | 'predictive_risk_elevation'
    | 'dependency_risk';
  title: string;
  technicalDescription: string;
  evidenceSummary: Record<string, unknown>;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  riskScore: number;
  remediation: string;
  verificationStatus: VerificationStatus;
  limitations: string;
  createdAt: string;
}

export interface AiMlPredictiveOverview {
  counts: {
    models: number;
    highRiskModels: number;
    datasets: number;
    qualityValidatedDatasets: number;
    evaluationRuns: number;
    driftAlerts: number;
    predictions: number;
    predictiveRiskAssessments: number;
    openFindings: number;
    criticalAndHighFindings: number;
  };
  externalAiDependency: false;
  capabilitySummary: Array<{
    id: string;
    name: string;
    status: string;
    mode: string;
  }>;
  recentModels: MlModelInventoryRecord[];
  recentDatasets: MlDatasetInventoryRecord[];
  recentPredictions: MlPredictionRecord[];
  latestPredictiveRisk: PredictiveRiskAssessmentRecord | null;
  recentFindings: AiMlSecurityFindingRecord[];
  capabilityBoundaries: string[];
}

export interface AiMlPredictiveReport {
  reportId: string;
  generatedAt: string;
  scopeSummary: {
    divisionsCovered: number[];
    externalAiRequired: false;
    totalModels: number;
    totalDatasets: number;
    totalEvaluations: number;
    totalDriftObservations: number;
    totalPredictions: number;
    totalPredictiveRiskAssessments: number;
    totalFindings: number;
    secretExclusionVerified: boolean;
  };
  summary: string;
  severityDistribution: Record<SeverityLevel, number>;
  models: MlModelInventoryRecord[];
  modelAssessments: MlModelAssessmentRecord[];
  modelIntegrityRecords: MlModelIntegrityRecord[];
  dependencies: MlModelDependencyObservation[];
  datasets: MlDatasetInventoryRecord[];
  datasetQualityAssessments: MlDatasetQualityAssessmentRecord[];
  evaluationRuns: MlEvaluationRunRecord[];
  evaluationMetrics: MlEvaluationMetricRecord[];
  driftObservations: MlDriftObservationRecord[];
  predictions: MlPredictionRecord[];
  predictiveRiskAssessments: PredictiveRiskAssessmentRecord[];
  findings: AiMlSecurityFindingRecord[];
  provenanceAndLimitations: string[];
}

// --- Phase 9: Advanced Infrastructure, IoT & Hardware Security Ecosystem ---

export interface ServerInventoryRecord {
  id: string;
  assetId: string | null;
  hostname: string;
  environment: string;
  owner: string;
  osName: string;
  osVersion: string;
  architecture: string;
  provenance: string;
  collectionMethod: 'authorized_evidence' | 'local_host_runtime' | 'local_agent';
  patchStatus: 'up_to_date' | 'updates_pending' | 'end_of_life' | 'unknown';
  tlsStatus: 'strong' | 'weak_or_expiring' | 'absent' | 'unknown';
  healthStatus: 'healthy' | 'degraded' | 'critical' | 'unknown';
  lastAssessedAt: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface ServerConfigurationObservationRecord {
  id: string;
  serverId: string;
  assessmentId: string;
  configType: 'sshd' | 'nginx' | 'baseline_profile' | 'tls_profile' | 'service_inventory';
  exposedServices: Array<{ service: string; port: number; protocol: string; bindScope: string }>;
  authPosture: 'hardened' | 'moderate_gaps' | 'weak' | 'unknown';
  baselineScore: number;
  tlsProtocol: string | null;
  tlsExpiryDays: number | null;
  findingsCount: number;
  checks: Array<{ check: string; status: 'PASS' | 'WARN' | 'FAIL' | 'REQUIRES_AGENT'; detail: string }>;
  limitations: string[];
  observedBy: string;
  observedAt: string;
}

export interface CloudAssetInventoryRecord {
  id: string;
  assetId: string | null;
  provider: 'aws' | 'gcp' | 'azure' | 'oracle' | 'private_cloud' | 'other';
  accountOrProject: string;
  region: string;
  resourceType: 'storage_bucket' | 'compute_instance' | 'network_acl' | 'iam_role' | 'database' | 'kms_key' | 'logging_sink' | 'other';
  resourceName: string;
  publicExposure: boolean;
  encryptionAtRest: 'enabled' | 'disabled' | 'unknown';
  encryptionInTransit: 'enforced' | 'partial' | 'absent' | 'unknown';
  loggingEnabled: 'enabled' | 'disabled' | 'unknown';
  backupConfigured: 'configured' | 'unconfigured' | 'unknown';
  iamPosture: 'least_privilege' | 'permissive' | 'wildcard_risk' | 'unknown';
  provenance: string;
  importFormat: 'offline_json' | 'offline_csv' | 'manual_authorized' | 'connector_unavailable';
  connectorStatus: 'offline_import' | 'requires_agent_or_connector' | 'planned';
  metadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
}

export interface CloudSecurityAssessmentRecord {
  id: string;
  cloudAssetId: string;
  assessmentId: string;
  storagePolicyStatus: 'compliant' | 'public_or_permissive' | 'not_applicable' | 'unknown';
  networkSecurityStatus: 'restricted' | 'broad_ingress' | 'unknown';
  iamPostureStatus: 'least_privilege' | 'excessive_permissions' | 'unknown';
  encryptionStatus: 'compliant' | 'gaps_detected' | 'unknown';
  loggingStatus: 'enabled' | 'disabled' | 'unknown';
  backupStatus: 'configured' | 'missing' | 'unknown';
  publicExposureRisk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  complianceScore: number;
  checks: Array<{ check: string; status: 'PASS' | 'WARN' | 'FAIL' | 'UNKNOWN'; detail: string }>;
  limitations: string[];
  assessedBy: string;
  assessedAt: string;
}

export interface ContainerInventoryRecord {
  id: string;
  assetId: string | null;
  imageName: string;
  imageTag: string;
  imageDigestSha256: string | null;
  registrySource: string;
  provenanceStatus: 'verified_registry' | 'signed_internal' | 'unverified_external' | 'local_manifest';
  baseOs: string;
  packageCount: number;
  runtimeMode: 'static_manifest_only' | 'metadata_with_sbom' | 'agent_required_runtime';
  privilegedFlag: boolean;
  rootUserFlag: boolean;
  executionBlockedNote: string;
  metadata: Record<string, unknown>;
  registeredBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface ContainerConfigurationAssessmentRecord {
  id: string;
  containerId: string;
  assessmentId: string;
  privilegeStatus: 'non_root_hardened' | 'root_user_risk' | 'privileged_escalation_risk';
  resourceLimitsConfigured: boolean;
  networkIsolationStatus: 'isolated_bridge' | 'host_network_risk' | 'unknown';
  secretMountRisk: 'none_observed' | 'secret_or_socket_mount_risk' | 'env_secret_pattern_risk';
  dependencyRiskCount: number;
  integrityVerified: boolean;
  securityScore: number;
  checks: Array<{ check: string; status: 'PASS' | 'WARN' | 'FAIL'; detail: string }>;
  packages: Array<{ name: string; version: string; riskNote: string | null }>;
  limitations: string[];
  assessedBy: string;
  assessedAt: string;
}

export interface VirtualisationObservationRecord {
  id: string;
  assetId: string | null;
  vmName: string;
  hypervisor: 'kvm_qemu' | 'vmware_esxi' | 'hyperv' | 'xen' | 'proxmox' | 'virtualbox' | 'other';
  hostIdentifier: string;
  guestOs: string;
  vcpuCount: number | null;
  memoryMb: number | null;
  storageGb: number | null;
  isolationStatus: 'isolated' | 'shared_host_risk' | 'nested_or_passthrough_review' | 'unknown';
  snapshotBackupConfigured: 'configured' | 'unconfigured' | 'unknown';
  healthStatus: 'healthy' | 'resource_pressure' | 'degraded' | 'unknown';
  provenance: string;
  riskScore: number;
  observations: Array<{ item: string; status: 'PASS' | 'WARN' | 'FAIL' | 'UNKNOWN'; detail: string }>;
  limitations: string[];
  observedBy: string;
  observedAt: string;
}

export interface IotDeviceInventoryRecord {
  id: string;
  assetId: string | null;
  deviceName: string;
  deviceClass: 'camera' | 'sensor' | 'industrial_plc' | 'gateway_router' | 'smart_appliance' | 'medical_iot' | 'other';
  manufacturer: string;
  model: string;
  firmwareVersion: string;
  provenance: string;
  lifecycleStatus: 'supported' | 'security_updates_only' | 'end_of_support' | 'unknown';
  networkSegment: string;
  communicationProtocols: string[];
  passiveOnly: boolean;
  metadata: Record<string, unknown>;
  registeredBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface IotSecurityAssessmentRecord {
  id: string;
  iotDeviceId: string;
  assessmentId: string;
  networkExposureLevel: 'isolated_vlan' | 'internal_flat_lan' | 'internet_exposed' | 'unknown';
  defaultConfigRisk: 'low' | 'default_credentials_or_ports_risk' | 'unknown';
  authPosture: 'strong_mfa_or_cert' | 'password_only' | 'weak_or_none' | 'unknown';
  encryptionPosture: 'tls_or_encrypted' | 'mixed_cleartext' | 'unencrypted_cleartext' | 'unknown';
  communicationRiskScore: number;
  overallRiskScore: number;
  checks: Array<{ check: string; status: 'PASS' | 'WARN' | 'FAIL' | 'REQUIRES_AGENT'; detail: string }>;
  limitations: string[];
  assessedBy: string;
  assessedAt: string;
}

export interface FirmwareInventoryRecord {
  id: string;
  hardwareId: string | null;
  iotDeviceId: string | null;
  componentName: string;
  vendor: string;
  version: string;
  releaseDate: string | null;
  expectedSha256: string | null;
  computedSha256: string | null;
  integrityStatus: 'VERIFIED' | 'MISMATCH' | 'MISSING_BASELINE' | 'METADATA_ONLY';
  signatureStatus: 'signed_verified_metadata' | 'unsigned_or_missing' | 'unverified_external' | 'unknown';
  provenance: string;
  lifecycleStatus: 'current' | 'update_available' | 'end_of_support' | 'unknown';
  inspectionMode: 'metadata_only' | 'static_header_entropy' | 'sha256_verified';
  neverFlashedNote: string;
  metadata: Record<string, unknown>;
  registeredBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface HardwareSecurityObservationRecord {
  id: string;
  assetId: string | null;
  systemName: string;
  manufacturer: string;
  model: string;
  serialRedacted: string;
  cpuArchitecture: string;
  tpmAvailable: 'present_enabled' | 'present_disabled' | 'absent' | 'unavailable';
  tpmVersion: string | null;
  secureBootState: 'enabled' | 'disabled' | 'unsupported' | 'unavailable';
  uefiMode: 'uefi_enforced' | 'legacy_bios' | 'unavailable';
  iommuOrDmaProtection: 'enabled' | 'disabled' | 'requires_agent' | 'unavailable';
  hardwareFeatures: string[];
  provenance: string;
  collectionMethod: 'authorized_evidence' | 'local_host_metadata' | 'local_agent';
  riskScore: number;
  limitations: string[];
  observedBy: string;
  observedAt: string;
}

export interface ElectromagneticResearchDatasetRecord {
  id: string;
  datasetName: string;
  experimentDomain: 'rf_noise_baseline' | 'clock_jitter_benchmark' | 'shielding_attenuation' | 'em_compliance_audit';
  sensorOrInstrument: string;
  calibrationStatus: 'calibrated' | 'calibration_expired' | 'uncalibrated' | 'unavailable';
  calibrationMetadata: {
    instrumentModel: string;
    calibratedAt: string | null;
    uncertaintyMarginDb: number | null;
    referenceStandard: string;
  };
  sampleRateHz: number | null;
  sampleCount: number;
  provenance: string;
  methodologyDoc: string;
  governanceStatus: 'approved_defensive_research' | 'pending_review';
  nonInvasiveConfirmed: boolean;
  sha256Hash: string;
  registeredBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface MeasurementQualityAssessmentRecord {
  id: string;
  datasetId: string;
  assessmentId: string;
  noiseFloorDb: number | null;
  snrEstimateDb: number | null;
  measurementUncertainty: number | null;
  qualityScore: number;
  statisticalAnomalyCount: number;
  madOutlierRate: number | null;
  signalSummary: Record<string, unknown>;
  researchRiskClassification: 'LOW_BENCHMARK_RISK' | 'MODERATE_SIGNAL_VARIANCE' | 'CALIBRATION_OR_QUALITY_WARNING';
  reproducibilityNotes: string;
  limitations: string[];
  assessedBy: string;
  assessedAt: string;
}

export interface SystemHealthObservationRecord {
  id: string;
  assetId: string | null;
  targetHost: string;
  sourceMode: 'local_runtime_os' | 'authorized_submission' | 'local_agent';
  cpuUtilizationPct: number | null;
  memoryTotalMb: number | null;
  memoryUsedMb: number | null;
  memoryUtilizationPct: number | null;
  storageTotalGb: number | null;
  storageUsedGb: number | null;
  storageUtilizationPct: number | null;
  uptimeSeconds: number | null;
  serviceHealth: Array<{ service: string; status: 'healthy' | 'degraded' | 'down' | 'unknown'; detail: string }>;
  errorClassification: string | null;
  unavailableMetrics: string[];
  healthScore: number;
  observedBy: string;
  observedAt: string;
}

export interface ReliabilityHistoryRecord {
  id: string;
  targetHost: string;
  assessmentId: string;
  windowLabel: string;
  uptimePercent: number | null;
  errorCount: number;
  reliabilityBaselineScore: number;
  performanceAnomalyDetected: boolean;
  anomalyZScore: number | null;
  reliabilityRiskScore: number;
  forecastCapacityRisk: number;
  forecastLower: number;
  forecastUpper: number;
  forecastHorizonDays: number;
  trendDirection: 'RISING' | 'STABLE' | 'DECLINING' | 'INSUFFICIENT_HISTORY';
  methodology: string;
  limitations: string[];
  recordedBy: string;
  recordedAt: string;
}

export interface InfrastructureSecurityFindingRecord {
  id: string;
  assessmentId: string;
  divisionId: 13 | 14 | 15 | 16 | 37 | 38 | 39;
  divisionName: string;
  targetType:
    | 'server'
    | 'cloud_asset'
    | 'container'
    | 'virtual_machine'
    | 'iot_device'
    | 'firmware'
    | 'hardware'
    | 'em_research'
    | 'system_reliability';
  targetId: string;
  targetName: string;
  category:
    | 'server_hardening'
    | 'cloud_exposure'
    | 'container_privilege'
    | 'virtualisation_isolation'
    | 'iot_exposure'
    | 'firmware_integrity'
    | 'hardware_trust'
    | 'research_quality'
    | 'reliability_capacity';
  title: string;
  technicalDescription: string;
  evidenceSummary: Record<string, unknown>;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  confidenceScore: number;
  riskScore: number;
  detectionMethod: string;
  explanation: string;
  remediation: string;
  verificationStatus: VerificationStatus;
  sourceProvenance: string;
  limitations: string;
  createdAt: string;
  updatedAt: string;
}

export interface InfrastructureOverview {
  counts: {
    servers: number;
    cloudAssets: number;
    containers: number;
    virtualMachines: number;
    iotDevices: number;
    firmwareItems: number;
    hardwareObservations: number;
    emDatasets: number;
    systemHealthObservations: number;
    reliabilityRecords: number;
    openFindings: number;
    criticalAndHighFindings: number;
  };
  divisionCoverage: Array<{
    divisionId: number;
    code: string;
    name: string;
    status: string;
    openFindings: number;
  }>;
  correlations: Array<{
    statement: string;
    evidenceBasis: 'confirmed_observation' | 'possible_cause';
    confidence: ConfidenceLevel;
    confidenceScore: number;
    supportingFacts: string[];
    limitations: string;
  }>;
  recentFindings: InfrastructureSecurityFindingRecord[];
  latestHealth: SystemHealthObservationRecord | null;
  latestReliability: ReliabilityHistoryRecord | null;
  capabilityBoundaries: string[];
}

export interface InfrastructureIotHardwareReport {
  reportId: string;
  generatedAt: string;
  scopeSummary: {
    divisionsCovered: number[];
    totalServers: number;
    totalCloudAssets: number;
    totalContainers: number;
    totalVirtualMachines: number;
    totalIotDevices: number;
    totalFirmwareItems: number;
    totalHardwareObservations: number;
    totalEmDatasets: number;
    totalHealthObservations: number;
    totalFindings: number;
    secretExclusionVerified: boolean;
    nonInvasiveResearchVerified: boolean;
  };
  summary: string;
  severityDistribution: Record<SeverityLevel, number>;
  servers: ServerInventoryRecord[];
  serverAssessments: ServerConfigurationObservationRecord[];
  cloudAssets: CloudAssetInventoryRecord[];
  cloudAssessments: CloudSecurityAssessmentRecord[];
  containers: ContainerInventoryRecord[];
  containerAssessments: ContainerConfigurationAssessmentRecord[];
  virtualMachines: VirtualisationObservationRecord[];
  iotDevices: IotDeviceInventoryRecord[];
  iotAssessments: IotSecurityAssessmentRecord[];
  firmwareInventory: FirmwareInventoryRecord[];
  hardwareObservations: HardwareSecurityObservationRecord[];
  emDatasets: ElectromagneticResearchDatasetRecord[];
  measurementAssessments: MeasurementQualityAssessmentRecord[];
  healthObservations: SystemHealthObservationRecord[];
  reliabilityHistory: ReliabilityHistoryRecord[];
  findings: InfrastructureSecurityFindingRecord[];
  evidenceReferences: Array<{
    evidenceId: string;
    artifactType: string;
    source: string;
    sha256Hash: string;
    capturedAt: string;
  }>;
  correlations: InfrastructureOverview['correlations'];
  recommendations: Array<{
    priority: string;
    severity: SeverityLevel;
    division: string;
    title: string;
    action: string;
  }>;
  sourceProvenance: string[];
  technicalLimitations: string[];
}







