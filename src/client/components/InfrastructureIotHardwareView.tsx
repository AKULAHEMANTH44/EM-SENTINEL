import { useCallback, useEffect, useState, type ChangeEvent, type FormEvent } from 'react';
import { jsPDF } from 'jspdf';
import {
  Activity,
  Cloud,
  Container,
  Cpu,
  Download,
  HardDrive,
  Lock,
  Radio,
  RefreshCw,
  Server,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import { api, hasAuthToken, type AuthUser } from '../api';
import type {
  CloudAssetInventoryRecord,
  CloudSecurityAssessmentRecord,
  ContainerConfigurationAssessmentRecord,
  ContainerInventoryRecord,
  ElectromagneticResearchDatasetRecord,
  FirmwareInventoryRecord,
  HardwareSecurityObservationRecord,
  InfrastructureIotHardwareReport,
  InfrastructureOverview,
  InfrastructureSecurityFindingRecord,
  IotDeviceInventoryRecord,
  IotSecurityAssessmentRecord,
  MeasurementQualityAssessmentRecord,
  ReliabilityHistoryRecord,
  ServerConfigurationObservationRecord,
  ServerInventoryRecord,
  SystemHealthObservationRecord,
  VerificationStatus,
  VirtualisationObservationRecord,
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

export type InfrastructureTabId =
  | 'overview'
  | 'server-intelligence'
  | 'cloud-security'
  | 'container-security'
  | 'virtualisation-intelligence'
  | 'iot-inventory'
  | 'iot-assessment'
  | 'hardware-inventory'
  | 'firmware-intelligence'
  | 'secure-boot-trust'
  | 'em-research'
  | 'signal-analysis'
  | 'system-diagnostics'
  | 'reliability-health'
  | 'history-reports';

export const INFRASTRUCTURE_TABS: Array<{ id: InfrastructureTabId; label: string }> = [
  { id: 'overview', label: 'Infrastructure Overview' },
  { id: 'server-intelligence', label: 'Server Intelligence' },
  { id: 'cloud-security', label: 'Cloud Security' },
  { id: 'container-security', label: 'Container Security' },
  { id: 'virtualisation-intelligence', label: 'Virtualisation Intelligence' },
  { id: 'iot-inventory', label: 'IoT Device Inventory' },
  { id: 'iot-assessment', label: 'IoT Security Assessment' },
  { id: 'hardware-inventory', label: 'Hardware Inventory' },
  { id: 'firmware-intelligence', label: 'Firmware Intelligence' },
  { id: 'secure-boot-trust', label: 'Secure Boot & Hardware Trust' },
  { id: 'em-research', label: 'Electromagnetic Research' },
  { id: 'signal-analysis', label: 'Signal Dataset Analysis' },
  { id: 'system-diagnostics', label: 'System Diagnostics' },
  { id: 'reliability-health', label: 'Reliability & Predictive Health' },
  { id: 'history-reports', label: 'Evidence, History & Reports' },
];

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function buildInfrastructureReportPdf(report: InfrastructureIotHardwareReport): jsPDF {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  let y = 44;
  const pageH = doc.internal.pageSize.getHeight();

  const ensureSpace = (needed = 56) => {
    if (y + needed > pageH - 42) {
      doc.addPage();
      y = 44;
    }
  };

  const addHeading = (title: string) => {
    ensureSpace(34);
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
  doc.text('EM-SENTINEL Infrastructure, IoT & Hardware Security Report', 40, y);
  y += 20;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  addWrapped(`Report ID: ${report.reportId} | Generated: ${report.generatedAt}`);
  addWrapped(
    `Divisions Covered: ${report.scopeSummary.divisionsCovered.join(', ')} | Secret Redaction Verified: ${report.scopeSummary.secretExclusionVerified} | Non-Invasive Research Verified: ${report.scopeSummary.nonInvasiveResearchVerified}`,
  );
  y += 6;

  addHeading('1. Executive Summary & Severity Breakdown');
  addWrapped(report.summary);
  addWrapped(
    `Critical=${report.severityDistribution.CRITICAL}, High=${report.severityDistribution.HIGH}, Medium=${report.severityDistribution.MEDIUM}, Low=${report.severityDistribution.LOW}, Info=${report.severityDistribution.INFORMATIONAL}`,
  );
  y += 4;

  addHeading('2. Asset & Telemetry Scope');
  addWrapped(
    `Servers: ${report.scopeSummary.totalServers} | Cloud Assets: ${report.scopeSummary.totalCloudAssets} | Containers: ${report.scopeSummary.totalContainers} | Virtual Machines: ${report.scopeSummary.totalVirtualMachines}`,
  );
  addWrapped(
    `IoT Devices: ${report.scopeSummary.totalIotDevices} | Firmware: ${report.scopeSummary.totalFirmwareItems} | Hardware Obs: ${report.scopeSummary.totalHardwareObservations} | EM Datasets: ${report.scopeSummary.totalEmDatasets} | System Health Obs: ${report.scopeSummary.totalHealthObservations}`,
  );
  y += 4;

  addHeading(`3. Findings (${report.findings.length})`);
  for (const f of report.findings.slice(0, 30)) {
    addWrapped(
      `[${f.severity}] ${f.id} (Div ${f.divisionId}) — ${f.title} | Target: ${f.targetName} | Risk: ${f.riskScore}`,
    );
    addWrapped(`  Remediation: ${f.remediation}`);
  }
  y += 4;

  addHeading(`4. Correlated Signals & Technical Limitations`);
  for (const c of report.correlations.slice(0, 8)) {
    addWrapped(`- [${c.evidenceBasis} | ${c.confidence}] ${c.statement}`);
  }
  for (const lim of report.technicalLimitations) {
    addWrapped(`- ${lim}`);
  }

  return doc;
}

export function InfrastructureIotHardwareView({
  currentUser,
  onOpenAuth,
  onRefreshData,
}: {
  currentUser: AuthUser | null;
  onOpenAuth: () => void;
  onRefreshData: () => Promise<void>;
}) {
  const [activeTab, setActiveTab] = useState<InfrastructureTabId>('overview');
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'error' | 'success' | 'info' | 'warning'; message: string } | null>(null);

  const [overview, setOverview] = useState<InfrastructureOverview | null>(null);
  const [servers, setServers] = useState<ServerInventoryRecord[]>([]);
  const [serverObservations, setServerObservations] = useState<ServerConfigurationObservationRecord[]>([]);
  const [cloudAssets, setCloudAssets] = useState<CloudAssetInventoryRecord[]>([]);
  const [cloudAssessments, setCloudAssessments] = useState<CloudSecurityAssessmentRecord[]>([]);
  const [cloudBoundary, setCloudBoundary] = useState<string>('');
  const [containers, setContainers] = useState<ContainerInventoryRecord[]>([]);
  const [containerAssessments, setContainerAssessments] = useState<ContainerConfigurationAssessmentRecord[]>([]);
  const [virtualMachines, setVirtualMachines] = useState<VirtualisationObservationRecord[]>([]);
  const [iotDevices, setIotDevices] = useState<IotDeviceInventoryRecord[]>([]);
  const [iotAssessments, setIotAssessments] = useState<IotSecurityAssessmentRecord[]>([]);
  const [hardwareObs, setHardwareObs] = useState<HardwareSecurityObservationRecord[]>([]);
  const [firmwareList, setFirmwareList] = useState<FirmwareInventoryRecord[]>([]);
  const [emDatasets, setEmDatasets] = useState<ElectromagneticResearchDatasetRecord[]>([]);
  const [emAssessments, setEmAssessments] = useState<MeasurementQualityAssessmentRecord[]>([]);
  const [healthObs, setHealthObs] = useState<SystemHealthObservationRecord[]>([]);
  const [reliabilityHistory, setReliabilityHistory] = useState<ReliabilityHistoryRecord[]>([]);
  const [findings, setFindings] = useState<InfrastructureSecurityFindingRecord[]>([]);
  const [historyData, setHistoryData] = useState<{
    assessments: Array<{ id: string; target: string; divisionId: number; divisionName: string; mode: string; status: string; startedAt: string; completedAt: string | null }>;
    evidence: Array<{ id: string; assessmentId: string; artifactType: string; source: string; sha256Hash: string; capturedAt: string }>;
  } | null>(null);
  const [report, setReport] = useState<InfrastructureIotHardwareReport | null>(null);

  // Form states
  const [srvForm, setSrvForm] = useState({
    hostname: 'app-node-01.internal',
    environment: 'production',
    owner: 'platform-ops',
    osName: 'Ubuntu Linux',
    osVersion: '24.04 LTS',
    architecture: 'x86_64',
    provenance: 'Authorized Server Configuration Export',
    collectionMethod: 'authorized_evidence' as ServerInventoryRecord['collectionMethod'],
    patchStatus: 'updates_pending' as ServerInventoryRecord['patchStatus'],
    tlsStatus: 'strong' as ServerInventoryRecord['tlsStatus'],
    healthStatus: 'healthy' as ServerInventoryRecord['healthStatus'],
    configType: 'sshd' as ServerConfigurationObservationRecord['configType'],
    configSnippet: 'PermitRootLogin no\nPasswordAuthentication no',
    servicesText: 'https:443:tcp:0.0.0.0\nssh:22:tcp:10.0.0.0/8',
    tlsProtocol: 'TLSv1.3',
    tlsExpiryDays: '90',
  });

  const [cloudForm, setCloudForm] = useState({
    importFormat: 'offline_json' as 'offline_json' | 'offline_csv',
    provenance: 'Authorized AWS/GCP Inventory Snapshot',
    provider: 'aws' as CloudAssetInventoryRecord['provider'],
    accountOrProject: 'prod-security-acct',
    region: 'us-east-1',
    resourceType: 'storage_bucket' as CloudAssetInventoryRecord['resourceType'],
    resourceName: 'audit-logs-archive',
    publicExposure: false,
    encryptionAtRest: 'enabled' as CloudAssetInventoryRecord['encryptionAtRest'],
    encryptionInTransit: 'enforced' as CloudAssetInventoryRecord['encryptionInTransit'],
    loggingEnabled: 'enabled' as CloudAssetInventoryRecord['loggingEnabled'],
    backupConfigured: 'configured' as CloudAssetInventoryRecord['backupConfigured'],
    iamPosture: 'least_privilege' as CloudAssetInventoryRecord['iamPosture'],
    csvContent:
      'provider,account_or_project,region,resource_type,resource_name,public_exposure,encryption_at_rest,encryption_in_transit,logging_enabled,backup_configured,iam_posture\naws,prod-acct,us-east-1,storage_bucket,telemetry-archive,false,enabled,enforced,enabled,configured,least_privilege',
    iamPolicyJson: '',
  });

  const [cntForm, setCntForm] = useState({
    imageName: 'em-gateway',
    imageTag: '2.4.1',
    imageDigestSha256: '',
    registrySource: 'registry.internal',
    provenanceStatus: 'signed_internal' as ContainerInventoryRecord['provenanceStatus'],
    baseOs: 'Debian 12 Slim',
    manifestType: 'dockerfile' as 'dockerfile' | 'docker_compose' | 'metadata_only',
    manifestContent: 'FROM node:22-bookworm-slim\nUSER node\nWORKDIR /app\nCOPY . .\nCMD ["node", "server.js"]',
    privilegedFlag: false,
    rootUserFlag: false,
    resourceLimitsConfigured: true,
    networkIsolationStatus: 'isolated_bridge' as ContainerConfigurationAssessmentRecord['networkIsolationStatus'],
    mountPathsText: '',
    packagesText: 'express@4.21.1\nhelmet@8.0.0',
  });

  const [vmForm, setVmForm] = useState({
    vmName: 'sec-bastion-vm01',
    hypervisor: 'kvm_qemu' as VirtualisationObservationRecord['hypervisor'],
    hostIdentifier: 'hv-rack-04',
    guestOs: 'Debian 12',
    vcpuCount: '4',
    memoryMb: '8192',
    storageGb: '120',
    isolationStatus: 'isolated' as VirtualisationObservationRecord['isolationStatus'],
    snapshotBackupConfigured: 'configured' as VirtualisationObservationRecord['snapshotBackupConfigured'],
    healthStatus: 'healthy' as VirtualisationObservationRecord['healthStatus'],
    provenance: 'Authorized Hypervisor Export',
  });

  const [iotForm, setIotForm] = useState({
    deviceName: 'lobby-env-sensor-02',
    deviceClass: 'sensor' as IotDeviceInventoryRecord['deviceClass'],
    manufacturer: 'Bosch',
    model: 'EnvNode-X2',
    firmwareVersion: '3.1.4',
    provenance: 'Authorized OT/IoT Registry',
    lifecycleStatus: 'supported' as IotDeviceInventoryRecord['lifecycleStatus'],
    networkSegment: 'vlan-iot-isolated',
    protocolsText: 'MQTT-TLS, HTTPS',
    networkExposureLevel: 'isolated_vlan' as IotSecurityAssessmentRecord['networkExposureLevel'],
    defaultConfigRisk: 'low' as IotSecurityAssessmentRecord['defaultConfigRisk'],
    authPosture: 'strong_mfa_or_cert' as IotSecurityAssessmentRecord['authPosture'],
    encryptionPosture: 'tls_or_encrypted' as IotSecurityAssessmentRecord['encryptionPosture'],
  });

  const [hwForm, setHwForm] = useState({
    systemName: 'edge-workstation-07',
    manufacturer: 'Lenovo',
    model: 'ThinkStation P3',
    serialNumber: 'SN-8834-1904',
    cpuArchitecture: 'x86_64',
    tpmAvailable: 'present_enabled' as HardwareSecurityObservationRecord['tpmAvailable'],
    tpmVersion: '2.0',
    secureBootState: 'enabled' as HardwareSecurityObservationRecord['secureBootState'],
    uefiMode: 'uefi_enforced' as HardwareSecurityObservationRecord['uefiMode'],
    iommuOrDmaProtection: 'requires_agent' as HardwareSecurityObservationRecord['iommuOrDmaProtection'],
    featuresText: 'AES-NI, SMEP, SMAP',
    provenance: 'Authorized Endpoint Hardware Audit',
    collectionMethod: 'authorized_evidence' as HardwareSecurityObservationRecord['collectionMethod'],
  });

  const [fwForm, setFwForm] = useState({
    componentName: 'UEFI System BIOS',
    vendor: 'Lenovo',
    version: 'M4AKT42A',
    releaseDate: '2025-11-12',
    expectedSha256: '',
    submittedSha256: '',
    firmwareBytesBase64: '',
    signatureStatus: 'signed_verified_metadata' as FirmwareInventoryRecord['signatureStatus'],
    provenance: 'Vendor Signed Capsule Metadata',
    lifecycleStatus: 'current' as FirmwareInventoryRecord['lifecycleStatus'],
  });
  const [lastFwInspect, setLastFwInspect] = useState<{
    detectedHeaderType: string;
    entropyBits: number | null;
    signatureMarkersDetected: string[];
    byteLength: number;
  } | null>(null);

  const [emForm, setEmForm] = useState({
    datasetName: 'Shielded-Chamber-Baseline-01',
    experimentDomain: 'rf_noise_baseline' as ElectromagneticResearchDatasetRecord['experimentDomain'],
    sensorOrInstrument: 'Keysight FieldFox N9915B',
    calibrationStatus: 'calibrated' as ElectromagneticResearchDatasetRecord['calibrationStatus'],
    instrumentModel: 'N9915B-Rev4',
    calibratedAt: '2026-09-01',
    uncertaintyMarginDb: '0.35',
    referenceStandard: 'NIST-Traceable IEEE 299 Benchmark',
    sampleRateHz: '1000000',
    provenance: 'Authorized Defensive EM Compliance Lab',
    methodologyDoc: 'Non-invasive ambient enclosure attenuation baseline measurement inside shielded chamber.',
    nonInvasiveConfirmed: true,
    samplesText: '-72.4, -71.9, -72.1, -72.8, -71.7, -72.0, -72.3, -71.8, -72.2, -72.5',
    baselineSamplesText: '-74.1, -74.0, -73.9, -74.2, -74.0',
  });

  const [healthForm, setHealthForm] = useState({
    sourceMode: 'local_runtime_os' as SystemHealthObservationRecord['sourceMode'],
    targetHost: 'prod-api-01',
    cpuUtilizationPct: '42.5',
    memoryTotalMb: '16384',
    memoryUsedMb: '7200',
    storageTotalGb: '500',
    storageUsedGb: '210',
    uptimeSeconds: '864000',
    errorMessage: '',
    historicalScoresText: '18, 20, 19, 22, 24',
    forecastHorizonDays: '14',
  });

  const [findingFilterDiv, setFindingFilterDiv] = useState<string>('ALL');
  const [findingFilterSev, setFindingFilterSev] = useState<string>('ALL');

  const canWrite = currentUser?.role === 'admin' || currentUser?.role === 'analyst';

  const loadWorkspace = useCallback(async () => {
    if (!currentUser || !hasAuthToken()) return;
    setLoading(true);
    try {
      const [ov, srv, cld, cnt, vm, iot, hw, em, rel, fnd, hist, rpt] = await Promise.all([
        api.getInfrastructureOverview(),
        api.listInfrastructureServers(),
        api.listCloudAssets(),
        api.listContainers(),
        api.listVirtualMachines(),
        api.listIotDevices(),
        api.listHardwareInventory(),
        api.listEmResearch(),
        api.listReliabilityHealth(),
        api.listInfrastructureFindings(
          findingFilterDiv !== 'ALL' ? Number(findingFilterDiv) : undefined,
          findingFilterSev,
        ),
        api.getInfrastructureHistory(60),
        api.getInfrastructureReport(),
      ]);
      setOverview(ov);
      setServers(srv.servers);
      setServerObservations(srv.observations);
      setCloudAssets(cld.assets);
      setCloudAssessments(cld.assessments);
      setCloudBoundary(cld.connectorBoundary);
      setContainers(cnt.containers);
      setContainerAssessments(cnt.assessments);
      setVirtualMachines(vm.virtualMachines);
      setIotDevices(iot.devices);
      setIotAssessments(iot.assessments);
      setHardwareObs(hw.hardwareObservations);
      setFirmwareList(hw.firmwareInventory);
      setEmDatasets(em.datasets);
      setEmAssessments(em.assessments);
      setHealthObs(rel.healthObservations);
      setReliabilityHistory(rel.reliabilityHistory);
      setFindings(fnd.findings);
      setHistoryData(hist);
      setReport(rpt.report);
    } catch (err) {
      setNotice({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Unable to load Infrastructure, IoT & Hardware Intelligence.',
      });
    } finally {
      setLoading(false);
    }
  }, [currentUser, findingFilterDiv, findingFilterSev]);

  useEffect(() => {
    loadWorkspace();
  }, [loadWorkspace]);

  const handleServerSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const exposedServices = srvForm.servicesText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((line) => {
          const [service, portStr, protocol, bindScope] = line.split(':');
          return {
            service: service || 'unknown',
            port: Number(portStr) || 443,
            protocol: protocol || 'tcp',
            bindScope: bindScope || '127.0.0.1',
          };
        });
      const res = await api.registerAndAssessServer({
        hostname: srvForm.hostname,
        environment: srvForm.environment,
        owner: srvForm.owner,
        osName: srvForm.osName,
        osVersion: srvForm.osVersion,
        architecture: srvForm.architecture,
        provenance: srvForm.provenance,
        collectionMethod: srvForm.collectionMethod,
        patchStatus: srvForm.patchStatus,
        tlsStatus: srvForm.tlsStatus,
        healthStatus: srvForm.healthStatus,
        configType: srvForm.configType,
        configSnippet: srvForm.configSnippet,
        exposedServices,
        tlsProtocol: srvForm.tlsProtocol || null,
        tlsExpiryDays: srvForm.tlsExpiryDays ? Number(srvForm.tlsExpiryDays) : null,
      });
      setNotice({
        kind: 'success',
        message: `Server "${res.server.hostname}" assessed cleanly (Score ${res.observation.baselineScore}/100, Evidence ${res.evidenceId}).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Server assessment failed.' });
    }
  };

  const handleCloudImport = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const res = await api.importAndAssessCloud({
        importFormat: cloudForm.importFormat,
        provenance: cloudForm.provenance,
        csvContent: cloudForm.importFormat === 'offline_csv' ? cloudForm.csvContent : undefined,
        iamPolicyJson: cloudForm.iamPolicyJson.trim() || undefined,
        assets:
          cloudForm.importFormat === 'offline_json'
            ? [
                {
                  provider: cloudForm.provider,
                  accountOrProject: cloudForm.accountOrProject,
                  region: cloudForm.region,
                  resourceType: cloudForm.resourceType,
                  resourceName: cloudForm.resourceName,
                  publicExposure: cloudForm.publicExposure,
                  encryptionAtRest: cloudForm.encryptionAtRest,
                  encryptionInTransit: cloudForm.encryptionInTransit,
                  loggingEnabled: cloudForm.loggingEnabled,
                  backupConfigured: cloudForm.backupConfigured,
                  iamPosture: cloudForm.iamPosture,
                },
              ]
            : undefined,
      });
      setNotice({
        kind: 'success',
        message: `Imported and assessed ${res.importedAssets.length} offline cloud asset(s) safely (${res.findings.length} finding(s), Evidence ${res.evidenceId}).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Cloud import failed.' });
    }
  };

  const handleContainerSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const packages = cntForm.packagesText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => {
          const [name, version] = l.split('@');
          return { name: name || l, version: version || 'unspecified' };
        });
      const mountPaths = cntForm.mountPathsText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const res = await api.registerAndAssessContainer({
        imageName: cntForm.imageName,
        imageTag: cntForm.imageTag,
        imageDigestSha256: cntForm.imageDigestSha256.trim() || null,
        registrySource: cntForm.registrySource,
        provenanceStatus: cntForm.provenanceStatus,
        baseOs: cntForm.baseOs,
        manifestType: cntForm.manifestType,
        manifestContent: cntForm.manifestContent,
        privilegedFlag: cntForm.privilegedFlag,
        rootUserFlag: cntForm.rootUserFlag,
        resourceLimitsConfigured: cntForm.resourceLimitsConfigured,
        networkIsolationStatus: cntForm.networkIsolationStatus,
        mountPaths,
        packages,
      });
      setNotice({
        kind: 'success',
        message: `Container "${res.container.imageName}:${res.container.imageTag}" inspected statically without execution (Score ${res.assessment.securityScore}/100).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Container assessment failed.' });
    }
  };

  const handleVmSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const res = await api.assessVirtualMachine({
        vmName: vmForm.vmName,
        hypervisor: vmForm.hypervisor,
        hostIdentifier: vmForm.hostIdentifier,
        guestOs: vmForm.guestOs,
        vcpuCount: vmForm.vcpuCount ? Number(vmForm.vcpuCount) : null,
        memoryMb: vmForm.memoryMb ? Number(vmForm.memoryMb) : null,
        storageGb: vmForm.storageGb ? Number(vmForm.storageGb) : null,
        isolationStatus: vmForm.isolationStatus,
        snapshotBackupConfigured: vmForm.snapshotBackupConfigured,
        healthStatus: vmForm.healthStatus,
        provenance: vmForm.provenance,
      });
      setNotice({
        kind: 'success',
        message: `Virtual machine "${res.observation.vmName}" posture recorded (Risk ${res.observation.riskScore}/100).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'VM assessment failed.' });
    }
  };

  const handleIotSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const communicationProtocols = iotForm.protocolsText
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const res = await api.registerAndAssessIotDevice({
        deviceName: iotForm.deviceName,
        deviceClass: iotForm.deviceClass,
        manufacturer: iotForm.manufacturer,
        model: iotForm.model,
        firmwareVersion: iotForm.firmwareVersion,
        provenance: iotForm.provenance,
        lifecycleStatus: iotForm.lifecycleStatus,
        networkSegment: iotForm.networkSegment,
        communicationProtocols: communicationProtocols.length ? communicationProtocols : ['HTTPS'],
        networkExposureLevel: iotForm.networkExposureLevel,
        defaultConfigRisk: iotForm.defaultConfigRisk,
        authPosture: iotForm.authPosture,
        encryptionPosture: iotForm.encryptionPosture,
      });
      setNotice({
        kind: 'success',
        message: `IoT device "${res.device.deviceName}" assessed passively (Risk ${res.assessment.overallRiskScore}/100).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'IoT assessment failed.' });
    }
  };

  const handleHardwareSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const res = await api.recordHardwareObservation({
        systemName: hwForm.systemName,
        manufacturer: hwForm.manufacturer,
        model: hwForm.model,
        serialNumber: hwForm.serialNumber,
        cpuArchitecture: hwForm.cpuArchitecture,
        tpmAvailable: hwForm.tpmAvailable,
        tpmVersion: hwForm.tpmVersion || null,
        secureBootState: hwForm.secureBootState,
        uefiMode: hwForm.uefiMode,
        iommuOrDmaProtection: hwForm.iommuOrDmaProtection,
        hardwareFeatures: hwForm.featuresText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        provenance: hwForm.provenance,
        collectionMethod: hwForm.collectionMethod,
      });
      setNotice({
        kind: 'success',
        message: `Hardware observation "${res.observation.systemName}" saved (Serial redacted as ${res.observation.serialRedacted}).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Hardware observation failed.' });
    }
  };

  const handleFirmwareFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 1_048_576) {
      setNotice({ kind: 'error', message: 'Firmware file exceeds 1 MiB bounded static inspection limit.' });
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    setFwForm((prev) => ({
      ...prev,
      firmwareBytesBase64: uint8ToBase64(buf),
    }));
    setNotice({ kind: 'info', message: `Loaded ${file.name} (${file.size} bytes) for non-executing SHA-256 & header inspection.` });
  };

  const handleFirmwareSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const res = await api.inspectFirmware({
        componentName: fwForm.componentName,
        vendor: fwForm.vendor,
        version: fwForm.version,
        releaseDate: fwForm.releaseDate || null,
        expectedSha256: fwForm.expectedSha256.trim() || null,
        submittedSha256: fwForm.submittedSha256.trim() || null,
        firmwareBytesBase64: fwForm.firmwareBytesBase64.trim() || undefined,
        signatureStatus: fwForm.signatureStatus,
        provenance: fwForm.provenance,
        lifecycleStatus: fwForm.lifecycleStatus,
      });
      setLastFwInspect({
        detectedHeaderType: res.inspectionDetails.detectedHeaderType,
        entropyBits: res.inspectionDetails.entropyBits,
        signatureMarkersDetected: res.inspectionDetails.signatureMarkersDetected,
        byteLength: res.inspectionDetails.byteLength,
      });
      setNotice({
        kind: 'success',
        message: `Firmware "${res.firmware.componentName}" verified (${res.firmware.integrityStatus}, never flashed/executed).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Firmware inspection failed.' });
    }
  };

  const handleEmSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const samples = emForm.samplesText
        .split(/[\s,]+/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isFinite(n));
      const baselineSamples = emForm.baselineSamplesText
        .split(/[\s,]+/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isFinite(n));
      const res = await api.registerAndAnalyzeEmDataset({
        datasetName: emForm.datasetName,
        experimentDomain: emForm.experimentDomain,
        sensorOrInstrument: emForm.sensorOrInstrument,
        calibrationStatus: emForm.calibrationStatus,
        instrumentModel: emForm.instrumentModel,
        calibratedAt: emForm.calibratedAt || null,
        uncertaintyMarginDb: emForm.uncertaintyMarginDb ? Number(emForm.uncertaintyMarginDb) : null,
        referenceStandard: emForm.referenceStandard,
        sampleRateHz: emForm.sampleRateHz ? Number(emForm.sampleRateHz) : null,
        provenance: emForm.provenance,
        methodologyDoc: emForm.methodologyDoc,
        nonInvasiveConfirmed: emForm.nonInvasiveConfirmed,
        samples,
        baselineSamples: baselineSamples.length >= 3 ? baselineSamples : undefined,
      });
      setNotice({
        kind: 'success',
        message: `Research dataset "${res.dataset.datasetName}" analyzed (Quality ${res.qualityAssessment.qualityScore}/100, Risk: ${res.qualityAssessment.researchRiskClassification}).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'EM research submission rejected.' });
    }
  };

  const handleCollectLocalHealth = async () => {
    setNotice(null);
    try {
      const hist = healthForm.historicalScoresText
        .split(/[\s,]+/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isFinite(n) && n >= 0 && n <= 100);
      const res = await api.collectAndEvaluateHealth({
        sourceMode: 'local_runtime_os',
        errorMessage: healthForm.errorMessage.trim() || null,
        historicalReliabilityScores: hist.length >= 2 ? hist : undefined,
        forecastHorizonDays: Number(healthForm.forecastHorizonDays) || 14,
      });
      setNotice({
        kind: 'success',
        message: `Collected local host telemetry for ${res.healthObservation.targetHost} (Health ${res.healthObservation.healthScore}/100).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'System telemetry collection failed.' });
    }
  };

  const handleSubmitAuthorizedHealth = async (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      const hist = healthForm.historicalScoresText
        .split(/[\s,]+/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isFinite(n) && n >= 0 && n <= 100);
      const res = await api.collectAndEvaluateHealth({
        sourceMode: 'authorized_submission',
        targetHost: healthForm.targetHost,
        cpuUtilizationPct: healthForm.cpuUtilizationPct ? Number(healthForm.cpuUtilizationPct) : null,
        memoryTotalMb: healthForm.memoryTotalMb ? Number(healthForm.memoryTotalMb) : null,
        memoryUsedMb: healthForm.memoryUsedMb ? Number(healthForm.memoryUsedMb) : null,
        storageTotalGb: healthForm.storageTotalGb ? Number(healthForm.storageTotalGb) : null,
        storageUsedGb: healthForm.storageUsedGb ? Number(healthForm.storageUsedGb) : null,
        uptimeSeconds: healthForm.uptimeSeconds ? Number(healthForm.uptimeSeconds) : null,
        errorMessage: healthForm.errorMessage.trim() || null,
        historicalReliabilityScores: hist.length >= 2 ? hist : undefined,
        forecastHorizonDays: Number(healthForm.forecastHorizonDays) || 14,
      });
      setNotice({
        kind: 'success',
        message: `Authorized host health evaluated for ${res.healthObservation.targetHost} (Health ${res.healthObservation.healthScore}/100).`,
      });
      await Promise.all([loadWorkspace(), onRefreshData()]);
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Authorized telemetry failed.' });
    }
  };

  const handleFindingStatusChange = async (id: string, verificationStatus: VerificationStatus) => {
    try {
      await api.updateInfrastructureFindingStatus(id, verificationStatus);
      await loadWorkspace();
    } catch (err) {
      setNotice({ kind: 'error', message: err instanceof Error ? err.message : 'Failed to update finding status.' });
    }
  };

  if (!currentUser) {
    return (
      <Panel
        title="Infrastructure, Cloud, IoT, Hardware & Reliability Intelligence"
        subtitle="Phase 9 · Divisions 13–16 & 37–39 · Authenticated RBAC workspace"
      >
        <EmptyState
          title="Operator Authentication Required"
          description="Sign in as an authenticated operator to inspect servers, offline cloud exports, non-executing containers, virtualisation, IoT, hardware/firmware trust, defensive research governance, and host diagnostics."
          action={
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
            >
              <Lock className="h-3.5 w-3.5" /> Sign In to Continue
            </button>
          }
        />
      </Panel>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div>
          <h1 className="font-display text-xl font-bold tracking-tight text-slate-100">
            Advanced Infrastructure, IoT &amp; Hardware Intelligence
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Divisions 13–16 &amp; 37–39 · Server, Cloud, Container, VM, IoT, Hardware/Firmware, Defensive EM Research &amp; System Reliability
          </p>
        </div>
        <button
          type="button"
          onClick={() => loadWorkspace()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0F1624] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      {notice && <StatusNotice kind={notice.kind} message={notice.message} />}

      <nav aria-label="Infrastructure workspace tabs" className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-3">
        {INFRASTRUCTURE_TABS.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                  : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200 border border-transparent'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </nav>

      {/* TAB 1: INFRASTRUCTURE OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6">
            {[
              { label: 'Servers', value: overview?.counts.servers ?? 0, icon: <Server className="h-4 w-4 text-cyan-400" /> },
              { label: 'Cloud Assets', value: overview?.counts.cloudAssets ?? 0, icon: <Cloud className="h-4 w-4 text-cyan-400" /> },
              { label: 'Containers', value: overview?.counts.containers ?? 0, icon: <Container className="h-4 w-4 text-cyan-400" /> },
              { label: 'Virtual Machines', value: overview?.counts.virtualMachines ?? 0, icon: <HardDrive className="h-4 w-4 text-cyan-400" /> },
              { label: 'IoT Devices', value: overview?.counts.iotDevices ?? 0, icon: <Wifi className="h-4 w-4 text-cyan-400" /> },
              { label: 'Firmware & Hardware', value: (overview?.counts.firmwareItems ?? 0) + (overview?.counts.hardwareObservations ?? 0), icon: <Cpu className="h-4 w-4 text-cyan-400" /> },
              { label: 'EM Datasets', value: overview?.counts.emDatasets ?? 0, icon: <Radio className="h-4 w-4 text-cyan-400" /> },
              { label: 'Health Snapshots', value: overview?.counts.systemHealthObservations ?? 0, icon: <Activity className="h-4 w-4 text-cyan-400" /> },
              { label: 'Open Findings', value: overview?.counts.openFindings ?? 0, icon: <ShieldCheck className="h-4 w-4 text-amber-400" /> },
              { label: 'Critical / High', value: overview?.counts.criticalAndHighFindings ?? 0, icon: <ShieldCheck className="h-4 w-4 text-rose-400" /> },
              { label: 'Reliability Runs', value: overview?.counts.reliabilityRecords ?? 0, icon: <Activity className="h-4 w-4 text-emerald-400" /> },
              { label: 'Verified Boundaries', value: 7, icon: <Lock className="h-4 w-4 text-emerald-400" /> },
            ].map((kpi) => (
              <div key={kpi.label} className="rounded-xl border border-slate-800 bg-[#0F1624] p-3.5">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>{kpi.label}</span>
                  {kpi.icon}
                </div>
                <p className="mt-2 font-mono text-2xl font-semibold text-slate-100 tabular-nums">{kpi.value}</p>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Panel title="Division Coverage (Divisions 13–16 & 37–39)" subtitle="Accurate operational, partial, agent-required, and unavailable states">
              <div className="divide-y divide-slate-800/80 text-xs">
                {(overview?.divisionCoverage ?? []).map((div) => (
                  <div key={div.divisionId} className="flex items-center justify-between py-2.5">
                    <div>
                      <span className="font-mono text-cyan-300 mr-2">{div.code}</span>
                      <span className="font-medium text-slate-200">{div.name}</span>
                    </div>
                    <div className="flex items-center gap-4 tabular-nums">
                      <span className="text-slate-400">{div.openFindings} open</span>
                      <span className={div.status === 'OPERATIONAL' ? 'text-emerald-400 font-medium' : 'text-cyan-300 font-medium'}>
                        {div.status}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </Panel>

            <Panel title="Reasoning Engine Correlations & Capability Boundaries" subtitle="Separating confirmed technical observations from agent-dependent limitations">
              <div className="space-y-3 text-xs">
                {(overview?.correlations ?? []).length === 0 ? (
                  <p className="text-slate-400">No cross-infrastructure risk correlations triggered yet.</p>
                ) : (
                  overview!.correlations.map((c, idx) => (
                    <div key={idx} className="rounded-lg border border-slate-800 bg-[#090D16] p-3 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-cyan-300">{c.evidenceBasis}</span>
                        <ConfidenceText confidence={c.confidence} score={c.confidenceScore} />
                      </div>
                      <p className="text-slate-200">{c.statement}</p>
                      <p className="text-slate-400">Limitation: {c.limitations}</p>
                    </div>
                  ))
                )}
                <div className="rounded-lg border border-slate-800/90 bg-[#0B111D] p-3">
                  <p className="font-semibold text-slate-200 mb-1.5">Active Safeguards &amp; Boundaries</p>
                  <ul className="list-disc pl-4 space-y-1 text-slate-400">
                    {(overview?.capabilityBoundaries ?? []).map((b) => (
                      <li key={b}>{b}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 2: SERVER INTELLIGENCE */}
      {activeTab === 'server-intelligence' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Register & Assess Server" subtitle="Division 13 · OS/patch/TLS posture, service bindings & SSHD/Nginx rules">
              <form onSubmit={handleServerSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Hostname</label>
                    <input value={srvForm.hostname} onChange={(e) => setSrvForm({ ...srvForm, hostname: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Environment</label>
                    <input value={srvForm.environment} onChange={(e) => setSrvForm({ ...srvForm, environment: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">OS Name</label>
                    <input value={srvForm.osName} onChange={(e) => setSrvForm({ ...srvForm, osName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">OS Version</label>
                    <input value={srvForm.osVersion} onChange={(e) => setSrvForm({ ...srvForm, osVersion: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Patch Status</label>
                    <select value={srvForm.patchStatus} onChange={(e) => setSrvForm({ ...srvForm, patchStatus: e.target.value as ServerInventoryRecord['patchStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="up_to_date">up_to_date</option>
                      <option value="updates_pending">updates_pending</option>
                      <option value="end_of_life">end_of_life</option>
                      <option value="unknown">unknown</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">TLS Status</label>
                    <select value={srvForm.tlsStatus} onChange={(e) => setSrvForm({ ...srvForm, tlsStatus: e.target.value as ServerInventoryRecord['tlsStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="strong">strong</option>
                      <option value="weak_or_expiring">weak_or_expiring</option>
                      <option value="absent">absent</option>
                      <option value="unknown">unknown</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Config Type</label>
                    <select value={srvForm.configType} onChange={(e) => setSrvForm({ ...srvForm, configType: e.target.value as ServerConfigurationObservationRecord['configType'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="sshd">sshd_config</option>
                      <option value="nginx">nginx.conf</option>
                      <option value="baseline_profile">baseline_profile</option>
                      <option value="tls_profile">tls_profile</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Collection Method</label>
                    <select value={srvForm.collectionMethod} onChange={(e) => setSrvForm({ ...srvForm, collectionMethod: e.target.value as ServerInventoryRecord['collectionMethod'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="authorized_evidence">authorized_evidence</option>
                      <option value="local_host_runtime">local_host_runtime</option>
                      <option value="local_agent">local_agent</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Exposed Services (service:port:proto:bindScope per line)</label>
                  <textarea rows={2} value={srvForm.servicesText} onChange={(e) => setSrvForm({ ...srvForm, servicesText: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Configuration Snippet (SSHD / Nginx)</label>
                  <textarea rows={3} value={srvForm.configSnippet} onChange={(e) => setSrvForm({ ...srvForm, configSnippet: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Assess Server Security
                </button>
              </form>
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel title={`Registered Servers & Observations (${servers.length})`} subtitle="Live OS sysctl & CIS benchmarks marked REQUIRES_AGENT unless paired">
              {servers.length === 0 ? (
                <EmptyState title="No Servers Registered" description="Register an authorised server or paste SSHD/Nginx configuration evidence to generate a baseline posture assessment." />
              ) : (
                <div className="space-y-3 text-xs">
                  {servers.map((s) => {
                    const obs = serverObservations.find((o) => o.serverId === s.id);
                    return (
                      <div key={s.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="font-mono text-cyan-300 mr-2">{s.id}</span>
                            <span className="font-semibold text-slate-100">{s.hostname}</span>
                            <span className="ml-2 text-slate-400">· {s.osName} {s.osVersion} ({s.environment})</span>
                          </div>
                          <span className="font-mono font-semibold text-slate-200 tabular-nums">
                            Score: {obs ? `${obs.baselineScore}/100` : '—'}
                          </span>
                        </div>
                        <p className="text-slate-400">
                          Patch: <span className="text-slate-200">{s.patchStatus}</span> · TLS: <span className="text-slate-200">{s.tlsStatus}</span> · Auth Posture: <span className="text-slate-200">{obs?.authPosture ?? 'pending'}</span>
                        </p>
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 3: CLOUD SECURITY */}
      {activeTab === 'cloud-security' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Offline Cloud Inventory Import & Posture Check" subtitle="Division 14 · Offline JSON/CSV & IAM JSON only; no live cloud credential access">
              {cloudBoundary && <div className="mb-3"><StatusNotice kind="info" message={cloudBoundary} /></div>}
              <form onSubmit={handleCloudImport} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Import Format</label>
                    <select value={cloudForm.importFormat} onChange={(e) => setCloudForm({ ...cloudForm, importFormat: e.target.value as 'offline_json' | 'offline_csv' })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="offline_json">Structured Asset Record</option>
                      <option value="offline_csv">Offline CSV Export</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Provenance</label>
                    <input value={cloudForm.provenance} onChange={(e) => setCloudForm({ ...cloudForm, provenance: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                </div>

                {cloudForm.importFormat === 'offline_csv' ? (
                  <div>
                    <label className="block text-slate-300 mb-1">CSV Export Content</label>
                    <textarea rows={5} value={cloudForm.csvContent} onChange={(e) => setCloudForm({ ...cloudForm, csvContent: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                  </div>
                ) : (
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-slate-300 mb-1">Provider</label>
                      <select value={cloudForm.provider} onChange={(e) => setCloudForm({ ...cloudForm, provider: e.target.value as CloudAssetInventoryRecord['provider'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                        <option value="aws">AWS</option>
                        <option value="gcp">GCP</option>
                        <option value="azure">Azure</option>
                        <option value="private_cloud">Private Cloud</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-slate-300 mb-1">Resource Type</label>
                      <select value={cloudForm.resourceType} onChange={(e) => setCloudForm({ ...cloudForm, resourceType: e.target.value as CloudAssetInventoryRecord['resourceType'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                        <option value="storage_bucket">storage_bucket</option>
                        <option value="compute_instance">compute_instance</option>
                        <option value="network_acl">network_acl</option>
                        <option value="iam_role">iam_role</option>
                        <option value="database">database</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-slate-300 mb-1">Resource Name</label>
                      <input value={cloudForm.resourceName} onChange={(e) => setCloudForm({ ...cloudForm, resourceName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                    </div>
                    <div>
                      <label className="block text-slate-300 mb-1">IAM Posture</label>
                      <select value={cloudForm.iamPosture} onChange={(e) => setCloudForm({ ...cloudForm, iamPosture: e.target.value as CloudAssetInventoryRecord['iamPosture'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                        <option value="least_privilege">least_privilege</option>
                        <option value="permissive">permissive</option>
                        <option value="wildcard_risk">wildcard_risk</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-slate-300 mb-1">Encryption at Rest</label>
                      <select value={cloudForm.encryptionAtRest} onChange={(e) => setCloudForm({ ...cloudForm, encryptionAtRest: e.target.value as CloudAssetInventoryRecord['encryptionAtRest'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                        <option value="enabled">enabled</option>
                        <option value="disabled">disabled</option>
                        <option value="unknown">unknown</option>
                      </select>
                    </div>
                    <div className="flex items-center gap-2 pt-5">
                      <input id="cloud-pub" type="checkbox" checked={cloudForm.publicExposure} onChange={(e) => setCloudForm({ ...cloudForm, publicExposure: e.target.checked })} />
                      <label htmlFor="cloud-pub" className="text-slate-200">Public Exposure Enabled</label>
                    </div>
                  </div>
                )}

                <div>
                  <label className="block text-slate-300 mb-1">Optional IAM Policy JSON</label>
                  <textarea rows={2} value={cloudForm.iamPolicyJson} onChange={(e) => setCloudForm({ ...cloudForm, iamPolicyJson: e.target.value })} placeholder='{"Statement":[{"Action":"*","Resource":"*"}]}' className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>

                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Import &amp; Assess Cloud Posture
                </button>
              </form>
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel title={`Offline Cloud Assets (${cloudAssets.length})`} subtitle="Storage, network, IAM, encryption, logging, backup & exposure status">
              {cloudAssets.length === 0 ? (
                <EmptyState title="No Cloud Exports Imported" description="Import an authorised offline JSON/CSV cloud posture snapshot to evaluate encryption, logging, IAM, and public exposure." />
              ) : (
                <div className="space-y-3 text-xs">
                  {cloudAssets.map((a) => {
                    const asm = cloudAssessments.find((x) => x.cloudAssetId === a.id);
                    return (
                      <div key={a.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="font-mono text-cyan-300 mr-2">{a.provider.toUpperCase()}</span>
                            <span className="font-semibold text-slate-100">{a.resourceName}</span>
                            <span className="ml-2 text-slate-400">({a.resourceType} · {a.region})</span>
                          </div>
                          <span className="font-mono font-semibold text-slate-200 tabular-nums">
                            Compliance: {asm ? `${asm.complianceScore}/100` : '—'}
                          </span>
                        </div>
                        <p className="text-slate-400">
                          Public: <span className={a.publicExposure ? 'text-rose-400 font-medium' : 'text-emerald-400'}>{String(a.publicExposure)}</span> · Rest Enc: {a.encryptionAtRest} · Logging: {a.loggingEnabled} · IAM: {a.iamPosture}
                        </p>
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 4: CONTAINER SECURITY */}
      {activeTab === 'container-security' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Static Container & Image Review" subtitle="Division 15 · Strictly non-executing manifest, digest, secret & SBOM check">
              <form onSubmit={handleContainerSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Image Name</label>
                    <input value={cntForm.imageName} onChange={(e) => setCntForm({ ...cntForm, imageName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Tag</label>
                    <input value={cntForm.imageTag} onChange={(e) => setCntForm({ ...cntForm, imageTag: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Manifest Type</label>
                    <select value={cntForm.manifestType} onChange={(e) => setCntForm({ ...cntForm, manifestType: e.target.value as 'dockerfile' | 'docker_compose' | 'metadata_only' })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="dockerfile">Dockerfile</option>
                      <option value="docker_compose">docker-compose.yml</option>
                      <option value="metadata_only">Metadata Only</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Provenance</label>
                    <select value={cntForm.provenanceStatus} onChange={(e) => setCntForm({ ...cntForm, provenanceStatus: e.target.value as ContainerInventoryRecord['provenanceStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="signed_internal">signed_internal</option>
                      <option value="verified_registry">verified_registry</option>
                      <option value="local_manifest">local_manifest</option>
                      <option value="unverified_external">unverified_external</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Image SHA-256 Digest (optional)</label>
                  <input value={cntForm.imageDigestSha256} onChange={(e) => setCntForm({ ...cntForm, imageDigestSha256: e.target.value })} placeholder="sha256:..." className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Dockerfile / Compose Content</label>
                  <textarea rows={4} value={cntForm.manifestContent} onChange={(e) => setCntForm({ ...cntForm, manifestContent: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Declared SBOM Packages (name@version per line)</label>
                  <textarea rows={2} value={cntForm.packagesText} onChange={(e) => setCntForm({ ...cntForm, packagesText: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>
                <div className="flex flex-wrap gap-4">
                  <label className="flex items-center gap-1.5 text-slate-300">
                    <input type="checkbox" checked={cntForm.privilegedFlag} onChange={(e) => setCntForm({ ...cntForm, privilegedFlag: e.target.checked })} /> Privileged
                  </label>
                  <label className="flex items-center gap-1.5 text-slate-300">
                    <input type="checkbox" checked={cntForm.resourceLimitsConfigured} onChange={(e) => setCntForm({ ...cntForm, resourceLimitsConfigured: e.target.checked })} /> Resource Limits
                  </label>
                </div>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Run Non-Executing Container Review
                </button>
              </form>
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel title={`Container Inventory & Assessments (${containers.length})`} subtitle="Secret patterns redacted · Untrusted images never executed">
              {containers.length === 0 ? (
                <EmptyState title="No Container Reviews Yet" description="Submit a Dockerfile, Compose snippet, or image digest/SBOM for static security analysis." />
              ) : (
                <div className="space-y-3 text-xs">
                  {containers.map((c) => {
                    const asm = containerAssessments.find((a) => a.containerId === c.id);
                    return (
                      <div key={c.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="font-mono text-cyan-300 mr-2">{c.id}</span>
                            <span className="font-semibold text-slate-100">{c.imageName}:{c.imageTag}</span>
                          </div>
                          <span className="font-mono font-semibold text-slate-200 tabular-nums">
                            Score: {asm ? `${asm.securityScore}/100` : '—'}
                          </span>
                        </div>
                        <p className="text-slate-400">
                          Privilege: <span className="text-slate-200">{asm?.privilegeStatus}</span> · Isolation: {asm?.networkIsolationStatus} · Secret Mount: {asm?.secretMountRisk}
                        </p>
                        <p className="text-emerald-400/90">{c.executionBlockedNote}</p>
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 5: VIRTUALISATION INTELLIGENCE */}
      {activeTab === 'virtualisation-intelligence' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Assess Virtual Machine Posture" subtitle="Division 15 · Hypervisor isolation, resource allocation & snapshot readiness">
              <form onSubmit={handleVmSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">VM Name</label>
                    <input value={vmForm.vmName} onChange={(e) => setVmForm({ ...vmForm, vmName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Hypervisor</label>
                    <select value={vmForm.hypervisor} onChange={(e) => setVmForm({ ...vmForm, hypervisor: e.target.value as VirtualisationObservationRecord['hypervisor'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="kvm_qemu">KVM / QEMU</option>
                      <option value="vmware_esxi">VMware ESXi</option>
                      <option value="hyperv">Microsoft Hyper-V</option>
                      <option value="proxmox">Proxmox VE</option>
                      <option value="xen">Xen</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Host Identifier</label>
                    <input value={vmForm.hostIdentifier} onChange={(e) => setVmForm({ ...vmForm, hostIdentifier: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Guest OS</label>
                    <input value={vmForm.guestOs} onChange={(e) => setVmForm({ ...vmForm, guestOs: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Isolation Status</label>
                    <select value={vmForm.isolationStatus} onChange={(e) => setVmForm({ ...vmForm, isolationStatus: e.target.value as VirtualisationObservationRecord['isolationStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="isolated">isolated</option>
                      <option value="shared_host_risk">shared_host_risk</option>
                      <option value="nested_or_passthrough_review">nested_or_passthrough_review</option>
                      <option value="unknown">unknown</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Snapshot Backup</label>
                    <select value={vmForm.snapshotBackupConfigured} onChange={(e) => setVmForm({ ...vmForm, snapshotBackupConfigured: e.target.value as VirtualisationObservationRecord['snapshotBackupConfigured'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="configured">configured</option>
                      <option value="unconfigured">unconfigured</option>
                      <option value="unknown">unknown</option>
                    </select>
                  </div>
                </div>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Assess VM Isolation &amp; Health
                </button>
              </form>
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel title={`Virtual Machine Inventory (${virtualMachines.length})`} subtitle="Metadata-based assessment; guest images are never booted">
              {virtualMachines.length === 0 ? (
                <EmptyState title="No Virtual Machines Assessed" description="Submit VM and hypervisor metadata to evaluate isolation, resource limits, and snapshot readiness." />
              ) : (
                <div className="space-y-3 text-xs">
                  {virtualMachines.map((vm) => (
                    <div key={vm.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-100">{vm.vmName} · <span className="text-cyan-300">{vm.hypervisor}</span></span>
                        <span className="font-mono text-slate-200 tabular-nums">Risk: {vm.riskScore}/100</span>
                      </div>
                      <p className="text-slate-400">
                        Host: {vm.hostIdentifier} · Guest: {vm.guestOs} · Isolation: {vm.isolationStatus} · Backups: {vm.snapshotBackupConfigured}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 6 & 7: IOT DEVICE INVENTORY & ASSESSMENT */}
      {(activeTab === 'iot-inventory' || activeTab === 'iot-assessment') && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Authorised IoT Device Registration & Passive Assessment" subtitle="Division 16 · Never exploits, probes, or modifies connected devices">
              <form onSubmit={handleIotSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Device Name</label>
                    <input value={iotForm.deviceName} onChange={(e) => setIotForm({ ...iotForm, deviceName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Class</label>
                    <select value={iotForm.deviceClass} onChange={(e) => setIotForm({ ...iotForm, deviceClass: e.target.value as IotDeviceInventoryRecord['deviceClass'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="sensor">sensor</option>
                      <option value="camera">camera</option>
                      <option value="gateway_router">gateway_router</option>
                      <option value="industrial_plc">industrial_plc</option>
                      <option value="medical_iot">medical_iot</option>
                      <option value="smart_appliance">smart_appliance</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Manufacturer</label>
                    <input value={iotForm.manufacturer} onChange={(e) => setIotForm({ ...iotForm, manufacturer: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Firmware Version</label>
                    <input value={iotForm.firmwareVersion} onChange={(e) => setIotForm({ ...iotForm, firmwareVersion: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Network Exposure</label>
                    <select value={iotForm.networkExposureLevel} onChange={(e) => setIotForm({ ...iotForm, networkExposureLevel: e.target.value as IotSecurityAssessmentRecord['networkExposureLevel'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="isolated_vlan">isolated_vlan</option>
                      <option value="internal_flat_lan">internal_flat_lan</option>
                      <option value="internet_exposed">internet_exposed</option>
                      <option value="unknown">unknown</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Encryption Posture</label>
                    <select value={iotForm.encryptionPosture} onChange={(e) => setIotForm({ ...iotForm, encryptionPosture: e.target.value as IotSecurityAssessmentRecord['encryptionPosture'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="tls_or_encrypted">tls_or_encrypted</option>
                      <option value="mixed_cleartext">mixed_cleartext</option>
                      <option value="unencrypted_cleartext">unencrypted_cleartext</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Auth Posture</label>
                    <select value={iotForm.authPosture} onChange={(e) => setIotForm({ ...iotForm, authPosture: e.target.value as IotSecurityAssessmentRecord['authPosture'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="strong_mfa_or_cert">strong_mfa_or_cert</option>
                      <option value="password_only">password_only</option>
                      <option value="weak_or_none">weak_or_none</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Lifecycle Status</label>
                    <select value={iotForm.lifecycleStatus} onChange={(e) => setIotForm({ ...iotForm, lifecycleStatus: e.target.value as IotDeviceInventoryRecord['lifecycleStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="supported">supported</option>
                      <option value="security_updates_only">security_updates_only</option>
                      <option value="end_of_support">end_of_support</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Protocols (comma-separated, e.g. MQTT-TLS, HTTPS, Telnet)</label>
                  <input value={iotForm.protocolsText} onChange={(e) => setIotForm({ ...iotForm, protocolsText: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                </div>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Register &amp; Assess IoT Device
                </button>
              </form>
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel
              title={activeTab === 'iot-inventory' ? `IoT Device Inventory (${iotDevices.length})` : `IoT Security Assessments (${iotAssessments.length})`}
              subtitle="Passive segmentation, protocol encryption & lifecycle monitoring · BLE radio audit marked UNAVAILABLE"
            >
              {iotDevices.length === 0 ? (
                <EmptyState title="No IoT Devices Recorded" description="Register an authorised IoT or OT endpoint to track firmware provenance, network segment isolation, and protocol risks." />
              ) : (
                <div className="space-y-3 text-xs">
                  {iotDevices.map((d) => {
                    const asm = iotAssessments.find((a) => a.iotDeviceId === d.id);
                    return (
                      <div key={d.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <span className="font-mono text-cyan-300 mr-2">{d.id}</span>
                            <span className="font-semibold text-slate-100">{d.deviceName}</span>
                            <span className="ml-2 text-slate-400">· {d.manufacturer} {d.model} (fw {d.firmwareVersion})</span>
                          </div>
                          <span className="font-mono text-slate-200 tabular-nums">
                            Risk: {asm ? `${asm.overallRiskScore}/100` : '—'}
                          </span>
                        </div>
                        <p className="text-slate-400">
                          Segment: {d.networkSegment} · Protocols: {d.communicationProtocols.join(', ')} · Lifecycle: {d.lifecycleStatus}
                        </p>
                        {asm && (
                          <p className="text-slate-300">
                            Exposure: {asm.networkExposureLevel} · Auth: {asm.authPosture} · Encryption: {asm.encryptionPosture}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 8 & 10: HARDWARE INVENTORY & SECURE BOOT TRUST */}
      {(activeTab === 'hardware-inventory' || activeTab === 'secure-boot-trust') && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Record Hardware, TPM & Secure Boot Evidence" subtitle="Division 37 · Serial redacted · Live UEFI/IOMMU marked agent/unavailable when unobserved">
              <form onSubmit={handleHardwareSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">System Name</label>
                    <input value={hwForm.systemName} onChange={(e) => setHwForm({ ...hwForm, systemName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Architecture</label>
                    <input value={hwForm.cpuArchitecture} onChange={(e) => setHwForm({ ...hwForm, cpuArchitecture: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Manufacturer</label>
                    <input value={hwForm.manufacturer} onChange={(e) => setHwForm({ ...hwForm, manufacturer: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Serial (Auto-Redacted)</label>
                    <input value={hwForm.serialNumber} onChange={(e) => setHwForm({ ...hwForm, serialNumber: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">TPM Status</label>
                    <select value={hwForm.tpmAvailable} onChange={(e) => setHwForm({ ...hwForm, tpmAvailable: e.target.value as HardwareSecurityObservationRecord['tpmAvailable'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="present_enabled">present_enabled</option>
                      <option value="present_disabled">present_disabled</option>
                      <option value="absent">absent</option>
                      <option value="unavailable">unavailable</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Secure Boot</label>
                    <select value={hwForm.secureBootState} onChange={(e) => setHwForm({ ...hwForm, secureBootState: e.target.value as HardwareSecurityObservationRecord['secureBootState'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="enabled">enabled</option>
                      <option value="disabled">disabled</option>
                      <option value="unsupported">unsupported</option>
                      <option value="unavailable">unavailable</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">UEFI Mode</label>
                    <select value={hwForm.uefiMode} onChange={(e) => setHwForm({ ...hwForm, uefiMode: e.target.value as HardwareSecurityObservationRecord['uefiMode'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="uefi_enforced">uefi_enforced</option>
                      <option value="legacy_bios">legacy_bios</option>
                      <option value="unavailable">unavailable</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">IOMMU / DMA Protection</label>
                    <select value={hwForm.iommuOrDmaProtection} onChange={(e) => setHwForm({ ...hwForm, iommuOrDmaProtection: e.target.value as HardwareSecurityObservationRecord['iommuOrDmaProtection'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="requires_agent">requires_agent</option>
                      <option value="enabled">enabled</option>
                      <option value="disabled">disabled</option>
                      <option value="unavailable">unavailable</option>
                    </select>
                  </div>
                </div>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Save Hardware &amp; Trust Observation
                </button>
              </form>
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel
              title={activeTab === 'hardware-inventory' ? `Hardware Inventory (${hardwareObs.length})` : `Secure Boot, TPM & Hardware Trust (${hardwareObs.length})`}
              subtitle="Live PCIe DMA / NVRAM inspection requires local companion agent"
            >
              {hardwareObs.length === 0 ? (
                <EmptyState title="No Hardware Observations Recorded" description="Record hardware inventory, TPM 2.0, Secure Boot, and UEFI posture evidence." />
              ) : (
                <div className="space-y-3 text-xs">
                  {hardwareObs.map((h) => (
                    <div key={h.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-100">{h.systemName} · {h.manufacturer} {h.model}</span>
                        <span className="font-mono text-slate-200 tabular-nums">Risk: {h.riskScore}/100</span>
                      </div>
                      <p className="text-slate-400 font-mono">
                        Serial: {h.serialRedacted} · Arch: {h.cpuArchitecture} · TPM: {h.tpmAvailable} ({h.tpmVersion ?? 'n/a'}) · Secure Boot: {h.secureBootState} · UEFI: {h.uefiMode} · IOMMU: {h.iommuOrDmaProtection}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 9: FIRMWARE INTELLIGENCE */}
      {activeTab === 'firmware-intelligence' && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Non-Executing Firmware Provenance & SHA-256 Verifier" subtitle="Division 37 · Never flashes or executes firmware images">
              <form onSubmit={handleFirmwareSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Component Name</label>
                    <input value={fwForm.componentName} onChange={(e) => setFwForm({ ...fwForm, componentName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Vendor</label>
                    <input value={fwForm.vendor} onChange={(e) => setFwForm({ ...fwForm, vendor: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Version</label>
                    <input value={fwForm.version} onChange={(e) => setFwForm({ ...fwForm, version: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Lifecycle</label>
                    <select value={fwForm.lifecycleStatus} onChange={(e) => setFwForm({ ...fwForm, lifecycleStatus: e.target.value as FirmwareInventoryRecord['lifecycleStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="current">current</option>
                      <option value="update_available">update_available</option>
                      <option value="end_of_support">end_of_support</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Expected Vendor SHA-256 (optional)</label>
                  <input value={fwForm.expectedSha256} onChange={(e) => setFwForm({ ...fwForm, expectedSha256: e.target.value })} placeholder="64-char hex digest" className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Signature Status</label>
                  <select value={fwForm.signatureStatus} onChange={(e) => setFwForm({ ...fwForm, signatureStatus: e.target.value as FirmwareInventoryRecord['signatureStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                    <option value="signed_verified_metadata">signed_verified_metadata</option>
                    <option value="unsigned_or_missing">unsigned_or_missing</option>
                    <option value="unverified_external">unverified_external</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Bounded Firmware File for Static Header &amp; Entropy Check (&le; 1 MiB)</label>
                  <input type="file" onChange={handleFirmwareFileChange} className="w-full text-slate-300" />
                </div>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Verify Firmware Integrity (Static Only)
                </button>
              </form>
              {lastFwInspect && (
                <div className="mt-4 rounded-lg border border-slate-800 bg-[#090D16] p-3 text-xs font-mono text-slate-300 space-y-1">
                  <p>Header: {lastFwInspect.detectedHeaderType}</p>
                  <p>Entropy: {lastFwInspect.entropyBits ?? '—'} bits/byte · Size: {lastFwInspect.byteLength} bytes</p>
                  <p>Markers: {lastFwInspect.signatureMarkersDetected.join(', ') || 'None detected'}</p>
                </div>
              )}
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel title={`Firmware Inventory & Verification History (${firmwareList.length})`} subtitle="SHA-256 verification and lifecycle provenance">
              {firmwareList.length === 0 ? (
                <EmptyState title="No Firmware Recorded" description="Register firmware metadata or inspect a bounded firmware binary statically." />
              ) : (
                <div className="space-y-3 text-xs">
                  {firmwareList.map((fw) => (
                    <div key={fw.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-slate-100">{fw.vendor} {fw.componentName} v{fw.version}</span>
                        <span className={`font-mono font-medium ${fw.integrityStatus === 'VERIFIED' ? 'text-emerald-400' : fw.integrityStatus === 'MISMATCH' ? 'text-rose-400' : 'text-amber-300'}`}>
                          {fw.integrityStatus}
                        </span>
                      </div>
                      <p className="text-slate-400 font-mono truncate">
                        Computed SHA-256: {fw.computedSha256 || 'metadata_only'} · Sig: {fw.signatureStatus} · Lifecycle: {fw.lifecycleStatus}
                      </p>
                      <p className="text-emerald-400/90">{fw.neverFlashedNote}</p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 11 & 12: ELECTROMAGNETIC RESEARCH & SIGNAL ANALYSIS */}
      {(activeTab === 'em-research' || activeTab === 'signal-analysis') && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel title="Defensive EM & Timing Research Dataset" subtitle="Division 38 · Strictly non-invasive research governance only">
              <form onSubmit={handleEmSubmit} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Dataset Name</label>
                    <input value={emForm.datasetName} onChange={(e) => setEmForm({ ...emForm, datasetName: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Experiment Domain</label>
                    <select value={emForm.experimentDomain} onChange={(e) => setEmForm({ ...emForm, experimentDomain: e.target.value as ElectromagneticResearchDatasetRecord['experimentDomain'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="rf_noise_baseline">rf_noise_baseline</option>
                      <option value="clock_jitter_benchmark">clock_jitter_benchmark</option>
                      <option value="shielding_attenuation">shielding_attenuation</option>
                      <option value="em_compliance_audit">em_compliance_audit</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Calibration Status</label>
                    <select value={emForm.calibrationStatus} onChange={(e) => setEmForm({ ...emForm, calibrationStatus: e.target.value as ElectromagneticResearchDatasetRecord['calibrationStatus'] })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-2 text-slate-100">
                      <option value="calibrated">calibrated</option>
                      <option value="calibration_expired">calibration_expired</option>
                      <option value="uncalibrated">uncalibrated</option>
                      <option value="unavailable">unavailable</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Instrument Model</label>
                    <input value={emForm.instrumentModel} onChange={(e) => setEmForm({ ...emForm, instrumentModel: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Methodology Documentation</label>
                  <textarea rows={2} value={emForm.methodologyDoc} onChange={(e) => setEmForm({ ...emForm, methodologyDoc: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Measurement Samples (comma-separated numeric readings)</label>
                  <textarea rows={2} value={emForm.samplesText} onChange={(e) => setEmForm({ ...emForm, samplesText: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" required />
                </div>
                <label className="flex items-center gap-2 text-slate-200">
                  <input type="checkbox" checked={emForm.nonInvasiveConfirmed} onChange={(e) => setEmForm({ ...emForm, nonInvasiveConfirmed: e.target.checked })} />
                  <span>Confirm dataset is strictly defensive &amp; non-invasive (no interception or secret extraction)</span>
                </label>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg bg-cyan-600 px-4 py-2 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50">
                  Analyze Signal Quality &amp; Calibration
                </button>
              </form>
            </Panel>
          </div>
          <div className="lg:col-span-7">
            <Panel
              title={activeTab === 'em-research' ? `Research Datasets (${emDatasets.length})` : `Signal Quality, Noise & MAD Anomaly Analysis (${emAssessments.length})`}
              subtitle="SDR hardware capture UNAVAILABLE · Statistical reproducibility & calibration governance"
            >
              {emDatasets.length === 0 ? (
                <EmptyState title="No Research Datasets Registered" description="Submit defensive calibration metadata and numeric signal benchmarks to evaluate noise floor, SNR, uncertainty, and statistical anomalies." />
              ) : (
                <div className="space-y-3 text-xs">
                  {emDatasets.map((ds) => {
                    const qa = emAssessments.find((a) => a.datasetId === ds.id);
                    return (
                      <div key={ds.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-100">{ds.datasetName} · <span className="text-cyan-300">{ds.experimentDomain}</span></span>
                          <span className="font-mono text-slate-200 tabular-nums">
                            Quality: {qa ? `${qa.qualityScore}/100` : '—'} ({qa?.researchRiskClassification})
                          </span>
                        </div>
                        <p className="text-slate-400">
                          Calibration: {ds.calibrationStatus} · Instrument: {ds.calibrationMetadata.instrumentModel} · Samples: {ds.sampleCount}
                        </p>
                        {qa && (
                          <p className="text-slate-300 font-mono tabular-nums">
                            Noise Floor: {qa.noiseFloorDb ?? '—'} dB · SNR: {qa.snrEstimateDb ?? '—'} dB · Uncertainty: ±{qa.measurementUncertainty ?? '—'} · MAD Anomalies: {qa.statisticalAnomalyCount}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 13 & 14: SYSTEM DIAGNOSTICS & RELIABILITY HEALTH */}
      {(activeTab === 'system-diagnostics' || activeTab === 'reliability-health') && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5 space-y-4">
            <Panel title="Genuine Local Host Telemetry" subtitle="Division 39 · Reads real OS CPU, memory, storage & uptime; missing sensors stay null">
              <button
                type="button"
                disabled={!canWrite}
                onClick={handleCollectLocalHealth}
                className="w-full rounded-lg bg-cyan-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                Collect Genuine Local OS Health &amp; Forecast
              </button>
            </Panel>

            <Panel title="Authorised Telemetry Submission" subtitle="Submit authorised node telemetry and error logs for baseline & OLS forecasting">
              <form onSubmit={handleSubmitAuthorizedHealth} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-slate-300 mb-1">Target Host</label>
                    <input value={healthForm.targetHost} onChange={(e) => setHealthForm({ ...healthForm, targetHost: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" required />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">CPU Utilization % (blank = unavailable)</label>
                    <input value={healthForm.cpuUtilizationPct} onChange={(e) => setHealthForm({ ...healthForm, cpuUtilizationPct: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Memory Total (MB)</label>
                    <input value={healthForm.memoryTotalMb} onChange={(e) => setHealthForm({ ...healthForm, memoryTotalMb: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" />
                  </div>
                  <div>
                    <label className="block text-slate-300 mb-1">Memory Used (MB)</label>
                    <input value={healthForm.memoryUsedMb} onChange={(e) => setHealthForm({ ...healthForm, memoryUsedMb: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" />
                  </div>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Historical Risk Series (0–100)</label>
                  <input value={healthForm.historicalScoresText} onChange={(e) => setHealthForm({ ...healthForm, historicalScoresText: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 font-mono text-slate-100" />
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">Optional Diagnostic Error Log</label>
                  <input value={healthForm.errorMessage} onChange={(e) => setHealthForm({ ...healthForm, errorMessage: e.target.value })} placeholder="e.g. ENOMEM or ECONNREFUSED" className="w-full rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-slate-100" />
                </div>
                <button type="submit" disabled={!canWrite} className="w-full rounded-lg border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 font-semibold text-cyan-200 hover:bg-cyan-950/60 disabled:opacity-50">
                  Evaluate Authorised Telemetry &amp; Forecast
                </button>
              </form>
            </Panel>
          </div>

          <div className="lg:col-span-7">
            <Panel
              title={activeTab === 'system-diagnostics' ? `System Health Observations (${healthObs.length})` : `Reliability History & Capacity Forecasts (${reliabilityHistory.length})`}
              subtitle="Unavailable readings explicitly displayed as Unavailable (never fabricated as 0)"
            >
              {healthObs.length === 0 ? (
                <EmptyState title="No System Health Observations" description="Collect local runtime OS telemetry or submit authorised host metrics." />
              ) : (
                <div className="space-y-3 text-xs">
                  {activeTab === 'system-diagnostics'
                    ? healthObs.map((h) => (
                        <div key={h.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-slate-100">{h.targetHost} · <span className="text-cyan-300">{h.sourceMode}</span></span>
                            <span className="font-mono text-slate-200 tabular-nums">Health: {h.healthScore}/100</span>
                          </div>
                          <p className="font-mono text-slate-300 tabular-nums">
                            CPU: {h.cpuUtilizationPct !== null ? `${h.cpuUtilizationPct}%` : 'Unavailable'} · Mem: {h.memoryUtilizationPct !== null ? `${h.memoryUtilizationPct}%` : 'Unavailable'} · Disk: {h.storageUtilizationPct !== null ? `${h.storageUtilizationPct}%` : 'Unavailable'} · Uptime: {h.uptimeSeconds !== null ? `${h.uptimeSeconds}s` : 'Unavailable'}
                          </p>
                          {h.unavailableMetrics.length > 0 && (
                            <p className="text-amber-300">Unavailable sensors: {h.unavailableMetrics.join(', ')}</p>
                          )}
                        </div>
                      ))
                    : reliabilityHistory.map((r) => (
                        <div key={r.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-slate-100">{r.targetHost} · Trend: <span className="text-cyan-300">{r.trendDirection}</span></span>
                            <span className="font-mono text-slate-200 tabular-nums">
                              Forecast ({r.forecastHorizonDays}d): {r.forecastCapacityRisk}/100 [{r.forecastLower}..{r.forecastUpper}]
                            </span>
                          </div>
                          <p className="text-slate-400">
                            Baseline Score: {r.reliabilityBaselineScore} · Anomaly Detected: {String(r.performanceAnomalyDetected)} {r.anomalyZScore !== null ? `(Z=${r.anomalyZScore})` : ''} · Errors: {r.errorCount}
                          </p>
                        </div>
                      ))}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* TAB 15: EVIDENCE, HISTORY & REPORTS */}
      {activeTab === 'history-reports' && (
        <div className="space-y-6">
          <Panel
            title="Infrastructure, IoT & Hardware Security Report Generator"
            subtitle="Export complete evidence-backed reports in PDF, JSON, and CSV"
            action={
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={!report}
                  onClick={() => {
                    if (!report) return;
                    const doc = buildInfrastructureReportPdf(report);
                    doc.save(`em-sentinel-phase9-report-${report.reportId.toLowerCase()}.pdf`);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" /> Download PDF
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    const text = await api.fetchAuthenticatedBlobText('/api/infrastructure/reports/export.json');
                    triggerTextDownload('em-sentinel-infrastructure-iot-hardware-report.json', text, 'application/json');
                  }}
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  JSON
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    const text = await api.fetchAuthenticatedBlobText('/api/infrastructure/reports/export.csv');
                    triggerTextDownload('em-sentinel-infrastructure-iot-hardware-report.csv', text, 'text/csv;charset=utf-8');
                  }}
                  className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
                >
                  CSV
                </button>
              </div>
            }
          >
            <div className="flex flex-wrap gap-3 mb-4 text-xs">
              <select value={findingFilterDiv} onChange={(e) => setFindingFilterDiv(e.target.value)} className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-slate-100">
                <option value="ALL">All Divisions (13–16, 37–39)</option>
                <option value="13">Div 13 — Server Security</option>
                <option value="14">Div 14 — Cloud Security</option>
                <option value="15">Div 15 — Container &amp; VM</option>
                <option value="16">Div 16 — IoT Security</option>
                <option value="37">Div 37 — Hardware &amp; Firmware</option>
                <option value="38">Div 38 — EM Research</option>
                <option value="39">Div 39 — System Diagnostics</option>
              </select>
              <select value={findingFilterSev} onChange={(e) => setFindingFilterSev(e.target.value)} className="rounded-lg border border-slate-700 bg-[#090D16] px-3 py-1.5 text-slate-100">
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
                <option value="INFORMATIONAL">Informational</option>
              </select>
            </div>

            {findings.length === 0 ? (
              <EmptyState title="No Infrastructure Findings Recorded" description="Run assessments across Server, Cloud, Container, VM, IoT, Hardware, Research, or Reliability tabs." />
            ) : (
              <div className="space-y-3 text-xs">
                {findings.map((f) => (
                  <div key={f.id} className="rounded-lg border border-slate-800 bg-[#090D16] p-3.5 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <SeverityText severity={f.severity} />
                        <span className="font-mono text-cyan-300">{f.id}</span>
                        <span className="font-semibold text-slate-100">{f.title}</span>
                      </div>
                      <div className="flex items-center gap-3">
                        <ConfidenceText confidence={f.confidence} score={f.confidenceScore} />
                        {canWrite && (
                          <select
                            value={f.verificationStatus}
                            onChange={(e) => handleFindingStatusChange(f.id, e.target.value as VerificationStatus)}
                            className="rounded border border-slate-700 bg-[#0B101B] px-2 py-1 text-[11px] text-slate-200"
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
                    <p className="text-slate-300">{f.technicalDescription}</p>
                    <p className="text-slate-400">Remediation: {f.remediation}</p>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <Panel title={`SHA-256 Evidence Ledger (${historyData?.evidence.length ?? 0})`} subtitle="Immutable assessment and evidence history">
            {(historyData?.evidence ?? []).length === 0 ? (
              <p className="text-xs text-slate-400">No evidence artifacts recorded yet.</p>
            ) : (
              <div className="space-y-2 text-xs font-mono">
                {historyData!.evidence.slice(0, 20).map((ev) => (
                  <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/70 pb-1.5 text-slate-400">
                    <span>
                      <span className="text-cyan-300">{ev.id}</span> ({ev.artifactType}) · {ev.source}
                    </span>
                    <span className="truncate max-w-md">{ev.sha256Hash} · {formatUtcTime(ev.capturedAt)}</span>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
