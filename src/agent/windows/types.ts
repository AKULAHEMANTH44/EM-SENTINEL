import type {
  DeviceNetworkAdapterSummary,
  DeviceOperationDescriptor,
  DeviceOperationId,
  DeviceSecurityPostureRecord,
  StorageVolumeObservation,
} from '../../shared/types.js';

export const WINDOWS_OPERATION_CATALOG: DeviceOperationDescriptor[] = [
  {
    operationId: 'device.inventory.read',
    description: 'Read host OS, build, uptime, CPU, RAM, disk volumes, and network adapter summaries (no files or credentials).',
    requiredPermission: 'device:inventory:read',
    elevationRequired: false,
    dataCategories: ['os_metadata', 'hardware_capacity', 'adapter_summary'],
    expectedExecutionMs: 900,
    readOnly: true,
  },
  {
    operationId: 'device.processes.read',
    description: 'Enumerate bounded running process metadata (PID, name, permitted path, start time, memory/CPU; CLI args omitted).',
    requiredPermission: 'device:processes:read',
    elevationRequired: false,
    dataCategories: ['process_metadata'],
    expectedExecutionMs: 800,
    readOnly: true,
  },
  {
    operationId: 'device.software.read',
    description: 'Read installed application entries from Windows Uninstall registry hives (name, publisher, version, install date).',
    requiredPermission: 'device:software:read',
    elevationRequired: false,
    dataCategories: ['installed_applications'],
    expectedExecutionMs: 1200,
    readOnly: true,
  },
  {
    operationId: 'device.startup.read',
    description: 'Inspect Windows Run/RunOnce registry keys, Startup folder shortcuts, and non-credential Scheduled Task metadata.',
    requiredPermission: 'device:startup:read',
    elevationRequired: false,
    dataCategories: ['startup_entries', 'authenticode_signature_status'],
    expectedExecutionMs: 1400,
    readOnly: true,
  },
  {
    operationId: 'device.security_posture.read',
    description: 'Read Defender, Firewall profiles, Windows Update, Secure Boot, UAC, BitLocker, and OS build posture.',
    requiredPermission: 'device:security_posture:read',
    elevationRequired: true,
    dataCategories: ['defender_posture', 'firewall_profiles', 'uac_bitlocker_status'],
    expectedExecutionMs: 1600,
    readOnly: true,
  },
  {
    operationId: 'device.health.read',
    description: 'Collect bounded CPU, memory, storage utilization, uptime, and diagnostic health telemetry.',
    requiredPermission: 'device:health:read',
    elevationRequired: false,
    dataCategories: ['resource_utilization', 'uptime'],
    expectedExecutionMs: 850,
    readOnly: true,
  },
];

export interface RawDeviceInventoryPayload {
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
  assessedAt: string;
}

export interface RawProcessEntryPayload {
  pid: number;
  name: string;
  executablePath: string | null;
  pathStatus: 'available' | 'access_denied' | 'unavailable';
  startTime: string | null;
  cpuSeconds: number | null;
  workingSetMb: number | null;
}

export interface RawProcessesPayload {
  totalObserved: number;
  returnedCount: number;
  limitApplied: number;
  commandLineExcluded: true;
  processes: RawProcessEntryPayload[];
  unavailableFields: string[];
  observedAt: string;
}

export interface RawSoftwareEntryPayload {
  name: string;
  publisher: string | null;
  version: string | null;
  installDate: string | null;
  registryLocation: string | null;
  metadataMissing: string[];
}

export interface RawSoftwarePayload {
  totalObserved: number;
  returnedCount: number;
  items: RawSoftwareEntryPayload[];
  unavailableFields: string[];
  observedAt: string;
}

export interface RawStartupEntryPayload {
  sourceType: 'registry_run' | 'startup_folder' | 'scheduled_task';
  location: string;
  itemName: string;
  executablePath: string | null;
  publisher: string | null;
  signatureStatus: 'signed_valid' | 'unsigned' | 'unknown' | 'unavailable';
}

export interface RawStartupPayload {
  items: RawStartupEntryPayload[];
  unavailableSources: string[];
  observedAt: string;
}

export interface RawSecurityPosturePayload {
  defenderStatus: DeviceSecurityPostureRecord['defenderStatus'];
  realtimeProtection: DeviceSecurityPostureRecord['realtimeProtection'];
  firewallProfiles: DeviceSecurityPostureRecord['firewallProfiles'];
  windowsUpdateStatus: DeviceSecurityPostureRecord['windowsUpdateStatus'];
  secureBootStatus: DeviceSecurityPostureRecord['secureBootStatus'];
  uacStatus: DeviceSecurityPostureRecord['uacStatus'];
  bitlockerVolumes: DeviceSecurityPostureRecord['bitlockerVolumes'];
  osSupportStatus: DeviceSecurityPostureRecord['osSupportStatus'];
  elevationRequiredFields: string[];
  observedAt: string;
}

export interface RawDeviceHealthPayload {
  cpuUtilizationPercent: number | null;
  memoryUtilizationPercent: number | null;
  storageMaxUtilizationPercent: number | null;
  uptimeSeconds: number | null;
  healthObservations: string[];
  collectionFailures: string[];
  observedAt: string;
}

export interface WindowsSystemProbeDriver {
  readonly isWindowsHost: boolean;
  collectInventory(timeoutMs: number): Promise<RawDeviceInventoryPayload>;
  collectProcesses(limit: number, timeoutMs: number): Promise<RawProcessesPayload>;
  collectSoftware(limit: number, timeoutMs: number): Promise<RawSoftwarePayload>;
  collectStartup(timeoutMs: number): Promise<RawStartupPayload>;
  collectSecurityPosture(timeoutMs: number): Promise<RawSecurityPosturePayload>;
  collectHealth(timeoutMs: number): Promise<RawDeviceHealthPayload>;
}

export interface WindowsAgentAuditEntry {
  id: string;
  timestamp: string;
  operationId: string;
  actor: string;
  origin: string | null;
  outcome: 'allowed' | 'denied' | 'completed' | 'failed';
  durationMs: number | null;
  reason?: string;
}

export function isValidDeviceOperationId(value: unknown): value is DeviceOperationId {
  return WINDOWS_OPERATION_CATALOG.some((op) => op.operationId === value);
}
