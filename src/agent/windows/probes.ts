import { execFile } from 'node:child_process';
import os from 'node:os';
import { promisify } from 'node:util';
import type {
  RawDeviceHealthPayload,
  RawDeviceInventoryPayload,
  RawProcessesPayload,
  RawSecurityPosturePayload,
  RawSoftwarePayload,
  RawStartupPayload,
  WindowsSystemProbeDriver,
} from './types.js';

const execFileAsync = promisify(execFile);

/**
 * Executes ONLY a fixed, hardcoded read-only PowerShell diagnostic block with -NoProfile -NonInteractive.
 * Never accepts caller-provided commands, paths, or scripts.
 */
async function runFixedReadOnlyPowershell(script: string, timeoutMs: number): Promise<string> {
  if (os.platform() !== 'win32') {
    throw new Error('Windows local probe driver requires a Microsoft Windows (win32) host.');
  }

  const boundedTimeout = Math.min(Math.max(timeoutMs, 500), 10_000);
  const { stdout } = await execFileAsync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
    {
      timeout: boundedTimeout,
      windowsHide: true,
      maxBuffer: 2 * 1024 * 1024,
    },
  );
  return stdout.trim();
}

function safeParseJson<T>(raw: string): T {
  const cleaned = raw.replace(/^\uFEFF/, '').trim();
  return JSON.parse(cleaned) as T;
}

// Fixed, reviewed read-only Windows PowerShell scripts (zero dynamic input)
const PS_INVENTORY_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  $cap = [double]$_.Size
  $free = [double]$_.FreeSpace
  $used = if ($cap -gt 0) { $cap - $free } else { $null }
  $pct = if ($cap -gt 0) { [math]::Round((($cap - $free) / $cap) * 100, 1) } else { $null }
  [PSCustomObject]@{
    volume = $_.DeviceID
    fileSystem = $_.FileSystem
    capacityBytes = if ($_.Size) { [int64]$_.Size } else { $null }
    freeBytes = if ($_.FreeSpace) { [int64]$_.FreeSpace } else { $null }
    usedBytes = if ($used -ne $null) { [int64]$used } else { $null }
    usagePercent = $pct
    status = if ($cap -gt 0) { 'available' } else { 'unavailable' }
  }
}
$adapters = Get-NetAdapter | Select-Object -First 12 | ForEach-Object {
  $ifIndex = $_.ifIndex
  $ips = @(Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress)
  $mac = $_.MacAddress
  $maskedMac = if ($mac -and $mac.Length -ge 8) { $mac.Substring(0,8) + '-XX-XX-XX' } else { $null }
  [PSCustomObject]@{
    name = $_.Name
    status = [string]$_.Status
    linkSpeed = $_.LinkSpeed
    ipv4 = $ips
    macMasked = $maskedMac
  }
}
$totalMem = if ($os.TotalVisibleMemorySize) { [int64]$os.TotalVisibleMemorySize * 1024 } else { $null }
$freeMem = if ($os.FreePhysicalMemory) { [int64]$os.FreePhysicalMemory * 1024 } else { $null }
$usedMem = if ($totalMem -and $freeMem -ne $null) { $totalMem - $freeMem } else { $null }
$memPct = if ($totalMem -gt 0 -and $usedMem -ne $null) { [math]::Round(($usedMem / $totalMem) * 100, 1) } else { $null }
$uptimeSec = if ($os.LastBootUpTime) { [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds } else { $null }
[PSCustomObject]@{
  hostname = $env:COMPUTERNAME
  osName = $os.Caption
  osVersion = $os.Version
  osBuild = $os.BuildNumber
  architecture = $os.OSArchitecture
  uptimeSeconds = $uptimeSec
  processorModel = $cpu.Name
  processorCores = if ($cs.NumberOfLogicalProcessors) { [int]$cs.NumberOfLogicalProcessors } else { $null }
  memoryTotalBytes = $totalMem
  memoryUsedBytes = $usedMem
  memoryUsagePercent = $memPct
  storageVolumes = @($disks)
  networkAdapters = @($adapters)
} | ConvertTo-Json -Depth 5 -Compress
`;

const PS_PROCESS_SCRIPT_TEMPLATE = (limit: number) => `
$ErrorActionPreference = 'SilentlyContinue'
$all = @(Get-Process)
$items = $all | Sort-Object WorkingSet64 -Descending | Select-Object -First ${Math.min(Math.max(limit, 1), 200)} | ForEach-Object {
  $pPath = $null
  $pStatus = 'unavailable'
  try {
    $pPath = $_.MainModule.FileName
    if ($pPath) { $pStatus = 'available' }
  } catch {
    $pStatus = 'access_denied'
  }
  $startStr = $null
  try { if ($_.StartTime) { $startStr = $_.StartTime.ToUniversalTime().ToString('o') } } catch {}
  $cpuVal = $null
  try { if ($_.CPU -ne $null) { $cpuVal = [math]::Round([double]$_.CPU, 2) } } catch {}
  [PSCustomObject]@{
    pid = [int]$_.Id
    name = [string]$_.ProcessName
    executablePath = $pPath
    pathStatus = $pStatus
    startTime = $startStr
    cpuSeconds = $cpuVal
    workingSetMb = [math]::Round(($_.WorkingSet64 / 1MB), 2)
  }
}
[PSCustomObject]@{
  totalObserved = $all.Count
  processes = @($items)
} | ConvertTo-Json -Depth 4 -Compress
`;

const PS_SOFTWARE_SCRIPT_TEMPLATE = (limit: number) => `
$ErrorActionPreference = 'SilentlyContinue'
$paths = @(
  'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
)
$items = foreach ($p in $paths) {
  Get-ItemProperty -Path $p | Where-Object { $_.DisplayName } | ForEach-Object {
    $missing = @()
    if (-not $_.Publisher) { $missing += 'publisher' }
    if (-not $_.DisplayVersion) { $missing += 'version' }
    if (-not $_.InstallDate) { $missing += 'installDate' }
    [PSCustomObject]@{
      name = [string]$_.DisplayName
      publisher = if ($_.Publisher) { [string]$_.Publisher } else { $null }
      version = if ($_.DisplayVersion) { [string]$_.DisplayVersion } else { $null }
      installDate = if ($_.InstallDate) { [string]$_.InstallDate } else { $null }
      registryLocation = ($_.PSPath -replace '^Microsoft\\.PowerShell\\.Core\\\\Registry::', '')
      metadataMissing = @($missing)
    }
  }
}
$dedup = @($items | Sort-Object name -Unique | Select-Object -First ${Math.min(Math.max(limit, 1), 300)})
[PSCustomObject]@{
  totalObserved = @($items).Count
  items = $dedup
} | ConvertTo-Json -Depth 4 -Compress
`;

const PS_STARTUP_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
$unavail = @()
$runKeys = @(
  'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
  'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
  'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
  'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
)
foreach ($rk in $runKeys) {
  try {
    $props = Get-ItemProperty -Path $rk -ErrorAction Stop
    $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
      $exe = [string]$_.Value
      $sigStatus = 'unknown'
      $pub = $null
      $cleanPath = ($exe -replace '^"([^"]+)".*$','$1').Trim()
      if ($cleanPath -and (Test-Path $cleanPath -ErrorAction SilentlyContinue)) {
        $sig = Get-AuthenticodeSignature -FilePath $cleanPath
        if ($sig.Status -eq 'Valid') { $sigStatus = 'signed_valid'; $pub = $sig.SignerCertificate.Subject }
        elseif ($sig.Status -eq 'NotSigned') { $sigStatus = 'unsigned' }
      }
      $out += [PSCustomObject]@{
        sourceType = 'registry_run'
        location = $rk
        itemName = $_.Name
        executablePath = $exe
        publisher = $pub
        signatureStatus = $sigStatus
      }
    }
  } catch { $unavail += $rk }
}
$startupDir = [Environment]::GetFolderPath('Startup')
if ($startupDir -and (Test-Path $startupDir)) {
  Get-ChildItem -Path $startupDir -File | ForEach-Object {
    $out += [PSCustomObject]@{
      sourceType = 'startup_folder'
      location = $startupDir
      itemName = $_.Name
      executablePath = $_.FullName
      publisher = $null
      signatureStatus = 'unknown'
    }
  }
}
try {
  Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\Windows\\*' } | Select-Object -First 40 | ForEach-Object {
    $actionExe = ($_.Actions | Select-Object -First 1).Execute
    $out += [PSCustomObject]@{
      sourceType = 'scheduled_task'
      location = $_.TaskPath
      itemName = $_.TaskName
      executablePath = if ($actionExe) { [string]$actionExe } else { $null }
      publisher = $_.Author
      signatureStatus = 'unknown'
    }
  }
} catch { $unavail += 'scheduled_tasks' }
[PSCustomObject]@{
  items = @($out)
  unavailableSources = @($unavail)
} | ConvertTo-Json -Depth 4 -Compress
`;

const PS_POSTURE_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
$elevFields = @()
$defStatus = 'unavailable'
$rtStatus = 'unavailable'
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $defStatus = if ($mp.AntivirusEnabled) { 'enabled' } else { 'disabled' }
  $rtStatus = if ($mp.RealTimeProtectionEnabled) { 'enabled' } else { 'disabled' }
} catch {
  $defStatus = 'requires_elevation'
  $rtStatus = 'requires_elevation'
  $elevFields += 'defenderStatus'
}
$fwProfiles = @()
try {
  $fw = Get-NetFirewallProfile -ErrorAction Stop
  foreach ($p in $fw) {
    $fwProfiles += [PSCustomObject]@{ profile = [string]$p.Name; enabled = [bool]$p.Enabled; status = 'available' }
  }
} catch {
  $fwProfiles += [PSCustomObject]@{ profile = 'Domain/Private/Public'; enabled = $null; status = 'requires_elevation' }
  $elevFields += 'firewallProfiles'
}
$sbStatus = 'unavailable'
try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  $sbStatus = if ($sb) { 'enabled' } else { 'disabled' }
} catch {
  if ($_.Exception.Message -match 'not supported') { $sbStatus = 'unsupported' }
  else { $sbStatus = 'requires_elevation'; $elevFields += 'secureBootStatus' }
}
$uacStatus = 'unavailable'; $uacVal = $null
try {
  $uac = Get-ItemProperty -Path 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction Stop
  $uacStatus = if ($uac.EnableLUA -eq 1) { 'enabled' } else { 'disabled' }
  $uacVal = [int]$uac.ConsentPromptBehaviorAdmin
} catch { $uacStatus = 'requires_elevation'; $elevFields += 'uacStatus' }
$bl = @()
try {
  $vols = Get-BitLockerVolume -ErrorAction Stop
  foreach ($v in $vols) {
    $ps = if ($v.ProtectionStatus -eq 'On') { 'on' } elseif ($v.ProtectionStatus -eq 'Off') { 'off' } else { 'unknown' }
    $bl += [PSCustomObject]@{ mountPoint = [string]$v.MountPoint; protectionStatus = $ps }
  }
} catch {
  $bl += [PSCustomObject]@{ mountPoint = 'SystemDrive'; protectionStatus = 'requires_elevation' }
  $elevFields += 'bitlockerVolumes'
}
$hotfix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
$rebootPending = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'
$os = Get-CimInstance Win32_OperatingSystem
[PSCustomObject]@{
  defenderStatus = $defStatus
  realtimeProtection = $rtStatus
  firewallProfiles = @($fwProfiles)
  windowsUpdateStatus = [PSCustomObject]@{
    status = if ($hotfix) { 'available' } else { 'unavailable' }
    lastHotfixId = if ($hotfix) { [string]$hotfix.HotFixID } else { $null }
    lastInstalledOn = if ($hotfix -and $hotfix.InstalledOn) { $hotfix.InstalledOn.ToUniversalTime().ToString('o') } else { $null }
    pendingReboot = [bool]$rebootPending
  }
  secureBootStatus = $sbStatus
  uacStatus = [PSCustomObject]@{ status = $uacStatus; consentPromptBehaviorAdmin = $uacVal }
  bitlockerVolumes = @($bl)
  osSupportStatus = [PSCustomObject]@{
    osName = [string]$os.Caption
    version = [string]$os.Version
    build = [string]$os.BuildNumber
    supportNote = 'Compare OS build against Microsoft Lifecycle Policy; control status checks do not prove overall compromise immunity.'
  }
  elevationRequiredFields = @($elevFields)
} | ConvertTo-Json -Depth 5 -Compress
`;

const PS_HEALTH_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average
$disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  if ($_.Size -gt 0) { [math]::Round((($_.Size - $_.FreeSpace) / $_.Size) * 100, 1) }
}
$maxDisk = if ($disks) { ($disks | Measure-Object -Maximum).Maximum } else { $null }
$totalMem = if ($os.TotalVisibleMemorySize) { [double]$os.TotalVisibleMemorySize } else { 0 }
$freeMem = if ($os.FreePhysicalMemory) { [double]$os.FreePhysicalMemory } else { 0 }
$memPct = if ($totalMem -gt 0) { [math]::Round((($totalMem - $freeMem) / $totalMem) * 100, 1) } else { $null }
$uptimeSec = if ($os.LastBootUpTime) { [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds } else { $null }
[PSCustomObject]@{
  cpuUtilizationPercent = if ($cpu.Average -ne $null) { [math]::Round([double]$cpu.Average, 1) } else { $null }
  memoryUtilizationPercent = $memPct
  storageMaxUtilizationPercent = if ($maxDisk -ne $null) { [double]$maxDisk } else { $null }
  uptimeSeconds = $uptimeSec
} | ConvertTo-Json -Compress
`;

export class WindowsPowerShellProbeDriver implements WindowsSystemProbeDriver {
  readonly isWindowsHost = os.platform() === 'win32';

  async collectInventory(timeoutMs: number): Promise<RawDeviceInventoryPayload> {
    const raw = await runFixedReadOnlyPowershell(PS_INVENTORY_SCRIPT, timeoutMs);
    const parsed = safeParseJson<Omit<RawDeviceInventoryPayload, 'unavailableFields' | 'assessedAt'>>(raw);
    const unavailableFields: string[] = [];
    if (!parsed.processorModel) unavailableFields.push('processorModel');
    if (parsed.uptimeSeconds === null) unavailableFields.push('uptimeSeconds');
    if (parsed.memoryTotalBytes === null) unavailableFields.push('memoryTotalBytes');
    if (!parsed.storageVolumes?.length) unavailableFields.push('storageVolumes');
    if (!parsed.networkAdapters?.length) unavailableFields.push('networkAdapters');
    return {
      ...parsed,
      storageVolumes: parsed.storageVolumes || [],
      networkAdapters: parsed.networkAdapters || [],
      unavailableFields,
      assessedAt: new Date().toISOString(),
    };
  }

  async collectProcesses(limit: number, timeoutMs: number): Promise<RawProcessesPayload> {
    const bounded = Math.min(Math.max(limit || 75, 1), 200);
    const raw = await runFixedReadOnlyPowershell(PS_PROCESS_SCRIPT_TEMPLATE(bounded), timeoutMs);
    const parsed = safeParseJson<{ totalObserved: number; processes: RawProcessesPayload['processes'] }>(raw);
    const unavailableFields: string[] = [];
    if ((parsed.processes || []).some((p) => p.pathStatus === 'access_denied')) {
      unavailableFields.push('elevated_process_executable_paths (access_denied)');
    }
    return {
      totalObserved: parsed.totalObserved ?? 0,
      returnedCount: (parsed.processes || []).length,
      limitApplied: bounded,
      commandLineExcluded: true,
      processes: parsed.processes || [],
      unavailableFields,
      observedAt: new Date().toISOString(),
    };
  }

  async collectSoftware(limit: number, timeoutMs: number): Promise<RawSoftwarePayload> {
    const bounded = Math.min(Math.max(limit || 150, 1), 300);
    const raw = await runFixedReadOnlyPowershell(PS_SOFTWARE_SCRIPT_TEMPLATE(bounded), timeoutMs);
    const parsed = safeParseJson<{ totalObserved: number; items: RawSoftwarePayload['items'] }>(raw);
    return {
      totalObserved: parsed.totalObserved ?? 0,
      returnedCount: (parsed.items || []).length,
      items: parsed.items || [],
      unavailableFields: ['msix_store_apps_unprivileged'],
      observedAt: new Date().toISOString(),
    };
  }

  async collectStartup(timeoutMs: number): Promise<RawStartupPayload> {
    const raw = await runFixedReadOnlyPowershell(PS_STARTUP_SCRIPT, timeoutMs);
    const parsed = safeParseJson<{ items: RawStartupPayload['items']; unavailableSources: string[] }>(raw);
    return {
      items: parsed.items || [],
      unavailableSources: parsed.unavailableSources || [],
      observedAt: new Date().toISOString(),
    };
  }

  async collectSecurityPosture(timeoutMs: number): Promise<RawSecurityPosturePayload> {
    const raw = await runFixedReadOnlyPowershell(PS_POSTURE_SCRIPT, timeoutMs);
    const parsed = safeParseJson<Omit<RawSecurityPosturePayload, 'observedAt'>>(raw);
    return {
      ...parsed,
      observedAt: new Date().toISOString(),
    };
  }

  async collectHealth(timeoutMs: number): Promise<RawDeviceHealthPayload> {
    const raw = await runFixedReadOnlyPowershell(PS_HEALTH_SCRIPT, timeoutMs);
    const parsed = safeParseJson<{
      cpuUtilizationPercent: number | null;
      memoryUtilizationPercent: number | null;
      storageMaxUtilizationPercent: number | null;
      uptimeSeconds: number | null;
    }>(raw);
    const obs: string[] = [];
    const failures: string[] = [];
    if (parsed.cpuUtilizationPercent === null) failures.push('cpuUtilizationPercent unavailable');
    else if (parsed.cpuUtilizationPercent >= 90) obs.push(`Elevated host CPU load observed (${parsed.cpuUtilizationPercent}%).`);
    if (parsed.memoryUtilizationPercent !== null && parsed.memoryUtilizationPercent >= 90) {
      obs.push(`High physical memory utilization observed (${parsed.memoryUtilizationPercent}%).`);
    }
    if (parsed.storageMaxUtilizationPercent !== null && parsed.storageMaxUtilizationPercent >= 90) {
      obs.push(`Low free disk headroom on primary volume (${parsed.storageMaxUtilizationPercent}% used).`);
    }
    if (obs.length === 0 && failures.length === 0) {
      obs.push('System CPU, memory, and storage utilization are within normal operating headroom.');
    }
    return {
      ...parsed,
      healthObservations: obs,
      collectionFailures: failures,
      observedAt: new Date().toISOString(),
    };
  }
}
