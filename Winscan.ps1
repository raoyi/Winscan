#Requires -Version 5.1
<# Local Windows incident-response collection. Does not classify artifacts as malicious. #>
[CmdletBinding()]
param(
    [string]$OutputRoot = $PSScriptRoot,
    [switch]$SkipSensitiveHives,
    [switch]$SkipSrum,
    [switch]$NoElevation
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$OutputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)

# Elevate this exact script, retaining arguments and using native 64-bit Windows PowerShell.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($NoElevation) { throw 'Administrator rights are required. Run from an elevated console.' }
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe')) {
        $psExe = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    }
    # Windows paths cannot contain quotes; quote both paths for spaces and Unicode.
    $rootArgument = $OutputRoot.TrimEnd('\')
    if ($rootArgument -match '^[A-Za-z]:$') { $rootArgument += '\.' }
    $elevationArgs = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -OutputRoot "{1}" -NoElevation' -f $PSCommandPath, $rootArgument
    if ($SkipSensitiveHives) { $elevationArgs += ' -SkipSensitiveHives' }
    if ($SkipSrum) { $elevationArgs += ' -SkipSrum' }
    try {
        $child = Start-Process -FilePath $psExe -ArgumentList $elevationArgs -Verb RunAs -WindowStyle Hidden -Wait -PassThru
        exit $child.ExitCode
    } catch { throw "Elevation failed or was cancelled: $($_.Exception.Message)" }
}
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    throw 'Use 64-bit Windows PowerShell; do not use Windows PowerShell (x86) on 64-bit Windows.'
}

$outputName = 'Winscan_{0}_{1}_{2}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 8))
$script:Out = Join-Path $OutputRoot $outputName
$null = New-Item -ItemType Directory -Path $script:Out -Force
$script:Records = New-Object 'System.Collections.Generic.List[object]'
$script:Started = (Get-Date).ToUniversalTime().ToString('o')
foreach ($folder in 'data', 'registry', 'eventlog', 'schtasks', 'Prefetch', 'hive', 'SRUM', 'users') {
    $null = New-Item -ItemType Directory -Path (Join-Path $script:Out $folder)
}

function Add-Record {
    param([string]$Name, [string]$Status, [string]$Detail = '')
    $script:Records.Add([pscustomobject]@{
        TimeUTC = (Get-Date).ToUniversalTime().ToString('o'); Item = $Name; Status = $Status; Detail = $Detail
    })
    Write-Host ('[{0}] {1}: {2}' -f $Status, $Name, $Detail)
}

function Invoke-Step {
    param([string]$Name, [scriptblock]$Action)
    $recordStart = $script:Records.Count
    try {
        & $Action
        $nestedErrors = 0
        $alreadyReported = $false
        for ($i = $recordStart; $i -lt $script:Records.Count; $i++) {
            if ($script:Records[$i].Item -eq $Name) { $alreadyReported = $true }
            if ($script:Records[$i].Status -eq 'ERROR') { $nestedErrors++ }
        }
        if (-not $alreadyReported) {
            if ($nestedErrors -gt 0) { Add-Record $Name 'PARTIAL' "$nestedErrors child item(s) failed; see their records." }
            else { Add-Record $Name 'OK' }
        }
    }
    catch { Add-Record $Name 'ERROR' $_.Exception.Message }
}

function Save-Data {
    param([string]$Name, [scriptblock]$Query)
    Invoke-Step $Name {
        $rows = @(& $Query)
        ConvertTo-Json -InputObject $rows -Depth 8 | Set-Content -LiteralPath (Join-Path $script:Out "data\$Name.json") -Encoding UTF8
        if ($rows.Count -gt 0) {
            $rows | Export-Csv -LiteralPath (Join-Path $script:Out "data\$Name.csv") -NoTypeInformation -Encoding UTF8
        }
    }
}

function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments, [string]$RelativeOutput,
        [int[]]$SuccessExitCodes = @(0), [switch]$PassThru)
    # In Windows PowerShell 5.1, redirected native stderr creates ErrorRecords.
    # Preserve it even with the collector's Stop preference; judge native success by exit code.
    $null = Get-Command -Name $Exe -ErrorAction Stop
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $result = @(& $Exe @Arguments 2>&1)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previousPreference }
    if ($RelativeOutput) {
        $result | Out-String -Width 4096 | Set-Content -LiteralPath (Join-Path $script:Out $RelativeOutput) -Encoding UTF8
    }
    $launchErrors = @($result | Where-Object {
        $_ -is [Management.Automation.ErrorRecord] -and $_.FullyQualifiedErrorId -notin @('NativeCommandError', 'NativeCommandErrorMessage')
    })
    if ($launchErrors.Count -gt 0 -or $null -eq $code -or $SuccessExitCodes -notcontains $code) {
        throw "$Exe failed (exit ${code}): $($result -join ' ')"
    }
    if ($PassThru) { $result }
}

function Save-Registry {
    param([string]$Name, [string]$Key, [string]$Value = '')
    Invoke-Step $Name {
        # Absence is common for optional persistence keys; distinguish it from access/query failures.
        if (-not (Test-Path -LiteralPath "Registry::$Key")) {
            Add-Record $Name 'SKIPPED' "Registry key absent: $Key"
            return
        }
        $argsForReg = @('query', $Key)
        if ($Value) { $argsForReg += @('/v', $Value) } else { $argsForReg += '/s' }
        Invoke-Native 'reg.exe' $argsForReg "registry\$Name.txt"
    }
}

function Copy-Artifact {
    param([string]$Name, [string]$Source, [string]$Destination, [switch]$Recurse)
    Invoke-Step $Name {
        if (-not (Test-Path -LiteralPath $Source)) { Add-Record $Name 'SKIPPED' "Absent: $Source"; return }
        if ($Recurse) {
            # robocopy preserves relative paths and timestamps, does not follow directory junctions.
            $sourcePrefix = [IO.Path]::GetFullPath($Source).TrimEnd('\') + '\'
            $destPrefix = [IO.Path]::GetFullPath($Destination).TrimEnd('\') + '\'
            if ($destPrefix.StartsWith($sourcePrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Recursive copy destination must be outside the source directory.'
            }
            $null = New-Item -ItemType Directory -Path $Destination -Force
            Invoke-Native 'robocopy.exe' @($Source, $Destination, '/E', '/COPY:DAT', '/DCOPY:T', '/XJ', '/R:0', '/W:0', '/NP') "data\copy_$Name.txt" -SuccessExitCodes (0..7)
        } else { Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop }
    }
}

Write-Host "Output: $script:Out"
Write-Host 'Collecting local artifacts. See collection_log.csv for errors and skipped items.'

# Capture volatile state first. CIM replaces the removed WMIC executable.
$script:Processes = @()
Save-Data 'processes' {
    $script:Processes = @(Get-CimInstance Win32_Process)
    foreach ($p in $script:Processes) {
        $owner = $null
        try {
            $r = Invoke-CimMethod -InputObject $p -MethodName GetOwner
            if ($r.ReturnValue -eq 0) { $owner = "$($r.Domain)\$($r.User)" }
            else { Add-Record "process_owner_$($p.ProcessId)" 'ERROR' "GetOwner returned $($r.ReturnValue)" }
        } catch { Add-Record "process_owner_$($p.ProcessId)" 'ERROR' $_.Exception.Message }
        [pscustomobject]@{ Name = $p.Name; ProcessId = $p.ProcessId; ParentProcessId = $p.ParentProcessId
            ExecutablePath = $p.ExecutablePath; CreationDate = $p.CreationDate; CommandLine = $p.CommandLine; Owner = $owner }
    }
}
$script:ProcessIndex = @{}
foreach ($p in $script:Processes) { $script:ProcessIndex[[int]$p.ProcessId] = $p }
Save-Data 'network_tcp' {
    Get-NetTCPConnection | ForEach-Object {
        $p = $script:ProcessIndex[[int]$_.OwningProcess]
        [pscustomobject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; RemoteAddress = $_.RemoteAddress
            RemotePort = $_.RemotePort; State = [string]$_.State; ProcessId = $_.OwningProcess
            ProcessName = $(if ($p) { $p.Name } else { $null }); CommandLine = $(if ($p) { $p.CommandLine } else { $null }) }
    }
}
Save-Data 'network_udp' { Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess }
Save-Data 'dns_cache' { Get-DnsClientCache | Select-Object * -ExcludeProperty CimClass, CimInstanceProperties, CimSystemProperties }
Invoke-Step 'netstat' { Invoke-Native 'netstat.exe' @('-ano') 'data\netstat.txt' }
Invoke-Step 'network_shares' { Invoke-Native 'net.exe' @('use') 'data\net_use.txt' }

Save-Data 'operating_system' { Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime, InstallDate }
Save-Data 'computer_system' { Get-CimInstance Win32_ComputerSystem | Select-Object Name, Manufacturer, Model, Domain, PartOfDomain, UserName, TotalPhysicalMemory }
Save-Data 'hotfixes' { Get-CimInstance Win32_QuickFixEngineering | Select-Object Description, HotFixID, InstalledOn, InstalledBy }
Save-Data 'volumes' { Get-CimInstance Win32_Volume | Select-Object Label, DeviceID, DriveLetter, FileSystem, Capacity, FreeSpace }
Save-Data 'local_accounts' { Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name, Domain, SID, Disabled, Lockout, PasswordRequired, PasswordExpires, Status }
Save-Data 'local_groups' { Get-CimInstance Win32_Group -Filter 'LocalAccount=True' | Select-Object Name, Domain, SID, Description }
Save-Data 'administrator_members' {
    $group = Get-CimInstance Win32_Group -Filter "SID='S-1-5-32-544'"
    if (-not $group) { throw 'Built-in Administrators group unavailable (for example, on a domain controller).' }
    Get-CimAssociatedInstance -InputObject $group -Association Win32_GroupUser | Select-Object Name, Domain, SID
}
Save-Data 'last_logon' { Get-CimInstance Win32_NetworkLoginProfile | Select-Object Name, LastLogon, BadPasswordCount, NumberOfLogons }
Invoke-Step 'local_password_policy' { Invoke-Native 'net.exe' @('accounts') 'data\password_policy_local.txt' }
Invoke-Step 'domain_password_policy' {
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
        Invoke-Native 'net.exe' @('accounts', '/domain') 'data\password_policy_domain.txt'
    } else { Add-Record 'domain_password_policy' 'SKIPPED' 'Computer is not domain joined.' }
}
Save-Data 'shares' { Get-CimInstance Win32_Share | Select-Object Name, Path, Description, Type, Status }
Save-Data 'startup_commands' { Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User }
Save-Data 'services' { Get-CimInstance Win32_Service | Select-Object Name, DisplayName, PathName, StartName, State, StartMode, ProcessId }
Save-Data 'antivirus' { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | Select-Object displayName, productState, pathToSignedProductExe }
Save-Data 'defender_threats' { Get-MpThreatDetection | Select-Object * -ExcludeProperty CimClass, CimInstanceProperties, CimSystemProperties }
Save-Data 'firewall_profiles' { Get-NetFirewallProfile | Select-Object Name, Enabled, LogFileName, LogAllowed, LogBlocked, LogMaxSizeKilobytes }
Invoke-Step 'firewall_rules' { Invoke-Native 'netsh.exe' @('advfirewall', 'firewall', 'show', 'rule', 'name=all') 'data\firewall_rules.txt' }
Invoke-Step 'firewall_logs' {
    foreach ($path in @(Get-NetFirewallProfile | Select-Object -ExpandProperty LogFileName -Unique)) {
        $source = [Environment]::ExpandEnvironmentVariables($path)
        $safeName = [IO.Path]::GetFileName($source) + '_' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
        Copy-Artifact "firewall_$safeName" $source (Join-Path $script:Out "eventlog\$safeName")
    }
}

# Query uninstall registry entries; never query Win32_Product (can cause MSI repairs).
Save-Data 'installed_software' {
    $roots = @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    foreach ($u in Get-ChildItem 'Registry::HKEY_USERS') {
        if ($u.PSChildName -match '^S-1-5-21-\d+-\d+-\d+-\d+$') {
            $roots += "Registry::HKEY_USERS\$($u.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall"
            $roots += "Registry::HKEY_USERS\$($u.PSChildName)\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        }
    }
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $root) {
            $displayName = $key.GetValue('DisplayName')
            if ($displayName) {
                [pscustomobject]@{ Name = $displayName; Version = $key.GetValue('DisplayVersion'); Publisher = $key.GetValue('Publisher')
                    InstallDate = $key.GetValue('InstallDate'); InstallLocation = $key.GetValue('InstallLocation'); RegistryPath = $key.Name }
            }
        }
    }
}

Save-Data 'scheduled_tasks' {
    Get-ScheduledTask | Select-Object TaskPath, TaskName, State, Author, Description, Actions, Triggers, Principal
}
Invoke-Step 'task_xml_exports' {
    foreach ($task in Get-ScheduledTask) {
        $taskLabel = "$($task.TaskPath)$($task.TaskName)"
        try {
            $relative = $task.TaskPath.Trim('\')
            $dir = Join-Path $script:Out 'schtasks\xml'
            if ($relative) { $dir = Join-Path $dir $relative }
            $null = New-Item -ItemType Directory -Path $dir -Force
            Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath |
                Set-Content -LiteralPath (Join-Path $dir ($task.TaskName + '.xml')) -Encoding Unicode
        } catch { Add-Record "task_xml:$taskLabel" 'ERROR' $_.Exception.Message }
    }
}
Copy-Artifact 'task_files' (Join-Path $env:SystemRoot 'System32\Tasks') (Join-Path $script:Out 'schtasks\raw') -Recurse
Copy-Artifact 'Prefetch' (Join-Path $env:SystemRoot 'Prefetch') (Join-Path $script:Out 'Prefetch') -Recurse

$machineKeys = [ordered]@{
    lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
    wdigest = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    remote_desktop = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
    winlogon = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    appinit = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
    appinit32 = 'SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
    appcert_dlls = 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
    ifeo = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    silent_process_exit = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    exe_association = 'SOFTWARE\Classes\exefile\shell\open\command'
    custom_shims = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom'
    installed_sdb = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB'
    bam = 'SYSTEM\CurrentControlSet\Services\bam'
    shimcache = 'SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache'
    safeboot = 'SYSTEM\CurrentControlSet\Control\SafeBoot'
    eventlog_config = 'SYSTEM\CurrentControlSet\Services\EventLog'
    task_cache = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
}
foreach ($entry in $machineKeys.GetEnumerator()) { Save-Registry $entry.Key "HKEY_LOCAL_MACHINE\$($entry.Value)" }
foreach ($view in '', 'WOW6432Node\') {
    foreach ($key in 'Run', 'RunOnce', 'RunServices', 'RunServicesOnce') {
        $label = 'machine_{0}{1}' -f $(if ($view) { '32_' }), $key
        Save-Registry $label "HKEY_LOCAL_MACHINE\SOFTWARE\${view}Microsoft\Windows\CurrentVersion\$key"
    }
}
Save-Registry 'machine_policy_run' 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
Invoke-Step 'shimcache_export' {
    Invoke-Native 'reg.exe' @('export', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache', (Join-Path $script:Out 'registry\ShimCache.reg'), '/y') 'data\shimcache_export.txt'
}

# Loaded user hives only: avoid loading offline hives and changing the target system.
$userKeys = [ordered]@{
    rdp_connection_history = 'Software\Microsoft\Terminal Server Client\Servers'
    run = 'Software\Microsoft\Windows\CurrentVersion\Run'
    runonce = 'Software\Microsoft\Windows\CurrentVersion\RunOnce'
    run32 = 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    runonce32 = 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    runservices = 'Software\Microsoft\Windows\CurrentVersion\RunServices'
    runservicesonce = 'Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
    policy_run = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    clipboard = 'Software\Microsoft\Clipboard'
    logon_scripts = 'Environment'
    desktop = 'Control Panel\Desktop'
    windows_load = 'Software\Microsoft\Windows NT\CurrentVersion\Windows'
    com_registrations = 'Software\Classes\CLSID'
    com_registrations32 = 'Software\Classes\WOW6432Node\CLSID'
    typed_urls = 'Software\Microsoft\Internet Explorer\TypedURLs'
    typed_paths = 'Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
    run_history = 'Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
    sysinternals = 'Software\SysInternals'
    muicache = 'Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache'
}
Invoke-Step 'loaded_user_registry' {
    foreach ($user in Get-ChildItem 'Registry::HKEY_USERS') {
        $sid = $user.PSChildName
        if ($sid -notmatch '^S-1-5-(?:21-\d+-\d+-\d+-\d+|18|19|20)$') { continue }
        foreach ($entry in $userKeys.GetEnumerator()) { Save-Registry "${sid}_$($entry.Key)" "HKEY_USERS\$sid\$($entry.Value)" }
        # Per-user classes are also exposed via SID_Classes on some Windows versions.
        foreach ($key in 'CLSID', 'WOW6432Node\CLSID', 'Local Settings\Software\Microsoft\Windows\Shell\MuiCache') {
            Save-Registry ("${sid}_classes_" + ($key -replace '[\\ ]', '_')) "HKEY_USERS\${sid}_Classes\$key"
        }
    }
}
Save-Data 'user_profiles' { Get-CimInstance Win32_UserProfile | Select-Object SID, LocalPath, Loaded, Special, LastUseTime }
Invoke-Step 'user_files' {
    foreach ($profile in Get-CimInstance Win32_UserProfile) {
        if (-not $profile.LocalPath) { continue }
        $dir = Join-Path $script:Out "users\$($profile.SID)"
        $null = New-Item -ItemType Directory -Path $dir -Force
        $files = [ordered]@{
            powershell_history = 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
            pwsh_history = 'AppData\Roaming\Microsoft\PowerShell\PSReadLine\ConsoleHost_history.txt'
            recent = 'AppData\Roaming\Microsoft\Windows\Recent'
            office_recent = 'AppData\Roaming\Microsoft\Office\Recent'
            cryptnet_cache = 'AppData\LocalLow\Microsoft\CryptnetUrlCache'
            startup = 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        }
        foreach ($entry in $files.GetEnumerator()) {
            $source = Join-Path $profile.LocalPath $entry.Value
            $recurse = $entry.Key -notlike '*history'
            $dest = Join-Path $dir $(if ($recurse) { $entry.Key } else { $entry.Key + '.txt' })
            Copy-Artifact "$($profile.SID)_$($entry.Key)" $source $dest -Recurse:$recurse
        }
    }
}
Copy-Artifact 'common_startup' (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup') (Join-Path $script:Out 'data\common_startup') -Recurse
Copy-Artifact 'custom_shim_files' (Join-Path $env:SystemRoot 'AppPatch\Custom') (Join-Path $script:Out 'data\custom_shims') -Recurse

# Export channels through the event service; never copy a locked live EVTX file.
$channels = @('System', 'Application', 'Security', 'Microsoft-Windows-Windows Defender/Operational',
    'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-SMBServer/Security',
    'Microsoft-Windows-PowerShell/Operational', 'PowerShellCore/Operational', 'Windows PowerShell',
    'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational')
$script:AvailableChannels = @()
Invoke-Step 'event_channel_list' {
    $script:AvailableChannels = @(Invoke-Native 'wevtutil.exe' @('el') 'data\event_channels.txt' -PassThru | ForEach-Object { [string]$_ })
}
foreach ($channel in $channels) {
    if ($script:AvailableChannels -notcontains $channel) { Add-Record "event:$channel" 'SKIPPED' 'Channel absent or unavailable.'; continue }
    $file = ($channel -replace '[\\/:*?"<>|]', '_') + '.evtx'
    Invoke-Step "event:$channel" {
        Invoke-Native 'wevtutil.exe' @('epl', $channel, (Join-Path $script:Out "eventlog\$file"), '/ow:true') "data\export_$file.txt"
    }
}

if ($SkipSensitiveHives) { Add-Record 'sensitive_hives' 'SKIPPED' 'Disabled by command line.' }
else {
    foreach ($hive in 'SYSTEM', 'SAM', 'SECURITY') {
        Invoke-Step "hive:$hive" {
            Invoke-Native 'reg.exe' @('save', "HKLM\$hive", (Join-Path $script:Out "hive\$hive"), '/y') "data\hive_$hive.txt"
        }
    }
}

if ($SkipSrum) { Add-Record 'SRUM' 'SKIPPED' 'Disabled by command line.' }
else {
    Invoke-Step 'SRUM_snapshot' {
        $sru = Join-Path $env:SystemRoot 'System32\sru'
        if (-not (Test-Path -LiteralPath (Join-Path $sru 'SRUDB.dat'))) {
            Add-Record 'SRUM_snapshot' 'SKIPPED' 'SRUDB.dat absent.'
            return
        }
        $volume = [IO.Path]::GetPathRoot($sru)
        $created = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = $volume; Context = 'ClientAccessible' }
        if ($created.ReturnValue -ne 0) { throw "VSS Create returned $($created.ReturnValue); live database was not copied." }
        # Only delete the exact snapshot created by this invocation, even on copy failure.
        try {
            $shadow = Get-CimInstance Win32_ShadowCopy -Filter "ID='$($created.ShadowID)'"
            if (-not $shadow) { throw 'Created VSS snapshot could not be located.' }
            $snapshotDir = $shadow.DeviceObject.TrimEnd('\') + '\' + $sru.Substring($volume.Length)
            Invoke-Native 'robocopy.exe' @($snapshotDir, (Join-Path $script:Out 'SRUM'), '/E', '/COPY:DAT', '/DCOPY:T', '/XJ', '/R:0', '/W:0', '/NP') 'data\copy_SRUM.txt' -SuccessExitCodes (0..7)
        } finally {
            try {
                $ownShadow = Get-CimInstance Win32_ShadowCopy -Filter "ID='$($created.ShadowID)'"
                if ($ownShadow) { Remove-CimInstance -InputObject $ownShadow -ErrorAction Stop }
                Add-Record 'SRUM_snapshot_cleanup' 'OK' $created.ShadowID
            } catch { Add-Record 'SRUM_snapshot_cleanup' 'ERROR' "Snapshot $($created.ShadowID): $($_.Exception.Message)" }
        }
    }
}

# Self-contained overview and provenance. JSON/CSV retain details without table truncation.
$metadata = [ordered]@{
    Computer = $env:COMPUTERNAME; Collector = $identity.Name; StartedUTC = $script:Started
    FinishedUTC = (Get-Date).ToUniversalTime().ToString('o'); PowerShell = $PSVersionTable.PSVersion.ToString()
    ScriptSHA256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    OutputDirectory = $script:Out; SkipSensitiveHives = [bool]$SkipSensitiveHives; SkipSrum = [bool]$SkipSrum
    Notes = @('Raw collection only; registry entries do not establish injection or hijacking.',
        'RDP connection history is not a password export.', 'Only loaded user registry hives are queried.',
        'Live collection changes host artifacts. SRUM uses a temporary VSS snapshot; crash recovery may be needed when parsing.')
}
$metadata | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $script:Out 'metadata.json') -Encoding UTF8
$manifestPath = Join-Path $script:Out 'SHA256SUMS.csv'
$hashRows = @(foreach ($file in Get-ChildItem -LiteralPath $script:Out -File -Recurse) {
    try {
        [pscustomobject]@{ Path = $file.FullName.Substring($script:Out.Length + 1); Length = $file.Length
            SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash; Status = 'OK' }
    } catch {
        Add-Record "hash:$($file.FullName)" 'ERROR' $_.Exception.Message
        [pscustomobject]@{ Path = $file.FullName.Substring($script:Out.Length + 1); Length = $file.Length; SHA256 = ''; Status = 'ERROR' }
    }
})
# Include data hash failures in the status reports, then hash the finalized reports.
$script:Records | ConvertTo-Html -Title 'Winscan collection status' -PreContent '<h1>Winscan collection status</h1><p>Raw evidence collection, not a malware verdict. Details: data/, registry/, eventlog/, users/.</p>' |
    Set-Content -LiteralPath (Join-Path $script:Out 'out.html') -Encoding UTF8
$script:Records | Export-Csv -LiteralPath (Join-Path $script:Out 'collection_log.csv') -NoTypeInformation -Encoding UTF8
foreach ($report in 'out.html', 'collection_log.csv') {
    $path = Join-Path $script:Out $report
    try {
        $hashRows += [pscustomobject]@{ Path = $report; Length = (Get-Item -LiteralPath $path).Length
            SHA256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash; Status = 'OK' }
    } catch {
        Add-Record "hash:$report" 'ERROR' $_.Exception.Message
        $hashRows += [pscustomobject]@{ Path = $report; Length = (Get-Item -LiteralPath $path).Length; SHA256 = ''; Status = 'ERROR' }
    }
}
$hashRows | Export-Csv -LiteralPath $manifestPath -NoTypeInformation -Encoding UTF8
# Do not rewrite hashed files after building the manifest.
$hashErrors = @($hashRows | Where-Object Status -eq 'ERROR').Count
$errors = @($script:Records | Where-Object Status -eq 'ERROR').Count
Write-Host "Finished: $script:Out ($errors collection/hash errors). SHA256SUMS.csv excludes itself."
if ($hashErrors -gt 0) { Write-Host 'Hash failures are recorded in SHA256SUMS.csv.' }
if ($errors -gt 0) { exit 2 }
exit 0
