<#
.SYNOPSIS
    JumpCloud remediation script — thoroughly removes McAfee from Windows.

.DESCRIPTION
    Designed to run as a JumpCloud Command (SYSTEM context, 64-bit PowerShell).

    Removal approach:
      1. Downloads McAfee's own cleanup tools (Mccleanup.exe) from a trusted
         public mirror and runs them with a full component list.
      2. Silently uninstalls any remaining registry-listed McAfee products
         (MSI and EXE paths).
      3. Removes McAfee Safe Connect, Start Menu shortcuts, AppX package,
         and leftover registry keys.
      4. Force-deletes residual McAfee directories.
      5. Performs a final detection pass:
           - Clean (0 files, no registry) → exit 0
           - Residual with file locks     → schedule midnight reboot, register
             a one-shot startup task for a post-reboot cleanup pass, exit 0
           - Still installed              → exit 1 (JumpCloud re-queues the run)

    Reboot marker : C:\ProgramData\Debloat\McAfeeRemoval.reboot.json
    Log file      : C:\ProgramData\Debloat\Logs\RemoveMcAfee.log

.PARAMETER PostReboot
    Internal flag — set automatically by the McAfeeRemovalPostReboot scheduled
    task that runs after a reboot triggered by this script.

.NOTES
    - Must run as SYSTEM (JumpCloud default for Commands).
    - A reboot is often required on first run; JumpCloud will retry and the
      post-reboot task will finish cleanup automatically.
#>

[CmdletBinding()]
param(
    [switch]$PostReboot
)

$ErrorActionPreference = "SilentlyContinue"
$ThisScriptPath = $PSCommandPath

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

$logFolder = "C:\ProgramData\Debloat\Logs"
if (-not (Test-Path $logFolder)) { New-Item -ItemType Directory -Path $logFolder -Force | Out-Null }
$logFile = Join-Path $logFolder "RemoveMcAfee.log"

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO","WARNING","ERROR","DEBUG")] [string]$Level = "INFO"
    )
    $entry = "{0} [{1}] {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Level, $Message
    Write-Output $entry
    Add-Content -Path $logFile -Value $entry -ErrorAction SilentlyContinue
}

Write-Log "=== McAfee Removal Script — JumpCloud (SYSTEM) ==="
Write-Log ("PostReboot switch: {0}" -f $PostReboot.IsPresent)

# ---------------------------------------------------------------------------
# Helper: run a process silently, capturing stdout/stderr to temp files so
# they don't pollute the JumpCloud output stream with noise.
# ---------------------------------------------------------------------------

function Invoke-ProcessQuiet {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList,
        [string]$Description = "Process"
    )
    $id  = [guid]::NewGuid().ToString()
    $out = Join-Path $env:TEMP "mcafee_${id}_out.log"
    $err = Join-Path $env:TEMP "mcafee_${id}_err.log"
    try {
        $proc = Start-Process -FilePath $FilePath `
            -ArgumentList $ArgumentList `
            -Wait -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput $out `
            -RedirectStandardError  $err
        Write-Log ("{0} exited with code {1}" -f $Description, $proc.ExitCode) "DEBUG"
        return $proc.ExitCode
    } catch {
        Write-Log ("{0} failed to start: {1}" -f $Description, $_) "WARNING"
        return $null
    } finally {
        Remove-Item $out, $err -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

function Get-McAfeeStatus {
    param([int]$FileThreshold = 10)

    $foundRegistry = $false
    $totalFiles    = 0

    $regPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    )
    foreach ($rp in $regPaths) {
        if (Test-Path $rp) {
            Get-ChildItem -Path $rp -ErrorAction SilentlyContinue | ForEach-Object {
                $dn = $_.GetValue("DisplayName")
                if ($dn -and $dn -like "*McAfee*") {
                    Write-Log ("Registry entry: {0}" -f $dn) "DEBUG"
                    $foundRegistry = $true
                }
            }
        }
    }

    foreach ($dir in @("C:\Program Files\McAfee","C:\Program Files (x86)\McAfee","C:\ProgramData\McAfee")) {
        if (Test-Path $dir) {
            $count = (Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue).Count
            Write-Log ("{0} — {1} file(s)" -f $dir, $count) "DEBUG"
            $totalFiles += $count
        }
    }
    Write-Log ("Total McAfee files: {0}" -f $totalFiles) "DEBUG"

    $qcshm = $null -ne (Get-Process -Name "QcShm" -ErrorAction SilentlyContinue)
    Write-Log ("QcShm running: {0}" -f $qcshm) "DEBUG"

    $state = 0
    if     ($foundRegistry -or ($totalFiles -gt $FileThreshold)) { $state = 1 }
    elseif ($totalFiles -eq 0)                                    { $state = 0 }
    elseif ($totalFiles -le $FileThreshold -and $qcshm)          { $state = 2 }

    [pscustomobject]@{
        State         = $state
        FoundRegistry = $foundRegistry
        TotalFiles    = $totalFiles
        QcShmRunning  = $qcshm
    }
}

function Get-McAfeeLockIndicators {
    $hits = [System.Collections.Generic.List[string]]::new()
    if ($null -ne (Get-Process -Name "QcShm" -ErrorAction SilentlyContinue)) { $hits.Add("Process:QcShm") }
    foreach ($svc in @("mc-wps-update")) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s -and $s.Status -eq "Running") { $hits.Add("Service:$svc") }
    }
    foreach ($drv in @("mfesec","mfeelam")) {
        $d = Get-Service -Name $drv -ErrorAction SilentlyContinue
        if ($d -and $d.Status -eq "Running") { $hits.Add("Driver:$drv") }
    }
    if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")  { $hits.Add("PendingReboot:CBS") }
    if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") { $hits.Add("PendingReboot:WU") }
    $pfr = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" `
               -Name "PendingFileRenameOperations" -ErrorAction SilentlyContinue
    if ($pfr -and $pfr.PendingFileRenameOperations) { $hits.Add("PendingReboot:PFR") }
    return ,$hits.ToArray()
}

# ---------------------------------------------------------------------------
# Reboot helpers
# ---------------------------------------------------------------------------

$DebloatFolder    = "C:\ProgramData\Debloat"
$RebootMarkerPath = Join-Path $DebloatFolder "McAfeeRemoval.reboot.json"

function Get-LastBootUtc {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os) { return ([datetime]$os.LastBootUpTime).ToUniversalTime() }
    } catch {}
    return $null
}

function Get-RebootMarker {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    try {
        $raw = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
        if ($raw) { return ($raw | ConvertFrom-Json -ErrorAction SilentlyContinue) }
    } catch {}
    return $null
}

function Set-RebootMarker {
    param([string]$MarkerPath, [string]$Reason)
    try {
        if (-not (Test-Path (Split-Path $MarkerPath))) {
            New-Item -ItemType Directory -Path (Split-Path $MarkerPath) -Force | Out-Null
        }
        [pscustomobject]@{
            CreatedUtc = (Get-Date).ToUniversalTime().ToString("o")
            Reason     = $Reason
        } | ConvertTo-Json -Compress | Set-Content -Path $MarkerPath -Encoding Ascii -Force
        Write-Log ("Wrote reboot marker: {0}  Reason: {1}" -f $MarkerPath, $Reason) "INFO"
    } catch { Write-Log ("Failed to write reboot marker: {0}" -f $_) "WARNING" }
}

function Clear-RebootMarker {
    param([string]$MarkerPath)
    try {
        if (Test-Path $MarkerPath) {
            Remove-Item -Path $MarkerPath -Force -ErrorAction SilentlyContinue
            Write-Log ("Cleared reboot marker: {0}" -f $MarkerPath) "INFO"
        }
    } catch {}
}

function Set-RebootAtMidnight {
    $now      = Get-Date
    $midnight = [datetime]::Today.AddDays(1)
    $secs     = [int]($midnight - $now).TotalSeconds
    Write-Log ("Scheduling reboot at midnight in {0} seconds." -f $secs) "INFO"
    shutdown.exe /r /t $secs
}

# ---------------------------------------------------------------------------
# Post-reboot task: copies this script to a stable path and registers a
# one-shot startup task that re-runs with -PostReboot, then deletes itself.
# ---------------------------------------------------------------------------

function Register-PostRebootTask {
    param([string]$WorkingFolder)

    $stableScript = Join-Path $WorkingFolder "mcafee_remediate_postreboot.ps1"
    $taskName     = "McAfeeRemovalPostReboot"

    try {
        if ($ThisScriptPath -and (Test-Path $ThisScriptPath)) {
            $content = Get-Content -Path $ThisScriptPath -Raw -ErrorAction SilentlyContinue
            if ($content) {
                Set-Content -Path $stableScript -Value $content -Encoding Ascii -Force
            }
        }
        if (-not (Test-Path $stableScript)) {
            Write-Log "Could not stage post-reboot script — scheduled task will not be registered." "WARNING"
            return
        }
    } catch {
        Write-Log ("Failed to stage post-reboot script: {0}" -f $_) "WARNING"
        return
    }

    $taskCmd = "/c powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden " +
               "-File `"$stableScript`" -PostReboot & schtasks.exe /Delete /TN `"$taskName`" /F"

    try {
        Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue |
            Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue | Out-Null

        $a = New-ScheduledTaskAction  -Execute "cmd.exe" -Argument $taskCmd
        $t = New-ScheduledTaskTrigger -AtStartup
        $p = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $s = New-ScheduledTaskSettingsSet -Compatibility Win8 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $taskName -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
        Write-Log "Registered startup task '$taskName' for post-reboot cleanup." "INFO"
    } catch { Write-Log ("Failed to register post-reboot task: {0}" -f $_) "WARNING" }
}

function Remove-PostRebootTask {
    $taskName = "McAfeeRemovalPostReboot"
    try {
        if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
            Write-Log "Removed startup task '$taskName'." "INFO"
        }
    } catch {}
}

# ---------------------------------------------------------------------------
# Working folder
# ---------------------------------------------------------------------------

if (-not (Test-Path $DebloatFolder)) {
    New-Item -Path $DebloatFolder -ItemType Directory -Force | Out-Null
    Write-Log "Created working folder: $DebloatFolder"
}

# ---------------------------------------------------------------------------
# Reboot marker guard
# ---------------------------------------------------------------------------

$marker = Get-RebootMarker -Path $RebootMarkerPath
if ($marker -and $marker.CreatedUtc) {
    $markerUtc = $null
    try { $markerUtc = [datetime]::Parse($marker.CreatedUtc).ToUniversalTime() } catch {}
    $bootUtc = Get-LastBootUtc

    if ($markerUtc -and (([datetime]::UtcNow - $markerUtc).TotalHours -ge 48)) {
        Write-Log "Reboot marker older than 48 h — clearing and continuing." "WARNING"
        Clear-RebootMarker -MarkerPath $RebootMarkerPath
    } elseif ($bootUtc -and $markerUtc -and ($bootUtc -gt $markerUtc)) {
        Write-Log "Device rebooted since marker was written — clearing and continuing." "INFO"
        Clear-RebootMarker -MarkerPath $RebootMarkerPath
    } elseif (-not $PostReboot) {
        Write-Log ("Reboot pending, deferring remediation. Reason: {0}" -f $marker.Reason) "WARNING"
        Register-PostRebootTask -WorkingFolder $DebloatFolder
        exit 0
    }
}

# ---------------------------------------------------------------------------
# Pre-check — skip if already clean
# ---------------------------------------------------------------------------

$preStatus = Get-McAfeeStatus -FileThreshold 10
switch ($preStatus.State) {
    0 {
        Write-Log "Pre-check: McAfee cleanly removed. Nothing to do." "INFO"
        Clear-RebootMarker -MarkerPath $RebootMarkerPath
        if ($PostReboot) { Remove-PostRebootTask }
        exit 0
    }
    2 {
        Write-Log "Pre-check: Residual files with file locks — scheduling reboot." "INFO"
        Set-RebootAtMidnight
        Register-PostRebootTask -WorkingFolder $DebloatFolder
        Set-RebootMarker -MarkerPath $RebootMarkerPath -Reason "PreCheck:ResidualLocked"
        exit 0
    }
    1 { Write-Log "Pre-check: McAfee detected — proceeding with removal." "INFO" }
}

# ---------------------------------------------------------------------------
# Download McAfee cleanup tools
# ---------------------------------------------------------------------------

$McAfeeCleanZipUrl = "https://github.com/nullifyac/McAfee_Removal/raw/refs/heads/main/mcafeeclean.zip"
$McCleanupZipUrl   = "https://github.com/nullifyac/McAfee_Removal/raw/refs/heads/main/mccleanup.zip"
$McAfeeCleanZip    = Join-Path $DebloatFolder "mcafeeclean.zip"
$McCleanupZip      = Join-Path $DebloatFolder "mccleanup.zip"

function Get-FileIfMissing {
    param([string]$Url, [string]$LocalPath, [string]$Name)
    if (Test-Path $LocalPath) {
        Write-Log ("$Name already present — skipping download.") "DEBUG"
        return
    }
    Write-Log ("Downloading $Name ...") "INFO"
    try {
        Invoke-WebRequest -Uri $Url -OutFile $LocalPath -UseBasicParsing -ErrorAction Stop
        Write-Log ("Downloaded $Name to $LocalPath") "DEBUG"
    } catch {
        Write-Log ("Failed to download $Name : $_") "WARNING"
    }
}

Get-FileIfMissing -Url $McAfeeCleanZipUrl -LocalPath $McAfeeCleanZip -Name "mcafeeclean.zip"
Get-FileIfMissing -Url $McCleanupZipUrl   -LocalPath $McCleanupZip   -Name "mccleanup.zip"

# ---------------------------------------------------------------------------
# Run McAfee cleanup tools (Mccleanup.exe)
# The -p argument list targets every known McAfee component.
# ---------------------------------------------------------------------------

$cleanupArgs = @(
    "-p",
    "StopServices,MFSY,PEF,MXD,CSP,Sustainability,MOCP,MFP,APPSTATS,Auth,EMproxy,FWdiver,HW," +
    "MAS,MAT,MBK,MCPR,McProxy,McSvcHost,VUL,MHN,MNA,MOBK,MPFP,MPFPCU,MPS,SHRED,MPSCU,MQC," +
    "MQCCU,MSAD,MSHR,MSK,MSKCU,MWL,NMC,RedirSvc,VS,REMEDIATION,MSC,YAP,TRUEKEY,LAM,PCB," +
    "Symlink,SafeConnect,MGS,WMIRemover,RESIDUE",
    "-v", "-s"
)

function Start-McAfeeCleanupTool {
    param([string]$ZipPath, [string]$ExtractFolder, [string]$ToolName)

    if (-not (Test-Path $ZipPath)) {
        Write-Log ("$ToolName ZIP not found at $ZipPath — skipping.") "WARNING"
        return
    }
    Write-Log "Extracting $ToolName ..." "INFO"
    if (-not (Test-Path $ExtractFolder)) { New-Item -ItemType Directory -Path $ExtractFolder -Force | Out-Null }
    try {
        Expand-Archive -Path $ZipPath -DestinationPath $ExtractFolder -Force
        $exe = Join-Path $ExtractFolder "Mccleanup.exe"
        if (Test-Path $exe) {
            Write-Log "Running $ToolName ($exe) ..." "INFO"
            Invoke-ProcessQuiet -FilePath $exe -ArgumentList $cleanupArgs -Description "$ToolName cleanup"
            Write-Log "$ToolName complete." "INFO"
        } else {
            Write-Log "Mccleanup.exe not found after extracting $ToolName." "WARNING"
        }
    } catch {
        Write-Log ("Failed to run $ToolName : $_") "WARNING"
    }
}

$ExtractFolder1 = Join-Path $DebloatFolder "mcafeeclean_extracted"
$ExtractFolder2 = Join-Path $DebloatFolder "mccleanup_extracted"
Start-McAfeeCleanupTool -ZipPath $McAfeeCleanZip -ExtractFolder $ExtractFolder1 -ToolName "mcafeeclean"
Start-McAfeeCleanupTool -ZipPath $McCleanupZip   -ExtractFolder $ExtractFolder2 -ToolName "mccleanup"

# ---------------------------------------------------------------------------
# Uninstall McAfee Security Scan Plus (dedicated EXE uninstaller)
# ---------------------------------------------------------------------------

$ssUninstaller = "C:\Program Files (x86)\McAfee Security Scan\uninstall.exe"
if (Test-Path $ssUninstaller) {
    Write-Log "Uninstalling McAfee Security Scan Plus ..." "INFO"
    @("SSScheduler","mc-webview-cnt") | ForEach-Object {
        Get-Process -Name $_ -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    Invoke-ProcessQuiet -FilePath $ssUninstaller -ArgumentList @("/S", "/inner") `
        -Description "McAfee Security Scan Plus uninstall"
}

# ---------------------------------------------------------------------------
# Uninstall remaining registry-listed McAfee products
# ---------------------------------------------------------------------------

Write-Log "Uninstalling remaining registry-listed McAfee products ..." "INFO"

$regPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
)

foreach ($rp in $regPaths) {
    if (-not (Test-Path $rp)) { continue }
    $apps = Get-ChildItem $rp -ErrorAction SilentlyContinue |
            Get-ItemProperty -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like "*McAfee*" }

    foreach ($app in $apps) {
        $dn  = $app.DisplayName
        $cmd = $app.UninstallString
        if (-not $cmd) { continue }
        Write-Log ("Uninstalling: $dn") "INFO"
        try {
            if ($cmd -match "msiexec") {
                $args = $cmd -replace "msiexec.exe","" -replace "/I","/X "
                if ($args -notmatch "/quiet") { $args += " /quiet /norestart" }
                Invoke-ProcessQuiet -FilePath "msiexec.exe" -ArgumentList @($args) -Description "Uninstall $dn"
            } else {
                if ($cmd -notmatch "/quiet") { $cmd += " /quiet /norestart" }
                Invoke-ProcessQuiet -FilePath "cmd.exe" -ArgumentList @("/c", $cmd) -Description "Uninstall $dn"
            }
        } catch { Write-Log ("Uninstall failed for $dn : $_") "WARNING" }
    }
}

# ---------------------------------------------------------------------------
# McAfee Safe Connect
# ---------------------------------------------------------------------------

Write-Log "Checking for McAfee Safe Connect ..." "INFO"
foreach ($rp in $regPaths) {
    if (-not (Test-Path $rp)) { continue }
    $sc = Get-ChildItem $rp -ErrorAction SilentlyContinue |
          Get-ItemProperty -ErrorAction SilentlyContinue |
          Where-Object { $_.DisplayName -match "McAfee Safe Connect" }
    foreach ($item in $sc) {
        if ($item.UninstallString) {
            Write-Log "Uninstalling McAfee Safe Connect ..." "INFO"
            Invoke-ProcessQuiet -FilePath "cmd.exe" `
                -ArgumentList @("/c", "$($item.UninstallString) /quiet /norestart") `
                -Description "McAfee Safe Connect uninstall"
        }
    }
}

# ---------------------------------------------------------------------------
# Start Menu, AppX, registry key cleanup
# ---------------------------------------------------------------------------

$startMenuPath = "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\McAfee"
if (Test-Path $startMenuPath) {
    Remove-Item $startMenuPath -Recurse -Force -ErrorAction SilentlyContinue
    Write-Log "Removed McAfee Start Menu folder." "DEBUG"
}

$wpsKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\McAfee.WPS"
if (Test-Path $wpsKey) {
    Remove-Item $wpsKey -Recurse -Force -ErrorAction SilentlyContinue
    Write-Log "Removed McAfee.WPS registry key." "DEBUG"
}

Write-Log "Removing McAfee AppX provisioned package (if present) ..." "INFO"
try {
    $appx = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq "McAfeeWPSSparsePackage" }
    if ($appx) {
        Remove-AppxProvisionedPackage -Online -PackageName $appx.PackageName -AllUsers -ErrorAction SilentlyContinue
        Write-Log "Removed McAfee AppX package." "DEBUG"
    }
} catch { Write-Log ("AppX removal failed: $_") "WARNING" }

Write-Log "Purging remaining McAfee registry entries ..." "INFO"
foreach ($rp in $regPaths) {
    if (-not (Test-Path $rp)) { continue }
    Get-ChildItem $rp -ErrorAction SilentlyContinue | ForEach-Object {
        $dn = $_.GetValue("DisplayName")
        if ($dn -and $dn -like "*McAfee*") {
            try {
                Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                Write-Log ("Removed registry entry: $dn") "DEBUG"
            } catch { Write-Log ("Could not remove registry entry for $dn : $_") "WARNING" }
        }
    }
}

# ---------------------------------------------------------------------------
# Remove McAfee directories
# ---------------------------------------------------------------------------

Write-Log "Removing McAfee directories ..." "INFO"

# Stop last known file-locking services/processes before deleting
try { Get-Service -Name "mc-wps-update" -ErrorAction SilentlyContinue | Stop-Service -Force -ErrorAction SilentlyContinue } catch {}
try { Get-Process -Name "QcShm" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue } catch {}

foreach ($dir in @("C:\Program Files\McAfee","C:\Program Files (x86)\McAfee","C:\ProgramData\McAfee")) {
    if (Test-Path $dir) {
        Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $dir) {
            Write-Log ("Force-removing via cmd.exe: $dir") "DEBUG"
            Invoke-ProcessQuiet -FilePath "cmd.exe" `
                -ArgumentList @("/c", "rd /s /q `"$dir`" 1>nul 2>nul") `
                -Description "Force-delete $dir"
        }
    }
}

# ---------------------------------------------------------------------------
# Clean up temporary extraction folders and ZIPs
# ---------------------------------------------------------------------------

foreach ($item in @($ExtractFolder1, $ExtractFolder2, $McAfeeCleanZip, $McCleanupZip)) {
    if (Test-Path $item) {
        Remove-Item $item -Recurse -Force -ErrorAction SilentlyContinue
        Write-Log ("Removed temp item: $item") "DEBUG"
    }
}

# ---------------------------------------------------------------------------
# Final detection
# ---------------------------------------------------------------------------

Write-Log "Running final detection check ..." "INFO"
$finalStatus = Get-McAfeeStatus -FileThreshold 10
$locks       = Get-McAfeeLockIndicators
if ($locks.Count -gt 0) { Write-Log ("Lock indicators: {0}" -f ($locks -join ", ")) "INFO" }

switch ($finalStatus.State) {
    0 {
        Write-Log "FINAL: McAfee cleanly removed. Done." "INFO"
        Clear-RebootMarker -MarkerPath $RebootMarkerPath
        if ($PostReboot) { Remove-PostRebootTask }
        exit 0
    }
    2 {
        Write-Log "FINAL: Residual files with file locks — scheduling midnight reboot." "INFO"
        Set-RebootAtMidnight
        Register-PostRebootTask -WorkingFolder $DebloatFolder
        Set-RebootMarker -MarkerPath $RebootMarkerPath -Reason "Final:ResidualLocked"
        exit 0
    }
    1 {
        if (-not $finalStatus.FoundRegistry -and $finalStatus.TotalFiles -gt 0 -and $locks.Count -gt 0) {
            Write-Log "FINAL: File locks preventing cleanup — scheduling midnight reboot." "WARNING"
            Set-RebootAtMidnight
            Register-PostRebootTask -WorkingFolder $DebloatFolder
            Set-RebootMarker -MarkerPath $RebootMarkerPath -Reason ("Final:FileLocks:" + ($locks -join ","))
            exit 0
        }
        Write-Log "FINAL: McAfee still detected — exiting 1 for JumpCloud to retry." "WARNING"
        exit 1
    }
}
