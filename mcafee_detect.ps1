<#
.SYNOPSIS
    JumpCloud detection script — reports whether McAfee is still present.

.DESCRIPTION
    Designed to run as a JumpCloud Command (SYSTEM context).
    Exit 0 = McAfee is gone (or a reboot is pending to finish cleanup).
    Exit 1 = McAfee is still detected; run the remediation script.

    Reboot marker: C:\ProgramData\Debloat\McAfeeRemoval.reboot.json
    Automatically clears the marker once the device has rebooted, then
    re-evaluates. If the marker is older than 48 hours it is discarded
    and detection runs fresh.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"

$fileThreshold    = 10
$debloatFolder    = "C:\ProgramData\Debloat"
$rebootMarkerPath = Join-Path $debloatFolder "McAfeeRemoval.reboot.json"

Write-Output "=== McAfee Detection Script (JumpCloud) ==="

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Get-LastBootUtc {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os -and $os.LastBootUpTime) {
            return ([datetime]$os.LastBootUpTime).ToUniversalTime()
        }
    } catch {}
    return $null
}

function Get-RebootMarker {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $null }
    try {
        $raw = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
        if (-not $raw) { return $null }
        return ($raw | ConvertFrom-Json -ErrorAction SilentlyContinue)
    } catch { return $null }
}

function Clear-RebootMarker {
    param([string]$Path)
    try {
        if (Test-Path $Path) { Remove-Item -Path $Path -Force -ErrorAction SilentlyContinue }
    } catch {}
}

# ---------------------------------------------------------------------------
# Reboot marker check
# ---------------------------------------------------------------------------

$marker = Get-RebootMarker -Path $rebootMarkerPath
if ($marker -and $marker.CreatedUtc) {
    $markerUtc = $null
    try { $markerUtc = [datetime]::Parse($marker.CreatedUtc).ToUniversalTime() } catch {}

    $bootUtc = Get-LastBootUtc

    if ($markerUtc -and (([datetime]::UtcNow - $markerUtc).TotalHours -ge 48)) {
        Write-Output "Reboot marker is older than 48 hours. Clearing and running fresh detection."
        Clear-RebootMarker -Path $rebootMarkerPath
    } elseif ($bootUtc -and $markerUtc -and ($bootUtc -gt $markerUtc)) {
        Write-Output "Device has rebooted since marker was written. Clearing marker and running fresh detection."
        Clear-RebootMarker -Path $rebootMarkerPath
    } else {
        Write-Output "Reboot pending/required (marker present, no reboot detected yet). Treating as compliant."
        exit 0
    }
}

# ---------------------------------------------------------------------------
# Registry detection
# ---------------------------------------------------------------------------

$foundRegistry = $false
$regPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
)

foreach ($rp in $regPaths) {
    if (Test-Path $rp) {
        $matches = Get-ItemProperty -Path "$rp\*" -ErrorAction SilentlyContinue |
                   Where-Object { $_.DisplayName -like "*McAfee*" }
        foreach ($m in $matches) {
            Write-Output "Registry entry detected: $($m.DisplayName)"
            $foundRegistry = $true
        }
    }
}

# ---------------------------------------------------------------------------
# File/directory detection
# ---------------------------------------------------------------------------

$totalFiles = 0
$mcAfeeDirs = @(
    "C:\Program Files\McAfee",
    "C:\Program Files (x86)\McAfee",
    "C:\ProgramData\McAfee"
)

foreach ($dir in $mcAfeeDirs) {
    if (Test-Path $dir) {
        $count = (Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue).Count
        Write-Output "Directory found: $dir  ($count files)"
        $totalFiles += $count
    } else {
        Write-Output "Directory not found: $dir"
    }
}
Write-Output "Total leftover McAfee files: $totalFiles"

# ---------------------------------------------------------------------------
# Process check (QcShm holds file locks post-uninstall)
# ---------------------------------------------------------------------------

$qcshmRunning = $null -ne (Get-Process -Name "QcShm" -ErrorAction SilentlyContinue)
Write-Output "QcShm.exe running: $qcshmRunning"

# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------

if ($foundRegistry -or ($totalFiles -gt $fileThreshold)) {
    Write-Output "RESULT: McAfee detected (registry entries present or file count exceeds threshold). Exit 1."
    exit 1
} elseif (($totalFiles -gt 0) -and ($totalFiles -le $fileThreshold)) {
    Write-Output "RESULT: Residual McAfee files ($totalFiles) — uninstall complete, reboot may be needed. Exit 0."
    exit 0
} else {
    Write-Output "RESULT: McAfee not detected. Exit 0."
    exit 0
}
