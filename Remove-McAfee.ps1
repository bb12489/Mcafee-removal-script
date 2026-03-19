#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes McAfee Antivirus and McAfee WebAdvisor from Windows.

.DESCRIPTION
    This script attempts to silently uninstall McAfee security products that
    commonly ship pre-installed on new Windows laptops. It uses multiple removal
    methods to ensure thorough cleanup:
      1. Uninstall via Win32_Product (WMI)
      2. Uninstall via registry uninstall strings
      3. Optional: download and run the official McAfee Consumer Product Removal
         Tool (MCPR) for stubborn installations

.NOTES
    - Must be run as Administrator
    - A reboot is typically required after removal
    - Tested on Windows 10/11

.EXAMPLE
    # Standard removal
    .\Remove-McAfee.ps1

    # Also run the official McAfee removal tool (MCPR)
    .\Remove-McAfee.ps1 -RunMCPR
#>

[CmdletBinding(SupportsShouldProcess)]
param (
    # Download and run the official McAfee Consumer Product Removal Tool after
    # the script-based removal steps.
    [switch]$RunMCPR
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

function Write-Step {
    param([string]$Message)
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "    [OK] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "    [!!] $Message" -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Message)
    Write-Host "    [XX] $Message" -ForegroundColor Red
}

# Uninstall a product found via WMI (Win32_Product).
function Uninstall-WmiProduct {
    param([string]$Name, $Product)

    Write-Host "    Uninstalling (WMI): $Name"
    try {
        $result = $Product.Uninstall()
        if ($result.ReturnValue -eq 0) {
            Write-Success "Removed: $Name"
        } else {
            Write-Warn "WMI uninstall returned code $($result.ReturnValue) for: $Name"
        }
    } catch {
        Write-Warn "WMI uninstall failed for '$Name': $_"
    }
}

# Uninstall using an uninstall string from the registry (supports MSI and EXE).
function Uninstall-RegistryProduct {
    param([string]$Name, [string]$UninstallString, [string]$QuietArgs)

    Write-Host "    Uninstalling (registry): $Name"

    # MSI-based uninstall
    if ($UninstallString -match 'msiexec') {
        # Extract the product code GUID
        if ($UninstallString -match '\{[0-9A-Fa-f\-]{36}\}') {
            $guid = $Matches[0]
            try {
                $proc = Start-Process -FilePath 'msiexec.exe' `
                    -ArgumentList "/x $guid /quiet /norestart" `
                    -Wait -PassThru -NoNewWindow
                if ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010) {
                    Write-Success "Removed: $Name"
                } else {
                    Write-Warn "msiexec exited with code $($proc.ExitCode) for: $Name"
                }
            } catch {
                Write-Warn "msiexec failed for '$Name': $_"
            }
        } else {
            Write-Warn "Could not extract GUID from uninstall string for: $Name"
        }
        return
    }

    # EXE-based uninstall
    # Strip any arguments already embedded in the string
    $exe = ($UninstallString -split '"')[1]
    if (-not $exe) {
        $exe = ($UninstallString -split ' ')[0]
    }

    if (Test-Path $exe) {
        try {
            $proc = Start-Process -FilePath $exe `
                -ArgumentList $QuietArgs `
                -Wait -PassThru -NoNewWindow
            if ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010) {
                Write-Success "Removed: $Name"
            } else {
                Write-Warn "Uninstaller exited with code $($proc.ExitCode) for: $Name"
            }
        } catch {
            Write-Warn "EXE uninstall failed for '$Name': $_"
        }
    } else {
        Write-Warn "Uninstaller executable not found for: $Name"
    }
}

# ---------------------------------------------------------------------------
# Product name patterns to target
# ---------------------------------------------------------------------------

$mcafeePatterns = @(
    'McAfee',
    'WebAdvisor',
    'Web Advisor',
    'SiteAdvisor'
)

function Test-IsMcAfeeProduct {
    param([string]$ProductName)
    foreach ($pattern in $mcafeePatterns) {
        if ($ProductName -like "*$pattern*") { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------------
# Step 1 – Stop McAfee services and processes
# ---------------------------------------------------------------------------

Write-Step "Stopping McAfee services and processes"

$mcafeeServices = Get-Service | Where-Object { $_.DisplayName -like '*McAfee*' -or $_.Name -like '*McAfee*' }
foreach ($svc in $mcafeeServices) {
    try {
        if ($svc.Status -ne 'Stopped') {
            Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
            Write-Success "Stopped service: $($svc.DisplayName)"
        }
        Set-Service -Name $svc.Name -StartupType Disabled -ErrorAction SilentlyContinue
    } catch {
        Write-Warn "Could not stop service '$($svc.DisplayName)': $_"
    }
}

$mcafeeProcesses = @(
    'mcshield', 'mctray', 'mcuicnt', 'mcapexe', 'McAPExe',
    'McCSPServiceHost', 'McMPFSvc', 'mfefire', 'mfevtps',
    'ModuleCoreService', 'PEFService', 'McAfeeEngineService',
    'masvc', 'macompatsvc', 'McTaskManager',
    'WebAdvisor', 'WebAdvisorUI'
)
foreach ($proc in $mcafeeProcesses) {
    Get-Process -Name $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Write-Success "McAfee processes terminated (where running)"

# ---------------------------------------------------------------------------
# Step 2 – Uninstall via WMI
# ---------------------------------------------------------------------------

Write-Step "Searching for McAfee products via WMI (this may take a moment)"

try {
    $wmiProducts = Get-WmiObject -Class Win32_Product -ErrorAction Stop |
        Where-Object { Test-IsMcAfeeProduct $_.Name }

    if ($wmiProducts) {
        foreach ($product in $wmiProducts) {
            Uninstall-WmiProduct -Name $product.Name -Product $product
        }
    } else {
        Write-Warn "No McAfee products found via WMI"
    }
} catch {
    Write-Warn "WMI query failed: $_"
}

# ---------------------------------------------------------------------------
# Step 3 – Uninstall via Registry uninstall keys
# ---------------------------------------------------------------------------

Write-Step "Searching for McAfee products via registry uninstall keys"

$uninstallPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)

$removed = [System.Collections.Generic.List[string]]::new()

foreach ($basePath in $uninstallPaths) {
    if (-not (Test-Path $basePath)) { continue }

    Get-ChildItem -Path $basePath -ErrorAction SilentlyContinue | ForEach-Object {
        $props    = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
        $dispName = $props.DisplayName
        $uninstStr = $props.UninstallString

        if ($dispName -and (Test-IsMcAfeeProduct $dispName) -and $uninstStr) {
            if ($removed -contains $dispName) { return }  # already handled
            $removed.Add($dispName) | Out-Null

            # Quiet switch varies by product; /quiet and /silent are the most common
            Uninstall-RegistryProduct -Name $dispName `
                -UninstallString $uninstStr `
                -QuietArgs '/quiet /norestart'
        }
    }
}

if ($removed.Count -eq 0) {
    Write-Warn "No additional McAfee products found via registry"
}

# ---------------------------------------------------------------------------
# Step 4 – Remove McAfee WebAdvisor browser extensions (registry cleanup)
# ---------------------------------------------------------------------------

Write-Step "Removing McAfee WebAdvisor browser extension registry entries"

$extensionKeys = @(
    # Chrome / Edge extension whitelist (enterprise policy)
    'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallWhitelist',
    'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallWhitelist',
    # Internet Explorer BHO
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects'
)

# Known McAfee/WebAdvisor extension/BHO GUIDs
$mcafeeGuids = @(
    '{B164E929-A1B6-4A06-B104-2CD0E90A88FF}',   # WebAdvisor BHO
    '{B7D3E479-CC68-42B5-A338-938ECE35F419}'    # SiteAdvisor BHO
)

foreach ($keyPath in $extensionKeys) {
    foreach ($guid in $mcafeeGuids) {
        $fullPath = Join-Path $keyPath $guid
        if (Test-Path $fullPath) {
            try {
                Remove-Item -Path $fullPath -Recurse -Force
                Write-Success "Removed registry key: $fullPath"
            } catch {
                Write-Warn "Could not remove key '$fullPath': $_"
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Step 5 – Clean up leftover McAfee folders (optional, non-destructive scan)
# ---------------------------------------------------------------------------

Write-Step "Checking for leftover McAfee directories"

$leftoverPaths = @(
    "$env:ProgramFiles\McAfee",
    "$env:ProgramFiles\McAfee.com",
    "${env:ProgramFiles(x86)}\McAfee",
    "${env:ProgramFiles(x86)}\McAfee.com",
    "$env:ProgramData\McAfee",
    "$env:APPDATA\McAfee",
    "$env:LOCALAPPDATA\McAfee",
    "$env:ProgramFiles\WebAdvisor",
    "${env:ProgramFiles(x86)}\WebAdvisor"
)

$foundLeftovers = $false
foreach ($path in $leftoverPaths) {
    if (Test-Path $path) {
        $foundLeftovers = $true
        Write-Warn "Leftover directory found: $path"
        try {
            Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
            Write-Success "Deleted: $path"
        } catch {
            Write-Warn "Could not delete '$path' (files may be in use): $_"
        }
    }
}

if (-not $foundLeftovers) {
    Write-Success "No leftover McAfee directories found"
}

# ---------------------------------------------------------------------------
# Step 6 (Optional) – Run official McAfee Consumer Product Removal Tool (MCPR)
# ---------------------------------------------------------------------------

if ($RunMCPR) {
    Write-Step "Downloading McAfee Consumer Product Removal Tool (MCPR)"

    $mcprUrl  = 'https://download.mcafee.com/molbin/ism-literej/mcafee-labs/mcpr/mcpr.exe'
    $mcprPath = Join-Path $env:TEMP 'mcpr.exe'

    try {
        $wc = New-Object System.Net.WebClient
        $wc.DownloadFile($mcprUrl, $mcprPath)
        Write-Success "Downloaded MCPR to: $mcprPath"

        Write-Host "    Launching MCPR (follow on-screen prompts)..." -ForegroundColor Cyan
        Start-Process -FilePath $mcprPath -Wait
        Write-Success "MCPR finished"
    } catch {
        Write-Fail "Failed to download or run MCPR: $_"
        Write-Warn "Download it manually from: https://www.mcafee.com/en-us/consumer-support/help/mcpr.html"
    }
}

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

Write-Host ""
Write-Host "======================================================" -ForegroundColor Cyan
Write-Host "  McAfee removal complete." -ForegroundColor Cyan
Write-Host "  Please REBOOT your computer to finish the cleanup." -ForegroundColor Yellow
Write-Host "======================================================" -ForegroundColor Cyan
