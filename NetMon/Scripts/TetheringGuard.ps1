param(
    [Parameter(Mandatory = $true)]
    [string]$ConfigPath
)

$ErrorActionPreference = 'Stop'
$ConfigPath = [System.IO.Path]::GetFullPath($ConfigPath)
$statePath = [System.IO.Path]::ChangeExtension($ConfigPath, '.state')
$logPath = [System.IO.Path]::ChangeExtension($ConfigPath, '.log')

function Write-RuleLog {
    param([string]$Message)

    Add-Content -LiteralPath $logPath -Encoding UTF8 -Value "[$(Get-Date -Format o)] $Message"
}

if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    exit 0
}

try {
    $config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $targetPath = [System.IO.Path]::GetFullPath([string]$config.ExecutablePath)
    $targetName = [System.IO.Path]::GetFileNameWithoutExtension($targetPath)
    $blockedSsid = [string]$config.BlockedSsid
}
catch {
    Write-RuleLog "Rule configuration could not be read: $($_.Exception.Message)"
    exit 1
}

function Get-CurrentSsid {
    try {
        $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
        $lines = & $netsh wlan show interfaces 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-RuleLog "Could not read WLAN state; netsh exit code $LASTEXITCODE."
            return ''
        }

        foreach ($line in $lines) {
            if ($line -match '^\s*SSID\s*:\s*(.+?)\s*$') {
                return $Matches[1].Trim()
            }
        }
    }
    catch {
        Write-RuleLog "Could not read WLAN state: $($_.Exception.Message)"
    }

    return ''
}

function Test-IsMetered {
    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop
        $null = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
        $profile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
        if ($null -eq $profile) {
            return $false
        }

        return $profile.GetConnectionCost().NetworkCostType -ge 2
    }
    catch {
        Write-RuleLog "Could not read Windows metered-connection state: $($_.Exception.Message)"
        return $false
    }
}

function Test-IsRestrictedNetwork {
    if ((Get-CurrentSsid) -eq $blockedSsid) {
        return $true
    }

    return Test-IsMetered
}

function Get-TargetProcesses {
    $matches = @()
    $candidates = @(Get-Process -Name $targetName -ErrorAction SilentlyContinue)
    foreach ($candidate in $candidates) {
        try {
            $candidatePath = $candidate.Path
            if (-not [string]::IsNullOrWhiteSpace($candidatePath) -and
                [string]::Equals(
                    [System.IO.Path]::GetFullPath($candidatePath),
                    $targetPath,
                    [System.StringComparison]::OrdinalIgnoreCase)) {
                $matches += $candidate
            }
        }
        catch {
            Write-RuleLog "Could not inspect process $($candidate.Id): $($_.Exception.Message)"
        }
    }

    return $matches
}

while (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
    if (Test-IsRestrictedNetwork) {
        foreach ($process in @(Get-TargetProcesses)) {
            try {
                Stop-Process -Id $process.Id -Force -ErrorAction Stop
                if (-not (Test-Path -LiteralPath $statePath)) {
                    Set-Content -LiteralPath $statePath -Encoding UTF8 -Value 'stopped-by-policy'
                }
                Write-RuleLog "Stopped $targetPath (PID $($process.Id)) on a restricted network."
            }
            catch {
                Write-RuleLog "Could not stop PID $($process.Id): $($_.Exception.Message)"
            }
        }

        Start-Sleep -Seconds 5
        continue
    }

    if (Test-Path -LiteralPath $statePath) {
        if (@(Get-TargetProcesses).Count -gt 0) {
            Remove-Item -LiteralPath $statePath -Force
            Write-RuleLog "The target is already running on an unrestricted network; skipped relaunch."
            break
        }

        try {
            Start-Process -FilePath $targetPath -ErrorAction Stop | Out-Null
            Remove-Item -LiteralPath $statePath -Force
            Write-RuleLog "Restarted $targetPath on an unrestricted network without original arguments or session state."
            break
        }
        catch {
            Write-RuleLog "Could not restart ${targetPath}: $($_.Exception.Message)"
            Start-Sleep -Seconds 15
            continue
        }
    }

    break
}
