param(
    [Parameter(Mandatory = $true)]
    [string]$ConfigPath,
    [switch]$EnforceOnce,
    [switch]$RemoveRule
)

$ErrorActionPreference = 'Stop'
$ConfigPath = [System.IO.Path]::GetFullPath($ConfigPath)
$statePath = [System.IO.Path]::ChangeExtension($ConfigPath, '.state')
$serviceStatePath = [System.IO.Path]::ChangeExtension($ConfigPath, '.services')
$logPath = [System.IO.Path]::ChangeExtension($ConfigPath, '.log')
$rulePrefix = 'NetMon-Tethering-' + [System.IO.Path]::GetFileNameWithoutExtension($ConfigPath)
$script:firewallReady = $true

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
    if ($config.PSObject.Properties.Name -contains 'BlockedSsids') {
        $blockedSsids = @($config.BlockedSsids | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    }
    elseif ($config.PSObject.Properties.Name -contains 'BlockedSsid') {
        $blockedSsids = @([string]$config.BlockedSsid)
    }
    else {
        $blockedSsids = @()
    }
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
    $currentSsid = Get-CurrentSsid
    if (-not [string]::IsNullOrWhiteSpace($currentSsid) -and $blockedSsids -contains $currentSsid) {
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

function Set-ApplicationFirewallBlock {
    param([bool]$Blocked)

    foreach ($direction in @('Outbound', 'Inbound')) {
        $ruleName = "$rulePrefix-$direction"
        if ($Blocked) {
            $existingRule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
            if ($null -eq $existingRule) {
                New-NetFirewallRule -Name $ruleName `
                    -DisplayName "NetMon tethering block ($targetName, $direction)" `
                    -Program $targetPath `
                    -Direction $direction `
                    -Action Block `
                    -Profile Any `
                    -Enabled True | Out-Null
            }
            elseif ($existingRule.Enabled -ne 'True') {
                Set-NetFirewallRule -Name $ruleName -Enabled True
            }
        }
        else {
            Remove-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
        }
    }
}

function Stop-TargetServices {
    $stoppedNames = @()
    foreach ($process in @(Get-TargetProcesses)) {
        try {
            $services = @(Get-CimInstance -ClassName Win32_Service `
                -Filter "ProcessId = $($process.Id)" -ErrorAction Stop |
                Where-Object { $_.State -eq 'Running' })
            foreach ($service in $services) {
                try {
                    Stop-Service -Name $service.Name -ErrorAction Stop
                    $stoppedNames += $service.Name
                    Write-RuleLog "Stopped service $($service.Name) (PID $($process.Id)) for the restricted network."
                }
                catch {
                    Write-RuleLog "Could not stop service $($service.Name): $($_.Exception.Message)"
                }
            }
        }
        catch {
            Write-RuleLog "Could not inspect services for PID $($process.Id): $($_.Exception.Message)"
        }
    }

    if ($stoppedNames.Count -gt 0) {
        $existingNames = @()
        if (Test-Path -LiteralPath $serviceStatePath) {
            $existingNames = @(Get-Content -LiteralPath $serviceStatePath -Encoding UTF8 |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }

        @($existingNames + $stoppedNames | Sort-Object -Unique) |
            Set-Content -LiteralPath $serviceStatePath -Encoding UTF8
    }
}

function Restore-TargetServices {
    if (-not (Test-Path -LiteralPath $serviceStatePath -PathType Leaf)) {
        return $true
    }

    $failed = $false
    $serviceNames = @(Get-Content -LiteralPath $serviceStatePath -Encoding UTF8 |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    foreach ($serviceName in $serviceNames) {
        try {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            if ($service.Status -eq 'Stopped') {
                Start-Service -Name $serviceName -ErrorAction Stop
                Write-RuleLog "Restarted service $serviceName after leaving the restricted network."
            }
        }
        catch {
            $failed = $true
            Write-RuleLog "Could not restart service ${serviceName}: $($_.Exception.Message)"
        }
    }

    if (-not $failed) {
        Remove-Item -LiteralPath $serviceStatePath -Force
    }

    return -not $failed
}

function Invoke-RestrictedPolicy {
    if (-not (Test-IsRestrictedNetwork)) {
        try {
            Set-ApplicationFirewallBlock -Blocked $false
            $script:firewallReady = $true
        }
        catch {
            $script:firewallReady = $false
            Write-RuleLog "Could not remove application firewall block: $($_.Exception.Message)"
            return $true
        }
        return $false
    }

    try {
        Set-ApplicationFirewallBlock -Blocked $true
        $script:firewallReady = $true
    }
    catch {
        $script:firewallReady = $false
        Write-RuleLog "Could not apply application firewall block: $($_.Exception.Message)"
    }

    $targetProcesses = @(Get-TargetProcesses)
    if ($targetProcesses.Count -gt 0 -and -not (Test-Path -LiteralPath $statePath)) {
        Set-Content -LiteralPath $statePath -Encoding UTF8 -Value 'stopped-by-policy'
    }

    Stop-TargetServices
    foreach ($process in $targetProcesses) {
        try {
            Stop-Process -Id $process.Id -Force -ErrorAction Stop
            Write-RuleLog "Stopped $targetPath (PID $($process.Id)) on a restricted network."
        }
        catch {
            Write-RuleLog "Could not stop PID $($process.Id): $($_.Exception.Message)"
        }
    }

    return $true
}

if ($EnforceOnce) {
    $isRestricted = Invoke-RestrictedPolicy
    if (-not $isRestricted) {
        $null = Restore-TargetServices
    }
    if (-not $script:firewallReady) {
        exit 1
    }
    exit 0
}

if ($RemoveRule) {
    Set-ApplicationFirewallBlock -Blocked $false
    if (-not (Restore-TargetServices)) {
        exit 1
    }

    if (Test-Path -LiteralPath $statePath) {
        if (@(Get-TargetProcesses).Count -eq 0) {
            Start-Process -FilePath $targetPath -ErrorAction Stop | Out-Null
        }
        Remove-Item -LiteralPath $statePath -Force
    }
    exit 0
}

while (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
    if (Invoke-RestrictedPolicy) {
        Start-Sleep -Seconds 5
        continue
    }

    if (Test-Path -LiteralPath $statePath) {
        if (-not (Restore-TargetServices)) {
            Start-Sleep -Seconds 15
            continue
        }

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
