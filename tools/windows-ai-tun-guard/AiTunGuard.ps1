<#
.SYNOPSIS
  AI-TUN-Guard: Zero-burden Windows Firewall TUN-only Fail-Closed lock for AI desktop apps.
  - Protects ChatGPT (OpenAI.Codex), Claude, Gemini, and Antigravity.
  - Blocks direct outbound traffic on all physical/non-TUN interfaces (0ms kernel drop) while
    allowing Clash Verge Rev TUN (198.18.0.1/30), optional v2rayN TUN (172.18.0.1/30, 172.19.0.1/30),
    IPv6 TUN (fdfe:dcba:9876::/126), and localhost loopback (127.0.0.0/8, ::1).
  - Atomic diff-only sync: zero firewall churn when unchanged, zero-gap updates when apps auto-upgrade.
  - 100% clean uninstall: single firewall group ('AI-TUN-Guard') + single scheduled task ('AI-TUN-Guard-Sync').

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action status
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action enable
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action disable
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action uninstall
#>

[CmdletBinding()]
param(
    [ValidateSet("enable", "sync", "disable", "status", "uninstall", "dryrun")]
    [string]$Action = "status",

    [string]$ConfigPath = "",

    [string]$UserProfilePath = "",

    [switch]$Silent
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$ScriptFullPath = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $ScriptDir "config.json"
}

$FirewallGroup = "AI-TUN-Guard"
$TaskName = "AI-TUN-Guard-Sync"

function Write-Info([string]$Msg) {
    if (-not $Silent) { Write-Host $Msg }
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin {
    if (-not (Test-IsAdmin)) {
        throw "This action requires Administrator privileges. Please run as Administrator (or double-click the .cmd launcher)."
    }
}

function Load-GuardConfig {
    if (-not (Test-Path $ConfigPath)) {
        throw "Config file not found: $ConfigPath"
    }
    $raw = Get-Content -Path $ConfigPath -Raw -Encoding UTF8
    $cfg = $raw | ConvertFrom-Json
    return $cfg
}

function Get-EffectiveUserProfile($Cfg) {
    if (-not [string]::IsNullOrWhiteSpace($UserProfilePath)) {
        return $UserProfilePath.TrimEnd("\")
    }
    if ($Cfg.PSObject.Properties.Name -contains "user_profile" -and -not [string]::IsNullOrWhiteSpace([string]$Cfg.user_profile)) {
        return ([string]$Cfg.user_profile).TrimEnd("\")
    }
    return $env:USERPROFILE.TrimEnd("\")
}

function Get-BlockedLocalAddresses([bool]$AllowV2raynTun) {
    if ($AllowV2raynTun) {
        # Allowed: 127.0.0.0/8, 172.18.0.0/30, 172.19.0.0/30, 198.18.0.0/30, ::1, fdfe:dcba:9876::/126
        return @(
            "0.0.0.1-126.255.255.255",
            "128.0.0.0-172.17.255.255",
            "172.18.0.4-172.18.255.255",
            "172.19.0.4-198.17.255.255",
            "198.18.0.4-255.255.255.255",
            "::2-fdfe:dcba:9875:ffff:ffff:ffff:ffff:ffff",
            "fdfe:dcba:9876::4-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        )
    } else {
        # Allowed: 127.0.0.0/8, 198.18.0.0/30, ::1, fdfe:dcba:9876::/126
        return @(
            "0.0.0.1-126.255.255.255",
            "128.0.0.0-198.17.255.255",
            "198.18.0.4-255.255.255.255",
            "::2-fdfe:dcba:9875:ffff:ffff:ffff:ffff:ffff",
            "fdfe:dcba:9876::4-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        )
    }
}

function Get-AppxPackagesSafe([string]$NamePattern) {
    $pkgs = @()
    try {
        if (Test-IsAdmin) {
            $pkgs = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.Name -like $NamePattern })
        }
    } catch { }
    if ($pkgs.Count -eq 0) {
        try {
            $pkgs = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -like $NamePattern })
        } catch { }
    }
    return $pkgs
}

function Collect-ExesFromDir([string]$DirPath) {
    if (-not $DirPath -or -not (Test-Path $DirPath)) {
        return @()
    }
    return @(
        Get-ChildItem -Path $DirPath -Recurse -Filter "*.exe" -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike "Uninstall*.exe" } |
            Select-Object -ExpandProperty FullName
    )
}

function Resolve-TargetExecutables($Cfg) {
    $userProfile = Get-EffectiveUserProfile $Cfg
    $localAppData = Join-Path $userProfile "AppData\Local"
    $roamingAppData = Join-Path $userProfile "AppData\Roaming"
    $results = New-Object System.Collections.ArrayList

    foreach ($app in @($Cfg.enabled_apps)) {
        $appName = ([string]$app).Trim()
        $found = @()
        switch -Regex ($appName) {
            "^ChatGPT$" {
                foreach ($pkg in (Get-AppxPackagesSafe "OpenAI.Codex")) {
                    $found += Collect-ExesFromDir $pkg.InstallLocation
                }
                foreach ($pkg in (Get-AppxPackagesSafe "OpenAI.ChatGPT*")) {
                    $found += Collect-ExesFromDir $pkg.InstallLocation
                }
            }
            "^Claude$" {
                foreach ($pkg in (Get-AppxPackagesSafe "Claude")) {
                    $found += Collect-ExesFromDir $pkg.InstallLocation
                }
                $found += Collect-ExesFromDir (Join-Path $localAppData "AnthropicClaude")
                $found += Collect-ExesFromDir (Join-Path $roamingAppData "Claude\claude-code")
                $pkgRoot = Join-Path $localAppData "Packages"
                if (Test-Path $pkgRoot) {
                    Get-ChildItem -Path $pkgRoot -Directory -Filter "Claude_*" -ErrorAction SilentlyContinue | ForEach-Object {
                        $found += Collect-ExesFromDir (Join-Path $_.FullName "LocalCache\Roaming")
                    }
                }
            }
            "^Gemini$" {
                $found += Collect-ExesFromDir (Join-Path $localAppData "Google\Gemini")
            }
            "^Antigravity$" {
                $found += Collect-ExesFromDir (Join-Path $localAppData "Programs\Antigravity")
            }
            default {
                Write-Warning "Unknown app name in config.json: $appName (supported: ChatGPT, Claude, Gemini, Antigravity)"
            }
        }

        $uniqueExes = @($found | Sort-Object -Unique)
        foreach ($exe in $uniqueExes) {
            [void]$results.Add([PSCustomObject]@{
                App  = $appName
                Path = $exe
            })
        }
    }

    return @($results)
}

function Register-AutoSyncTask($Cfg) {
    $scriptFull = $ScriptFullPath
    $cfgFull = (Resolve-Path $ConfigPath).Path
    $effectiveProfile = Get-EffectiveUserProfile $Cfg
    $argLine = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$scriptFull`" -Action sync -ConfigPath `"$cfgFull`" -UserProfilePath `"$effectiveProfile`" -Silent"

    $taskAction = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argLine

    # 1) At every logon (covers all 4 apps on boot/login)
    $triggerLogon = New-ScheduledTaskTrigger -AtLogOn

    # 2) Real-time on MSIX/Store app deployment/update (covers ChatGPT & Claude within ~2s)
    $cimTriggerClass = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler
    $triggerAppx = New-CimInstance -CimClass $cimTriggerClass -ClientOnly
    $triggerAppx.Enabled = $true
    $triggerAppx.Subscription = "<QueryList><Query Id='0' Path='Microsoft-Windows-AppXDeploymentServer/Operational'><Select Path='Microsoft-Windows-AppXDeploymentServer/Operational'>*[System[(EventID=400)]]</Select></Query></QueryList>"
    $triggerAppx.Delay = "PT2S"

    # 3) Lightweight hourly diff-only check (covers Squirrel/non-MSIX background updates like Gemini app-x.y.z; exits in ~0.15s if unchanged)
    $triggerHourly = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) -RepetitionInterval (New-TimeSpan -Hours 1)

    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 2)

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $taskAction `
        -Trigger @($triggerLogon, $triggerAppx, $triggerHourly) `
        -Principal $principal `
        -Settings $settings `
        -Description "Auto-sync AI-TUN-Guard Windows Firewall rules (AtLogOn + MSIX Update Event 400 + Hourly Diff Check)." `
        -Force | Out-Null
}

function Sync-FirewallRules($Cfg, [bool]$RegisterTask) {
    Assert-Admin
    $targets = @(Resolve-TargetExecutables $Cfg)
    $allowV2 = [bool]$Cfg.allow_v2rayn_tun
    $blockedAddrs = Get-BlockedLocalAddresses -AllowV2raynTun $allowV2
    $expectedAddrSig = ($blockedAddrs | Sort-Object) -join "|"

    # Build lookup of desired executables (keyed by lowercase path)
    $desiredByPath = @{}
    foreach ($item in $targets) {
        $desiredByPath[$item.Path.ToLowerInvariant()] = $item
    }

    # Inspect existing rules in our dedicated group for atomic diff-only sync
    $existingRules = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    $validExistingPaths = @{}
    $staleRules = New-Object System.Collections.ArrayList

    foreach ($rule in $existingRules) {
        $appFilter = $rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
        $addrFilter = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        $progPath = if ($appFilter -and $appFilter.Program) { [string]$appFilter.Program } else { "" }
        $key = $progPath.ToLowerInvariant()
        $ruleAddrSig = if ($addrFilter -and $addrFilter.LocalAddress) { (@($addrFilter.LocalAddress) | Sort-Object) -join "|" } else { "" }

        $isMatching = (
            $key -and
            $desiredByPath.ContainsKey($key) -and
            (-not $validExistingPaths.ContainsKey($key)) -and
            ($rule.Direction -eq "Outbound") -and
            ($rule.Action -eq "Block") -and
            ($rule.Profile -eq "Any") -and
            ($ruleAddrSig -eq $expectedAddrSig)
        )

        if ($isMatching) {
            if ($rule.Enabled -ne "True") {
                $rule | Enable-NetFirewallRule -ErrorAction Stop
            }
            $validExistingPaths[$key] = $true
        } else {
            [void]$staleRules.Add($rule)
        }
    }

    # Atomic zero-gap order: (1) add missing/new version rules FIRST, (2) remove stale/old version rules LAST
    $added = 0
    foreach ($key in $desiredByPath.Keys) {
        if (-not $validExistingPaths.ContainsKey($key)) {
            $item = $desiredByPath[$key]
            $exeName = Split-Path $item.Path -Leaf
            $ruleName = "AI-TUN-Guard [$($item.App)] $exeName"
            New-NetFirewallRule `
                -DisplayName $ruleName `
                -Group $FirewallGroup `
                -Description "Fail-closed TUN-only outbound block for $($item.App): $($item.Path)" `
                -Direction Outbound `
                -Action Block `
                -Program $item.Path `
                -LocalAddress $blockedAddrs `
                -Profile Any `
                -Enabled True | Out-Null
            $added++
        }
    }

    $removed = 0
    if ($staleRules.Count -gt 0) {
        foreach ($sr in $staleRules) {
            $sr | Remove-NetFirewallRule -ErrorAction Stop
            $removed++
        }
    }

    if ($RegisterTask) {
        Register-AutoSyncTask -Cfg $Cfg
    }

    if ($added -eq 0 -and $removed -eq 0) {
        Write-Info "[OK] All $($desiredByPath.Count) outbound fail-closed rule(s) already up to date (0 changes)."
    } else {
        Write-Info "[OK] Atomic sync complete: Total=$($desiredByPath.Count) (Added=$added, Removed=$removed) in group '$FirewallGroup'."
    }
    if ($RegisterTask) {
        Write-Info "[OK] Scheduled task '$TaskName' registered (AtLogOn + MSIX Event 400 + Hourly Diff Check)."
    }
}

function Disable-Guard {
    Assert-Admin
    $existing = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
        $existing | Disable-NetFirewallRule -ErrorAction Stop
        Write-Info "[PAUSED] Disabled $($existing.Count) firewall rule(s) in group '$FirewallGroup'."
    } else {
        Write-Info "[INFO] No firewall rules found in group '$FirewallGroup'."
    }

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Disable-ScheduledTask -TaskName $TaskName | Out-Null
        Write-Info "[PAUSED] Disabled scheduled task '$TaskName' (will not re-enable on reboot)."
    }
}

function Uninstall-Guard {
    Assert-Admin
    $existing = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
        $existing | Remove-NetFirewallRule -ErrorAction Stop
        Write-Info "[REMOVED] Deleted $($existing.Count) firewall rule(s) in group '$FirewallGroup'."
    } else {
        Write-Info "[OK] No firewall rules remained in group '$FirewallGroup'."
    }

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Info "[REMOVED] Unregistered scheduled task '$TaskName'."
    } else {
        Write-Info "[OK] No scheduled task '$TaskName' remained."
    }

    $leftRules = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    $leftTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Write-Info "[CLEAN] Verification: Rules=$($leftRules.Count), ScheduledTask=$(if ($leftTask) { 'Present' } else { 'None' })."
}

function Show-Status($Cfg) {
    Write-Info "=== AI-TUN-Guard Status ==="
    Write-Info "Config File     : $ConfigPath"
    Write-Info "User Profile    : $(Get-EffectiveUserProfile $Cfg)"
    Write-Info "Enabled Apps    : $((@($Cfg.enabled_apps)) -join ', ')"
    Write-Info "Allow v2rayN TUN: $([bool]$Cfg.allow_v2rayn_tun)"

    $tunAddrs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
        $_.IPAddress -like "198.18.0.*" -or $_.IPAddress -like "172.18.0.*" -or $_.IPAddress -like "172.19.0.*"
    })
    if ($tunAddrs.Count -gt 0) {
        $tunSummary = ($tunAddrs | ForEach-Object { "$($_.InterfaceAlias)=$($_.IPAddress)/$($_.PrefixLength)" }) -join "; "
        Write-Info "Active TUN IPv4 : $tunSummary"
    } else {
        Write-Info "Active TUN IPv4 : NONE (TUN appears OFF)"
    }

    $rules = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    $enabledCount = @($rules | Where-Object { $_.Enabled -eq "True" }).Count
    $disabledCount = @($rules | Where-Object { $_.Enabled -eq "False" }).Count
    Write-Info "Firewall Rules  : Total=$($rules.Count) (Enabled=$enabledCount, Disabled=$disabledCount)"

    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Write-Info "Auto-Sync Task  : $($task.State) ($TaskName)"
    } else {
        $oldEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = "Continue"
            $schOut = (& cmd.exe /c "schtasks /query /tn `"$TaskName`" 2>&1") | Out-String
        } finally {
            $ErrorActionPreference = $oldEap
        }
        if ($schOut -match "Access is denied") {
            Write-Info "Auto-Sync Task  : Registered (SYSTEM-protected; run as Admin to inspect state)"
        } else {
            Write-Info "Auto-Sync Task  : Not registered"
        }
    }

    $targets = @(Resolve-TargetExecutables $Cfg)
    $byApp = $targets | Group-Object App | ForEach-Object { "$($_.Name)=$($_.Count)" }
    Write-Info "Resolved EXEs   : $($targets.Count) ($($byApp -join ', '))"
    foreach ($t in $targets) {
        Write-Info "  - [$($t.App)] $($t.Path)"
    }
}

$cfg = Load-GuardConfig

switch ($Action) {
    "enable" {
        Sync-FirewallRules -Cfg $cfg -RegisterTask $true
        Show-Status -Cfg $cfg
    }
    "sync" {
        Sync-FirewallRules -Cfg $cfg -RegisterTask $false
    }
    "disable" {
        Disable-Guard
    }
    "uninstall" {
        Uninstall-Guard
    }
    "dryrun" {
        $targets = @(Resolve-TargetExecutables $cfg)
        $blocked = Get-BlockedLocalAddresses -AllowV2raynTun ([bool]$cfg.allow_v2rayn_tun)
        $byApp = $targets | Group-Object App | ForEach-Object { "$($_.Name)=$($_.Count)" }
        Write-Info "=== AI-TUN-Guard Dry Run (No System Changes) ==="
        Write-Info "User Profile: $(Get-EffectiveUserProfile $cfg)"
        Write-Info "Enabled Apps: $((@($cfg.enabled_apps)) -join ', ')"
        Write-Info "Blocked LocalAddress Ranges:"
        foreach ($b in $blocked) { Write-Info "  $b" }
        Write-Info "Would protect $($targets.Count) executable(s) ($($byApp -join ', ')):"
        foreach ($t in $targets) { Write-Info "  - [$($t.App)] $($t.Path)" }
    }
    default {
        Show-Status -Cfg $cfg
    }
}
