<#
.SYNOPSIS
  AI-TUN-Guard: Zero-burden Windows Firewall TUN-only Fail-Closed lock for AI desktop apps.
  - Protects configured AI applications by executable path and local source address.
  - SYSTEM runs a protected copy. New executable paths require a successful sync.
  - Reinstall with enable. Do not uninstall first.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action status
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action enable
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action disable
  powershell -ExecutionPolicy Bypass -File .\AiTunGuard.ps1 -Action uninstall
#>

[CmdletBinding()]
param(
    [ValidateSet("enable", "sync", "disable", "status", "uninstall", "dryrun", "verify")]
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
$InstallDir = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) "AI-TUN-Guard"
$InstalledScript = Join-Path $InstallDir "AiTunGuard.ps1"
$InstalledConfig = Join-Path $InstallDir "config.json"
$PowerShellExe = Join-Path ([Environment]::SystemDirectory) "WindowsPowerShell\v1.0\powershell.exe"
$TaskArguments = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $InstalledScript + '" -Action sync -Silent'
$TrustedSids = @("S-1-5-18", "S-1-5-32-544")
$script:ScanFailed = $false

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
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        throw "Config file not found: $ConfigPath"
    }
    $raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
    $cfg = $raw | ConvertFrom-Json
    if (-not $cfg.enabled_apps -or $cfg.allow_v2rayn_tun -isnot [bool]) {
        throw "Invalid guard configuration."
    }
    foreach ($name in $cfg.enabled_apps) {
        if ($name -notin @("ChatGPT", "Claude", "Gemini", "Antigravity")) {
            throw "Unsupported app in guard configuration."
        }
    }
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
    try {
        if (Test-IsAdmin) {
            Get-AppxPackage -AllUsers -Name $NamePattern -ErrorAction Stop
        } else {
            Get-AppxPackage -Name $NamePattern -ErrorAction Stop
        }
    } catch {
        $script:ScanFailed = $true
        Write-Warning "Unable to enumerate $NamePattern. Existing protection will be retained."
    }
}

function Collect-ExesFromDir([string]$DirPath) {
    if (-not $DirPath) { return }
    try {
        if (-not (Test-Path -LiteralPath $DirPath -PathType Container -ErrorAction Stop)) { return }
        Get-ChildItem -LiteralPath $DirPath -Recurse -Filter "*.exe" -File -ErrorAction Stop |
            Where-Object { $_.Name -notlike "Uninstall*.exe" } |
            Select-Object -ExpandProperty FullName
    } catch {
        $script:ScanFailed = $true
        Write-Warning "Incomplete scan of $DirPath. Existing protection will be retained."
    }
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
                foreach ($packagePattern in @("OpenAI.Codex", "OpenAI.CodexPrimaryRuntime.*", "OpenAI.ChatGPT*")) {
                    foreach ($pkg in (Get-AppxPackagesSafe $packagePattern)) {
                        $found += Collect-ExesFromDir $pkg.InstallLocation
                    }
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
                    Get-ChildItem -LiteralPath $pkgRoot -Directory -Filter "Claude_*" -ErrorAction Stop | ForEach-Object {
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

        $uniqueExes = @($found | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($exe in $uniqueExes) {
            [void]$results.Add([PSCustomObject]@{
                App  = $appName
                Path = $exe
            })
        }
    }

    return @($results)
}

function Assert-ProtectedPath([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected object or reparse point at $Path"
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $TrustedSids) {
        throw "Untrusted owner at $Path"
    }
    if ($Directory -and -not $acl.AreAccessRulesProtected) { throw "Inherited directory ACL at $Path" }
    $granted = @{}
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $ace.IdentityReference.Value
        if ($sid -notin $TrustedSids -or $ace.AccessControlType -ne "Allow" -or
            $ace.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) {
            throw "Unexpected access rule at $Path"
        }
        if ($Directory -and ($ace.InheritanceFlags -band 3) -ne 3) { throw "Missing child protection at $Path" }
        if ($ace.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None) { throw "Bad ACL propagation at $Path" }
        $granted[$sid] = $true
    }
    if ($granted.Count -ne 2) { throw "Expected SYSTEM and Administrators at $Path" }
}

function Install-GuardFiles($Cfg) {
    Assert-Admin
    if (-not [Environment]::Is64BitProcess) { throw "Use 64-bit Windows PowerShell." }
    # Program Files is an administrator-owned parent. Never take over a pre-existing unsafe directory.
    if (-not (Test-Path -LiteralPath $InstallDir)) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new("S-1-5-32-544"))
        foreach ($sid in $TrustedSids) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($sid), "FullControl",
                "ContainerInherit, ObjectInherit", "None", "Allow")
            $acl.AddAccessRule($rule)
        }
        $directory = [IO.DirectoryInfo]::new($InstallDir)
        if ($PSVersionTable.PSEdition -eq "Desktop") {
            $directory.Create($acl)
        } else {
            [IO.FileSystemAclExtensions]::Create($directory, $acl)
        }
    }
    Assert-ProtectedPath $InstallDir $true
    $profilePath = Get-EffectiveUserProfile $Cfg
    $frozen = [ordered]@{
        enabled_apps = @($Cfg.enabled_apps)
        allow_v2rayn_tun = $Cfg.allow_v2rayn_tun
        user_profile = $profilePath
    }
    # Stage both files under the protected ACL. Never copy source ACLs or follow symlinks.
    $files = [ordered]@{}
    $files[$InstalledConfig] = [Text.Encoding]::UTF8.GetBytes(($frozen | ConvertTo-Json))
    $files[$InstalledScript] = [IO.File]::ReadAllBytes($ScriptFullPath)
    foreach ($dest in $files.Keys) {
        $tmp = Join-Path $InstallDir ([IO.Path]::GetRandomFileName())
        try {
            [IO.File]::WriteAllBytes($tmp, $files[$dest])
            $fileAcl = Get-Acl -LiteralPath $tmp
            $fileAcl.SetOwner([Security.Principal.SecurityIdentifier]::new("S-1-5-32-544"))
            Set-Acl -LiteralPath $tmp -AclObject $fileAcl -ErrorAction Stop
            Assert-ProtectedPath $tmp $false
            if (Test-Path -LiteralPath $dest) {
                Assert-ProtectedPath $dest $false
                [IO.File]::Replace($tmp, $dest, [System.Management.Automation.Language.NullString]::Value)
            } else {
                [IO.File]::Move($tmp, $dest)
            }
            Assert-ProtectedPath $dest $false
        } finally {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
        }
    }
}

function Assert-GuardFiles {
    Assert-ProtectedPath $InstallDir $true
    Assert-ProtectedPath $InstalledScript $false
    Assert-ProtectedPath $InstalledConfig $false
}

function Register-AutoSyncTask {
    Assert-GuardFiles
    $taskAction = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $TaskArguments -WorkingDirectory $InstallDir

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
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 5) `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 15)

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $taskAction `
        -Trigger @($triggerLogon, $triggerAppx, $triggerHourly) `
        -Principal $principal `
        -Settings $settings `
        -Description "Auto-sync AI-TUN-Guard Windows Firewall rules (AtLogOn + MSIX Update Event 400 + Hourly Diff Check)." `
        -Force | Out-Null
}

function Get-ProtectionPriority([string]$Path) {
    # Protect active desktop entry points before the many bundled helper binaries.
    switch -Regex ([IO.Path]::GetFileName($Path)) {
        '^(chatgpt|codex|claude|gemini|antigravity)\.exe$' { return 0 }
        '^(node|python3?|curl|git-remote-https|codex-app-server)\.exe$' { return 1 }
        default { return 2 }
    }
}

function Sync-FirewallRules($Cfg, [bool]$RegisterTask, [bool]$VerifyOnly = $false) {
    Assert-Admin
    $script:ScanFailed = $false
    $targets = @(Resolve-TargetExecutables $Cfg)
    if (-not $targets.Count) { throw "No target executables found. Existing firewall rules retained." }
    $allowV2 = [bool]$Cfg.allow_v2rayn_tun
    $blockedAddrs = Get-BlockedLocalAddresses -AllowV2raynTun $allowV2
    $expectedAddrSig = ($blockedAddrs | Sort-Object) -join "|"

    # Build lookup of desired executables (keyed by lowercase path)
    $desiredByPath = @{}
    foreach ($item in $targets) {
        $desiredByPath[$item.Path.ToLowerInvariant()] = $item
    }

    # Inspect existing rules in our dedicated group for atomic diff-only sync
    $store = if ($VerifyOnly) { "ActiveStore" } else { "PersistentStore" }
    $existingRules = @(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop | Where-Object { $_.Group -eq $FirewallGroup })
    $validExistingPaths = @{}
    $reenabled = 0
    $staleRules = New-Object System.Collections.ArrayList

    foreach ($rule in $existingRules) {
        $appFilter = $rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
        $addrFilter = $rule | Get-NetFirewallAddressFilter -ErrorAction Stop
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
                if ($VerifyOnly) { continue }
                $rule | Enable-NetFirewallRule -ErrorAction Stop
                $reenabled++
            }
            $validExistingPaths[$key] = $true
        } else {
            # A scan may be partial even with no error (for example during an MSIX upgrade).
            # Keep unobserved paths unless the same executable has replacement protection.
            if ($key -and $desiredByPath.ContainsKey($key)) {
                [void]$staleRules.Add($rule)
            } elseif (-not $VerifyOnly -and $key -and $rule.DisplayName -match '^AI-TUN-Guard \[([^\]]+)\]') {
                $appName = $Matches[1]
                if ($appName -in @($targets.App) -and -not (Test-Path -LiteralPath $progPath -ErrorAction Stop)) {
                    [void]$staleRules.Add($rule)
                }
            }
        }
    }

    if ($VerifyOnly) {
        if ($script:ScanFailed -or $validExistingPaths.Count -ne $desiredByPath.Count) {
            throw "Scan incomplete or protection missing: $($validExistingPaths.Count)/$($desiredByPath.Count) verified."
        }
        Write-Info "[OK] Active outbound protection for $($validExistingPaths.Count) discovered executable(s)."
        foreach ($name in $Cfg.enabled_apps) {
            if ($name -notin @($targets.App)) { Write-Warning "No executable discovered for $name." }
        }
        return
    }
    # Add before removing. No removal on incomplete scans or failed additions.
    $added = 0
    foreach ($key in ($desiredByPath.Keys | Sort-Object { Get-ProtectionPriority $_ }, { $_ })) {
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
    if (-not $script:ScanFailed -and $staleRules.Count -gt 0) {
        foreach ($sr in $staleRules) {
            $sr | Remove-NetFirewallRule -ErrorAction Stop
            $removed++
        }
    }


    if ($script:ScanFailed) { throw "Incomplete scan. Existing rules retained; retry sync." }
    if ($added -gt 0 -or $removed -gt 0 -or $reenabled -gt 0) {
        Sync-FirewallRules -Cfg $Cfg -RegisterTask $false -VerifyOnly $true
    }
    if ($added -eq 0 -and $removed -eq 0 -and $reenabled -eq 0) {
        Write-Info "[OK] All $($desiredByPath.Count) outbound fail-closed rule(s) already up to date (0 changes)."
    } else {
        Write-Info "[OK] Sync complete: Total=$($desiredByPath.Count) (Added=$added, Reenabled=$reenabled, Removed=$removed) in group '$FirewallGroup'."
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

    $task = Get-ScheduledTask -TaskName $TaskName -TaskPath "\" -ErrorAction SilentlyContinue
    if ($task) {
        Disable-ScheduledTask -TaskName $TaskName -TaskPath "\" | Out-Null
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

    $task = Get-ScheduledTask -TaskName $TaskName -TaskPath "\" -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -TaskPath "\" -Confirm:$false
        Write-Info "[REMOVED] Unregistered scheduled task '$TaskName'."
    } else {
        Write-Info "[OK] No scheduled task '$TaskName' remained."
    }

    if (Test-Path -LiteralPath $InstallDir) {
        Assert-ProtectedPath $InstallDir $true
        foreach ($file in @($InstalledConfig, $InstalledScript)) {
            if (Test-Path -LiteralPath $file) {
                Assert-ProtectedPath $file $false
                Remove-Item -LiteralPath $file -Force -ErrorAction Stop
            }
        }
        if (-not @(Get-ChildItem -LiteralPath $InstallDir -Force).Count) {
            [IO.Directory]::Delete($InstallDir, $false)
        }
    }
    $leftRules = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    $leftTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Write-Info "[CLEAN] Verification: Rules=$($leftRules.Count), ScheduledTask=$(if ($leftTask) { 'Present' } else { 'None' })."
}

function Test-GuardInstallation {
    Assert-Admin
    Assert-GuardFiles
    if ((Get-FileHash -LiteralPath $ScriptFullPath).Hash -ne (Get-FileHash -LiteralPath $InstalledScript).Hash) {
        throw "Installed script differs from this copy. Re-run enable."
    }
    $task = Get-ScheduledTask -TaskName $TaskName -TaskPath "\" -ErrorAction Stop
    if ($task.State -eq "Disabled" -or $task.Principal.UserId -notin @("SYSTEM", "NT AUTHORITY\SYSTEM", "S-1-5-18") -or
        @($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ne $PowerShellExe -or
        $task.Actions[0].Arguments -ne $TaskArguments -or $task.Actions[0].WorkingDirectory -ne $InstallDir) {
        throw "Unexpected task identity, state or command."
    }
    if (@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.Enabled -ne "True" }).Count) {
        throw "At least one firewall profile is disabled."
    }
    Write-Info "[OK] Protected ACLs, script hash, SYSTEM task and firewall profiles verified."
    $taskInfo = $task | Get-ScheduledTaskInfo -ErrorAction Stop
    Write-Info "Task last run: $($taskInfo.LastRunTime), result: $($taskInfo.LastTaskResult), next run: $($taskInfo.NextRunTime)"
    $installed = Get-Content -LiteralPath $InstalledConfig -Raw -Encoding UTF8 | ConvertFrom-Json
    Sync-FirewallRules -Cfg $installed -RegisterTask $false -VerifyOnly $true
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

    $task = Get-ScheduledTask -TaskName $TaskName -TaskPath "\" -ErrorAction SilentlyContinue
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

if ($Action -eq "sync") {
    Assert-Admin
    if ($ScriptFullPath -ne $InstalledScript -or $ConfigPath -ne $InstalledConfig -or $UserProfilePath) {
        throw "Untrusted legacy sync path. Run enable once as administrator."
    }
    Assert-GuardFiles
}
if ($Action -eq "verify") {
    Test-GuardInstallation
    return
}
$cfg = Load-GuardConfig

switch ($Action) {
    "enable" {
        Install-GuardFiles -Cfg $cfg
        # Register before the first scan so transient failures are retried.
        Register-AutoSyncTask
        Sync-FirewallRules -Cfg $cfg -RegisterTask $true
        Test-GuardInstallation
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
