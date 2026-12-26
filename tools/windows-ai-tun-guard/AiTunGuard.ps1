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
    [ValidateSet("enable", "sync", "disable", "status", "uninstall", "dryrun", "verify", "monitor", "watch")]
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
$WatchName = "AI-TUN-Guard-Watch"
$MonitorName = "AI-TUN-Guard-Monitor"
$InstallDir = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) "AI-TUN-Guard"
$InstalledScript = Join-Path $InstallDir "AiTunGuard.ps1"
$InstalledConfig = Join-Path $InstallDir "config.json"
$PowerShellExe = Join-Path ([Environment]::SystemDirectory) "WindowsPowerShell\v1.0\powershell.exe"
$TaskArguments = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $InstalledScript + '" -Action sync -Silent'
$WatchArguments = $TaskArguments.Replace("-Action sync ", "-Action watch ")
$MonitorArguments = $TaskArguments.Replace("-Action sync ", "-Action monitor ")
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

# Only application-owned locations. Never enumerate the entire profile, projects or shared runtimes.
function Get-GuardRoots($App, $ProfileRoot) {
    $relative = switch ($App) {
        "ChatGPT" {
            "AppData\Local\OpenAI\Codex\bin"
            "AppData\Local\OpenAI\Codex\runtimes"
            ".codex\.sandbox-bin"
            ".codex\plugins\.plugin-appserver"
            ".codex\plugins\cache\openai-bundled"
            ".codex\.tmp\bundled-marketplaces\openai-bundled"
        }
        "Claude" {
            "AppData\Local\AnthropicClaude"
            "AppData\Roaming\Claude\claude-code"
            foreach ($pkg in @(Get-ChildItem -LiteralPath (Join-Path $ProfileRoot "AppData\Local\Claude-Data") -Directory -Filter "claude_*" -ErrorAction SilentlyContinue)) {
                "AppData\Local\Claude-Data\$($pkg.Name)\claude-code"
            }
            foreach ($pkg in @(Get-ChildItem -LiteralPath (Join-Path $ProfileRoot "AppData\Local\Packages") -Directory -Filter "Claude_*" -ErrorAction SilentlyContinue)) {
                "AppData\Local\Packages\$($pkg.Name)\LocalCache\Roaming"
            }
        }
        "Gemini" { "AppData\Local\Google\Gemini" }
        "Antigravity" { "AppData\Local\Programs\Antigravity"; "AppData\Local\antigravity-updater" }
    }
    foreach ($path in $relative) { Join-Path $ProfileRoot $path }
}

function Resolve-TargetExecutables($Cfg) {
    $userProfile = Get-EffectiveUserProfile $Cfg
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
            }
            "^(Gemini|Antigravity)$" {}
            default {
                Write-Warning "Unknown app name in config.json: $appName (supported: ChatGPT, Claude, Gemini, Antigravity)"
            }
        }

        foreach ($root in (Get-GuardRoots $appName $userProfile)) {
            $found += Collect-ExesFromDir $root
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
    $old = @{}
    foreach ($dest in $files.Keys) {
        if (Test-Path -LiteralPath $dest) {
            Assert-ProtectedPath $dest $false
            $old[$dest] = [IO.File]::ReadAllBytes($dest)
        }
    }
    if ($old.Count -eq 2) {
        foreach ($dest in $files.Keys) { Write-GuardFile "$dest.previous" $old[$dest] }
    }
    $changed = @()
    try {
        foreach ($dest in $files.Keys) {
            $changed += $dest
            Write-GuardFile $dest $files[$dest]
        }
        Assert-GuardFiles
    } catch {
        foreach ($dest in $changed) {
            if ($old.ContainsKey($dest)) { Write-GuardFile $dest $old[$dest] }
            elseif (Test-Path -LiteralPath $dest) {
                Assert-ProtectedPath $dest $false
                Remove-Item -LiteralPath $dest -Force
            }
        }
        throw
    }
}

function Write-GuardFile([string]$Dest, [byte[]]$Bytes) {
        $tmp = Join-Path $InstallDir ([IO.Path]::GetRandomFileName())
        try {
            [IO.File]::WriteAllBytes($tmp, $Bytes)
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

function Enter-GuardLock {
    # Use the protected parent so the same lock also covers first install and uninstall.
    $path = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) "AI-TUN-Guard.sync.lock"
    $end = (Get-Date).AddSeconds(90)
    do {
        try {
            return [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite,
                [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
        } catch [IO.IOException] {
            if ((Get-Date) -ge $end) { throw "Another Guard operation is active." }
            Start-Sleep -Milliseconds 400
        }
    } while ($true)
}

function Assert-GuardFiles {
    Assert-ProtectedPath $InstallDir $true
    Assert-ProtectedPath $InstalledScript $false
    Assert-ProtectedPath $InstalledConfig $false
}

function Send-GuardWarning($Cfg, [string]$Message) {
    if (!$Message) { return }
    # Deliver only to interactive sessions belonging to the configured profile.
    $profilePath = Get-EffectiveUserProfile $Cfg
    $sessions = Get-Process -Name explorer -IncludeUserName -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -gt 0 -and $_.UserName } | Sort-Object SessionId -Unique
    foreach ($session in $sessions) {
        $sid = ([Security.Principal.NTAccount]$session.UserName).Translate([Security.Principal.SecurityIdentifier]).Value
        $key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
        if ((Get-ItemPropertyValue -LiteralPath $key -Name ProfileImagePath) -ne $profilePath) { continue }
        & (Join-Path ([Environment]::SystemDirectory) "msg.exe") $session.SessionId /time:45 $Message | Out-Null
        if ($LASTEXITCODE -eq 0) { $true }
    }
}

function Read-GuardLog {
    $path = Join-Path $InstallDir "guard.log"
    if (Test-Path -LiteralPath $path) {
        Assert-ProtectedPath $path $false
        Get-Content -LiteralPath $path -Encoding UTF8 -Tail 499
    }
}

# All writers hold the existing operation lock. Never log paths, addresses or raw exceptions.
function Write-GuardLog([string]$Event) {
    try {
        $lines = @(Read-GuardLog) + @("$([DateTime]::UtcNow.ToString('o')) $Event")
        Write-GuardFile (Join-Path $InstallDir "guard.log") ([Text.Encoding]::UTF8.GetBytes(($lines -join [Environment]::NewLine)))
    } catch { Write-Warning "Guard log unavailable" }
}

function Test-RepeatAlert($Lines, $Reason, $Now) {
    foreach ($line in $Lines) {
        if ($line -match '^\S+ monitor (healthy|wake-grace|pending)$' -and $Reason -ne 'sync-failed') { return $false }
        if ($line -match '^\S+ sync-ok$' -and $Reason -eq 'sync-failed') { return $false }
        if ($line -match '^(\S+) sent (\S+)$' -and $Matches[2] -eq $Reason) {
            $age = $Now - [DateTimeOffset]::Parse($Matches[1])
            return $age.TotalMinutes -ge 0 -and $age.TotalMinutes -lt 15
        }
    }
    return $false
}

function Send-HealthAlert($Cfg, $Reason, $Detail) {
    $repeat = $false
    try {
        $lines = @(Read-GuardLog)
        [array]::Reverse($lines)
        $repeat = Test-RepeatAlert $lines $Reason ([DateTimeOffset]::UtcNow)
    } catch { $repeat = $false }
    Write-GuardLog "alert $Reason $Detail"
    if ($repeat) { Write-GuardLog "repeat $Reason"; return }
    if (Send-GuardWarning $Cfg "AI-TUN-Guard: AI protection failure ($Reason). Keep TUN on. Run Verify-Guard.cmd.") {
        Write-GuardLog "sent $Reason"
    }
}

function Get-SyncHealth($State, $Result, $LastRun, $Now, $Wake, $FirstStart = $null) {
    if (!$State) { return "task-missing" }
    if ($State -eq "Disabled") { return "task-disabled" }
    if ($State -eq "Running") { return "pending" }
    if ($Result -eq 267011) {
        # Never run: allow one execution window after the first scheduled start.
        $first = [datetime]::MinValue
        if ([datetime]::TryParse([string]$FirstStart, [ref]$first) -and $first -gt $Now.AddMinutes(-15)) {
            return "pending"
        }
        return "sync-overdue"
    }
    if ($Result -ne 0) { return "sync-failed" }
    if ($LastRun -ge $Now.AddHours(-2)) { return "healthy" }
    if ($Wake -and $Wake -gt $LastRun -and $Wake -le $Now -and $Wake -gt $Now.AddMinutes(-10)) {
        return "wake-grace"
    }
    return "sync-overdue"
}

# A failed maintenance operation is not proof of an unprotected executable.
function Confirm-GuardFailure($Cfg, $Reason, $Detail) {
    Write-GuardLog "check $Reason $Detail"
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        if (@($profiles | Where-Object { $_.Enabled -ne "True" }).Count) {
            Send-HealthAlert $Cfg "firewall-unavailable" "sync=$Reason"
            return
        }
        Sync-FirewallRules -Cfg $Cfg -RegisterTask $false -VerifyOnly $true
        Write-GuardLog "rules-verified $Reason"
    } catch {
        if ($_.Exception.Data["GuardMissing"]) {
            Send-HealthAlert $Cfg "sync-failed" "missing=$($_.Exception.Data['GuardMissing']) reason=$Reason"
        } else {
            Write-GuardLog "verify-inconclusive $Reason type=$($_.Exception.GetType().Name)"
        }
    }
}

function Test-GuardHealth($Cfg) {
    $watch = Get-ScheduledTask -TaskName $WatchName -TaskPath "\" -ErrorAction SilentlyContinue
    if (!$watch -or $watch.State -eq "Disabled") { Write-GuardLog "watch-unavailable" }
    if ($watch -and $watch.State -eq "Ready" -and $watch.Actions[0].Execute -eq $PowerShellExe -and
        $watch.Actions[0].Arguments -eq $WatchArguments) {
        Start-ScheduledTask -InputObject $watch -ErrorAction SilentlyContinue
        Write-GuardLog "watch-restart"
    }
    $sync = Get-ScheduledTask -TaskName $TaskName -TaskPath "\" -ErrorAction SilentlyContinue
    $state = $result = $last = $wake = $firstStart = $null
    if ($sync) {
        $state = $sync.State
        if ($state -ne "Disabled") {
            $info = $sync | Get-ScheduledTaskInfo -ErrorAction Stop
            $result = $info.LastTaskResult
            $last = $info.LastRunTime
            if ($result -eq 267011) {
                $firstStart = $sync.Triggers | Where-Object {
                    $_.Enabled -and $_.CimClass.CimClassName -eq "MSFT_TaskTimeTrigger"
                } | Select-Object -First 1 -ExpandProperty StartBoundary
            }
        }
    }
    $now = Get-Date
    if ($last -and $last -lt $now.AddHours(-2)) {
        $event = Get-WinEvent -FilterHashtable @{LogName="System"; ProviderName="Microsoft-Windows-Power-Troubleshooter";
            Id=1; StartTime=$now.AddMinutes(-10)} -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($event) { $wake = $event.TimeCreated }
    }
    $health = Get-SyncHealth $state $result $last $now $wake $firstStart
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if (@($profiles | Where-Object { $_.Enabled -ne "True" }).Count) {
        Send-HealthAlert $Cfg "firewall-unavailable" "sync=$health"
    } elseif (!$profiles.Count) {
        throw "Firewall status unavailable."
    } elseif ($health -in @("healthy","pending","wake-grace")) {
        Write-GuardLog "monitor $health"
    } else {
        if ($health -eq "task-missing" -and @(Get-ScheduledTask -TaskPath "\" -ErrorAction Stop | Where-Object TaskName -eq $TaskName).Count) {
            Write-GuardLog "task-query-transient"
            return
        }
        if ($health -in @("task-disabled","task-missing")) {
            Send-HealthAlert $Cfg $health "result=$result"
        } else {
            Confirm-GuardFailure $Cfg $health "result=$result"
        }
    }
}

# Never trust an event path as a firewall target. Only request a fresh scan by the protected task.
function Watch-GuardUpdates($Cfg) {
    $profileRoot = Get-EffectiveUserProfile $Cfg
    $watchers = @()
    try {
        foreach ($app in $Cfg.enabled_apps) {
            foreach ($root in (Get-GuardRoots $app $profileRoot)) {
                if (!(Test-Path -LiteralPath $root -PathType Container)) { continue }
                $fs = [IO.FileSystemWatcher]::new($root)
                $watchers += $fs
                $fs.IncludeSubdirectories = $true
                $fs.NotifyFilter = [IO.NotifyFilters]"FileName, DirectoryName"
                foreach ($kind in @("Created","Renamed","Error")) {
                    Register-ObjectEvent -InputObject $fs -EventName $kind -SourceIdentifier "Guard.$($watchers.Count).$kind" | Out-Null
                }
                $fs.EnableRaisingEvents = $true
            }
        }
        # Refresh registrations periodically to pick up replaced roots.
        $until = [datetime]::UtcNow.AddHours(1)
        while ([datetime]::UtcNow -lt $until) {
            $event = Wait-Event -Timeout 60
            if (!$event) { continue }
            $changed = $false
            foreach ($e in @(Get-Event)) {
                Remove-Event -EventIdentifier $e.EventIdentifier
                if ($e.SourceIdentifier -like "*.Error") { $changed = $true; continue }
                $file = $e.SourceEventArgs.FullPath
                if ($file -like "*.exe" -or (Test-Path -LiteralPath $file -PathType Container -ErrorAction SilentlyContinue)) { $changed = $true }
            }
            if (!$changed) { continue }
            # Coalesce bursts without losing updates arriving during a scan.
            do {
                $job = Get-ScheduledTask -TaskName $TaskName -TaskPath "\" -ErrorAction Stop
                if ($job.State -eq "Disabled") { return }
                if ($job.State -ne "Running") { break }
                Start-Sleep -Seconds 2
            } while ($true)
            Start-ScheduledTask -InputObject $job
            Start-Sleep -Seconds 3
        }
    } finally {
        Get-EventSubscriber | Where-Object SourceIdentifier -like "Guard.*" | Unregister-Event
        foreach ($fs in $watchers) { $fs.Dispose() }
    }
}

function Stop-GuardTasks {
    foreach ($name in @($WatchName, $MonitorName, $TaskName)) {
        $task = Get-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction SilentlyContinue
        if (!$task) { continue }
        # Never stop an unrelated task that happens to use our name.
        $expected = if ($name -eq $TaskName) { $TaskArguments } elseif ($name -eq $WatchName) { $WatchArguments } else { $MonitorArguments }
        if (@($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ne $PowerShellExe -or
            $task.Actions[0].Arguments -ne $expected) { throw "Unexpected task action for $name." }
        $wasRunning = $task.State -in @("Running", "Queued")
        Disable-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction Stop | Out-Null
        if ($wasRunning -or (Get-ScheduledTask -TaskName $name -TaskPath "\").State -eq "Running") {
            Stop-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction Stop
        }
    }
}

function Register-AutoSyncTask {
    Assert-GuardFiles
    $taskAction = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $TaskArguments -WorkingDirectory $InstallDir

    # 1) At every logon (covers all 4 apps on boot/login)
    $triggerLogon = New-ScheduledTaskTrigger -AtLogOn

    # 2) Real-time on MSIX/Store app deployment/update
    $cimTriggerClass = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace Root/Microsoft/Windows/TaskScheduler
    $triggerAppx = New-CimInstance -CimClass $cimTriggerClass -ClientOnly
    $triggerAppx.Enabled = $true
    $triggerAppx.Subscription = "<QueryList><Query Id='0' Path='Microsoft-Windows-AppXDeploymentServer/Operational'><Select Path='Microsoft-Windows-AppXDeploymentServer/Operational'>*[System[(EventID=400)]]</Select></Query></QueryList>"
    $triggerAppx.Delay = "PT1S"
    # A package can arrive while another sync is still inspecting its snapshot.
    $settled = New-CimInstance -CimClass $cimTriggerClass -ClientOnly
    $settled.Enabled = $true
    $settled.Subscription = $triggerAppx.Subscription
    $settled.Delay = "PT45S"

    $resume = New-CimInstance -CimClass $cimTriggerClass -ClientOnly
    $resume.Enabled = $true
    $resume.Subscription = "<QueryList><Query Id='0' Path='System'><Select Path='System'>*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1]]</Select></Query></QueryList>"
    $resume.Delay = "PT15S"
    $recheck = New-CimInstance -CimClass $cimTriggerClass -ClientOnly
    $recheck.Enabled = $true
    $recheck.Subscription = $resume.Subscription
    $recheck.Delay = "PT10M5S"

    # 3) Hourly sync and active verification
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
        -Trigger @($triggerLogon, $triggerAppx, $triggerHourly, $resume, $settled) `
        -Principal $principal `
        -Settings $settings `
        -Description "Auto-sync AI-TUN-Guard Windows Firewall rules (AtLogOn + Resume + MSIX Update Event 400 + Hourly Diff Check)." `
        -Force | Out-Null

    $monitor = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $MonitorArguments -WorkingDirectory $InstallDir
    $audit = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(30) -RepetitionInterval (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskName $MonitorName -Action $monitor -Trigger @($audit, $recheck) -Settings $settings -Principal $principal -Force | Out-Null
}

function Register-UpdateWatch {
    $old = Get-ScheduledTask -TaskName $WatchName -TaskPath "\" -ErrorAction SilentlyContinue
    if ($old -and $old.State -eq "Running") {
        if ($old.Actions[0].Execute -ne $PowerShellExe -or $old.Actions[0].Arguments -ne $WatchArguments) {
            throw "Unexpected watch action."
        }
        Stop-ScheduledTask -InputObject $old
    }
    $action = New-ScheduledTaskAction -Execute $PowerShellExe -Argument $WatchArguments -WorkingDirectory $InstallDir
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $WatchName -Action $action -Trigger @((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -AtLogOn)) -Settings $settings -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName $WatchName -TaskPath "\"
}

function Get-ProtectionPriority([string]$Path) {
    # Protect active desktop entry points before the many bundled helper binaries.
    switch -Regex ([IO.Path]::GetFileName($Path)) {
        '^(chatgpt|codex|claude|gemini|antigravity)\.exe$' { return 0 }
        '^(node|python3?|curl|git-remote-https|codex-app-server)\.exe$' { return 1 }
        default { return 2 }
    }
}

function Add-GuardBlock($item, $blockedAddrs) {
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

    # Batch association lookups. Some hosts deny bulk reads, so fall back per missing ID.
    $apps = @{}
    $added = 0
    $addresses = @{}
    $ports = @{}
    $adapters = @{}
    $types = @{}
    $services = @{}
    if ($existingRules.Count -gt 1) {
        try {
            Get-NetFirewallApplicationFilter -PolicyStore $store -ErrorAction Stop | ForEach-Object { $apps[$_.InstanceID] = $_ }
        } catch { $apps = @{} }
        if (!$VerifyOnly -and $apps.Count) {
            $known = @{}
            foreach ($existing in $existingRules) {
                $filter = $apps[$existing.InstanceID]
                if (!$filter) { $known = $null; break }
                if ($filter.Program) { $known[$filter.Program] = $true }
            }
            if ($null -ne $known) {
                foreach ($key in ($desiredByPath.Keys | Sort-Object { Get-ProtectionPriority $_ }, { $_ })) {
                    if (!$known.ContainsKey($key)) {
                        Add-GuardBlock $desiredByPath[$key] $blockedAddrs
                        $validExistingPaths[$key] = $true
                        $added++
                    }
                }
            }
        }
        try {
            Get-NetFirewallAddressFilter -PolicyStore $store -ErrorAction Stop | ForEach-Object { $addresses[$_.InstanceID] = $_ }
            Get-NetFirewallPortFilter -PolicyStore $store -ErrorAction Stop | ForEach-Object { $ports[$_.InstanceID] = $_ }
            Get-NetFirewallInterfaceFilter -PolicyStore $store -ErrorAction Stop | ForEach-Object { $adapters[$_.InstanceID] = $_ }
            Get-NetFirewallInterfaceTypeFilter -PolicyStore $store -ErrorAction Stop | ForEach-Object { $types[$_.InstanceID] = $_ }
            Get-NetFirewallServiceFilter -PolicyStore $store -ErrorAction Stop | ForEach-Object { $services[$_.InstanceID] = $_ }
        } catch { Write-Verbose "Using per-rule filter lookups for remaining instances." }
    }
    foreach ($rule in $existingRules) {
        $appFilter = $apps[$rule.InstanceID]
        $addrFilter = $addresses[$rule.InstanceID]
        if (!$appFilter) { $appFilter = $rule | Get-NetFirewallApplicationFilter -ErrorAction Stop }
        if (!$addrFilter) { $addrFilter = $rule | Get-NetFirewallAddressFilter -ErrorAction Stop }
        $portFilter = $ports[$rule.InstanceID]
        $nicFilter = $adapters[$rule.InstanceID]
        $typeFilter = $types[$rule.InstanceID]
        $serviceFilter = $services[$rule.InstanceID]
        if (!$portFilter) { $portFilter = $rule | Get-NetFirewallPortFilter -ErrorAction Stop }
        if (!$nicFilter) { $nicFilter = $rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop }
        if (!$typeFilter) { $typeFilter = $rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop }
        if (!$serviceFilter) { $serviceFilter = $rule | Get-NetFirewallServiceFilter -ErrorAction Stop }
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
            ($ruleAddrSig -eq $expectedAddrSig) -and
            ((@($addrFilter.RemoteAddress) -join ",") -eq "Any") -and
            ($portFilter.Protocol -in @("Any", "256")) -and
            ((@($portFilter.LocalPort) -join ",") -eq "Any") -and
            ((@($portFilter.RemotePort) -join ",") -eq "Any") -and
            ((@($nicFilter.InterfaceAlias) -join ",") -eq "Any") -and
            ((@($typeFilter.InterfaceType) -join ",") -eq "Any") -and
            ($serviceFilter.Service -eq "Any")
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
            $failure = [InvalidOperationException]::new("Scan incomplete or protection missing: $($validExistingPaths.Count)/$($desiredByPath.Count) verified.")
            $failure.Data["GuardMissing"] = $desiredByPath.Count - $validExistingPaths.Count
            throw $failure
        }
        Write-Info "[OK] Active outbound protection for $($validExistingPaths.Count) discovered executable(s)."
        foreach ($name in $Cfg.enabled_apps) {
            if ($name -notin @($targets.App)) { Write-Warning "No executable discovered for $name." }
        }
        return
    }
    # Add before removing. No removal on incomplete scans or failed additions.
    foreach ($key in ($desiredByPath.Keys | Sort-Object { Get-ProtectionPriority $_ }, { $_ })) {
        if (-not $validExistingPaths.ContainsKey($key)) {
            $item = $desiredByPath[$key]
            Add-GuardBlock $item $blockedAddrs
            $added++
        }
    }

    $removed = 0
    if (-not $script:ScanFailed -and $staleRules.Count -gt 0) {
        # PersistentStore may accept the replacement before policy actually applies it.
        Sync-FirewallRules -Cfg $Cfg -RegisterTask $false -VerifyOnly $true
        foreach ($sr in $staleRules) {
            $sr | Remove-NetFirewallRule -ErrorAction Stop
            $removed++
        }
    }


    if ($script:ScanFailed) { throw "Incomplete scan. Existing rules retained; retry sync." }
    if (!$RegisterTask) {
        Sync-FirewallRules -Cfg $Cfg -RegisterTask $false -VerifyOnly $true
    }
    if ($added -eq 0 -and $removed -eq 0 -and $reenabled -eq 0) {
        Write-Info "[OK] All $($desiredByPath.Count) outbound fail-closed rule(s) already up to date (0 changes)."
    } else {
        Write-Info "[OK] Sync complete: Total=$($desiredByPath.Count) (Added=$added, Reenabled=$reenabled, Removed=$removed) in group '$FirewallGroup'."
    }
    if ($RegisterTask) {
        Write-Info "[OK] Scheduled task '$TaskName' registered (AtLogOn + Resume + MSIX Event 400 + Hourly Diff Check)."
    }
}

function Disable-Guard {
    Assert-Admin
    Stop-GuardTasks
    $existing = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
        $existing | Disable-NetFirewallRule -ErrorAction Stop
        Write-Info "[PAUSED] Disabled $($existing.Count) firewall rule(s) in group '$FirewallGroup'."
    } else {
        Write-Info "[INFO] No firewall rules found in group '$FirewallGroup'."
    }

    Write-Info "[PAUSED] Automatic sync and monitoring paused."
}

function Uninstall-Guard {
    Assert-Admin
    Stop-GuardTasks
    $existing = @(Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) {
        $existing | Remove-NetFirewallRule -ErrorAction Stop
        Write-Info "[REMOVED] Deleted $($existing.Count) firewall rule(s) in group '$FirewallGroup'."
    } else {
        Write-Info "[OK] No firewall rules remained in group '$FirewallGroup'."
    }

    foreach ($name in @($TaskName, $MonitorName, $WatchName)) {
        if (Get-ScheduledTask -TaskName $name -TaskPath "\" -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $name -TaskPath "\" -Confirm:$false -ErrorAction Stop
        }
    }

    if (Test-Path -LiteralPath $InstallDir) {
        Assert-ProtectedPath $InstallDir $true
        foreach ($file in @($InstalledConfig, $InstalledScript, "$InstalledConfig.previous", "$InstalledScript.previous", (Join-Path $InstallDir "guard.log"))) {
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
    $leftTask = Get-ScheduledTask -TaskName @($TaskName, $MonitorName, $WatchName) -TaskPath "\" -ErrorAction SilentlyContinue
    if ($leftTask -or $leftRules.Count) { throw "Guard cleanup incomplete." }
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
    $monitor = Get-ScheduledTask -TaskName $MonitorName -TaskPath "\" -ErrorAction Stop
    if ($monitor.State -eq "Disabled" -or $monitor.Principal.UserId -notin @("SYSTEM", "NT AUTHORITY\SYSTEM", "S-1-5-18") -or
        @($monitor.Actions).Count -ne 1 -or $monitor.Actions[0].Execute -ne $PowerShellExe -or
        $monitor.Actions[0].Arguments -ne $MonitorArguments -or $monitor.Actions[0].WorkingDirectory -ne $InstallDir) {
        throw "Unexpected monitor task settings."
    }
    $watch = Get-ScheduledTask -TaskName $WatchName -TaskPath "\" -ErrorAction Stop
    if (@($monitor.Triggers | Where-Object { $_.CimClass.CimClassName -eq "MSFT_TaskEventTrigger" -and $_.Subscription -match "NetworkProfile" }).Count) {
        throw "Legacy browser trigger remains."
    }
    if ($watch.State -ne "Running" -or $watch.Principal.UserId -notin @("SYSTEM","NT AUTHORITY\SYSTEM","S-1-5-18") -or
        @($watch.Actions).Count -ne 1 -or $watch.Actions[0].Execute -ne $PowerShellExe -or
        $watch.Actions[0].Arguments -ne $WatchArguments -or $watch.Actions[0].WorkingDirectory -ne $InstallDir) {
        throw "Update watcher unavailable or unexpected settings."
    }
    foreach ($pair in @(@($task,"PT15S"), @($monitor,"PT10M5S"))) {
        $resume = @($pair[0].Triggers | Where-Object {
            $_.CimClass.CimClassName -eq "MSFT_TaskEventTrigger" -and $_.Enabled -and
            $_.Subscription -match "Microsoft-Windows-Power-Troubleshooter" -and $_.Delay -eq $pair[1]
        })
        if (!$resume.Count) { throw "Missing wake trigger. Re-run enable." }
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

if ($Action -eq "watch") {
    Assert-Admin
    if ($ScriptFullPath -ne $InstalledScript -or $ConfigPath -ne $InstalledConfig -or $UserProfilePath) {
        throw "Untrusted watch path."
    }
    while ($true) {
        Assert-GuardFiles
        if ((Get-ScheduledTask -TaskName $WatchName -TaskPath "\" -ErrorAction Stop).State -eq "Disabled") { return }
        Watch-GuardUpdates (Load-GuardConfig)
    }
}

$guardLock = $null
try {
if ($Action -notin @("status", "dryrun")) {
    Assert-Admin
    $guardLock = Enter-GuardLock
}
if ($Action -in @("sync", "monitor")) {
    Assert-Admin
    if ($ScriptFullPath -ne $InstalledScript -or $ConfigPath -ne $InstalledConfig -or $UserProfilePath) {
        throw "Untrusted legacy sync path. Run enable once as administrator."
    }
    Assert-GuardFiles
    $ownName = if ($Action -eq "sync") { $TaskName } else { $MonitorName }
    if ((Get-ScheduledTask -TaskName $ownName -TaskPath "\" -ErrorAction Stop).State -eq "Disabled") { return }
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
        Register-UpdateWatch
        Sync-FirewallRules -Cfg $cfg -RegisterTask $true
        Test-GuardInstallation
        Write-GuardLog "sync-ok"
        Test-GuardHealth $cfg
    }
    "sync" {
        try {
            Sync-FirewallRules -Cfg $cfg -RegisterTask $false
        } catch {
            try { Confirm-GuardFailure $cfg "sync-failed" "line=$($_.InvocationInfo.ScriptLineNumber) type=$($_.Exception.GetType().Name) code=$($_.Exception.HResult)" } catch { Write-Warning "Notification unavailable" }
            throw
        }
        Write-GuardLog "sync-ok"
    }
    "monitor" {
        try { Test-GuardHealth $cfg } catch {
            try { Confirm-GuardFailure $cfg "monitor-failed" "line=$($_.InvocationInfo.ScriptLineNumber) type=$($_.Exception.GetType().Name)" } catch { Write-Warning "Notification unavailable" }
            throw
        }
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
} finally {
    if ($null -ne $guardLock) { $guardLock.Dispose() }
}
