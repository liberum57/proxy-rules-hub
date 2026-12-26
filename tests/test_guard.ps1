# Offline, non-elevated test. Extract functions only, never dispatch an installer action.
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$source = Join-Path $PSScriptRoot "..\tools\windows-ai-tun-guard\AiTunGuard.ps1"
$tokens = $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($fn in $tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
# Resolve the standalone Codex runtime without touching WindowsApps.
$UserProfilePath = ""
function Get-AppxPackagesSafe([string]$NamePattern) {
    if ('OpenAI.CodexPrimaryRuntime.v26-1209-1414-0' -like $NamePattern) {
        [pscustomobject]@{ InstallLocation = 'C:\mock-codex-runtime' }
    }
}
function Collect-ExesFromDir([string]$DirPath) {
    if ($DirPath -ne 'C:\mock-codex-runtime') { return }
    Join-Path $DirPath 'dependencies\node\bin\node.exe'
}
$resolved = @(Resolve-TargetExecutables ([pscustomobject]@{enabled_apps = @("ChatGPT"); user_profile = $env:USERPROFILE}))
if ($resolved.Count -ne 1 -or $resolved[0].App -ne 'ChatGPT' -or
    $resolved[0].Path -ne 'C:\mock-codex-runtime\dependencies\node\bin\node.exe') {
    throw "Standalone Codex runtime missing"
}

$Silent = $true
$FirewallGroup = "TEST"
$cfg = [pscustomobject]@{enabled_apps = @("ChatGPT"); allow_v2rayn_tun = $false}
$testPath = 'C:\dummy-test\app.exe'
$script:events = @()
$script:case = "empty"
function Assert-Admin {}
function Resolve-TargetExecutables($Cfg) {
    if ($script:case -eq "empty") { return }
    if ($script:case -eq "partial") { $script:ScanFailed = $true }
    [pscustomobject]@{App="ChatGPT";Path=$testPath}
}
function Get-NetFirewallRule($PolicyStore,$ErrorAction) {
    [pscustomobject]@{Group="TEST"; InstanceID="mock"; Enabled="True"; Action="Block"; Profile="Any"; Direction="Outbound";
                      DisplayName="AI-TUN-Guard [ChatGPT] app.exe"}
}
function Get-NetFirewallAddressFilter($ErrorAction) {
    $addrs = if (($script:case -eq "current" -or ($script:case -eq "changed" -and $script:events -contains "add"))) { Get-BlockedLocalAddresses $false } else { @("old") }
    [pscustomobject]@{LocalAddress=$addrs;RemoteAddress=$(if ($script:narrow -eq "address") { "192.0.2.1" } else { "Any" })}
}
$script:narrow = ""
function Get-NetFirewallPortFilter($ErrorAction) {
    [pscustomobject]@{Protocol=$(if ($script:narrow -eq "port") {"TCP"} else {"Any"});LocalPort="Any";RemotePort="Any"}
}
function Get-NetFirewallInterfaceFilter($ErrorAction) {
    [pscustomobject]@{InterfaceAlias=$(if ($script:narrow -eq "nic") {"WiFi"} else {"Any"})}
}
function Get-NetFirewallInterfaceTypeFilter($ErrorAction) { [pscustomobject]@{InterfaceType="Any"} }
function Get-NetFirewallServiceFilter($ErrorAction) { [pscustomobject]@{Service="Any"} }
function Get-NetFirewallApplicationFilter($ErrorAction) {
    [pscustomobject]@{Program=$testPath}
}
function New-NetFirewallRule {
    $script:events += "add"
    if ($script:case -eq "add-failed") { throw "Simulated add failure" }
}
function Remove-NetFirewallRule { $script:events += "remove" }
function Enable-NetFirewallRule { throw "Unexpected enable" }
function Register-AutoSyncTask { throw "Unexpected registration" }
foreach ($scenario in @("empty", "partial", "add-failed", "current", "changed", "verify-bad", "verify-after-add")) {
    $script:case = $scenario
    $script:events = @()
    $failed = $false
    $why = "none"
    try { Sync-FirewallRules -Cfg $cfg -RegisterTask $false -VerifyOnly ($scenario -eq "verify-bad") }
    catch { $failed = $true; $why = $_.Exception.Message }
    $expectedFailure = $scenario -in @("empty", "partial", "add-failed", "verify-bad", "verify-after-add")
    if ($failed -ne $expectedFailure) { throw "Unexpected result for $scenario (failure=$failed): $why" }
    $expected = switch ($scenario) {
        "changed" { "add,remove" }
        "verify-after-add" { "add" }
        "partial" { "add" }
        "add-failed" { "add" }
        default { "" }
    }
    if (($script:events -join ",") -ne $expected) { throw "Unexpected writes for $scenario -> $script:events" }
}
$script:case = "current"
foreach ($script:narrow in @("address","port","nic")) {
    $failed = $false
    try { Sync-FirewallRules -Cfg $cfg -RegisterTask $false -VerifyOnly $true }
    catch { $failed = $_.Exception.Message -like 'Scan incomplete*' }
    if (!$failed) { throw "Missed restricted filter: $script:narrow" }
}
if ((Get-ProtectionPriority 'C:\mock\ChatGPT.exe') -ge (Get-ProtectionPriority 'C:\mock\git.exe')) {
    throw "Desktop apps must be protected first"
}
if ($tree.Extent.Text -match 'NetworkProfile/Operational|chrome,msedge|browser-tun-disconnected') { throw "Browser monitor remains" }
$roots = @(Get-GuardRoots "ChatGPT" "C:\mock")
foreach ($suffix in @(".codex\.sandbox-bin",".codex\plugins\.plugin-appserver","AppData\Local\OpenAI\Codex\bin","AppData\Local\OpenAI\Codex\runtimes")) {
    if ($roots -notcontains "C:\mock\$suffix") { throw "Missing root $suffix" }
}
if ((Get-GuardRoots "Antigravity" "C:\mock") -notcontains "C:\mock\AppData\Local\antigravity-updater") { throw "Missing updater" }
# Pausing must prevent the scheduled sync from re-enabling the rules.
$script:events = @()
$WatchName = "mock-watch"
$WatchArguments = "watch"
$MonitorName = "mock-monitor"
$TaskName = "mock-sync"
$TaskArguments = "sync"
$MonitorArguments = "monitor"
$PowerShellExe = "mock"
function Get-ScheduledTask($TaskName, $TaskPath, $ErrorAction) {
    [pscustomobject]@{State="Running"; Actions=@([pscustomobject]@{Execute="mock";Arguments=$TaskName.Substring(5)})}
}
function Disable-ScheduledTask($TaskName, $TaskPath, $ErrorAction) { $script:events += "disable:$TaskName" }
function Stop-ScheduledTask($TaskName, $TaskPath, $ErrorAction) { $script:events += "stop:$TaskName" }
Stop-GuardTasks
if (($script:events -join ",") -ne "disable:mock-watch,stop:mock-watch,disable:mock-monitor,stop:mock-monitor,disable:mock-sync,stop:mock-sync") {
    throw "Scheduled task pause order is unsafe"
}
# Validate the command construction without touching Task Scheduler.
$InstallDir = 'C:\Program Files\AI-TUN-Guard'
$InstalledScript = Join-Path $InstallDir 'AiTunGuard.ps1'
$PowerShellExe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$TaskArguments = $tree.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$TaskArguments'},$false)
. ([scriptblock]::Create($TaskArguments.Extent.Text))
if ($TaskArguments -ne ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $InstalledScript + '" -Action sync -Silent')) {
    throw "Untrusted task arguments"
}

# Staleness alone gets a bounded grace period, never an actual fault.
$now = [datetime]"2026-01-02T12:00:00Z"
$old = $now.AddHours(-8)
$wake = $now.AddSeconds(-9)
foreach ($row in @(
    @("Ready",0,$old,$wake,"wake-grace"),
    @("Ready",0,$old,$now.AddMinutes(-10),"sync-overdue"),
    @("Ready",0,$old,$null,"sync-overdue"),
    @("Ready",0,$old,$now.AddSeconds(1),"sync-overdue"),
    @("Ready",0,$now,$wake,"healthy"),
    @("Ready",1,$old,$wake,"sync-failed"),
    @("Disabled",0,$old,$wake,"task-disabled"),
    @($null,0,$old,$wake,"task-missing"),
    @("Running",267009,$old,$wake,"pending")
)) {
    $actual = Get-SyncHealth $row[0] $row[1] $row[2] $now $row[3]
    if ($actual -ne $row[4]) { throw "Expected $($row[4]), got $actual" }
}
$time = [DateTimeOffset]::UtcNow
$sent = "$($time.ToString('o')) sent sync-failed"
if (!(Test-RepeatAlert @($sent) 'sync-failed' $time.AddMinutes(5))) { throw "Retry spam" }
if (Test-RepeatAlert @($sent) 'sync-failed' $time.AddMinutes(15)) { throw "Missed reminder" }
if (Test-RepeatAlert @($sent) 'task-disabled' $time) { throw "Suppressed new fault" }
if (Test-RepeatAlert @("T sync-ok",$sent) 'sync-failed' $time) { throw "Missed recurrence" }

# Simulate wake with a stale successful run, including concurrent real risks.
function Get-ScheduledTask($TaskName) { if ($TaskName -eq $WatchName) { [pscustomobject]@{State="Running"} } else { [pscustomobject]@{State="Ready"} } }
function Get-ScheduledTaskInfo { [pscustomobject]@{LastTaskResult=0;LastRunTime=(Get-Date).AddHours(-8)} }
function Get-WinEvent($FilterHashtable) {
    if ($FilterHashtable.Id -eq 1) { [pscustomobject]@{TimeCreated=(Get-Date).AddSeconds(-9)} }
    else { [pscustomobject]@{Properties=@([pscustomobject]@{Value="Mihomo"})} }
}
function Get-NetFirewallProfile { [pscustomobject]@{Enabled=$script:fw} }
function Get-NetIPInterface { if ($script:tun) { "connected" } }
function Get-Process { throw "Unexpected browser query" }
function Write-GuardLog($Event) { $script:events += $Event }
function Read-GuardLog {}
function Send-GuardWarning($Cfg,$Message) { $script:events += $Message; return $true }
$script:fw = $script:tun = $true
$script:events = @()
Test-GuardHealth $cfg
if (($script:events -join ',') -ne 'monitor wake-grace') { throw "False alarm after wake: $script:events" }
$script:fw = $script:tun = $false
Test-GuardHealth $cfg
if ($script:events -notcontains 'sent firewall-unavailable') {
    throw "Wake grace hid real risk"
}

$script:fw = $true
$script:narrow = ""
$script:case = "current"
$script:events = @()
Confirm-GuardFailure $cfg "sync-failed" "test"
if ($script:events -notcontains "rules-verified sync-failed" -or $script:events -match '^sent ') { throw "False alert after transient failure" }
$script:case = "verify-bad"
Confirm-GuardFailure $cfg "sync-failed" "test"
if ($script:events -notcontains "sent sync-failed") { throw "Missed confirmed loss: $script:events" }

# A newly registered task may not have run yet. Only a confirmed gap warrants an alert.
function Get-ScheduledTask($TaskName) {
    if ($TaskName -eq $WatchName) { return [pscustomobject]@{State="Running"} }
    [pscustomobject]@{State="Ready"; Triggers=@([pscustomobject]@{
        CimClass=[pscustomobject]@{CimClassName="MSFT_TaskTimeTrigger"}; Enabled=$true; StartBoundary=$script:firstStart
    })}
}
function Get-ScheduledTaskInfo { [pscustomobject]@{LastTaskResult=267011;LastRunTime=[datetime]"1999-11-30"} }
$script:firstStart = [datetime]::UtcNow.AddMinutes(10).ToString("o")
$script:events = @()
Test-GuardHealth $cfg
if (($script:events -join ',') -ne 'monitor pending') { throw "Premature first-sync check" }
$script:firstStart = [datetime]::UtcNow.AddMinutes(-16).ToString("o")
$script:case = "current"
Test-GuardHealth $cfg
if ($script:events -notcontains "rules-verified sync-overdue" -or $script:events -match '^sent ') { throw "Missed first-sync recheck" }
$script:case = "verify-bad"
Test-GuardHealth $cfg
if ($script:events -notcontains "sent sync-failed") { throw "First-sync delay hid missing rules" }

# Exercise the real ACL validator with in-memory Windows security descriptors.
$TrustedSids = @("S-1-5-18", "S-1-5-32-544")
$script:dir = $true
$script:attrs = [IO.FileAttributes]::Directory
function Get-Item($LiteralPath, [switch]$Force, $ErrorAction) {
    [pscustomobject]@{PSIsContainer=$script:dir; Attributes=$script:attrs}
}
function Get-Acl($LiteralPath,$ErrorAction) { $script:descriptor }
function Expect-Denied {
    try { Assert-ProtectedPath "mock" $script:dir }
    catch { return }
    throw "Unexpected trust of unsafe file/directory"
}
$script:descriptor = [Security.AccessControl.DirectorySecurity]::new()
$script:descriptor.SetAccessRuleProtection($true,$false)
$script:descriptor.SetOwner([Security.Principal.SecurityIdentifier]::new($TrustedSids[1]))
foreach ($sid in $TrustedSids) {
    $script:descriptor.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid), "FullControl",
        "ContainerInherit, ObjectInherit", "None", "Allow"))
}
Assert-ProtectedPath "mock" $true
$script:attrs = [IO.FileAttributes]::ReparsePoint
Expect-Denied
$script:attrs = [IO.FileAttributes]::Directory
$script:descriptor.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.SecurityIdentifier]::new("S-1-5-11"), "Modify", "Allow"))
Expect-Denied
$script:dir = $false
$script:attrs = [IO.FileAttributes]::Normal
$script:descriptor = [Security.AccessControl.FileSecurity]::new()
$script:descriptor.SetSecurityDescriptorSddlForm("O:BAG:BAD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)")
Assert-ProtectedPath "mock" $false
$script:descriptor.SetOwner([Security.Principal.SecurityIdentifier]::new("S-1-5-11"))
Expect-Denied
