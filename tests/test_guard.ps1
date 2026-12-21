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
if (!(Get-GuardWarning $true $false $true $false)) { throw "No failure alert" }
if (!(Get-GuardWarning $false $true $false $true)) { throw "No disconnect alert" }
if (Get-GuardWarning $false $true $true $true) { throw "Alert after reconnect" }
if (Get-GuardWarning $false $true $false $false) { throw "Alert without browser" }
if (Get-GuardWarning $false $false $false $true) { throw "Alert during regular direct use" }
# Pausing must prevent the scheduled sync from re-enabling the rules.
$script:events = @()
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
if (($script:events -join ",") -ne "disable:mock-monitor,stop:mock-monitor,disable:mock-sync,stop:mock-sync") {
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
