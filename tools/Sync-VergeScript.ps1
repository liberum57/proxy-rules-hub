<#
.SYNOPSIS
  Safe one-click GitHub sync & rollback tool for Clash Verge Rev Global Extend Script.
  - Zero background tasks / zero third-party services.
  - Supports domestic & overseas networks (auto-uses Verge TUN or local mixed-port proxy if needed).
  - Requires successful push CI for the exact fetched main commit before merging.
  - Pre-validates JS syntax, main() output, and Mihomo core syntax before touching Verge.
  - Preserves old Script.js on failure and keeps timestamped backups for one-click rollback.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1 -Action local
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1 -Action rollback
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Sync-VergeScript.ps1 -Action list-backups
#>

[CmdletBinding()]
param(
    [ValidateSet("update", "local", "rollback", "list-backups")]
    [string]$Action = "update",

    [string]$VergeDataDir = "",

    [string]$ScriptSource = "",

    [string]$BackupFile = "",

    [switch]$SkipCoreValidation,
    [switch]$ConfirmActivation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$StandardData = Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev"
$StandardScript = Join-Path $RepoRoot "dist\clash-verge\Script.js"
if ([string]::IsNullOrWhiteSpace($VergeDataDir)) {
    $VergeDataDir = Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev"
}
if ([string]::IsNullOrWhiteSpace($ScriptSource)) {
    $ScriptSource = Join-Path $RepoRoot "dist\clash-verge\Script.js"
}
$ProfilesDir = Join-Path $VergeDataDir "profiles"
$InstalledScript = Join-Path $ProfilesDir "Script.js"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Read-NormalizedUtf8([string]$Path) {
    return ((Get-Content -LiteralPath $Path -Raw -Encoding UTF8) -replace "\r\n", "`n")
}

function Get-ScriptVersionMeta([string]$Text) {
    $ver = [regex]::Match($Text, "rules-version:\s*([a-f0-9]{12})").Groups[1].Value
    $src = [regex]::Match($Text, "source-version:\s*([a-f0-9]{8})").Groups[1].Value
    $marker = [regex]::Match($Text, "active-marker:\s*(DOMAIN,ver-[a-f0-9]{8}\.src-[a-f0-9]{8}\.rules\.invalid,REJECT)").Groups[1].Value
    return [PSCustomObject]@{
        RulesVersion  = if ($ver) { $ver } else { "unknown" }
        SourceVersion = if ($src) { $src } else { "-" }
        ActiveMarker  = if ($marker) { $marker } else { "-" }
    }
}

function Get-VergeMixedPort([string]$DataDir) {
    foreach ($cfgName in @("config.yaml", "verge.yaml")) {
        $p = Join-Path $DataDir $cfgName
        if (Test-Path -LiteralPath $p) {
            $raw = Get-Content -LiteralPath $p -Raw -Encoding UTF8
            $m = [regex]::Match($raw, '(?m)^(?:mixed-port|verge_mixed_port):\s*(\d+)\s*$')
            if ($m.Success) {
                return [int]$m.Groups[1].Value
            }
        }
    }
    return 7897
}

function Test-LocalPortOpen([int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(400, $false)) {
            $client.EndConnect($ar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

function Invoke-Git([string[]]$GitArgs, [string]$ProxyUrl = "") {
    $allArgs = @("-C", $RepoRoot)
    if ($ProxyUrl) {
        $allArgs += @("-c", "http.proxy=$ProxyUrl", "-c", "https.proxy=$ProxyUrl")
    }
    $allArgs += $GitArgs
    $oldEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $output = & git @allArgs 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldEap
    }
    return [PSCustomObject]@{
        ExitCode = $code
        Output   = ($output | Out-String).Trim()
    }
}

function Get-ReleaseChecks([string]$Route, [string]$DataDir) {
    $request = @{
        Uri = "https://api.github.com/repos/liberum57/proxy-rules-hub/actions/$Route"
        Headers = @{ Accept = "application/vnd.github+json" }
        TimeoutSec = 12
        MaximumRedirection = 0
        ErrorAction = "Stop"
    }
    try {
        return Invoke-RestMethod @request
    } catch {
        $port = Get-VergeMixedPort $DataDir
        if (Test-LocalPortOpen $port) { $request.Proxy = "http://127.0.0.1:$port" }
        Start-Sleep -Seconds 2
        try { return Invoke-RestMethod @request }
        catch { throw "Cannot verify GitHub Actions. Retry later. Existing Verge script untouched. $($_.Exception.Message)" }
    }
}

function Assert-ReleaseChecks([string]$Commit, [string]$DataDir) {
    # Never filter for success. Pending or failed runs must not expose an older success.
    $route = "workflows/build.yml/runs?branch=main&event=push&head_sha=$Commit&per_page=1"
    $runs = (Get-ReleaseChecks $route $DataDir).workflow_runs
    if (!$runs -or @($runs).Count -ne 1) { throw "No push CI found for $Commit. Wait for GitHub Actions and retry." }
    $run = $runs[0]
    if ($run.head_sha -cne $Commit -or $run.head_branch -cne "main" -or $run.event -cne "push" -or
        $run.path -cne ".github/workflows/build.yml" -or $run.id -notmatch '^[0-9]+$' -or
        $run.status -cne "completed" -or $run.conclusion -cne "success") {
        throw "Push CI not verified for $Commit ($($run.status) $($run.conclusion)). Check GitHub Actions and retry."
    }
    $jobs = (Get-ReleaseChecks "runs/$($run.id)/jobs?filter=latest" $DataDir).jobs
    foreach ($name in "build", "guard-tests") {
        $job = @($jobs | Where-Object { $_.name -ceq $name })
        if ($job.Count -ne 1 -or $job[0].run_id -ne $run.id -or $job[0].head_sha -cne $Commit -or
            $job[0].status -cne "completed" -or $job[0].conclusion -cne "success") {
            throw "Required job $name did not pass for $Commit in run $($run.id). Existing Verge script untouched."
        }
    }
    Write-Host "      Push CI passed (run $($run.id), build + guard-tests)."
}

function Sync-RepositoryFromGitHub([string]$DataDir) {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw "git is not installed or not in PATH."
    }
    $branchRes = Invoke-Git @("rev-parse", "--abbrev-ref", "HEAD")
    if ($branchRes.ExitCode -ne 0 -or $branchRes.Output -ne "main") {
        throw "Repository must be on branch 'main' for remote update (current: '$($branchRes.Output)'). Use -Action local to apply the current working tree."
    }
    $statusRes = Invoke-Git @("status", "--porcelain")
    if ($statusRes.ExitCode -ne 0) {
        throw "Unable to inspect git status: $($statusRes.Output)"
    }
    if (-not [string]::IsNullOrWhiteSpace($statusRes.Output)) {
        throw "Repository has uncommitted changes. Commit or stash first."
    }

    $remote = Invoke-Git @("remote", "get-url", "origin")
    if ($remote.ExitCode -ne 0 -or $remote.Output -notmatch '^(https://github\.com/|git@github\.com:)liberum57/proxy-rules-hub(\.git)?$') {
        throw "Unexpected origin. Refusing to download executable code."
    }
    if ([IO.Path]::GetFullPath($ScriptSource) -ne $StandardScript) { throw "Custom source only allowed in local mode." }
    Write-Host "[1/3] Fetching validated main from GitHub..."
    $argsFetch = @("fetch", "--quiet", "--no-tags", "origin", "refs/heads/main:refs/remotes/origin/main")
    $fetch = Invoke-Git $argsFetch
    if ($fetch.ExitCode -ne 0) {
        $port = Get-VergeMixedPort $DataDir
        if (Test-LocalPortOpen $port) {
            $proxy = "http://127.0.0.1:$port"
            Write-Host "      Direct/TUN fetch failed; retrying via Clash Verge local proxy ($proxy)..."
            $fetch = Invoke-Git $argsFetch $proxy
        }
    }
    if ($fetch.ExitCode -ne 0) {
        throw "Failed to fetch origin/main. Existing Verge Script.js untouched."
    }

    $release = Invoke-Git @("rev-parse", "--verify", "origin/main^{commit}")
    if ($release.ExitCode -ne 0 -or $release.Output -notmatch '^[a-f0-9]{40}$') { throw "No validated main release." }
    Assert-ReleaseChecks $release.Output $DataDir
    $merge = Invoke-Git @("merge", "--ff-only", $release.Output)
    if ($merge.ExitCode -ne 0) {
        throw "Fast-forward merge failed (existing Verge Script.js untouched): $($merge.Output)"
    }
    $blob = Invoke-Git @("rev-parse", "$($release.Output):dist/clash-verge/Script.js")
    if ((Invoke-Git @("rev-parse", "HEAD")).Output -cne $release.Output -or $blob.ExitCode -ne 0 -or
        (Invoke-Git @("hash-object", "--no-filters", "--", $ScriptSource)).Output -cne $blob.Output) {
        throw "Local HEAD or Script.js differs from verified main. Wait for CI or inspect local changes."
    }
    $script:ReleaseBlob = $blob.Output
    Write-Host "      Validated release $($release.Output)"
}

function Test-CandidateScript([string]$CandidateText, [string]$DataDir, [bool]$CheckCore) {
    if ([string]::IsNullOrWhiteSpace($CandidateText)) {
        throw "Candidate Script.js is empty."
    }
    $meta = Get-ScriptVersionMeta $CandidateText
    if ($meta.RulesVersion -eq "unknown" -or $meta.SourceVersion -eq "-" -or
        $meta.ActiveMarker -cne "DOMAIN,ver-$($meta.RulesVersion.Substring(0,8)).src-$($meta.SourceVersion).rules.invalid,REJECT") {
        throw "Missing or inconsistent version marker. Select a recent, verified backup."
    }

    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if (-not $nodeCmd) {
        throw "Node.js is required. Existing script untouched."
    }

    $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("verge-sync-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $tmpScript = Join-Path $tmpDir "Script.js"
        [IO.File]::WriteAllText($tmpScript, $CandidateText, $Utf8NoBom)
        if ($script:ReleaseBlob -and (Invoke-Git @("hash-object", "--no-filters", "--", $tmpScript)).Output -cne $script:ReleaseBlob) {
            throw "Candidate changed after release verification."
        }

        $oldEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = "Continue"
            $chkOut = & node --check $tmpScript 2>&1
            $chkCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $oldEap
        }
        if ($chkCode -ne 0) {
            throw "Candidate Script.js failed JS syntax check: $($chkOut | Out-String)"
        }

        $validatorJs = @'
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const text = fs.readFileSync(process.argv[2], "utf8");
const expectedMarker = process.argv[3] || "";
const outJsonPath = process.argv[4];
const ctx = vm.createContext({});
vm.runInContext(text, ctx, {timeout: 2000});
assert.equal(typeof ctx.main, "function", "main() function missing");

function run(input) {
  ctx.__verge_config__ = input;
  return JSON.parse(vm.runInContext('JSON.stringify(main(__verge_config__, "validation"))', ctx, {timeout: 2000}));
}

const multi = run({
  proxies: [
    { name: "SG-01", type: "http", server: "127.0.0.1", port: 9 },
    { name: "JP-01", type: "http", server: "127.0.0.1", port: 10 },
  ],
  rules: ["MATCH,DIRECT"],
  dns: { nameserver: ["system"] },
  tun: { enable: true, "route-exclude-address": ["0.0.0.0/0"] },
});
assert.equal(multi.mode, "rule");
assert.equal(multi.ipv6, true);
assert.equal(multi.dns.ipv6, false);
assert.deepEqual(multi.tun["route-exclude-address"], []);
assert.equal(multi.rules[0], "DST-PORT,853,REJECT");
assert.equal(multi.rules[1], "DST-PORT,53,REJECT");
assert.equal(multi.rules[2], expectedMarker);
assert.deepEqual(multi.rules.slice(-2), ["MATCH,PROXY", "MATCH,REJECT"]);
const groups = Object.fromEntries(multi["proxy-groups"].map(g => [g.name, g]));
assert.ok(groups.PROXY && groups.GLOBAL, "PROXY/GLOBAL group missing");
assert.ok(!groups.PROXY.proxies.includes("DIRECT"), "PROXY must not contain DIRECT");
assert.ok(!groups.GLOBAL.proxies.includes("DIRECT"), "GLOBAL must not contain DIRECT");
if (process.argv[5] !== "rollback") {
  assert.deepEqual(Object.keys(groups), ["PROXY", "GLOBAL"]);
  assert.equal(groups.PROXY.type, "select");
  assert.deepEqual(groups.PROXY.proxies, ["SG-01", "JP-01"]);
  assert.deepEqual(groups.GLOBAL.proxies, ["PROXY", "SG-01", "JP-01"]);
}
if (expectedMarker && expectedMarker !== "-") {
  assert.ok(multi.rules.includes(expectedMarker), "Active marker missing from daily rules");
}

const empty = run({ proxies: [], rules: ["MATCH,DIRECT"] });
assert.equal(empty.rules[empty.rules.length - 1], "MATCH,REJECT");
assert.equal(empty["geo-auto-update"], false);
assert.deepEqual(empty["proxy-groups"][0].proxies, ["REJECT"]);
if (expectedMarker && expectedMarker !== "-") {
  assert.ok(empty.rules.includes(expectedMarker), "Active marker missing from empty rules");
}

multi["geo-auto-update"] = false;
multi["geox-url"] = Object.fromEntries(Object.keys(multi["geox-url"]).map(k => [k, "http://127.0.0.1:9/" + k]));
fs.writeFileSync(outJsonPath, JSON.stringify(multi), "utf8");
'@
        $validatorPath = Join-Path $tmpDir "validate.cjs"
        $renderedPath = Join-Path $tmpDir "rendered.json"
        [IO.File]::WriteAllText($validatorPath, $validatorJs, $Utf8NoBom)

        $oldEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = "Continue"
            $valOut = & node $validatorPath $tmpScript $meta.ActiveMarker $renderedPath $Action 2>&1
            $valCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $oldEap
        }
        if ($valCode -ne 0) {
            throw "Candidate Script.js failed runtime policy validation: $($valOut | Out-String)"
        }

        if ($CheckCore) {
            $core = $env:MIHOMO_BIN
            if (-not $core -and (Test-Path -LiteralPath "D:\Apps\Clash Verge\verge-mihomo.exe")) {
                $core = "D:\Apps\Clash Verge\verge-mihomo.exe"
            }
            $geoip = Join-Path $DataDir "geoip.dat"
            $geosite = Join-Path $DataDir "geosite.dat"
            if (!$core -or !(Test-Path -LiteralPath $core -PathType Leaf) -or !(Test-Path -LiteralPath $geoip -PathType Leaf) -or !(Test-Path -LiteralPath $geosite -PathType Leaf)) {
                throw "Mihomo and both Geo files are required for core validation."
            } else {
                $coreDir = Join-Path $tmpDir "core"
                New-Item -ItemType Directory -Force -Path $coreDir | Out-Null
                Copy-Item -LiteralPath $geoip -Destination (Join-Path $coreDir "geoip.dat")
                Copy-Item -LiteralPath $geosite -Destination (Join-Path $coreDir "geosite.dat")
                $cfgPath = Join-Path $coreDir "check.yaml"
                Copy-Item -LiteralPath $renderedPath -Destination $cfgPath
                $oldEap = $ErrorActionPreference
                try {
                    $ErrorActionPreference = "Continue"
                    $coreOut = & $core -t -d $coreDir -f $cfgPath 2>&1
                    $coreCode = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $oldEap
                }
                if ($coreCode -ne 0) {
                    throw "Candidate Script.js failed Mihomo -t check: $($coreOut | Out-String)"
                }
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tmpDir) {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    return $meta
}

function Get-ScriptBackups([string]$Dir) {
    if (-not (Test-Path -LiteralPath $Dir)) { return @() }
    return @(Get-ChildItem -LiteralPath $Dir -Filter "Script.js.*.bak" -File | Sort-Object LastWriteTimeUtc -Descending)
}

function Write-ScriptAtomically([string]$TargetPath, [string]$Content, [string]$BackupTag) {
    $dir = Split-Path -Parent $TargetPath
    if (-not (Test-Path -LiteralPath $dir)) {
        throw "Clash Verge profiles directory not found: $dir"
    }

    $backupPath = $null
    if (Test-Path -LiteralPath $TargetPath) {
        $oldText = Read-NormalizedUtf8 $TargetPath
        $oldMeta = Get-ScriptVersionMeta $oldText
        $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddHHmmssfffffff") + "." + [Guid]::NewGuid().ToString("N")
        $tag = if ($BackupTag) { "$BackupTag.$($oldMeta.RulesVersion).$stamp" } else { "$($oldMeta.RulesVersion).$stamp" }
        $backupPath = Join-Path $dir "Script.js.$tag.bak"
        if ($oldText -cne $script:OriginalText) { throw "Concurrent edit detected. Try again." }
    }

    $tmp = Join-Path $dir ("Script.js." + [Guid]::NewGuid().ToString("N") + ".tmp")
    try {
        [IO.File]::WriteAllText($tmp, $Content, $Utf8NoBom)
        if (Test-Path -LiteralPath $TargetPath) {
            if (!$backupPath -or (Read-NormalizedUtf8 $TargetPath) -cne $script:OriginalText) { throw "Concurrent edit detected." }
            [IO.File]::Replace($tmp, $TargetPath, $backupPath)
            (Get-Item -LiteralPath $backupPath).LastWriteTimeUtc = [DateTime]::UtcNow
        } else {
            if ($null -ne $script:OriginalText) { throw "Script disappeared during update." }
            [IO.File]::Move($tmp, $TargetPath)
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }

    # Keep the 10 newest backups so rollback stays easy without unbounded disk growth.
    $allBackups = @(Get-ScriptBackups $dir)
    if ($allBackups.Count -gt 10) {
        $allBackups | Select-Object -Skip 10 | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    return $backupPath
}

function Confirm-RunningScript([string]$Backup, [string]$Expected) {
    if (!$ConfirmActivation) { return }
    [void](Read-Host "Click Profiles > Reactivate Profile in Verge, then press Enter to check the live core")
    try {
        & (Join-Path $PSScriptRoot "Test-VergeScriptSync.ps1") -ReferenceScript $InstalledScript
    } catch {
        if ($Backup -and (Test-Path -LiteralPath $Backup) -and (Read-NormalizedUtf8 $InstalledScript) -ceq $Expected) {
            $script:OriginalText = $Expected
            [void](Write-ScriptAtomically $InstalledScript (Read-NormalizedUtf8 $Backup) "failed")
            Write-Warning "Previous file restored. Reactivate Profile again and verify before using sensitive apps."
        }
        throw
    }
}

$script:ReleaseBlob = ""
$script:OriginalText = $null
if ($ConfirmActivation -and [IO.Path]::GetFullPath($VergeDataDir) -ne $StandardData) { throw "Live check requires the standard profile." }
if ($SkipCoreValidation) {
    if ([IO.Path]::GetFullPath($VergeDataDir) -eq $StandardData) { throw "Production sync requires validation." }
    Write-Warning "Test directory only: core validation explicitly disabled."
}
$syncLock = $null
try {
if ($Action -ne "list-backups") {
    $syncLock = [IO.FileStream]::new((Join-Path $ProfilesDir "Script.js.sync.lock"), [IO.FileMode]::CreateNew,
        [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    if (Test-Path -LiteralPath $InstalledScript) { $script:OriginalText = Read-NormalizedUtf8 $InstalledScript }
}
switch ($Action) {
    "list-backups" {
        $backups = @(Get-ScriptBackups $ProfilesDir)
        if (-not $backups.Count) {
            Write-Host "No Script.js backups found in $ProfilesDir."
            return
        }
        Write-Host "Available Script.js backups in $ProfilesDir (newest first):"
        foreach ($b in $backups) {
            $m = Get-ScriptVersionMeta (Read-NormalizedUtf8 $b.FullName)
            Write-Host ("  - {0}  | rules-version: {1} | source: {2} | {3}" -f $b.Name, $m.RulesVersion, $m.SourceVersion, $b.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"))
        }
        return
    }

    "rollback" {
        if (-not [string]::IsNullOrWhiteSpace($BackupFile)) {
            $chosen = if ([IO.Path]::IsPathRooted($BackupFile)) { $BackupFile } else { Join-Path $ProfilesDir $BackupFile }
            if (-not (Test-Path -LiteralPath $chosen)) {
                throw "Specified backup file not found: $chosen"
            }
            $backupItem = Get-Item -LiteralPath $chosen
        } else {
            $backups = @(Get-ScriptBackups $ProfilesDir | Where-Object {
                $_.Name -notmatch '^Script\.js\.(pre-rollback|failed)\.' -and
                (Read-NormalizedUtf8 $_.FullName) -cne $script:OriginalText -and
                (Get-ScriptVersionMeta (Read-NormalizedUtf8 $_.FullName)).ActiveMarker -ne "-"
            })
            if (-not $backups.Count) {
                throw "No Script.js backup found in $ProfilesDir to roll back to."
            }
            $backupItem = $backups[0]
        }

        Write-Host "[1/2] Validating backup $($backupItem.Name)..."
        $candidateText = Read-NormalizedUtf8 $backupItem.FullName
        if ([IO.Path]::GetFullPath($VergeDataDir) -eq $StandardData) {
            $script:ReleaseBlob = (Invoke-Git @("hash-object", "--no-filters", "--", $backupItem.FullName)).Output
            $history = Invoke-Git @("rev-list", "--objects", "origin/main", "--", "dist/clash-verge/Script.js")
            if ($history.ExitCode -ne 0 -or ($history.Output -split "\r?\n") -cnotcontains "$script:ReleaseBlob dist/clash-verge/Script.js") {
                throw "Backup not found in verified repository history."
            }
        }
        $newMeta = Test-CandidateScript $candidateText $VergeDataDir (-not $SkipCoreValidation)

        Write-Host "[2/2] Restoring backup atomically..."
        $preRollback = Write-ScriptAtomically $InstalledScript $candidateText "pre-rollback"
        Confirm-RunningScript $preRollback $candidateText
        Write-Host "[OK] Rolled back Global Extend Script to $($backupItem.Name)."
        Write-Host "     rules-version:  $($newMeta.RulesVersion)"
        Write-Host "     source-version: $($newMeta.SourceVersion)"
        Write-Host "     active-marker:  $($newMeta.ActiveMarker)"
        if ($preRollback) {
            Write-Host "     Previous copy saved as: $(Split-Path -Leaf $preRollback)"
        }
        if (!$ConfirmActivation) { Write-Host "File only. Reactivate Profile in Verge and run Test-VergeScriptSync.ps1." }
        return
    }

    default {
        if ($Action -eq "update") {
            Sync-RepositoryFromGitHub $VergeDataDir
        } else {
            if ([IO.Path]::GetFullPath($VergeDataDir) -eq $StandardData -and [IO.Path]::GetFullPath($ScriptSource) -ne $StandardScript) {
                throw "Production local mode only accepts the repository artifact."
            }
            Write-Host "[1/3] Using local script source: $ScriptSource"
        }

        if (-not (Test-Path -LiteralPath $ScriptSource)) {
            throw "Script source not found: $ScriptSource"
        }
        Write-Host "[2/3] Validating Script.js syntax, policy invariants and Mihomo compatibility..."
        $candidateText = Read-NormalizedUtf8 $ScriptSource
        $newMeta = Test-CandidateScript $candidateText $VergeDataDir (-not $SkipCoreValidation)

        $oldMeta = $null
        if (Test-Path -LiteralPath $InstalledScript) {
            $currentText = Read-NormalizedUtf8 $InstalledScript
            $oldMeta = Get-ScriptVersionMeta $currentText
            if ($currentText -ceq $candidateText) {
                if ($ConfirmActivation) { & (Join-Path $PSScriptRoot "Test-VergeScriptSync.ps1") }
                Write-Host "[3/3] Clash Verge Rev Global Extend Script is already up to date."
                Write-Host "      rules-version:  $($newMeta.RulesVersion)"
                Write-Host "      source-version: $($newMeta.SourceVersion)"
                Write-Host "      active-marker:  $($newMeta.ActiveMarker)"
                return
            }
        }

        Write-Host "[3/3] Backing up previous script and installing atomically..."
        $backupPath = Write-ScriptAtomically $InstalledScript $candidateText ""
        Confirm-RunningScript $backupPath $candidateText
        Write-Host "[OK] Updated Clash Verge Rev Global Extend Script."
        if ($oldMeta) {
            Write-Host "     Previous: rules-version=$($oldMeta.RulesVersion) | source=$($oldMeta.SourceVersion)"
        }
        Write-Host "     Current:  rules-version=$($newMeta.RulesVersion) | source=$($newMeta.SourceVersion)"
        Write-Host "     Marker:   $($newMeta.ActiveMarker)"
        if ($backupPath) {
            Write-Host "     Backup:   $(Split-Path -Leaf $backupPath)"
        }
        if (!$ConfirmActivation) { Write-Host "File only. Reactivate Profile in Verge and run Test-VergeScriptSync.ps1." }
    }
}
} finally {
    if ($null -ne $syncLock) { $syncLock.Dispose() }
}
