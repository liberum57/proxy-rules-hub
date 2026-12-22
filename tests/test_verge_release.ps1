# Exercise the update path without running the installer, Git or making network calls.
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$source = Join-Path $PSScriptRoot "..\tools\Sync-VergeScript.ps1"
$tokens = $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($fn in $tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
$ScriptSource = $StandardScript = [IO.Path]::GetFullPath($source)
$sha = "a" * 40
function Invoke-Git([string[]]$GitArgs) {
    $value = switch ($GitArgs[0]) {
        "rev-parse" { if ($GitArgs[1] -eq "--abbrev-ref") { "main" } else { $sha } }
        "status" { "" }
        "remote" { "https://github.com/liberum57/proxy-rules-hub.git" }
        "fetch" { "" }
        "merge" {
            $script:merged = $true
            if ($GitArgs[1] -ne "--ff-only" -or $GitArgs[2] -cne $sha) { throw "Unpinned merge" }
            ""
        }
        "hash-object" { $sha }
        default { throw "Unexpected git operation" }
    }
    [pscustomobject]@{ExitCode=0;Output=$value}
}
function Start-Sleep($Seconds) {}
function Get-VergeMixedPort($DataDir) { 7897 }
function Test-LocalPortOpen($Port) { $true }
function Invoke-RestMethod($Uri, $Headers, $TimeoutSec, $MaximumRedirection, $ErrorAction, $Proxy) {
    $script:requests++
    $base = "https://api.github.com/repos/liberum57/proxy-rules-hub/actions"
    if ($Uri -ceq "$base/workflows/build.yml/runs?branch=main&event=push&head_sha=$sha&per_page=1") {
        if ($case -eq "unreachable" -or ($case -eq "retry" -and !$Proxy)) { throw "Offline" }
        return @{workflow_runs=$script:runs}
    }
    if ($Uri -ceq "$base/runs/123/jobs?filter=latest") { return @{jobs=$script:jobs} }
    throw "Unexpected API request"
}

foreach ($case in "success","retry","unreachable","missing","pending","cancelled","failed","schedule",
                   "branch","workflow","sha","missing-job","skipped","failed-job","wrong-run","wrong-commit") {
    $script:requests = 0
    $script:merged = $false
    $run = @{id=123; head_sha=$sha; head_branch="main"; event="push"; path=".github/workflows/build.yml";
             status="completed"; conclusion="success"}
    $script:runs = @($run)
    $script:jobs = foreach ($name in "build","guard-tests") {
        @{name=$name; head_sha=$sha; run_id=123; status="completed"; conclusion="success"}
    }
    switch ($case) {
        "missing" { $script:runs = @() }
        "pending" { $run.status = "in_progress" }
        "cancelled" { $run.conclusion = "cancelled" }
        "failed" { $run.conclusion = "failure" }
        "schedule" { $run.event = "schedule" }
        "branch" { $run.head_branch = "other" }
        "workflow" { $run.path = "other.yml" }
        "sha" { $run.head_sha = "b" * 40 }
        "missing-job" { $script:jobs = @($script:jobs[0]) }
        "skipped" { $script:jobs[1].conclusion = "skipped" }
        "failed-job" { $script:jobs[0].conclusion = "failure" }
        "wrong-run" { $script:jobs[0].run_id = 124 }
        "wrong-commit" { $script:jobs[1].head_sha = "b" * 40 }
    }
    $reason = ""
    try { Sync-RepositoryFromGitHub "mock" } catch { $reason = $_.Exception.Message }
    $allowed = $case -in "success","retry"
    if ($script:requests -eq 0 -or $script:merged -ne $allowed -or (!$reason) -ne $allowed) {
        throw "Unexpected release decision for $case (merged=$script:merged): $reason"
    }
    if ($case -eq "retry" -and $script:requests -ne 3) { throw "Expected proxy retry" }
}
