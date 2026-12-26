# Check the installed Verge script and the production core without changing settings.
param([switch]$FilesOnly, [string]$ReferenceScript = "", [switch]$Offline)

# Mihomo omits unset options, so a missing property means "not set". Do not inherit the caller's strict mode.
Set-StrictMode -Off
$ErrorActionPreference = "Stop"
$generated = Join-Path $PSScriptRoot "..\dist\clash-verge\Script.js"
$vergeData = Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev"
$installed = Join-Path $vergeData "profiles\Script.js"
if ($ReferenceScript) {
    $root = Split-Path -Parent $PSScriptRoot
    $generated = (Resolve-Path -LiteralPath $ReferenceScript).Path
    $oid = & git -C $root hash-object --no-filters -- $generated
    $known = & git -C $root rev-list --objects origin/main -- dist/clash-verge/Script.js
    if ($LASTEXITCODE -ne 0 -or !$oid -or $known -cnotcontains "$oid dist/clash-verge/Script.js") {
        throw "Expected reference from main history."
    }
}
$generatedText = (Get-Content -LiteralPath $generated -Raw -Encoding UTF8) -replace "\r\n", [char]10
$installedText = (Get-Content -LiteralPath $installed -Raw -Encoding UTF8) -replace "\r\n", [char]10

function Format-Meta([string]$Text) {
    $ver = [regex]::Match($Text, "rules-version:\s*([a-f0-9]{12})").Groups[1].Value
    $src = [regex]::Match($Text, "source-version:\s*([a-f0-9]{8})").Groups[1].Value
    $marker = [regex]::Match($Text, "active-marker:\s*(DOMAIN,ver-[a-f0-9]{8}\.src-[a-f0-9]{8}\.rules\.invalid,REJECT)").Groups[1].Value
    $parts = @("rules-version: $(if ($ver) { $ver } else { 'missing' })")
    if ($src) { $parts += "source-version: $src" }
    if ($marker) { $parts += "marker: $marker" }
    return ($parts -join " | ")
}

$expectedMarker = [regex]::Match($generatedText, "active-marker:\s*(DOMAIN,ver-[a-f0-9]{8}\.src-[a-f0-9]{8}\.rules\.invalid,REJECT)").Groups[1].Value
"Reference:  " + (Format-Meta $generatedText)
"Installed:  " + (Format-Meta $installedText)
if ($generatedText -cne $installedText) {
    throw "The installed global script differs. Run tools\Sync-VergeScript.ps1 (or apply the repository script in Clash Verge)."
}
"Global script matches."
if (!$expectedMarker) { throw "Missing marker on reference." }
if ($FilesOnly) { return }

function Read-CoreJson([string]$Route) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new(
        ".", $pipeName, [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::Asynchronous)
    try {
        $pipe.Connect(1800)
        $request = "GET $Route HTTP/1.0`r`nHost: localhost`r`nAuthorization: Bearer $secret`r`nConnection: close`r`n`r`n"
        $bytes = [Text.Encoding]::UTF8.GetBytes($request)
        $pipe.Write($bytes, 0, $bytes.Length)
        $reader = [IO.StreamReader]::new($pipe)
        $response = $reader.ReadToEndAsync()
        if (!$response.Wait(4500)) { throw "The production Mihomo API did not respond." }
        $parts = $response.Result -split "\r\n\r\n", 2
        if ($parts.Count -ne 2 -or $parts[0] -notmatch '^HTTP/\S+ 200\b') {
            throw "The production Mihomo API rejected the check."
        }
        return ($parts[1] | ConvertFrom-Json)
    } finally {
        $pipe.Dispose()
    }
}

function Format-Rule([string]$Rule) {
    $normalized = $Rule -replace 'IP-CIDR6?', 'IPCIDR' -replace 'DOMAIN-SUFFIX', 'DomainSuffix'
    $normalized = $normalized -replace 'DST-PORT', 'DstPort' -replace ',no-resolve(?=\)|$)','' -replace ' && | \|\| ', ','
    $normalized = $normalized -replace 'PROCESS-PATH-REGEX','ProcessPathRegex' -replace '\(NOT,\(\(', '(NOT,(!('
    return $normalized.ToLowerInvariant()
}

$runtimePath = Join-Path $vergeData "clash-verge.yaml"
$runtime = Get-Content -LiteralPath $runtimePath -Raw -Encoding UTF8
$controller = [regex]::Match($runtime, '(?m)^external-controller-pipe:[ \t]*(.+)$').Groups[1].Value.Trim().Trim("'").Trim('"')
$pipeName = ($controller -split '\\')[-1] -replace '^verge-mihomo-sidecar-release-', 'verge-mihomo-production-'
if ($pipeName -notmatch '^verge-mihomo-production-[a-f0-9]+$') {
    throw "No supported Verge production pipe was found. Check Runtime Config in Verge."
}
$secret = [regex]::Match($runtime, '(?m)^secret:[ \t]*(.*)$').Groups[1].Value.Trim().Trim("'").Trim('"')

$encoding = [Console]::OutputEncoding
try {
    [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
    $networkMode = if ($Offline) { "--offline" } else { "--online" }
    $json = & node (Join-Path $PSScriptRoot "verge-runtime.cjs") $generated $runtimePath $vergeData $networkMode
    if ($LASTEXITCODE -ne 0) { throw "Runtime rule/DNS check failed. Click Reactivate Profile (重新激活订阅) in Clash Verge Rev, and check DNS overrides." }
    $expected = $json | ConvertFrom-Json
} finally {
    [Console]::OutputEncoding = $encoding
}
$expectedRules = $expected.rules

$core = Read-CoreJson "/configs"
if ($core.mode -ne "rule" -or !$core.tun.enable -or !$core.tun.'strict-route' -or !$core.tun.'auto-route' -or !$core.ipv6 -or
    "any:53" -notin $core.tun.'dns-hijack' -or "tcp://any:53" -notin $core.tun.'dns-hijack') {
    throw "Expected Rule mode, TUN, automatic and strict routing, IPv6 and TCP/UDP DNS hijacking."
}
foreach ($key in @("route-address","route-exclude-address","route-address-set","route-exclude-address-set","include-interface","exclude-interface")) {
    if ($core.tun.$key) { throw "Unexpected TUN routing override: $key." }
}
$proxies = (Read-CoreJson "/proxies").proxies
if (!$proxies.PROXY -or $proxies.PROXY.type -ne "Selector" -or
    "DIRECT" -in $proxies.PROXY.all -or "DIRECT" -in $proxies.GLOBAL.all -or
    ($proxies.PROXY.all | Where-Object { $proxies.$_.type -eq "Selector" })) {
    throw "Unexpected proxy selector layout. Reapply the active profile."
}
if ($expected.mode -eq "daily") {
    if (!$core.'geo-auto-update' -or $core.'geo-update-interval' -ne 24) {
        throw "Daily Geo updates are not active."
    }
    if (!$expected.legacyAuto) {
        $choices = @($proxies.PROXY.all)
        if (!$choices.Count -or "REJECT" -in $choices -or
            ($choices | Where-Object { !$proxies.$_ -or $proxies.$_.type -in @("Fallback","URLTest","LoadBalance","Reject","Direct") })) {
            throw "Expected only individual nodes in PROXY. Reapply the active profile."
        }
    } elseif (@($proxies.PROXY.all | Where-Object { $_ -ne "REJECT" }).Count -gt 1) {
        foreach ($kind in @("Fallback", "URLTest")) {
            $names = @($proxies.PROXY.all | Where-Object { $proxies.$_.type -eq $kind })
            if ($names.Count -ne 1 -or "DIRECT" -in $proxies.($names[0]).all) {
                throw "Missing or unsafe automatic group: $kind"
            }
        }
    }
    $selected = $proxies.PROXY.now
    if (!$selected -or $selected -notin $proxies.PROXY.all -or !$proxies.$selected) { throw "Invalid PROXY selection." }
    if ($selected -eq "REJECT") { Write-Warning "PROXY blocked. Choose your fixed node." }
    elseif ($proxies.$selected.type -in @("Fallback","URLTest")) { Write-Warning "Optional automatic group selected." }
    else { "PROXY uses an individual node." }
    if ($expected.nodes) {
        "Certificate checks skipped by subscription: $($expected.nodes.unverified) of $($expected.nodes.total) nodes."
    }
    foreach ($name in @("geoip", "geosite")) {
        switch ($expected.geo.$name) {
            "recent" { }
            "current" { "$name.dat older than 96h, content matches the configured CDN." }
            "unchecked" { "$name.dat older than 96h, offline check only." }
            "different" { Write-Warning "$name.dat older than 96h and differs from the configured CDN. Check Geo updates." }
            "unverified" { Write-Warning "$name.dat older than 96h. CDN comparison unavailable." }
            default { throw "Invalid or missing $name.dat status." }
        }
    }
}
$activeRules = @((Read-CoreJson "/rules").rules)
$liveMarkerEntry = $activeRules | Where-Object { $_.payload -match '^ver-[a-f0-9]{8}\.src-[a-f0-9]{8}\.rules\.invalid$' } | Select-Object -First 1
if ($liveMarkerEntry) {
    $liveMarker = "DOMAIN,$($liveMarkerEntry.payload),$($liveMarkerEntry.proxy)"
    "Live Core:  marker: $liveMarker"
    if ($expectedMarker -and $liveMarker -cne $expectedMarker) {
        throw "Running core active marker ($liveMarker) differs from expected ($expectedMarker). Click Reactivate Profile (重新激活订阅) in Clash Verge Rev."
    }
} elseif ($expectedMarker) {
    throw "Running core is missing expected active marker ($expectedMarker). Click Reactivate Profile (重新激活订阅) in Clash Verge Rev."
}

if ($activeRules.Count -ne $expectedRules.Count) { throw "The production core rule count differs." }
for ($i = 0; $i -lt $activeRules.Count; $i++) {
    $entry = $activeRules[$i]
    $parts = @($entry.type, $entry.payload, $entry.proxy) | Where-Object { $_ -ne "" }
    if ((Format-Rule ($parts -join ",")) -cne (Format-Rule $expectedRules[$i])) {
        throw "The production core differs at rule $($i + 1). Reapply the active profile."
    }
}
"Running core matches $($activeRules.Count) rules. Rule mode, TUN, Strict Route, IPv6 and DNS hijacking are active. Runtime YAML DNS matches."
if ($expected.mode -eq "empty") { Write-Warning "Empty subscription protection is active. Restore valid nodes to use the internet." }
