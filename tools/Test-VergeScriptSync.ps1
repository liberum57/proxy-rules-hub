# Read-only comparison of the generated and installed global scripts.
$ErrorActionPreference = "Stop"
$generated = Join-Path $PSScriptRoot "..\dist\clash-verge\Script.js"
$vergeData = Join-Path $env:APPDATA "io.github.clash-verge-rev.clash-verge-rev"
$installed = Join-Path $vergeData "profiles\Script.js"
$generatedText = (Get-Content -LiteralPath $generated -Raw -Encoding UTF8) -replace "\r\n", [char]10
$installedText = (Get-Content -LiteralPath $installed -Raw -Encoding UTF8) -replace "\r\n", [char]10
"Repository: " + [regex]::Match($generatedText, "rules-version: [a-f0-9]{12}").Value
"Installed:  " + [regex]::Match($installedText, "rules-version: [a-f0-9]{12}").Value
if ($generatedText -cne $installedText) {
    throw "The installed global script differs. Apply the repository script in Clash Verge."
}
"Global script matches. Verify the active rules in Runtime Config."
