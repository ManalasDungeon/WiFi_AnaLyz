#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Poistaa Wi-Fi Analyzer Pron Windows-palvelun. Removes the Windows service.
.PARAMETER RemoveFiles
  Poistaa myos ohjelman, asetukset, lokit ja halytyshistorian.
#>
param([string]$InstallDir = "$env:ProgramFiles\WifiAnalyzerPro", [switch]$RemoveFiles)

$ErrorActionPreference = 'Stop'
$name = 'WifiAnalyzerPro'
$service = Get-Service $name -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service $name
        $service.WaitForStatus('Stopped', '00:00:30')
    }
    sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Palvelun poisto epaonnistui (koodi $LASTEXITCODE)" }
}
if ($RemoveFiles -and (Test-Path (Join-Path $InstallDir 'WiFi_AnaLyz.exe'))) {
    Remove-Item $InstallDir -Recurse -Force
}
Write-Host 'Palvelu on poistettu.'
