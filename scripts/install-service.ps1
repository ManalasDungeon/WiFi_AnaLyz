#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Asentaa tai paivittaa Wi-Fi Analyzer Pron Windows-palveluna. Installs or updates the Windows service.
.DESCRIPTION
  Ohjelma asennetaan Program Files -kansioon, johon vain jarjestelmanvalvojat voivat kirjoittaa.
  Ensimmaisella kerralla nykyiset asetukset kopioidaan palvelulle.
#>
param([string]$InstallDir = "$env:ProgramFiles\WifiAnalyzerPro")

$ErrorActionPreference = 'Stop'
$name = 'WifiAnalyzerPro'
$repo = Split-Path $PSScriptRoot -Parent
$exe  = Join-Path $InstallDir 'WiFi_AnaLyz.exe'

function Invoke-Checked([scriptblock]$command) {
    & $command
    if ($LASTEXITCODE -ne 0) { throw "Komento epaonnistui (koodi $LASTEXITCODE): $command" }
}

$service = Get-Service $name -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
    Stop-Service $name
    $service.WaitForStatus('Stopped', '00:00:30')
}

# Kehityskansion asetustiedosto ei saa korvata palvelun omia asetuksia
$config = Join-Path $InstallDir 'wifi_config.json'
$backup = $null
if (Test-Path $config) { $backup = "$config.asennus"; Move-Item $config $backup -Force }
try {
    Invoke-Checked { dotnet publish (Join-Path $repo 'WiFi_AnaLyz.csproj') -c Release -o $InstallDir --nologo -v quiet }
}
finally {
    if ($backup) { Move-Item $backup $config -Force }
}

if (-not $backup) {
    if (Test-Path $config) { Remove-Item $config }
    if (Test-Path (Join-Path $repo 'wifi_config.json')) {
        Push-Location $repo
        try { Invoke-Checked { & $exe --copy-config $config } } finally { Pop-Location }
    }
}

if (-not $service) {
    # Lainausmerkit polun ymparilla: muuten C:\Program.exe voisi kaynnistya palvelun sijaan
    New-Service -Name $name -BinaryPathName "`"$exe`" --service" -DisplayName 'Wi-Fi Analyzer Pro' `
        -Description 'Wi-Fi-verkon valvonta ja tietoturvahalytykset' -StartupType Automatic | Out-Null
}
# Virheen jalkeen uusi kaynnistys 10 s, 60 s ja 5 min kuluttua
Invoke-Checked { sc.exe failure $name reset= 86400 actions= restart/10000/restart/60000/restart/300000 | Out-Null }
Invoke-Checked { sc.exe failureflag $name 1 | Out-Null }

Start-Service $name
(Get-Service $name).WaitForStatus('Running', '00:00:30')
Write-Host "Palvelu on kaynnissa. Avaa dashboard:"
Write-Host "  cd `"$InstallDir`""
Write-Host "  .\WiFi_AnaLyz.exe --open-dashboard"
