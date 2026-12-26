# Asentaa palvelun oikeasti ja tarkistaa, etta se toimii, toipuu kaatumisesta ja sammuu. Ajetaan CI:ssa.
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$dir  = "$env:ProgramFiles\WifiAnalyzerPro"
$url  = 'http://localhost:8765'

function Check([bool]$ok, [string]$what) {
    if (-not $ok) { throw "VIRHE: $what" }
    Write-Host "ok: $what"
}
function Status([string]$path, [string]$token) {
    $headers = if ($token) { @{ Authorization = "Bearer $token" } } else { @{} }
    try { (Invoke-WebRequest "$url$path" -Headers $headers -UseBasicParsing -TimeoutSec 10 -SkipHttpErrorCheck).StatusCode }
    catch { 0 }
}
function WaitFor([scriptblock]$condition, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) { if (& $condition) { return $true }; Start-Sleep 1 }
    return $false
}

try {
    '{ "DashboardToken": "ci-tunnus", "MinScanIntervalSeconds": 17, "OtxApiKey": "ci-avain" }' |
        Set-Content (Join-Path $repo 'wifi_config.json') -Encoding utf8
    # Samalla tavalla kuin ohjeessa: Windowsin oma PowerShell 5.1
    powershell -ExecutionPolicy Bypass -File (Join-Path $repo 'scripts\install-service.ps1')
    Check ($LASTEXITCODE -eq 0) 'asennus onnistui'

    Check (WaitFor { (Status '/api/data' 'ci-tunnus') -eq 200 } 60) 'dashboard vastaa tunnuksella'
    Check ((Status '/api/data' '') -eq 401) 'ilman tunnusta ei paase sisaan'
    $config = Get-Content "$dir\wifi_config.json" -Raw
    Check (-not $config.Contains('ci-tunnus') -and -not $config.Contains('ci-avain')) 'avaimet ovat salattuina'
    Check (($config | ConvertFrom-Json).MinScanIntervalSeconds -eq 17) 'asetukset kopioitiin'
    $path = (Get-CimInstance Win32_Service -Filter "Name='WifiAnalyzerPro'").PathName
    Check ($path.StartsWith('"')) "polku on lainausmerkeissa: $path"

    Push-Location $dir
    $out = & .\WiFi_AnaLyz.exe --diagnose | Out-String
    Pop-Location
    Write-Host $out
    Check ($out.Contains('Asennettu, tila: Running')) 'diagnoosi loytaa palvelun'
    Check (-not $out.Contains('ci-avain')) 'diagnoosissa ei ole avaimia'

    $old = (Get-CimInstance Win32_Service -Filter "Name='WifiAnalyzerPro'").ProcessId
    Stop-Process -Id $old -Force
    Check (WaitFor { $s = Get-CimInstance Win32_Service -Filter "Name='WifiAnalyzerPro'"; $s.State -eq 'Running' -and $s.ProcessId -ne $old } 60) 'palvelu kaynnistyy kaatumisen jalkeen'
    Check (WaitFor { (Status '/api/data' 'ci-tunnus') -eq 200 } 60) 'dashboard palautuu'

    & (Join-Path $repo 'scripts/install-service.ps1')
    Check (WaitFor { (Status '/api/data' 'ci-tunnus') -eq 200 } 60) 'paivitys sailyttaa asetukset'

    $watch = [Diagnostics.Stopwatch]::StartNew()
    powershell -ExecutionPolicy Bypass -File (Join-Path $repo 'scripts\uninstall-service.ps1') -RemoveFiles
    Check ($LASTEXITCODE -eq 0) 'poisto onnistui'
    Check (-not (Test-Path $dir)) 'tiedostot poistuivat'
    Check ($watch.Elapsed.TotalSeconds -lt 20) "palvelu sammuu nopeasti ($([int]$watch.Elapsed.TotalSeconds) s)"
    Check (-not (Get-Service WifiAnalyzerPro -ErrorAction SilentlyContinue)) 'palvelu poistui'
}
finally {
    Get-ChildItem "$dir\logs" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "--- $($_.Name)"; Get-Content $_.FullName -Tail 60 }
}
