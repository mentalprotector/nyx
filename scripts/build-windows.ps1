param(
    [Parameter(Mandatory = $true)][ValidatePattern('^1\.(12|13)\.\d+$')][string]$CoreVersion,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$CoreSha256
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run on Windows x64.' }
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'This package targets Windows x64.' }
$projectRoot = Split-Path $PSScriptRoot -Parent
$resources = Join-Path $projectRoot 'src-tauri/resources'
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('relay-build-' + [Guid]::NewGuid())
New-Item -ItemType Directory -Force $temporary, $resources | Out-Null
try {
    $archiveName = "sing-box-$CoreVersion-windows-amd64.zip"
    $archive = Join-Path $temporary $archiveName
    Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v$CoreVersion/$archiveName" -OutFile $archive
    if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne $CoreSha256) { throw 'sing-box SHA256 mismatch.' }
    Expand-Archive $archive -DestinationPath (Join-Path $temporary 'core')
    $core = Get-ChildItem (Join-Path $temporary 'core') -Recurse -Filter sing-box.exe | Select-Object -First 1
    if (-not $core) { throw 'sing-box.exe missing from archive.' }
    Copy-Item $core.FullName (Join-Path $resources 'sing-box.exe')
    Invoke-WebRequest "https://raw.githubusercontent.com/SagerNet/sing-box/v$CoreVersion/LICENSE" -OutFile (Join-Path $resources 'sing-box.LICENSE')
    Set-Location $projectRoot
    npm install
    if ($LASTEXITCODE -ne 0) { throw 'npm install failed.' }
    Push-Location (Join-Path $projectRoot 'src-tauri')
    try {
        cargo build --release --no-default-features --bin relay-service
        if ($LASTEXITCODE -ne 0) { throw 'Service build failed.' }
        Copy-Item 'target/release/relay-service.exe' (Join-Path $resources 'relay-service.exe')
    } finally { Pop-Location }
    npm run tauri -- build -- --bin relay
    if ($LASTEXITCODE -ne 0) { throw 'Application build failed.' }
} finally { Remove-Item $temporary -Recurse -Force }
