[CmdletBinding()]
param(
    [switch]$IncludeLocalMihomo
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$destination = Join-Path $root 'dist\VpnProxy'
$archive = Join-Path $root 'dist\VpnProxy-win64.zip'
$localMihomo = Join-Path $root 'mihomo\mihomo.exe'

if ((Test-Path -LiteralPath $destination) -or (Test-Path -LiteralPath $archive)) {
    throw 'dist\VpnProxy or dist\VpnProxy-win64.zip already exists; move or remove it before packaging.'
}
if ($IncludeLocalMihomo -and -not (Test-Path -LiteralPath $localMihomo -PathType Leaf)) {
    throw "Mihomo executable not found: $localMihomo"
}

Push-Location $root
try {
    cargo build --workspace --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

    $mihomoDir = Join-Path $destination 'mihomo'
    New-Item -ItemType Directory -Path $mihomoDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'target\release\proxy-service.exe') -Destination $destination
    Copy-Item -LiteralPath (Join-Path $root 'target\release\proxy-tray.exe') -Destination $destination
    Copy-Item -LiteralPath (Join-Path $root 'config.example.toml') -Destination (Join-Path $destination 'config.toml')
    Copy-Item -LiteralPath (Join-Path $root 'mihomo.example.yaml') -Destination (Join-Path $mihomoDir 'config.yaml')
    if ($IncludeLocalMihomo) {
        Copy-Item -LiteralPath $localMihomo -Destination (Join-Path $mihomoDir 'mihomo.exe')
    }
    Compress-Archive -LiteralPath $destination -DestinationPath $archive
    Write-Host "Package created: $destination"
    Write-Host "Archive created: $archive"
} finally {
    Pop-Location
}
