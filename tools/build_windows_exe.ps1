param(
    [switch]$SkipSmokeTest
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$SpecPath = Join-Path $RepoRoot "packaging\windows\sentinelhunter.spec"
$ExePath = Join-Path $RepoRoot "dist\sentinelhunter\sentinelhunter.exe"

Set-Location $RepoRoot

python -m PyInstaller --clean --noconfirm $SpecPath
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller CLI build failed."
}

if (-not (Test-Path $ExePath)) {
    throw "Build completed, but expected executable was not found: $ExePath"
}

if (-not $SkipSmokeTest) {
    & $ExePath --help | Out-Null
    & $ExePath license status | Out-Null
}

Write-Host "SentinelHunter Windows EXE built successfully:"
Write-Host $ExePath
