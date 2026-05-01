param(
    [switch]$SkipSmokeTest,
    [switch]$LocalDevBuild
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$SpecPath = Join-Path $RepoRoot "packaging\windows\sentinelhunter.spec"
$ExePath = Join-Path $RepoRoot "dist\sentinelhunter\sentinelhunter.exe"
$ReleaseCheckScript = Join-Path $RepoRoot "tools\check_release_license_config.py"

Set-Location $RepoRoot

$ReleaseCheckMode = if ($LocalDevBuild) { "local" } else { "production" }
python $ReleaseCheckScript --mode $ReleaseCheckMode
if ($LASTEXITCODE -ne 0) {
    throw "Release license configuration check failed for $ReleaseCheckMode build."
}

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
