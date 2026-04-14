param(
    [switch]$SkipSmokeTest
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$SpecPath = Join-Path $RepoRoot "packaging\windows\sentinelhunter_gui.spec"
$ExePath = Join-Path $RepoRoot "dist\sentinelhunter-gui\sentinelhunter-gui.exe"
$CliBuildScript = Join-Path $RepoRoot "tools\build_windows_exe.ps1"
$CliExePath = Join-Path $RepoRoot "dist\sentinelhunter\sentinelhunter.exe"
$BundledCliPath = Join-Path $RepoRoot "dist\sentinelhunter-gui\sentinelhunter.exe"

Set-Location $RepoRoot

python -c "import PySide6" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "PySide6 is required for the desktop GUI build. Run: python -m pip install -r requirements-gui.txt"
}

& powershell -ExecutionPolicy Bypass -File $CliBuildScript -SkipSmokeTest

python -m PyInstaller --clean --noconfirm $SpecPath

if (-not (Test-Path $ExePath)) {
    throw "Build completed, but expected GUI executable was not found: $ExePath"
}

if (-not (Test-Path $CliExePath)) {
    throw "GUI build requires the CLI backend executable, but it was not found: $CliExePath"
}

Copy-Item -Path $CliExePath -Destination $BundledCliPath -Force

if (-not $SkipSmokeTest) {
    & $BundledCliPath --help | Out-Null
    & $BundledCliPath license status | Out-Null
}

Write-Host "SentinelHunter Windows GUI EXE built successfully:"
Write-Host $ExePath
Write-Host "Bundled CLI backend:"
Write-Host $BundledCliPath
