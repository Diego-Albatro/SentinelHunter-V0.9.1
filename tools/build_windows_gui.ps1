param(
    [switch]$SkipSmokeTest,
    [switch]$KeepBuildArtifacts,
    [switch]$LocalDevBuild
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$SpecPath = Join-Path $RepoRoot "packaging\windows\sentinelhunter_gui.spec"
$GuiDistDir = Join-Path $RepoRoot "dist\sentinelhunter-gui"
$GuiBuildDir = Join-Path $RepoRoot "build\sentinelhunter_gui"
$CliBuildDir = Join-Path $RepoRoot "build\sentinelhunter"
$ExePath = Join-Path $GuiDistDir "sentinelhunter-gui.exe"
$CliBuildScript = Join-Path $RepoRoot "tools\build_windows_exe.ps1"
$CliExePath = Join-Path $RepoRoot "dist\sentinelhunter\sentinelhunter.exe"
$BundledCliPath = Join-Path $GuiDistDir "sentinelhunter.exe"
$LegacyGuiExe = Join-Path $RepoRoot "dist\gui.exe"
$ReleaseCheckScript = Join-Path $RepoRoot "tools\check_release_license_config.py"

function Remove-WorkspacePath {
    param([string]$PathToRemove)

    $repoFull = [System.IO.Path]::GetFullPath([string]$RepoRoot)
    $targetFull = [System.IO.Path]::GetFullPath($PathToRemove)
    if (-not $targetFull.StartsWith($repoFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove path outside repository: $targetFull"
    }

    if (Test-Path -LiteralPath $targetFull) {
        Remove-Item -LiteralPath $targetFull -Recurse -Force
    }
}

Set-Location $RepoRoot

$ReleaseCheckMode = if ($LocalDevBuild) { "local" } else { "production" }
python $ReleaseCheckScript --mode $ReleaseCheckMode
if ($LASTEXITCODE -ne 0) {
    throw "Release license configuration check failed for $ReleaseCheckMode GUI build."
}

$envCheck = @'
import sys
import PyInstaller
import PySide6

if sys.version_info < (3, 10) or sys.version_info >= (3, 14):
    raise SystemExit("Supported GUI build Python versions are 3.10 through 3.13.")

print(f"Build environment: Python {sys.version.split()[0]} | PyInstaller {PyInstaller.__version__} | PySide6 {PySide6.__version__}")
'@
$envCheck | python -
if ($LASTEXITCODE -ne 0) {
    throw "Desktop GUI build dependencies are required. Run: python -m pip install -r requirements-build.txt -r requirements-gui.txt"
}

Write-Host "Cleaning previous GUI build output..."
Remove-WorkspacePath $GuiDistDir
Remove-WorkspacePath $GuiBuildDir
Remove-WorkspacePath $LegacyGuiExe

$CliBuildArgs = @("-ExecutionPolicy", "Bypass", "-File", $CliBuildScript, "-SkipSmokeTest")
if ($LocalDevBuild) {
    $CliBuildArgs += "-LocalDevBuild"
}
& powershell @CliBuildArgs
if ($LASTEXITCODE -ne 0) {
    throw "Bundled CLI backend build failed."
}

python -m PyInstaller --clean --noconfirm $SpecPath
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller GUI build failed."
}

if (-not (Test-Path $ExePath)) {
    throw "Build completed, but expected GUI executable was not found: $ExePath"
}

if (-not (Test-Path $CliExePath)) {
    throw "GUI build requires the CLI backend executable, but it was not found: $CliExePath"
}

Copy-Item -Path $CliExePath -Destination $BundledCliPath -Force

$RuntimeDir = Join-Path $GuiDistDir "_internal"
$PythonDll = Get-ChildItem -LiteralPath $RuntimeDir -Filter "python*.dll" -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $PythonDll) {
    throw "GUI runtime is missing bundled Python DLL under: $RuntimeDir"
}

$RequestsAdapter = Join-Path $RuntimeDir "requests\adapters.py"
if (-not (Test-Path $RequestsAdapter)) {
    throw "GUI runtime is missing bundled requests adapter module: $RequestsAdapter"
}

if (-not $SkipSmokeTest) {
    & $BundledCliPath --help | Out-Null
    & $BundledCliPath license status | Out-Null
}

if (-not $KeepBuildArtifacts) {
    Remove-WorkspacePath $GuiBuildDir
    Remove-WorkspacePath $CliBuildDir
}

Write-Host "SentinelHunter Windows GUI EXE built successfully:"
Write-Host $ExePath
Write-Host "Bundled CLI backend:"
Write-Host $BundledCliPath
Write-Host "Distribute the full folder:"
Write-Host $GuiDistDir
Write-Host "Do not run PyInstaller intermediates from build\."
