$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
$runner = Join-Path $root "cybernest\tool_runner.py"
$gui = Join-Path $root "cybernest\gui.py"
$background = Join-Path $root "cybernest\assets\dashboard_reference.png"
$build = Join-Path $root "build"
$toolsDist = Join-Path $build "tools"
$appDist = Join-Path $build "app"
$toolsWork = Join-Path $build "work-tools"
$appWork = Join-Path $build "work-app"

if (-not (Test-Path -LiteralPath $python)) {
    throw "Create the project environment first: python -m venv .venv"
}
$assets = @()
if (Test-Path -LiteralPath $background) {
    $assets = @("--add-data", "$background;cybernest\assets")
}

& $python -m PyInstaller --noconfirm --clean --onefile --console `
    --name CyberNestTools --distpath $toolsDist --workpath $toolsWork `
    --collect-all bandit --collect-all pip_audit --collect-all pip `
    $runner
if ($LASTEXITCODE -ne 0) { throw "Building the scanner tools failed." }

$helper = Join-Path $toolsDist "CyberNestTools.exe"
& $python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name CyberNest --distpath $appDist --workpath $appWork `
    --add-binary "$helper;." @assets $gui
if ($LASTEXITCODE -ne 0) { throw "Building the desktop app failed." }

Copy-Item -LiteralPath (Join-Path $appDist "CyberNest.exe") `
    -Destination (Join-Path $root "CyberNest.exe") -Force
Write-Host "Built $root\CyberNest.exe"
