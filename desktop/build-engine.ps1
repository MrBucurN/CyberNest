param(
    [string]$Python = "",
    [string]$Target = "x86_64-pc-windows-msvc"
)
$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not $Python) { $Python = Join-Path $repo ".venv-desktop\Scripts\python.exe" }
if (-not (Test-Path -LiteralPath $Python)) { throw "Python executable not found: $Python" }
if ($Target -notmatch '^x86_64-pc-windows-(msvc|gnu)$') { throw "Unsupported Windows target." }
$work = Join-Path $PSScriptRoot ".engine-build"
$dist = Join-Path $work "dist"
$bin = Join-Path $PSScriptRoot "src-tauri\binaries"
New-Item -ItemType Directory -Force -Path $work, $dist, $bin | Out-Null
# Compiled mypyc support modules are imported by extensions at runtime.
$supportModules = @(& $Python -c "import pathlib,sysconfig; print('\n'.join(p.name.split('.')[0] for p in pathlib.Path(sysconfig.get_path('platlib')).glob('*__mypyc*.pyd')))" | Where-Object { $_ })
$hiddenImports = @()
foreach ($module in $supportModules) { $hiddenImports += @('--hidden-import', $module.Trim()) }
& $Python -m PyInstaller --noconfirm --clean --onefile --console --name cybernest-engine `
    --distpath $dist --workpath (Join-Path $work "work") --specpath $work --paths $repo `
    --collect-all bandit --collect-all pip_audit --collect-all pip `
    --recursive-copy-metadata bandit --recursive-copy-metadata pip-audit @hiddenImports `
    (Join-Path $repo "cybernest\desktop_entry.py")
if ($LASTEXITCODE -ne 0) { throw "Engine packaging failed." }
Copy-Item -LiteralPath (Join-Path $dist "cybernest-engine.exe") `
    -Destination (Join-Path $bin "cybernest-engine-$Target.exe") -Force
Write-Host "Packaged desktop engine for $Target"
