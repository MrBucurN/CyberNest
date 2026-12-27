param(
    [string]$Python = ""
)
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    if ($Python) {
        & .\build-engine.ps1 -Python $Python -Target x86_64-pc-windows-gnu
        if ($LASTEXITCODE -ne 0) { throw "Engine build failed." }
    }
    $metadata = cargo metadata --manifest-path src-tauri/Cargo.toml --locked --format-version 1 --filter-platform x86_64-pc-windows-gnu
    if ($LASTEXITCODE -ne 0) { throw "Cargo metadata failed." }
    $package = ($metadata | ConvertFrom-Json).packages | Where-Object { $_.name -eq "webview2-com-sys" } | Select-Object -First 1
    if (-not $package) { throw "WebView2 loader package not found." }
    $loader = Join-Path (Split-Path $package.manifest_path) "x64\WebView2Loader.dll"
    Copy-Item -LiteralPath $loader -Destination "src-tauri\binaries\WebView2Loader.dll" -Force
    pnpm tauri build --target x86_64-pc-windows-gnu --bundles nsis --config src-tauri/tauri.gnu.conf.json
    if ($LASTEXITCODE -ne 0) { throw "Desktop build failed." }
} finally {
    Pop-Location
}
