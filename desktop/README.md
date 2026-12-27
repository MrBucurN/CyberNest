# CyberNest desktop development

Windows desktop app built with Tauri 2, Rust, React, TypeScript, Vite and Tailwind. The existing Python package still owns scanning and reporting. The desktop starts a packaged Python sidecar and exchanges JSON lines over its standard streams. No local HTTP server is needed in the installed application.

## Develop on Windows

Install Python 3.11 or newer, Node.js 24, pnpm 11.25, Rust stable with the MSVC target, Visual Studio Build Tools with C++ and the Windows SDK, and WebView2. The following commands start from the repository root in PowerShell.

```powershell
python -m venv .venv-desktop
.\.venv-desktop\Scripts\python.exe -m pip install -e ".[dev]"
Set-Location desktop
pnpm install --frozen-lockfile
.\build-engine.ps1 -Python (Resolve-Path ..\.venv-desktop\Scripts\python.exe).Path
$env:CYBERNEST_DEV_PYTHON = (Resolve-Path ..\.venv-desktop\Scripts\python.exe).Path
pnpm tauri dev
```

The development override runs the source engine. The packaged sidecar is still needed when compiling because Tauri bundles it as an external binary. To build an installer, remove the override and run the following from `desktop`.

```powershell
Remove-Item Env:CYBERNEST_DEV_PYTHON -ErrorAction SilentlyContinue
pnpm tauri build
```

The NSIS installer is written under `src-tauri/target/release/bundle/nsis`. The installer is configured to bootstrap WebView2 if needed. End users do not need Python, Node or Rust. The script builds a new sidecar under `src-tauri/binaries`; it leaves the legacy root `CyberNest.exe` alone.

For a Windows GNU build, install the GNU Rust target and a compatible MinGW toolchain. Build the engine with `-Target x86_64-pc-windows-gnu`, then run `.\build-windows-gnu.ps1` from `desktop` with the toolchain on PATH. The script bundles the WebView2 loader required by the GNU target.

## Checks

From the repository root run `python -m unittest discover -s tests -v` in the development environment. From `desktop` run

```powershell
pnpm typecheck
pnpm lint
pnpm format
pnpm test
pnpm build
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --locked
```

The visual checks use an installed Microsoft Edge and an isolated development fixture. Run `pnpm test:visual` from `desktop` to check layouts and regenerate the two reference screenshots. The fixture is excluded from production builds.

To exercise Rust-to-Python integration, set `CYBERNEST_DEV_PYTHON` to the absolute development Python path and run `cargo test --manifest-path src-tauri/Cargo.toml --locked -- --include-ignored`. The ignored tests need the installed Python dependencies. The GitHub workflow builds on Windows without publishing releases.

After building the engine, validate the packaged executable from `desktop` with

```powershell
python .\scripts\validate-packaged-engine.py .\src-tauri\binaries\cybernest-engine-x86_64-pc-windows-msvc.exe
```

The optional `--online` check also audits a public vulnerable dependency and requires internet access. The `--offline` check simulates an unreachable HTTP proxy and verifies incomplete coverage. All checks use synthetic source files without executing them. See the [Phase 03 report](PHASE03_IMPLEMENTATION_REPORT.md) for results and remaining verification work, and the [Phase 02 report](IMPLEMENTATION_REPORT.md) for the earlier baseline.

## Architecture

The Rust commands in `src-tauri/src/lib.rs` own native folder/save dialogs, validated scanner selection, the current scan and its report. The renderer receives opaque project IDs and scan events. `engine.rs` limits message sizes, checks protocol versions, applies deadlines and terminates the Windows process job on cancellation or shutdown. A failed scan is surfaced to the interface and is never silently retried.

The Python entry point is `cybernest/desktop_entry.py`. `ApplicationService` wraps the existing `ScanEngine` and report builders. The legacy CLI and Tkinter GUI remain available. The independent protocol can also be run with `python -I -B cybernest/desktop_entry.py`.

## Sidecar protocol

Each request is one UTF-8 JSON object followed by a newline. Requests carry `protocol_version` (currently 1), `request_id`, `operation` and, for scans and cancellation, `scan_id`. Requests are limited to 16 MiB. Responses repeat the identifiers and carry `type` with a `data`, `error` or event payload. Standard output is reserved for protocol messages.

```json
{"protocol_version":1,"request_id":"h1","operation":"health"}
```

```json
{"protocol_version":1,"request_id":"h1","operation":"health","scan_id":null,"type":"response","data":{"protocol_versions":[1],"engine_version":"2.0.0","scanners":[{"id":"bandit","available":true},{"id":"pip-audit","available":true}]}}
```

Supported operations are `health`, `negotiate`, `discover` with `folder`, `scan` with `folder`, `scanners` and `scan_id`, `cancel` with the same `scan_id`, `render` with `report` and `format`, `compare` with `previous` and `current`, and `shutdown`. Formats are `json`, `html`, `sarif`, `cyclonedx` and `spdx`. Scan events include `scan_started`, `scanner_started` and `scanner_finished`. A completed scan returns a report, coverage and elapsed time. Cancellation returns `cancelled` and incomplete coverage. Errors include a code and a safe message. Unsupported versions return `version_mismatch`. Shutdown requests cancellation and waits up to 15 seconds.

## Security and network

Treat every scanned project as untrusted. Scanner subprocesses use the trusted engine location, isolated Python imports and a restricted environment. Bandit ignores project-provided configuration. Dependency discovery reads supported manifests as data. The static resolver uses PyPI JSON metadata and compatible wheel filenames, and never runs project imports, setup scripts or build backends. Direct URLs, local/VCS dependencies, unsupported lockfiles and conflicts require manual review. Exact direct pins may still be audited when resolution fails, with incomplete transitive coverage.

Dependency names and versions are sent to PyPI and pip-audit's advisory service. Advisory identifiers may be sent to OSV, NVD, GitHub, FIRST EPSS and CISA. CISA's public GitHub mirror may be used if the primary catalog refuses access. Source code and full reports are not sent by these integrations. Network failures, rate limits, stale cache and unsupported dependencies can leave coverage or intelligence incomplete. The local intelligence cache is stored under the user's Local AppData CyberNest directory.

Only the main window receives the listed application commands. The renderer has no general shell or filesystem plugin permission. Files are selected through native dialogs. React escapes displayed text and exported HTML escapes scan content. The sidecar is a trusted local executable and is not an OS sandbox for the scanner itself. Keep the application and its bundled dependencies updated.

## Scope and limitations

CyberNest scans Python source with Bandit and Python dependencies with pip-audit. Resolution uses the running interpreter and platform, chooses compatible wheels without backtracking, and limits the number of packages. It cannot prove that a target deployment uses the same versions. Project metadata may be unsupported or incomplete. CVSS, EPSS and KEV remain unknown when services cannot establish them.

Settings are stored locally by the WebView. The last report and up to 20 history summaries are held in memory for the current session. Persistent scan history is deferred. The interface supports English, Turkish, Spanish and German navigation and controls. Scanner messages and findings retain their original language. Reports support JSON, HTML, SARIF 2.1.0, CycloneDX 1.7 and SPDX 2.3.

Settings includes four local backgrounds: Default, Aurora, Lavender Waves and Violet Flow. The selection is saved on this device independently of light or dark mode. The original images and smaller previews are bundled with the app. Restore default returns to the original background.

Phase 03.2 restored the Phase 03 layout and uses the supplied PNG at `src/assets/cybernest-background.png` directly. The original resolution is 1487×1058. The Inter fonts and their license are bundled locally. See [the Phase 03.2 report](PHASE032_IMPLEMENTATION_REPORT.md) and [background themes report](BACKGROUND_THEMES_REPORT.md) for validation.

The legacy `build_exe.ps1` builds the older Tkinter interface. Its optional reference image is included when available. Use the Tauri build above for the current desktop app.

Bandit scans explicit batches of Python files. Linked paths, files larger than 4 MiB and files beyond the 10,000-file limit are skipped with incomplete coverage. Dependency manifests are limited to 4 MiB. The optional fix compatibility check also uses static metadata and declines cross-minor Python targets. This does not prove that a proposed application change will run successfully.
