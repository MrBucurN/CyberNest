# CyberNest 2.0 Phase 02 implementation report

## 1. Executive summary

The repository now contains a Windows Tauri desktop preview connected to the existing Python scanner. The release application opened on Windows, selected a synthetic project through the native folder picker, ran the real engine and displayed three Bandit findings. It also displayed incomplete coverage for the project without a dependency manifest. A Windows NSIS installer was built. The installer itself has not been installed on a clean machine.

## 2. Completed milestones

- Restored the Python test baseline and added explicit runtime-match and mismatch coverage.
- Hardened scanner execution and replaced installation-based dependency resolution with static metadata inspection.
- Added the application service, versioned sidecar and Rust process management.
- Added the React desktop screens, native selection and export, localization and themes.
- Added automated checks, a Windows build workflow and a packaged-engine validation script.
- Deferred persistent scan history and SQLite. Results are session-only, while language and theme preferences are stored locally.

## 3. Architecture changes

The renderer calls a small set of Tauri commands. Rust owns the selected project path, scan lifecycle, report and native dialogs. A packaged Python sidecar communicates over newline-delimited JSON and reuses `ScanEngine`, scanner integrations and report builders. The CLI and legacy Tkinter GUI remain in the Python package. No application HTTP server is required.

## 4. P0 security work

- Source-mode scanner commands use isolated Python imports and a trusted working directory. Scanner subprocesses receive a filtered environment and do not inherit protocol stdin.
- Bandit receives bounded explicit file lists, ignores project configuration and `nosec` comments, and skips linked or oversized source with incomplete coverage.
- Dependency discovery treats manifests as data. The resolver reads PyPI metadata and compatible wheel names without running project code, setup scripts or build backends. Direct URLs, local dependencies and unsupported cases require review. Pip-audit audits pinned names without invoking pip.
- Tauri exposes narrow commands with validated scanner IDs and opaque selected-project IDs. The renderer has no general shell or filesystem permission. CSP is configured for release and development separately. React escapes text and the HTML exporter escapes scan content.
- Windows Job Objects provide process-tree cleanup. Cancellation is cooperative with a five-second termination watchdog. The protocol has request and response size limits and Rust applies timeouts. Python emits fixed diagnostic codes to stderr for protocol errors. The desktop currently discards stderr and shows structured errors in the UI.
- Regression tests exercise shadow modules, environment isolation, ignored `nosec`, unsafe dependencies, oversized manifests and cancellation. The scanner is not an OS sandbox. Filesystem races and vulnerabilities in bundled tools remain possible.

## 5. Files

Desktop additions live under `desktop/`, including the React source and tests, Rust source, Tauri configuration and capabilities, icons, lockfiles, build script, validation script and documentation. The CI workflow is `.github/workflows/cybernest-2.yml`.

Python additions include `cybernest/application.py`, `desktop_entry.py`, `sidecar.py`, `process_control.py` and `integrations/static_dependencies.py`. Phase 02 also updates `cybernest/engine.py`, `tool_command.py`, `tool_runner.py`, `project_discovery.py`, `integrations/bandit.py`, `integrations/pip_audit.py`, `fixes/compatibility.py`, `fixes/candidate_audit.py` and `reports/json_report.py`. `pyproject.toml` registers the sidecar. Regression changes include `tests/test_desktop_security.py`, `tests/test_sidecar.py`, `tests/test_pip_audit.py`, `tests/test_bandit.py` and `tests/test_fix_recommender.py`.

The desktop source is in `desktop/src/` and `desktop/src-tauri/src/`. Its tests are in `desktop/tests/`. Build and validation entry points are `desktop/build-engine.ps1` and `desktop/scripts/validate-packaged-engine.py`. Configuration, capabilities, icons and Cargo lockfile are in `desktop/src-tauri/`. Frontend configuration and the pnpm lockfile are in `desktop/`.

The working tree already contained modifications and untracked files, including legacy executable and GUI changes and report work. Those were preserved. `git status --short --untracked-files=all` lists the full current working tree; it includes pre-existing changes. No user files were deliberately deleted, and no commit or push was made. The generated installer and sidecar are ignored build artifacts.

## 6. Python tests

The initial baseline was 184 passing and one failing out of 185. The failing PEP 621 fixture assumed Python 3.14.10 while the runtime was 3.14.11. The fixture now derives its matching version from the runtime and separate tests cover mismatches and incomplete resolution. The final Windows Python 3.14.11 run passed 204 of 204 tests. The existing virtual environment lacked a pip-audit vendored dependency, so validation used a separate temporary environment without changing the existing one.

## 7. Rust tests

Five tests passed with `--include-ignored`, including real source-sidecar health, scan findings, shutdown, cancellation and timeout. Protocol parsing and folder validation were also tested. `cargo fmt` and Clippy with warnings treated as errors passed locally.

## 8. Frontend tests

Type checking, ESLint, Prettier, production frontend build and six Vitest tests passed. React tests use a mocked desktop bridge and cover navigation, localization, scan activity, errors, filtering and export actions. A separate test renders a bounded first page from 10,000 findings.

## 9. Integration results

The source sidecar was exercised from Rust. The packaged executable was tested independently with synthetic source containing a shadow `bandit.py` that must never be imported. A local Bandit scan returned three findings. An online scan with `Jinja2==2.11.3` returned three Bandit and four pip-audit findings. An unreachable-proxy simulation returned incomplete coverage even though some cached findings remained available. All three checks rendered JSON, HTML, SARIF, CycloneDX and SPDX and shut down successfully. The online check used real advisory access. It does not establish that every intelligence feed was live. The final release window was also opened and its engine status checked.

The Windows release UI was launched and a native folder selected. The actual findings and incomplete coverage were visible. A development UI session also exercised native JSON save. The automated frontend export test uses a mock.

## 10. Build results

The Tauri development build and Windows GNU release build completed. The release used a temporary portable GNU toolchain and a local build workaround. The release executable was launched successfully. The MSVC target was not built locally.

## 11. Packaging

The generated NSIS installer is `desktop/artifacts/CyberNest_2.0.0_x64-setup.exe` and is 28,577,177 bytes. SHA-256 is `8502C69DEEBE1578E02372DE63406C020252CD439C6A05268C2B98C79AC0F068`. It bundles the Python engine and configures WebView2 bootstrap. It is unsigned. Installation, upgrade and uninstall on a clean Windows machine remain unverified. The root `CyberNest.exe` was left untouched.

## 12. Performance measurements

One Windows packaged-engine sample measured 5.113 s from launch to health and 49.4 MiB summed idle process-tree RSS. A 100-file Bandit scan took 5.482 s, produced 300 findings and reached a sampled 114.2 MiB process-tree RSS. Other health checks took 2.03–2.28 s. The online integration scan took 7.61 s in a later run.

The React test rendered the first 100 rows from 10,000 findings in 99.9 ms under jsdom. This is not a browser frame-rate measurement. The release UI remained interactive during the manual scan. Cold desktop startup and isolated desktop/WebView memory were not measured. These are individual samples, not controlled performance comparisons.

## 13. Remaining bugs and risks

No blocking defect was observed in the tested flows. The static resolver does not backtrack and can report incomplete coverage for valid but complex dependency sets. The initial finding table is bounded, but repeated Show more actions can eventually create a large DOM. A full accessibility audit and long-running stress tests remain outstanding.

## 14. Environment blockers

The local machine lacked the MSVC toolchain, so a portable GNU toolchain was used for the actual build. The GitHub Actions workflow is configured for Windows and MSVC and has not been run on GitHub. Clean-machine installer testing was not performed. No system-wide prerequisites or OS security settings were changed.

## 15. Known limitations

- Dependency resolution describes the running Python platform, is bounded and does not prove deployment compatibility. Missing metadata, unsupported lockfiles and network failures can leave coverage incomplete.
- Advisory enrichment depends on external services and caches. Dependency names and versions go to PyPI and advisory services. Advisory IDs may go to OSV, NVD, GitHub, FIRST and CISA. Source and complete reports are not sent by these integrations.
- The four languages cover interface controls. Scanner messages and some technical values retain their original language.
- Scan history is in memory. The desktop appearance is a temporary design foundation.
- The legacy PyInstaller script references a missing `cybernest/assets/dashboard_reference.png`; that legacy build remains blocked without the original asset.

## 16. Acceptance criteria

| Criterion | Status | Evidence |
| --- | --- | --- |
| Existing Python functionality | Partially verified | 204 tests pass; legacy GUI was preserved without a full manual regression. |
| Deterministic Python tests | Verified | Runtime-derived fixture and match/mismatch tests. |
| P0 protections | Verified | Real shadow-module and other trust-boundary regressions pass. |
| Python sidecar | Verified | Source and packaged health, scan and shutdown checks. |
| Versioned protocol | Verified | Contract and invalid-version tests pass. |
| Rust process integration | Verified | Five Rust tests including real Python integration. |
| Tauri startup | Verified | Windows release window launched. |
| Functional React interface | Partially verified | Six mocked tests and manual Windows workflow; not every interaction was manually tested. |
| Native project selection | Verified | Windows native folder picker used. |
| Real security scan | Verified | Bandit and online pip-audit scans completed on synthetic projects. |
| Actual findings displayed | Verified | Release UI showed real Bandit results. |
| Report formats | Verified | Five formats rendered by packaged engine; schema and report tests passed. |
| Incomplete coverage | Verified | Failed-scanner tests and native UI warning on missing manifest. |
| Responsive scanning | Partially verified | UI remained usable during a scan; Rust cancellation tested. No sustained load test. |
| Restricted permissions | Partially verified | Narrow capabilities and CSP inspected and built; no independent penetration test. |
| Existing user work | Verified | Working changes retained, legacy executable not overwritten, no reset, commit or push. |

## 17. Launch and validation

See [the development guide](README.md) for prerequisites and exact PowerShell commands. For a standard MSVC development environment, run from the repository root

```powershell
python -m venv .venv-desktop
.\.venv-desktop\Scripts\python.exe -m pip install -e ".[dev]"
Set-Location desktop
pnpm install --frozen-lockfile
.\build-engine.ps1 -Python (Resolve-Path ..\.venv-desktop\Scripts\python.exe).Path
$env:CYBERNEST_DEV_PYTHON = (Resolve-Path ..\.venv-desktop\Scripts\python.exe).Path
pnpm tauri dev
```

To build the installer from `desktop`

```powershell
Remove-Item Env:CYBERNEST_DEV_PYTHON -ErrorAction SilentlyContinue
pnpm tauri build
```

The packaged-engine validator accepts the executable path and an optional `--online` or `--offline` flag. The local GNU artifact has the `x86_64-pc-windows-gnu` suffix.

## 18. Recommended next phase

Run the MSVC workflow on GitHub and test install, launch, upgrade and uninstall on a clean Windows VM. Add end-to-end UI automation for native report export and cancellation, extend offline failure tests and measure desktop startup and memory on an isolated machine. Then integrate the approved Figma design. Add persistent history only after defining retention and deletion behavior.

## Working tree snapshot

This is the full Git status at the end of the work. It includes changes and untracked files that existed before Phase 02. The `M` and `??` markers do not establish authorship.

```text
 M .gitignore
 M CyberNest.exe
 M README.md
 M build_exe.ps1
 M cybernest/engine.py
 M cybernest/finding.py
 M cybernest/fixes/candidate_audit.py
 M cybernest/fixes/compatibility.py
 M cybernest/fixes/verification.py
 M cybernest/gui.py
 M cybernest/integrations/advisory_severity.py
 M cybernest/integrations/bandit.py
 M cybernest/integrations/pip_audit.py
 M cybernest/integrations/severity_cache.py
 M cybernest/language.py
 M cybernest/main.py
 M cybernest/project_discovery.py
 M cybernest/reports/json_report.py
 M cybernest/tool_command.py
 M cybernest/tool_runner.py
 M pyproject.toml
 M tests/test_advisory_severity.py
 M tests/test_bandit.py
 M tests/test_fix_recommender.py
 M tests/test_json_report.py
 M tests/test_main.py
 M tests/test_pip_audit.py
 M tests/test_scan_verification_integration.py
?? .github/workflows/cybernest-2.yml
?? cybernest/application.py
?? cybernest/desktop_entry.py
?? cybernest/integrations/static_dependencies.py
?? cybernest/integrations/vulnerability_intelligence.py
?? cybernest/process_control.py
?? cybernest/reports/fingerprints.py
?? cybernest/reports/html_report.py
?? cybernest/reports/io.py
?? cybernest/reports/sarif.py
?? cybernest/reports/sbom.py
?? cybernest/sidecar.py
?? desktop/.gitignore
?? desktop/.prettierrc.json
?? desktop/IMPLEMENTATION_REPORT.md
?? desktop/README.md
?? desktop/build-engine.ps1
?? desktop/eslint.config.js
?? desktop/icon.svg
?? desktop/index.html
?? desktop/package.json
?? desktop/pnpm-lock.yaml
?? desktop/scripts/validate-packaged-engine.py
?? desktop/src-tauri/Cargo.lock
?? desktop/src-tauri/Cargo.toml
?? desktop/src-tauri/binaries/.gitkeep
?? desktop/src-tauri/build.rs
?? desktop/src-tauri/capabilities/main.json
?? desktop/src-tauri/icons/128x128.png
?? desktop/src-tauri/icons/128x128@2x.png
?? desktop/src-tauri/icons/32x32.png
?? desktop/src-tauri/icons/64x64.png
?? desktop/src-tauri/icons/icon.ico
?? desktop/src-tauri/icons/icon.png
?? desktop/src-tauri/rustfmt.toml
?? desktop/src-tauri/src/engine.rs
?? desktop/src-tauri/src/lib.rs
?? desktop/src-tauri/src/main.rs
?? desktop/src-tauri/tauri.conf.json
?? desktop/src/App.tsx
?? desktop/src/components.tsx
?? desktop/src/desktop.ts
?? desktop/src/locale.ts
?? desktop/src/main.tsx
?? desktop/src/styles.css
?? desktop/src/types.ts
?? desktop/tests/App.test.tsx
?? desktop/tests/FindingTable.test.tsx
?? desktop/tests/setup.ts
?? desktop/tsconfig.json
?? desktop/vite.config.ts
?? tests/schemas/README.md
?? tests/schemas/cyclonedx-bom-1.7.schema.json
?? tests/schemas/sarif-2.1.0.schema.json
?? tests/schemas/spdx-2.3.schema.json
?? tests/test_desktop_security.py
?? tests/test_export_reports.py
?? tests/test_sidecar.py
?? tests/test_vulnerability_intelligence.py
```
