# CyberNest 2.0 · Phase 03.2

## Restoration

The Phase 03 stylesheet and reference screenshots were recovered from the previous local change backup. The Phase 03 layout, Inter typography, sidebar, cards, Settings composition, native title bar, focus states and transitions were restored. The Phase 03.1 image element, Manrope typography, revised sizing and Settings layout were removed. The Git checkout contains untracked desktop files, so Git history alone could not reconstruct the approved state.

The supplied `Gece Mavisi ve Mor Işıltı.png` is bundled as `src/assets/cybernest-background.png`. Its SHA-256 matches the supplied file and the production asset, `78E0F64924620E41CC362C915FB650CDFF063F4CD21E9203B54691D8DAADD17F`. The image is 1487 × 1058. CSS uses centered `cover` scaling without stretching, an overlay, grain or color changes. Cropping varies with window aspect ratio. Both themes use the same image.

The original translucent surfaces, thin borders, shadows and 14 px glass blur remain. Light-theme text and the page status label were adjusted for the dark background. On narrow layouts the Settings status label now follows the note to prevent overlap. The backend, IPC, scan controls, report formats, localization and security protections were left unchanged.

## Cleanup and files

- Updated `src/App.tsx`, `src/styles.css`, `visual-tests/desktop.spec.mjs`, `vite.config.ts`, `README.md` and `.gitignore`. The development watcher now ignores build artifacts and Rust output to avoid watching locked installers.
- Restored the local Inter font files and license. Removed the unused Phase 03.1 background, Manrope font and license from the frontend after checking references. The old generated background and texture script were also unused after replacement.
- Added the supplied background, screenshots, this report, the Phase 03.2 installer and its checksum. Removed visual assets and pre-change files were retained in a local backup at the time.
- No Git commit or push was made. Existing unrelated working-tree changes and previous installers were preserved.

## Validation

| Check | Result |
| --- | --- |
| Python unittest | 204 passed |
| Rust tests, including Python integration | 6 passed |
| React/Vitest | 10 passed |
| TypeScript, ESLint, Prettier, Rust formatting and Clippy | Passed |
| Playwright | 12 passed, including 1024×768, 1280×720, 1366×768, 1440×900, 1920×1080 and 2560×1440 layouts |
| Production frontend and Windows x64 NSIS build | Passed |
| Packaged engine offline check | Passed, including Bandit findings, incomplete pip-audit coverage and five report formats |

The actual Tauri release executable was launched on this Windows host. Dashboard, New Scan, Findings, Dependencies, Reports, Settings and About were inspected in the desktop window. The native screenshots show the empty session state. Playwright separately exercised a synthetic scan, finding dialog, keyboard dismissal, settings and reduced-width layouts using an isolated fixture. Native window controls and a clean-machine installer installation were not re-tested in this phase. Actual Windows DPI settings were not changed.

The production build contains 249.66 kB of JavaScript (78.92 kB gzip), 14.04 kB of CSS (4.58 kB gzip), and a 1,372.60 kB background. A single five-second idle sample of the desktop process tree reported 0.00 additional CPU seconds at the available measurement precision and 432.6 MiB summed working set. Shared memory can be counted more than once. This short sample is not a sustained performance benchmark.

## Screenshots

The Phase 03 and Phase 03.2 comparison images below use isolated fixtures with synthetic data at 1440 × 900. The background is the intentional major change. The earlier reference also contains a texture.

| Phase 03 | Phase 03.2 |
| --- | --- |
| [Dashboard](docs/screenshots/phase03-dashboard.png) | [Dashboard](docs/screenshots/phase032-fixture-dashboard.png) |
| [Settings](docs/screenshots/phase03-settings.png) | [Settings](docs/screenshots/phase032-fixture-settings.png) |

Native Tauri screenshots are available for [Dashboard](docs/screenshots/phase032-native/dashboard.jpg), [New Scan](docs/screenshots/phase032-native/new-scan.jpg), [Findings](docs/screenshots/phase032-native/findings.jpg), [Dependencies](docs/screenshots/phase032-native/dependencies.jpg), [Reports](docs/screenshots/phase032-native/reports.jpg), [Settings](docs/screenshots/phase032-native/settings.jpg) and [About](docs/screenshots/phase032-native/about.jpg). The final change after those captures adjusts the light-theme status label.

## Windows installer

The historical x64 NSIS package was named `CyberNest_2.0.0_Phase032_x64-setup.exe`. Installers for the current release are available on [GitHub Releases](https://github.com/MrBucurN/CyberNest/releases). The installer is unsigned. Previous Phase 03 and 03.1 installers and the legacy executable remain in place.
