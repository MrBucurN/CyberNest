# Background themes

## Changes

Settings now offers Default, Aurora, Lavender Waves and Violet Flow. The fourth new wallpaper was unavailable and was omitted as requested. The existing wallpaper remains Default.

The supplied PNG files were copied unchanged into `src/assets` and their SHA-256 hashes were compared with the originals. Aurora uses `1.png`, Lavender Waves uses `3.png`, and Violet Flow uses `cb9697bdd08b463460b7391b95348f495540d9c9.png`. Small WebP previews were generated locally for the selector. The production build contains all four full-size PNGs.

`src/backgroundThemes.ts` holds the IDs, localized names, asset URLs, preview URLs and glass settings. `src/useBackgroundTheme.ts` manages selection, image decoding, persistence and fallback. `src/BackgroundPicker.tsx` provides the accessible radio controls and the shared wallpaper layer. `src/App.tsx` connects them to the existing Settings page and application shell. `src/styles.css` contains the responsive layout, crossfade and glass contrast adjustments.

The preference is stored in the existing WebView local storage under `backgroundTheme`. Light/dark mode and language remain independent. Invalid IDs use Default. If decoding fails, the current wallpaper remains visible and Settings shows an error. Restore default also clears a failed saved selection.

Only the selected full-size image and, during a transition, the previous image are used as wallpaper layers. The selector uses small local previews. The transition respects reduced-motion preferences. Backgrounds are centered with cover scaling, which can crop the edges at different window sizes.

## Verification

| Check | Result |
| --- | --- |
| Python unittest | 204 passed |
| Rust, including Python sidecar integration | 6 passed |
| React/Vitest | 17 passed |
| Playwright with Edge | 16 passed |
| TypeScript, ESLint, Prettier, Rust formatting and Clippy | Passed |
| Production frontend and Windows x64 NSIS build | Passed |
| Packaged engine offline check | Bandit returned findings and all five report formats rendered. pip-audit reported incomplete coverage in the offline check. |
| Production asset identity | All four PNGs matched their source hashes |

The Edge tests cover selection, restart via reload, navigation, light mode, four languages, invalid IDs, failed image loading, keyboard navigation, reduced motion and local asset requests. Layout checks cover 1024×768 through 2560×1440 and simulated device scales.

The Tauri release window was also inspected on Windows. All three new wallpapers were selected, the Dashboard retained the selected wallpaper, light/dark appearance was checked, and closing and reopening the application preserved Aurora. The original Default selection and appearance preferences were restored afterward.

## Installer

The historical installer was named `CyberNest_2.0.0_Backgrounds_x64-setup.exe`. Current installers and checksums are on [GitHub Releases](https://github.com/MrBucurN/CyberNest/releases). The installer is unsigned. A clean-machine installation and physical Windows DPI changes were not tested.

Existing installers, the legacy executable, the Python engine, Rust IPC restrictions and CSP were preserved. No Git commit or push was made.
