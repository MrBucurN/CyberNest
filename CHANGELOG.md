# Changelog

## 2.0.1

- Fixed a Python 3.11 import error in the dependency scanner.
- Standardized line endings for cross-platform formatting checks.

## 2.0.0

- Added a Windows desktop app built with Tauri, Rust, React and TypeScript.
- Connected the Python scanner through a versioned sidecar protocol, with scan cancellation and restricted desktop commands.
- Added a desktop results view, dependency details and exports for JSON, HTML, SARIF, CycloneDX and SPDX.
- Added vulnerability context from CVSS, EPSS and CISA KEV when the available sources provide it.
- Added four interface languages, light and dark appearance, and locally bundled background choices.
- Improved scanner isolation and static dependency discovery. Unsupported dependencies can still require manual review.
- Added tests for the sidecar, desktop interface, exports and background selection.

The Windows installer is unsigned. Scan history is kept for the current session, and online dependency checks can be incomplete when services are unavailable.
