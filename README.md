# CyberNest

CyberNest is a Windows desktop app for checking Python projects for risky code and vulnerable dependencies. It also has a command-line interface if you'd rather run a scan from a terminal. I built the desktop interface around the same Python scanning engine, so both ways of using it share the underlying checks.

![CyberNest desktop dashboard](desktop/docs/screenshots/release-2.0/dashboard.png)

## What it does

- Uses Bandit to flag risky patterns in Python source and pip-audit to check supported dependencies against known advisories.
- Shows findings with their locations and available advice. For dependency issues, it can add CVSS, EPSS and CISA KEV information when the sources are available.
- Exports JSON, HTML, SARIF, CycloneDX and SPDX reports.
- Lets you cancel a scan and change the background, language or light/dark appearance in Settings.

Choose a project folder to start a scan, then browse the findings and their details in the app. You can export a report for later review. The desktop keeps recent scan summaries during the current session. Appearance and language preferences are saved locally. The interface is available in English, Turkish, German and Spanish, while scanner messages may remain in their original language.

Scans can miss issues or report false positives. Dependency analysis and intelligence lookups need internet access and can be incomplete. CyberNest reads project files without running the project's code. Review findings before making changes.

<details>
<summary>More screenshots</summary>

![Background settings](desktop/docs/screenshots/release-2.0/settings.png)

![Findings screen before a scan](desktop/docs/screenshots/release-2.0/findings.png)

</details>

## Download

Get the Windows x64 installer from [CyberNest 2.0.0](https://github.com/MrBucurN/CyberNest/releases/tag/v2.0.0). The installer is unsigned, so Windows may show a publisher warning. The release also includes a SHA-256 checksum.

## Running from source

For the CLI, install Python 3.11 or newer and run these commands from the repository folder.

```powershell
python -m pip install .
cybernest "C:\path\to\project"
```

For the desktop app, you also need Node.js, pnpm, Rust and the Windows C++ build tools. The [desktop guide](desktop/README.md) covers setup, the Python sidecar and building an installer.

## Built with

The scan engine is Python. The desktop app uses Tauri and Rust with React, TypeScript and Tailwind CSS.

## Credits

Special thanks to my girlfriend for designing the interface and helping shape the look of CyberNest.

## License

CyberNest is available under the [MIT License](LICENSE).
