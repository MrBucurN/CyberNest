# CyberNest

CyberNest checks Python code and project dependencies for common security
issues.

## Windows app

Download `CyberNest.exe` from this repository and open it. Pick a project
folder and start the scan. Python does not need to be installed. Dependency
scans need an internet connection.

## Python version

CyberNest requires Python 3.11 or newer. Install it from the project folder:

```powershell
python -m pip install .
```

Run the command line scanner:

```powershell
cybernest "C:\path\to\project"
```

Open the desktop app with `cybernest-gui`. You can also run
`python -m cybernest.gui` from a source checkout. The app has light and dark
themes and supports English, Turkish, Spanish, and German.

To build the Windows app from source, install development tools and run the
PowerShell build script:

```powershell
python -m pip install -e ".[dev]"
./build_exe.ps1
```

## Scanners

- Bandit checks Python files for risky code patterns.
- pip-audit checks supported dependency files for known vulnerabilities.

Scans do not run or change the target project. Results can miss issues or
include false alarms, so review them before making changes.

## Tests

```powershell
python -m unittest discover -s tests -v
```

Tested on Windows with Python 3.14.10. CyberNest is in beta.

## License

CyberNest is available under the [MIT License](LICENSE).
