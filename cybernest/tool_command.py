import os
import sys
from pathlib import Path


def tool_command(module: str, *arguments: str) -> list[str]:
    """Build a command for a bundled tool or the active Python environment."""
    if getattr(sys, "frozen", False):
        if getattr(sys, "_cybernest_sidecar", False):
            return [sys.executable, "--tool", module, *arguments]
        helper = Path(sys._MEIPASS) / "CyberNestTools.exe"
        return [str(helper), module, *arguments]

    runner = Path(__file__).resolve().with_name("tool_runner.py")
    return [sys.executable, "-I", "-B", str(runner), module, *arguments]


def trusted_tool_directory() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS).resolve()
    return Path(__file__).resolve().parent.parent


def tool_environment() -> dict[str, str]:
    """Keep operating-system essentials and a controlled package policy."""
    allowed = ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "COMSPEC", "PATHEXT", "HOME", "USERPROFILE",
               "LOCALAPPDATA", "APPDATA", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR",
               "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")
    environment = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    environment.update({"PIP_CONFIG_FILE": os.devnull, "PIP_ONLY_BINARY": ":all:",
                        "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1",
                        "PYTHONDONTWRITEBYTECODE": "1"})
    return environment
