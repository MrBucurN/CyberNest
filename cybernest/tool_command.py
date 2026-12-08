import sys
from pathlib import Path


def tool_command(module: str, *arguments: str) -> list[str]:
    """Build a command for a bundled tool or the active Python environment."""
    if getattr(sys, "frozen", False):
        helper = Path(sys._MEIPASS) / "CyberNestTools.exe"
        return [str(helper), module, *arguments]

    return [sys.executable, "-m", module, *arguments]
