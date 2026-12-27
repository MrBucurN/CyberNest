"""Entry point for the packaged desktop engine."""

import sys
from pathlib import Path

if not getattr(sys, "frozen", False):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

if __name__ == "__main__":
    if getattr(sys, "frozen", False):
        sys._cybernest_sidecar = True
    if len(sys.argv) > 1 and sys.argv[1] in ("--tool", "-m"):
        from cybernest.tool_runner import main
        sys.argv = [sys.argv[0], *sys.argv[2:]]
        main()
    else:
        from cybernest.sidecar import main
        main()
