"""Shared atomic output helpers for generated reports."""

import os
import tempfile
from pathlib import Path


def write_text(text: str, output_path: Path, *, overwrite: bool = False) -> None:
    """Write UTF-8 text atomically and avoid replacing files by default."""
    output_path = Path(output_path)
    parent = output_path.parent if str(output_path.parent) else Path(".")
    if not parent.is_dir():
        raise FileNotFoundError(f"Report directory does not exist: {parent}")

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n",
            prefix=".cybernest-report-", suffix=".tmp",
            dir=parent, delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            temporary.write(text)
            temporary.flush()
            os.fsync(temporary.fileno())
        if overwrite:
            os.replace(temporary_path, output_path)
        else:
            os.link(temporary_path, output_path)
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
