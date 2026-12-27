import json
import os
import subprocess
from fnmatch import fnmatchcase
from pathlib import Path

from cybernest.finding import Finding
from cybernest.integrations.base import BaseScanner
from cybernest.scan_result import ScanResult, ScanStatus
from cybernest.process_control import run_scanner
from cybernest.tool_command import tool_command, tool_environment, trusted_tool_directory


class BanditScanner(BaseScanner):
    """Run Bandit against Python source files in a project."""

    name = "bandit"
    MAX_SOURCE_BYTES = 4 * 1024 * 1024
    MAX_SOURCE_FILES = 10000
    MAX_DISCOVERY_ENTRIES = 50000
    excluded_directories = {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".tox",
        ".nox",
        "build",
        "dist",
        "*.egg-info",
    }

    def scan(self, target: Path) -> list[Finding]:
        return self.scan_with_status(target).findings

    def scan_with_status(self, target: Path) -> ScanResult:
        target = Path(target).resolve()
        if not target.is_dir():
            return self._result(
                ScanStatus.FAILED,
                message="Target directory does not exist.",
                coverage="unknown",
            )

        source_files, skipped_files = self._python_files(target)
        source_count = len(source_files)
        if source_count == 0:
            return self._result(
                ScanStatus.SKIPPED,
                message="No Python source files were found.",
                coverage="incomplete",
                source_count=0,
            )

        # Explicit, bounded file lists prevent Bandit from following project links
        # outside the selected folder and keep Windows command lines within limits.
        batches, batch, length = [], [], 0
        for path in source_files:
            if batch and (len(batch) >= 100 or length + len(str(path)) > 12000):
                batches.append(batch)
                batch, length = [], 0
            batch.append(str(path))
            length += len(str(path)) + 3
        if batch:
            batches.append(batch)

        findings, errors, successful_batches = [], [], 0
        for files in batches:
            result = self._scan_batch(target, files)
            if result.status == ScanStatus.FAILED:
                if len(batches) == 1:
                    result.scope["source_files_scanned"] = source_count
                    return result
                errors.append({"reason": result.message})
                continue
            successful_batches += 1
            findings.extend(result.findings)
            errors.extend(result.scope.get("source_scan_errors", []))
        if not successful_batches:
            return self._result(ScanStatus.FAILED, message="All Bandit batches failed.",
                                coverage="incomplete", source_count=source_count, errors=errors)
        errors.extend({"filename": path, "reason": "Linked, oversized or unreadable source was skipped."}
                      for path in skipped_files)
        coverage = "incomplete" if errors else "complete"
        message = (
            f"Scanned {source_count} Python files; Bandit reported {len(findings)} findings."
            if not errors else f"Scanned with {len(errors)} skipped files or errors; results may be incomplete."
        )
        return self._result(ScanStatus.SUCCESS, findings=findings, message=message,
                            coverage=coverage, source_count=source_count, errors=errors)

    def _scan_batch(self, target: Path, files: list[str]) -> ScanResult:
        source_count = len(files)
        command = tool_command(
            "bandit",
            "-f",
            "json",
            "-q",
            "--ignore-nosec",
            "--ini", os.devnull,
            *files,
        )

        try:
            completed = run_scanner(
                command,
                cwd=trusted_tool_directory(),
                env=tool_environment(),
                text=True,
                timeout=120,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return self._result(
                ScanStatus.FAILED,
                message="Bandit scan timed out after 120 seconds.",
                coverage="incomplete",
                source_count=source_count,
            )
        except OSError as error:
            return self._result(
                ScanStatus.FAILED,
                message=f"Unable to start Bandit: {error}",
                coverage="incomplete",
                source_count=source_count,
            )

        if not completed.stdout.strip():
            detail = completed.stderr.strip()
            if "No module named bandit" in detail:
                detail = (
                    "Bandit is not installed for this Python interpreter. "
                    "Install CyberNest and its dependencies, then try again."
                )
            return self._result(
                ScanStatus.FAILED,
                message=detail or "Bandit returned no scan report.",
                coverage="incomplete",
                source_count=source_count,
            )

        if completed.returncode not in {0, 1}:
            detail = completed.stderr.strip() or completed.stdout.strip()
            return self._result(
                ScanStatus.FAILED,
                message=detail or f"Bandit exited with status {completed.returncode}.",
                coverage="incomplete",
                source_count=source_count,
            )

        try:
            report = json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            return self._result(
                ScanStatus.FAILED,
                message=f"Bandit returned invalid JSON: {error}",
                coverage="incomplete",
                source_count=source_count,
            )

        if (
            not isinstance(report, dict)
            or not isinstance(report.get("results"), list)
            or not isinstance(report.get("errors", []), list)
        ):
            return self._result(
                ScanStatus.FAILED,
                message="Bandit returned an unexpected report format.",
                coverage="incomplete",
                source_count=source_count,
            )

        findings = [
            self._to_finding(item, target)
            for item in report["results"]
            if isinstance(item, dict) and item.get("issue_text")
        ]
        errors = report.get("errors", [])
        coverage = "incomplete" if errors else "complete"
        message = (
            f"Scanned {source_count} Python files; Bandit reported {len(findings)} findings."
            if not errors
            else f"Scanned with {len(errors)} file errors; results may be incomplete."
        )
        return self._result(
            ScanStatus.SUCCESS,
            findings=findings,
            message=message,
            coverage=coverage,
            source_count=source_count,
            errors=errors,
        )

    def _python_files(self, target: Path) -> tuple[list[Path], list[str]]:
        files, skipped = [], []
        entries = 0
        def on_error(error):
            skipped.append("A directory could not be read.")
        for current, directories, filenames in os.walk(target, onerror=on_error):
            entries += len(directories) + len(filenames)
            if entries > self.MAX_DISCOVERY_ENTRIES:
                skipped.append("Source discovery limit exceeded.")
                break
            base = Path(current)
            kept = []
            for name in directories:
                path = base / name
                if self._is_excluded_directory(name):
                    continue
                if self._is_link(path, target):
                    skipped.append(path.relative_to(target).as_posix())
                else:
                    kept.append(name)
            directories[:] = kept
            for name in filenames:
                if not name.lower().endswith((".py", ".pyw")):
                    continue
                path = base / name
                if self._is_link(path, target):
                    skipped.append(path.relative_to(target).as_posix())
                else:
                    try:
                        if not path.is_file() or path.stat().st_size > self.MAX_SOURCE_BYTES:
                            skipped.append(path.relative_to(target).as_posix())
                        elif len(files) < self.MAX_SOURCE_FILES:
                            files.append(path)
                        elif not any(item == "Source file limit exceeded." for item in skipped):
                            skipped.append("Source file limit exceeded.")
                    except OSError:
                        skipped.append(path.relative_to(target).as_posix())
        return sorted(files), skipped

    @staticmethod
    def _is_link(path: Path, target: Path) -> bool:
        try:
            return path.is_symlink() or path.resolve() != path or not path.resolve().is_relative_to(target)
        except (OSError, RuntimeError):
            return True

    @classmethod
    def _is_excluded_directory(cls, name: str) -> bool:
        return any(fnmatchcase(name, pattern) for pattern in cls.excluded_directories)

    @staticmethod
    def _to_finding(item: dict, target: Path | None = None) -> Finding:
        filename = Path(str(item.get("filename", "")))
        if target is not None:
            try:
                filename = filename.relative_to(target)
            except ValueError:
                pass
        line_number = item.get("line_number")
        if not isinstance(line_number, int):
            line_number = None
        severity = str(item.get("issue_severity", "UNKNOWN")).upper()
        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}:
            severity = "UNKNOWN"

        test_id = str(item.get("test_id", ""))
        test_name = str(item.get("test_name", ""))
        return Finding(
            title=str(item["issue_text"]),
            severity=severity,
            tool="bandit",
            category="source_code",
            affected_component=filename.name,
            description=str(item.get("issue_text", "")),
            file_path=filename.as_posix(),
            line_number=line_number,
            evidence=" ".join(value for value in (test_id, test_name) if value),
            recommendation=str(item.get("more_info", "Review this Bandit finding.")),
        )

    @staticmethod
    def _result(
        status: ScanStatus,
        *,
        findings: list[Finding] | None = None,
        message: str,
        coverage: str,
        source_count: int = 0,
        errors: list | None = None,
    ) -> ScanResult:
        return ScanResult(
            scanner=BanditScanner.name,
            status=status,
            findings=findings or [],
            message=message,
            scope={
                "scanner": BanditScanner.name,
                "status": status.value,
                "coverage_status": coverage,
                "source_files_scanned": source_count,
                "source_scan_errors": errors or [],
            },
        )
