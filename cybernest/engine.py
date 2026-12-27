
from pathlib import Path

from cybernest.finding import Finding
from cybernest.integrations.base import BaseScanner
from cybernest.scan_result import ScanResult, ScanStatus
from cybernest.process_control import ScanCancelled


class ScanEngine:
    """Runs the project's scanners."""

    def __init__(self, notify=None):
        self.scanners: list[BaseScanner] = []
        self.errors: list[dict[str, str]] = []
        self.results: list[ScanResult] = []
        self.notify = notify or (lambda event: None)

    def register(self, scanner: BaseScanner):
        """Add a scanner to the run."""
        self.scanners.append(scanner)

    def scan(self, target: Path) -> list[Finding]:
        """Run scanners and collect their findings."""

        self.results = []
        findings = []
        self.errors = []

        for scanner in self.scanners:
            self.notify({"event": "scanner_started", "scanner": scanner.name})

            try:
                if hasattr(scanner, "scan_with_status"):
                    result = scanner.scan_with_status(target)
                else:
                    scanner_findings = scanner.scan(target)
                    result = ScanResult(
                        scanner=scanner.name,
                        status=ScanStatus.SUCCESS,
                        findings=scanner_findings,
                    )

                self.results.append(result)

                if result.status == ScanStatus.SUCCESS:
                    findings.extend(result.findings)
                elif result.status == ScanStatus.FAILED:
                    self.errors.append({
                        "scanner": scanner.name,
                        "message": result.message,
                    })
                elif result.status == ScanStatus.SKIPPED:
                    pass
                self.notify({"event": "scanner_finished", "scanner": scanner.name,
                             "status": result.status.value, "coverage": result.scope.get("coverage_status", "unknown")})

            except ScanCancelled:
                raise
            except Exception as error:
                self.results.append(
                    ScanResult(
                        scanner=scanner.name,
                        status=ScanStatus.FAILED,
                        message=str(error),
                    )
                )
                self.errors.append({
                    "scanner": scanner.name,
                    "message": str(error),
                })

                self.notify({"event": "scanner_finished", "scanner": scanner.name,
                             "status": "failed", "coverage": "incomplete"})

        return findings
