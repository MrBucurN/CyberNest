"""Application operations shared by the desktop protocol and the scan engine."""

import importlib.util
from pathlib import Path

from cybernest.engine import ScanEngine
from cybernest.fixes.verification import compare_reports
from cybernest.integrations.bandit import BanditScanner
from cybernest.integrations.pip_audit import PipAuditScanner
from cybernest.process_control import cancellation_scope, check_cancelled
from cybernest.project_discovery import discover_project
from cybernest.reports.html_report import render_html
from cybernest.reports.json_report import build_report
from cybernest.reports.sarif import build_sarif
from cybernest.reports.sbom import build_sbom

ENGINE_VERSION = "2.0.0"
SCANNERS = {"bandit": BanditScanner, "pip-audit": PipAuditScanner}


class ApplicationService:
    def info(self):
        modules = {"bandit": "bandit", "pip-audit": "pip_audit"}
        return {"engine_version": ENGINE_VERSION, "scanners": [
            {"id": name, "available": importlib.util.find_spec(module) is not None}
            for name, module in modules.items()
        ]}

    def discover(self, folder):
        target = self._target(folder)
        discovery = discover_project(target)
        return {"path": str(target), "manifests": [m.label for m in discovery.manifests],
                "warnings": discovery.warnings, "coverage_complete": discovery.coverage_complete}

    def scan(self, folder, scanners, cancel, notify):
        target = self._target(folder)
        if not scanners or len(set(scanners)) != len(scanners) or any(s not in SCANNERS for s in scanners):
            raise ValueError("Select at least one supported scanner.")
        engine = ScanEngine(notify=notify)
        for name in scanners:
            engine.register(SCANNERS[name]())
        with cancellation_scope(cancel):
            check_cancelled()
            engine.scan(target)
            check_cancelled()
        return build_report(engine.results, target=target)

    def compare(self, previous, current):
        return compare_reports(previous, current).to_dict()

    def render(self, report, format):
        import json
        if format == "json":
            return json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
        if format == "html":
            return render_html(report)
        if format == "sarif":
            result = build_sarif(report)
        elif format in ("cyclonedx", "spdx"):
            result = build_sbom(report, format=format)
        else:
            raise ValueError("Unsupported report format.")
        return json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False)

    @staticmethod
    def _target(folder):
        target = Path(folder).expanduser().resolve(strict=True)
        if not target.is_dir():
            raise ValueError("Project folder is not a directory.")
        return target
