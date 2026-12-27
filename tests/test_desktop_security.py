import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cybernest.integrations.bandit import BanditScanner
from cybernest.integrations.static_dependencies import ResolutionUnavailable, StaticDependencyResolver
from cybernest.process_control import ScanCancelled, cancellation_scope, run_scanner
from cybernest.project_discovery import discover_project
from cybernest.reports.json_report import build_report
from cybernest.scan_result import ScanResult, ScanStatus


class TestDesktopSecurity(unittest.TestCase):
    def test_real_bandit_does_not_import_project_modules(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            sentinel = target / "imported.txt"
            shadow = f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('imported')\n"
            for name in ("bandit.py", "sitecustomize.py", "pip_audit.py"):
                (target / name).write_text(shadow, encoding="utf-8")
            (target / ".bandit").write_text("[bandit]\nplugins = bandit\n", encoding="utf-8")
            (target / "app.py").write_text("import subprocess\nsubprocess.run('demo', shell=True)\n", encoding="utf-8")
            with patch.dict(os.environ, {"PYTHONPATH": str(target), "PIP_INDEX_URL": str(target)}):
                result = BanditScanner().scan_with_status(target)
            self.assertEqual(result.status, ScanStatus.SUCCESS, result.message)
            self.assertTrue(any(f.file_path == "app.py" for f in result.findings))
            self.assertFalse(sentinel.exists(), "The scanner imported a project module")

    def test_project_nosec_comments_do_not_hide_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            (target / "app.py").write_text(
                "import subprocess\nsubprocess.run('demo', shell=True)  # nosec\n", encoding="utf-8"
            )
            result = BanditScanner().scan_with_status(target)
            self.assertEqual(result.status, ScanStatus.SUCCESS, result.message)
            self.assertTrue(any(f.line_number == 2 for f in result.findings))

    def test_sidecar_runs_as_an_isolated_process(self):
        entry = Path(__file__).resolve().parents[1] / "cybernest" / "desktop_entry.py"
        requests = [
            {"protocol_version": 1, "request_id": "health", "operation": "health"},
            {"protocol_version": 1, "request_id": "stop", "operation": "shutdown"},
        ]
        result = subprocess.run([sys.executable, "-I", "-B", str(entry)],
                                input="".join(json.dumps(r) + "\n" for r in requests),
                                text=True, capture_output=True, timeout=30, check=True)
        messages = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([m["request_id"] for m in messages], ["health", "stop"])
        self.assertEqual(messages[0]["data"]["protocol_versions"], [1])
        self.assertTrue(messages[1]["data"]["shutdown"])

    def test_running_subprocess_can_be_cancelled(self):
        cancel = threading.Event()
        timer = threading.Timer(0.4, cancel.set)
        timer.start()
        try:
            start = time.monotonic()
            with cancellation_scope(cancel), self.assertRaises(ScanCancelled):
                run_scanner([sys.executable, "-I", "-c", "import time; time.sleep(30)"], timeout=40)
            self.assertLess(time.monotonic() - start, 15)
        finally:
            timer.cancel()

    def test_failed_scanner_never_means_complete_coverage(self):
        report = build_report([ScanResult(scanner="bandit", status=ScanStatus.FAILED, message="failed")])
        self.assertEqual(report["scan_scope"]["coverage_status"], "incomplete")

    def test_oversized_manifest_is_not_read(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            (target / "requirements.txt").write_text("#" * (4 * 1024 * 1024 + 1), encoding="utf-8")
            result = discover_project(target)
            self.assertFalse(result.coverage_complete)
            self.assertTrue(result.manifests[0].unsupported_reason)

    def test_scanner_batches_large_file_lists(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve()
            for index in range(105):
                (target / f"file{index}.py").write_text("pass\n", encoding="utf-8")
            scanner = BanditScanner()
            from cybernest.scan_result import ScanResult
            with patch.object(scanner, "_scan_batch", return_value=ScanResult(
                scanner="bandit", status=ScanStatus.SUCCESS, scope={"source_scan_errors": []},
            )) as run:
                result = scanner.scan_with_status(target)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(result.scope["source_files_scanned"], 105)


class TestStaticResolution(unittest.TestCase):
    @staticmethod
    def metadata(name, version=""):
        if not version:
            wheel = f"{name}-1.0-py3-none-any.whl"
            return {"releases": {"1.0": [{"packagetype": "bdist_wheel", "filename": wheel}]}}
        deps = ["child==1.0; extra == 'test'"] if name == "parent" else []
        return {"info": {"requires_python": ">=3.11", "requires_dist": deps}}

    def test_extras_and_inactive_constraints_are_handled(self):
        resolver = StaticDependencyResolver()
        with patch.object(resolver, "_get", side_effect=self.metadata):
            pins = resolver.resolve(["parent[test]==1.0"], ["parent==2; python_version < '2'"])
        self.assertEqual(pins, ["child==1.0", "parent==1.0"])

    def test_conflicts_are_reported_without_guessing(self):
        resolver = StaticDependencyResolver()
        with patch.object(resolver, "_get", side_effect=self.metadata):
            with self.assertRaises(ResolutionUnavailable):
                resolver.resolve(["parent==1.0", "parent==2.0"])

    def test_cross_minor_targets_are_not_resolved_with_host_wheels(self):
        import sys
        other = f"{sys.version_info.major}.{sys.version_info.minor + 1}"
        with self.assertRaises(ResolutionUnavailable):
            StaticDependencyResolver(other)


if __name__ == "__main__":
    unittest.main()
