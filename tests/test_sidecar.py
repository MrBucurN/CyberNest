import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from cybernest.integrations.pip_audit import PipAuditScanner, _same_python_target
from cybernest.integrations.static_dependencies import ResolutionUnavailable, StaticDependencyResolver
from cybernest.process_control import ScanCancelled, cancellation_scope, check_cancelled
from cybernest.sidecar import ProtocolServer, PROTOCOL_VERSION
from cybernest.tool_command import tool_command, tool_environment, trusted_tool_directory


class TestProtocol(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.server = ProtocolServer(self.output)

    def request(self, operation, **values):
        self.server.handle(json.dumps({"protocol_version": PROTOCOL_VERSION,
                                       "request_id": "test", "operation": operation, **values}))
        return json.loads(self.output.getvalue().splitlines()[-1])

    def test_health_and_version_negotiation(self):
        result = self.request("health")
        self.assertEqual(result["data"]["protocol_versions"], [1])
        self.assertEqual(len(result["data"]["scanners"]), 2)
        self.assertEqual(self.request("health", protocol_version=2)["error"]["code"], "version_mismatch")

    def test_invalid_requests_and_unknown_operations(self):
        self.assertEqual(self.request("scan", folder="", scanners=[])["error"]["code"], "invalid_request")
        self.assertEqual(self.request("shell")["error"]["code"], "unknown_operation")
        self.server.handle("not json")
        self.assertEqual(json.loads(self.output.getvalue().splitlines()[-1])["type"], "error")

    def test_scan_delivers_events_and_report(self):
        with tempfile.TemporaryDirectory() as folder:
            self.request("scan", folder=folder, scanners=["bandit"], scan_id="scan-1")
            self.server.worker.join(10)
        messages = [json.loads(line) for line in self.output.getvalue().splitlines()]
        self.assertTrue(any(m.get("event") == "scanner_started" for m in messages))
        self.assertEqual(messages[-1]["data"]["coverage"], "incomplete")

    def test_cancel_and_shutdown(self):
        self.assertEqual(self.request("cancel", scan_id="missing")["error"]["code"], "not_running")
        self.assertEqual(self.request("shutdown")["data"], {"shutdown": True})

    def test_diagnostics_do_not_include_request_data(self):
        diagnostics = io.StringIO()
        with redirect_stderr(diagnostics):
            self.request("scan", folder="private-secret", scanners="invalid")
        self.assertEqual(diagnostics.getvalue(), "cybernest:invalid_request\n")


class TestTrustBoundary(unittest.TestCase):
    def test_process_uses_isolated_trusted_location_and_filtered_environment(self):
        with patch.dict(os.environ, {"PYTHONPATH": "untrusted", "PIP_INDEX_URL": "untrusted"}):
            env = tool_environment()
        self.assertNotIn("PYTHONPATH", env)
        self.assertNotIn("PIP_INDEX_URL", env)
        self.assertEqual(tool_command("bandit")[:3], [sys.executable, "-I", "-B"])
        self.assertTrue(trusted_tool_directory().is_dir())

    def test_runtime_match_and_mismatch_are_distinct(self):
        self.assertTrue(_same_python_target("3.14", "3.14.11"))
        self.assertFalse(_same_python_target("3.14.10", "3.14.11"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "pyproject.toml").write_text('[project]\nrequires-python="==3.14.10"\ndependencies=[]\n')
            if sys.version_info[:3] != (3, 14, 10):
                self.assertEqual(PipAuditScanner().scan_with_status(path).scope["coverage_status"], "incomplete")

    def test_cancel_scope(self):
        event = threading.Event()
        event.set()
        with cancellation_scope(event), self.assertRaises(ScanCancelled):
            check_cancelled()

    def test_static_resolver_rejects_direct_urls_and_source_only(self):
        resolver = StaticDependencyResolver()
        with self.assertRaises(ResolutionUnavailable):
            resolver.resolve(["demo @ https://example.invalid/demo.tar.gz"])
        with patch.object(resolver, "_get", return_value={"releases": {"1.0": [{"packagetype": "sdist"}]}}):
            with self.assertRaises(ResolutionUnavailable):
                resolver.resolve(["demo==1.0"])


if __name__ == "__main__":
    unittest.main()
