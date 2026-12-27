"""Versioned JSON lines protocol for the desktop process.

Only this module writes to stdout. One scan may run at a time. Requests remain
readable while a scan runs so cancellation and shutdown can be delivered.
"""

import json
import sys
import threading
import time

from cybernest.application import ApplicationService
from cybernest.process_control import ScanCancelled

PROTOCOL_VERSION = 1
MAX_REQUEST_BYTES = 16 * 1024 * 1024


def diagnostic(code):
    """Emit fixed diagnostic codes without paths, request data or exception text."""
    if code in {"invalid_request", "operation_failed", "scan_failed", "message_too_large"}:
        print(f"cybernest:{code}", file=sys.stderr, flush=True)


class ProtocolServer:
    def __init__(self, output, service=None):
        self.output = output
        self.service = service or ApplicationService()
        self.lock = threading.Lock()
        self.worker = None
        self.cancel = None
        self.scan_id = None

    def send(self, request_id, operation, *, scan_id=None, **payload):
        message = {"protocol_version": PROTOCOL_VERSION, "request_id": request_id,
                   "operation": operation, "scan_id": scan_id, **payload}
        with self.lock:
            self.output.write(json.dumps(message, ensure_ascii=True, allow_nan=False) + "\n")
            self.output.flush()

    def error(self, request_id, operation, code, message, scan_id=None):
        diagnostic(code)
        self.send(request_id, operation, scan_id=scan_id, type="error",
                  error={"code": code, "message": message})

    def handle(self, raw):
        request_id, operation, scan_id = None, "unknown", None
        try:
            if len(raw) > MAX_REQUEST_BYTES:
                raise ValueError("Request exceeds the message limit.")
            request = json.loads(raw)
            if not isinstance(request, dict):
                raise ValueError("Request must be an object.")
            request_id = request.get("request_id")
            operation = request.get("operation")
            scan_id = request.get("scan_id")
            if not isinstance(request_id, str) or not 0 < len(request_id) <= 128:
                request_id = None
                raise ValueError("Invalid request identifier.")
            if not isinstance(operation, str) or len(operation) > 32:
                operation = "unknown"
                raise ValueError("Invalid operation.")
            if scan_id is not None and (not isinstance(scan_id, str) or not 0 < len(scan_id) <= 128):
                scan_id = None
                raise ValueError("Invalid scan identifier.")
            if type(request.get("protocol_version")) is not int or request["protocol_version"] != PROTOCOL_VERSION:
                self.error(request_id, operation, "version_mismatch", "Unsupported protocol version.", scan_id)
                return True
            if operation == "health" or operation == "negotiate":
                self.send(request_id, operation, type="response", data={"protocol_versions": [PROTOCOL_VERSION], **self.service.info()})
            elif operation == "discover":
                folder = self._folder(request)
                self.send(request_id, operation, type="response", data=self.service.discover(folder))
            elif operation == "scan":
                folder = self._folder(request)
                scanners = request.get("scanners")
                if not scan_id or not isinstance(scanners, list) or any(not isinstance(s, str) for s in scanners):
                    raise ValueError("A scan identifier and scanner list are required.")
                if self.worker and self.worker.is_alive():
                    self.error(request_id, operation, "busy", "A scan is already running.", scan_id)
                else:
                    self.cancel = threading.Event()
                    self.scan_id = scan_id
                    self.worker = threading.Thread(target=self._scan, args=(request_id, scan_id, folder, scanners, self.cancel), daemon=True)
                    self.worker.start()
            elif operation == "cancel":
                if not scan_id or scan_id != self.scan_id or not self.worker or not self.worker.is_alive():
                    self.error(request_id, operation, "not_running", "No matching scan is running.", scan_id)
                else:
                    self.cancel.set()
                    self.send(request_id, operation, scan_id=scan_id, type="response", data={"cancel_requested": True})
            elif operation == "render":
                report, fmt = request.get("report"), request.get("format")
                if not isinstance(report, dict) or fmt not in ("json", "html", "sarif", "cyclonedx", "spdx"):
                    raise ValueError("Invalid report or format.")
                self.send(request_id, operation, type="response", data={"text": self.service.render(report, fmt)})
            elif operation == "compare":
                if not isinstance(request.get("previous"), dict) or not isinstance(request.get("current"), dict):
                    raise ValueError("Two report objects are required.")
                self.send(request_id, operation, type="response", data=self.service.compare(request["previous"], request["current"]))
            elif operation == "shutdown":
                self.close()
                self.send(request_id, operation, type="response", data={"shutdown": True})
                return False
            else:
                self.error(request_id, operation, "unknown_operation", "Unsupported operation.", scan_id)
        except (ValueError, OSError, TypeError, KeyError, RecursionError):
            self.error(request_id, operation, "invalid_request", "Invalid request or unavailable project folder.", scan_id)
        except Exception:
            self.error(request_id, operation, "operation_failed", "The operation could not be completed.", scan_id)
        return True

    @staticmethod
    def _folder(request):
        folder = request.get("folder")
        if not isinstance(folder, str) or not folder or len(folder) > 32767 or "\0" in folder:
            raise ValueError("Invalid folder.")
        return folder

    def _scan(self, request_id, scan_id, folder, scanners, cancel):
        started = time.monotonic()
        self.send(request_id, "scan", scan_id=scan_id, type="event", event="scan_started")
        try:
            def notify(event):
                event = dict(event)
                self.send(request_id, "scan", scan_id=scan_id, type="event", **event)
            report = self.service.scan(folder, scanners, cancel, notify)
            self.send(request_id, "scan", scan_id=scan_id, type="response", data={
                "status": "completed", "coverage": report["scan_scope"]["coverage_status"],
                "elapsed_seconds": time.monotonic() - started, "report": report})
        except ScanCancelled:
            self.send(request_id, "scan", scan_id=scan_id, type="response", data={"status": "cancelled", "coverage": "incomplete"})
        except Exception:
            self.error(request_id, "scan", "scan_failed", "The scan could not be completed.", scan_id)

    def close(self):
        if self.cancel:
            self.cancel.set()
        if self.worker:
            self.worker.join(timeout=15)


def main():
    server = ProtocolServer(sys.stdout)
    try:
        while True:
            raw = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 2)
            if not raw:
                break
            if len(raw) > MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
                server.error(None, "unknown", "message_too_large", "Request exceeds the message limit.")
                break
            if not server.handle(raw):
                break
    finally:
        server.close()


if __name__ == "__main__":
    main()
