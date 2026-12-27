"""Exercise a built CyberNest sidecar with synthetic, non-executed source files."""

import argparse
import json
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path, help="Path to the packaged engine executable")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--online", action="store_true", help="Also audit a known vulnerable PyPI pin")
    mode.add_argument("--offline", action="store_true", help="Check coverage when HTTP access fails")
    args = parser.parse_args()
    engine = args.engine.resolve(strict=True)
    messages = queue.Queue(maxsize=128)
    environment = os.environ.copy()
    if args.offline:
        # Limit the simulated network failure to this test process and its children.
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            environment[key] = "http://127.0.0.1:9"
        environment["NO_PROXY"] = ""
    process = subprocess.Popen(
        [str(engine)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, encoding="utf-8", cwd=engine.parent, env=environment,
    )

    def read_messages():
        try:
            for line in process.stdout:
                messages.put(json.loads(line))
        except (ValueError, OSError) as error:
            messages.put({"reader_error": str(error)})
        finally:
            messages.put({"eof": True})

    threading.Thread(target=read_messages, daemon=True).start()

    def request(operation, timeout=60, **fields):
        request_id = f"check-{time.monotonic_ns()}"
        payload = dict(protocol_version=1, request_id=request_id, operation=operation, **fields)
        process.stdin.write(json.dumps(payload) + "\n")
        process.stdin.flush()
        deadline = time.monotonic() + timeout
        events = []
        while True:
            message = messages.get(timeout=max(0.01, deadline - time.monotonic()))
            if "eof" in message or "reader_error" in message:
                raise RuntimeError(f"Engine stopped or returned invalid output: {message}")
            if message.get("request_id") != request_id or message.get("protocol_version") != 1:
                raise RuntimeError("Unexpected protocol response")
            if message.get("type") == "event":
                events.append(message.get("event"))
                continue
            if message.get("type") != "response":
                raise RuntimeError(f"Engine error: {message.get('error')}")
            return message["data"], events

    try:
        with tempfile.TemporaryDirectory(prefix="cybernest-validation-") as folder:
            root = Path(folder)
            (root / "app.py").write_text("import subprocess\nsubprocess.run('demo', shell=True)\n", encoding="utf-8")
            (root / "bandit.py").write_text("raise RuntimeError('project code was imported')\n", encoding="utf-8")
            if args.online or args.offline:
                (root / "requirements.txt").write_text("Jinja2==2.11.3\n", encoding="utf-8")
            start = time.monotonic()
            health, _ = request("health")
            print(f"Health request in {time.monotonic() - start:.2f}s")
            assert health["protocol_versions"] == [1]
            assert all(scanner["available"] for scanner in health["scanners"])
            discovery, _ = request("discover", folder=str(root))
            if args.online or args.offline:
                assert discovery["manifests"]
            scanners = ["bandit", "pip-audit"] if args.online or args.offline else ["bandit"]
            start = time.monotonic()
            result, events = request("scan", timeout=400, scan_id="validation", folder=str(root), scanners=scanners)
            assert result["status"] == "completed"
            assert result["coverage"] == ("incomplete" if args.offline else "complete")
            report = result["report"]
            assert any(f["tool"] == "bandit" for f in report["findings"])
            assert "scan_started" in events and "scanner_finished" in events
            if args.online:
                assert any(f["tool"] == "pip-audit" for f in report["findings"])
            if args.offline:
                audit = next(scan for scan in report["scans"] if scan["scanner"] == "pip-audit")
                assert audit["scope"]["coverage_status"] == "incomplete"
            for scan in report["scans"]:
                print(f"{scan['scanner']}: {scan['status']} · {scan['message']}")
            print(f"Scan in {time.monotonic() - start:.2f}s, {len(report['findings'])} findings")
            for fmt in ("json", "html", "sarif", "cyclonedx", "spdx"):
                rendered, _ = request("render", format=fmt, report=report)
                assert rendered["text"], fmt
                print(f"Rendered {fmt}")
            shutdown, _ = request("shutdown")
            assert shutdown["shutdown"]
            process.wait(timeout=15)
    finally:
        if process.poll() is None:
            if os.name == "nt":
                taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
                subprocess.run([str(taskkill), "/PID", str(process.pid), "/T", "/F"], capture_output=True, timeout=15)
            else:
                process.kill()
            process.wait(timeout=15)


if __name__ == "__main__":
    main()
