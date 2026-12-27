"""Cancellation for scanner subprocesses launched by the desktop service."""

import contextvars
import os
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

_cancel = contextvars.ContextVar("scan_cancel", default=None)


class ScanCancelled(RuntimeError):
    pass


@contextmanager
def cancellation_scope(event: threading.Event):
    token = _cancel.set(event)
    try:
        yield
    finally:
        _cancel.reset(token)


def check_cancelled():
    event = _cancel.get()
    if event is not None and event.is_set():
        raise ScanCancelled("Scan cancelled.")


def stop_process(process):
    if os.name == "nt":
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run([str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if process.poll() is None:
        process.kill()
    process.wait()


def run_scanner(command, *, timeout, **kwargs):
    if os.name == "nt":
        kwargs.setdefault("creationflags", subprocess.CREATE_NO_WINDOW)
    # Scanner children must never inherit the sidecar's protocol input.
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    event = _cancel.get()
    if event is None:
        return subprocess.run(command, timeout=timeout, capture_output=True, **kwargs)
    check_cancelled()
    kwargs.pop("check", None)
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs) as process:
        deadline = time.monotonic() + timeout
        while True:
            if event.is_set():
                stop_process(process)
                raise ScanCancelled("Scan cancelled.")
            if time.monotonic() >= deadline:
                stop_process(process)
                raise subprocess.TimeoutExpired(command, timeout)
            try:
                stdout, stderr = process.communicate(timeout=min(0.2, max(0.01, deadline - time.monotonic())))
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                continue
