"""Manage one opt-in Scapy capture worker for the local dashboard."""
from __future__ import annotations

import ipaddress
import os
import subprocess
import sys
import threading
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
LOG_PATH = ROOT / "data" / "live_capture.log"


def capture_interfaces() -> list[dict]:
    """Return Npcap interfaces with the exact name Scapy expects."""
    try:
        from scapy.all import conf
        from scapy.error import Scapy_Exception
    except ImportError as exc:
        raise RuntimeError("Scapy is not installed. Run python -m pip install -r requirements.txt") from exc
    try:
        conf.use_pcap = True
        return [{"id": item.network_name, "name": item.name,
                 "description": item.description, "ipv4": item.ip,
                 "loopback": "loopback" in item.name.lower()}
                for item in conf.ifaces.values()
                if getattr(item, "network_name", None)]
    except (OSError, Scapy_Exception) as exc:
        raise RuntimeError(f"Npcap could not enumerate interfaces: {exc}") from exc


class CaptureManager:
    def __init__(self):
        self._lock = threading.RLock()
        self._process: subprocess.Popen | None = None
        self._log_handle = None
        self._config: dict | None = None
        self._last_error: str | None = None

    def start(self, *, interface: str, device_ip: str, device_id: str,
              api_url: str, window_seconds: float = 5.0,
              min_packets: int = 3) -> dict:
        try:
            normalized_ip = str(ipaddress.IPv4Address(device_ip.strip()))
        except ipaddress.AddressValueError as exc:
            raise ValueError("Enter the monitored device's IPv4 address.") from exc
        if not 1 <= len(device_id.strip()) <= 100:
            raise ValueError("Device label must contain 1 to 100 characters.")
        if not 0.2 <= window_seconds <= 300:
            raise ValueError("Window length must be between 0.2 and 300 seconds.")
        if not 1 <= min_packets <= 100000:
            raise ValueError("Minimum packets must be between 1 and 100000.")
        parsed = urlsplit(api_url)
        if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
                or not parsed.path.endswith("/api/events")):
            raise ValueError("Capture can send events only to this computer's local IoTGuard API.")
        available = capture_interfaces()
        if interface not in {item["id"] for item in available}:
            raise ValueError("That capture interface is no longer available. Refresh the interface list.")

        with self._lock:
            if self._process and self._process.poll() is None:
                raise RuntimeError("Capture is already running. Stop it before starting another capture.")
            self._close_log()
            LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            self._log_handle = LOG_PATH.open("w", encoding="utf-8", buffering=1)
            command = [sys.executable, "-u", str(ROOT / "capture_packets.py"),
                       "--interface", interface, "--device-ip", normalized_ip,
                       "--device-id", device_id.strip(), "--api-url", api_url,
                       "--window-seconds", str(window_seconds),
                       "--min-packets", str(min_packets)]
            try:
                flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
                self._process = subprocess.Popen(
                    command, cwd=ROOT, stdout=self._log_handle,
                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                    creationflags=flags,
                )
            except OSError as exc:
                self._close_log()
                self._process = None
                raise RuntimeError(f"Could not start capture worker: {exc}") from exc
            self._config = {"interface": interface, "device_ip": normalized_ip,
                            "device_id": device_id.strip(),
                            "window_seconds": window_seconds,
                            "min_packets": min_packets}
            self._last_error = None
            return self.status()

    def stop(self) -> dict:
        with self._lock:
            process = self._process
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            self._close_log()
            self._process = None
            return self.status()

    def status(self) -> dict:
        with self._lock:
            running = bool(self._process and self._process.poll() is None)
            tail = []
            if LOG_PATH.exists():
                try:
                    tail = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()[-12:]
                except OSError:
                    tail = []
            if self._process and not running and self._process.returncode not in (0, None):
                self._last_error = f"Capture worker exited with code {self._process.returncode}. Check the log below."
            return {"running": running, "config": self._config,
                    "error": self._last_error, "log": tail,
                    "pid": self._process.pid if running else None}

    def shutdown(self) -> None:
        self.stop()

    def _close_log(self) -> None:
        if self._log_handle:
            try:
                self._log_handle.close()
            except OSError:
                pass
            self._log_handle = None


capture_manager = CaptureManager()
