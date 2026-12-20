"""Tunel do indexera: gcloud (IAP do portu 22) i ssh (przekierowanie portu).

Te same dwa procesy, które w README uruchamia się ręcznie w dwóch oknach.
Agent uruchamia je sam, sprawdza, czy żyją, i zamyka przy wyjściu.
"""

from __future__ import annotations

import logging
import shutil
import socket
import subprocess
import time
from pathlib import Path

from wazuh_ai.config import TunnelConfig

log = logging.getLogger(__name__)


class TunnelError(Exception):
    """Nie udało się zestawić tunelu (np. brak internetu, wygasłe logowanie gcloud)."""


def gcloud_command(cfg: TunnelConfig) -> list[str]:
    gcloud = shutil.which("gcloud")
    if gcloud is None:
        raise TunnelError("nie znaleziono gcloud w PATH")
    return [
        gcloud, "compute", "start-iap-tunnel", cfg.instance, "22",
        f"--local-host-port=localhost:{cfg.iap_port}",
        f"--project={cfg.project}",
        f"--zone={cfg.zone}",
        f"--impersonate-service-account={cfg.service_account}",
        "--verbosity=error",
    ]  # fmt: skip


def ssh_command(cfg: TunnelConfig) -> list[str]:
    return [
        "ssh", "-i", str(cfg.ssh_key), "-p", str(cfg.iap_port), "-N",
        "-L", f"127.0.0.1:{cfg.local_port}:127.0.0.1:9200",
        "-o", f"HostKeyAlias={cfg.instance}",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        # bez pytań: agent działa bez człowieka przy klawiaturze
        "-o", "BatchMode=yes",
        f"{cfg.ssh_user}@localhost",
    ]  # fmt: skip


def wait_for_port(port: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


class Tunnel:
    def __init__(self, cfg: TunnelConfig, log_dir: Path) -> None:
        self.cfg = cfg
        self.log_path = log_dir / "tunnel.log"
        self._procs: list[subprocess.Popen[bytes]] = []

    def alive(self) -> bool:
        return bool(self._procs) and all(p.poll() is None for p in self._procs)

    def start(self) -> None:
        self.stop()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # Komunikaty gcloud i ssh idą do pliku: przy problemach z tunelem tam szukać przyczyny
        logfile = self.log_path.open("ab")
        log.info("zestawiam tunel (gcloud + ssh)")
        self._procs.append(
            subprocess.Popen(gcloud_command(self.cfg), stdout=logfile, stderr=logfile)  # noqa: S603
        )
        if not wait_for_port(self.cfg.iap_port, timeout=60):
            self.stop()
            raise TunnelError(f"gcloud nie otworzył portu {self.cfg.iap_port} ({self.log_path})")
        self._procs.append(
            subprocess.Popen(ssh_command(self.cfg), stdout=logfile, stderr=logfile)  # noqa: S603
        )
        if not wait_for_port(self.cfg.local_port, timeout=30):
            self.stop()
            raise TunnelError(f"ssh nie otworzył portu {self.cfg.local_port} ({self.log_path})")
        log.info("tunel działa: 127.0.0.1:%d -> indexer", self.cfg.local_port)

    def stop(self) -> None:
        for p in reversed(self._procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
        self._procs.clear()
