"""Testy poleceń tunelu (bez uruchamiania gcloud i ssh)."""

from pathlib import Path

from wazuh_ai.config import TunnelConfig
from wazuh_ai.tunnel import gcloud_command, ssh_command

CFG = TunnelConfig(
    project="wazuh-lab-516914",
    zone="europe-central2-a",
    service_account="wazuh-ai-reader@wazuh-lab-516914.iam.gserviceaccount.com",
    ssh_user="sa_1",
    ssh_key=Path("/home/u/.ssh/wazuh_ai"),
)


def test_ssh_forwards_only_on_loopback_and_checks_host_key():
    cmd = ssh_command(CFG)
    assert "127.0.0.1:19200:127.0.0.1:9200" in cmd
    assert "StrictHostKeyChecking=yes" in cmd
    assert "BatchMode=yes" in cmd
    assert cmd[-1] == "sa_1@localhost"


def test_gcloud_impersonates_agent_account(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/gcloud")
    cmd = gcloud_command(CFG)
    assert "--impersonate-service-account=" + CFG.service_account in cmd
    assert "--local-host-port=localhost:2222" in cmd
