"""Testy faktów liczonych kodem."""

import pytest

from wazuh_ai.facts import classify_ip, ips_in_alert_data


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        # dokładnie ten adres model w teście nazwał "prywatnym"
        ("203.0.113.7", "dokumentacyjny"),
        ("10.42.1.4", "podów k3s"),
        ("127.0.0.1", "loopback"),
        ("10.10.0.5", "węzłów klastra"),
        ("192.168.1.10", "prywatny"),
        ("8.8.8.8", "publiczny"),
        ("nie-ip", "nie jest adresem IP"),
    ],
)
def test_classify_ip(ip, expected):
    assert expected in classify_ip(ip)


def test_ips_from_srcip_and_k8s_source_ips():
    assert ips_in_alert_data({"srcip": "203.0.113.7"}) == ["203.0.113.7"]
    assert ips_in_alert_data({"sourceIPs": ["127.0.0.1"]}) == ["127.0.0.1"]
    # Wazuh zapisuje listy jako napis w stylu Pythona
    assert ips_in_alert_data({"sourceIPs": "['203.0.113.7']"}) == ["203.0.113.7"]
    assert ips_in_alert_data({}) == []
