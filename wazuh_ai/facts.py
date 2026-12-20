"""Fakty o alertach liczone kodem, nie przez model (README: Decyzje projektowe).

W teście z instrukcjami po polsku model pomylił adres dokumentacyjny z prywatnym.
Typ adresu IP da się ustalić bez zgadywania, więc ustalamy go tutaj i podajemy
modelowi gotowy.
"""

from __future__ import annotations

import ipaddress
from typing import Any

# Kolejność ma znaczenie: pierwszy pasujący zakres wygrywa.
# Sieci z wazuh-gcp i k3s są przed ogólnymi zakresami prywatnymi.
NETWORKS: list[tuple[str, str]] = [
    ("127.0.0.0/8", "loopback (ten sam host)"),
    ("10.42.0.0/16", "sieć podów k3s"),
    ("10.43.0.0/16", "sieć usług k3s"),
    ("10.10.0.0/24", "podsieć węzłów klastra Inkwell"),
    ("10.20.0.0/24", "podsieć serwera Wazuha"),
    ("192.0.2.0/24", "adres dokumentacyjny (RFC 5737), nie istnieje w internecie"),
    ("198.51.100.0/24", "adres dokumentacyjny (RFC 5737), nie istnieje w internecie"),
    ("203.0.113.0/24", "adres dokumentacyjny (RFC 5737), nie istnieje w internecie"),
    ("10.0.0.0/8", "inny adres prywatny (RFC 1918)"),
    ("172.16.0.0/12", "inny adres prywatny (RFC 1918)"),
    ("192.168.0.0/16", "inny adres prywatny (RFC 1918)"),
]
_PARSED = [(ipaddress.ip_network(net), label) for net, label in NETWORKS]


def classify_ip(value: str) -> str:
    """Opis typu adresu IP. Nie korzysta z ip.is_private: Python wlicza do
    "prywatnych" także zakresy dokumentacyjne, a tego właśnie nie chcemy pomylić."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return "nie jest adresem IP"
    for network, label in _PARSED:
        if ip in network:
            return label
    return "publiczny adres w internecie"


def ips_in_alert_data(data: dict[str, Any]) -> list[str]:
    """Adresy IP z pól alertu, w których Wazuh je trzyma: srcip (logi aplikacji)
    i sourceIPs (audyt API k3s; lista albo napis)."""
    found: list[str] = []
    srcip = data.get("srcip")
    if isinstance(srcip, str):
        found.append(srcip)
    source_ips = data.get("sourceIPs")
    if isinstance(source_ips, list):
        found.extend(str(x) for x in source_ips)
    elif isinstance(source_ips, str):
        # Wazuh potrafi zapisać listę jako napis "['1.2.3.4']" (README wazuh-gcp: Pułapki)
        found.extend(p.strip(" '\"[]") for p in source_ips.split(",") if p.strip(" '\"[]"))
    return list(dict.fromkeys(found))
