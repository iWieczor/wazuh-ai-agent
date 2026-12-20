"""Odczyt alertów z indexera Wazuha (OpenSearch) przez tunel.

Moduł nic nie wie o tunelu, modelu ani Slacku: dostaje gotowego klienta HTTP
i zwraca alerty. Dzięki temu w testach podstawiamy klienta z atrapą serwera.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from wazuh_ai.config import IndexerConfig

ALERTS_INDEX = "wazuh-alerts-*"

# Grupy reguł, których agent nie analizuje (README: Decyzje projektowe).
# Filtr po grupie, nie po ID reguły: to kontrakt z wazuh-gcp.
EXCLUDED_GROUPS = ["vulnerability-detector"]

# Pola alertu, których potrzebujemy. Reszty (np. full_log) nie ściągamy:
# mniej danych osobowych na dysku i krótszy kontekst dla modelu.
SOURCE_FIELDS = [
    "id",
    "timestamp",
    "rule.id",
    "rule.level",
    "rule.description",
    "rule.groups",
    "rule.mitre.id",
    "agent.name",
    "data",
]


@dataclass(frozen=True)
class Cursor:
    """Miejsce, w którym skończyliśmy czytać: wartości sortowania ostatniego alertu.

    Sortujemy po (timestamp, id). Sam timestamp nie wystarczy: dwa alerty
    mogą mieć ten sam czas co do milisekundy, a wtedy jeden z nich byśmy zgubili.
    """

    timestamp_ms: int
    alert_id: str


@dataclass(frozen=True)
class Alert:
    id: str
    timestamp: datetime
    rule_id: str
    rule_level: int
    rule_description: str
    rule_groups: list[str]
    agent_name: str
    mitre_ids: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    cursor: Cursor | None = None


class IndexerError(Exception):
    """Indexer odpowiedział, ale nie tak, jak oczekujemy (np. 401, 403, 500)."""


def make_client(cfg: IndexerConfig, password: str) -> httpx.Client:
    """Klient HTTP do indexera: Basic Auth i certyfikat sprawdzany względem CA Wazuha.

    Kontekst SSL budujemy sami zamiast podawać ścieżkę w verify=: wtedy jest jasne,
    że ufamy WYŁĄCZNIE temu jednemu CA, a nie systemowej liście zaufanych CA.
    """
    ctx = ssl.create_default_context(cafile=str(cfg.ca_file))
    # Od Pythona 3.13 tryb ścisły (RFC 5280) jest domyślny i wymaga od CA rozszerzenia
    # Key Usage, którego CA generowane przez instalator Wazuha nie ma. Wyłączamy tylko
    # ten tryb: łańcuch, podpis, ważność i nazwa (127.0.0.1) są dalej sprawdzane.
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return httpx.Client(
        base_url=cfg.url,
        auth=(cfg.user, password),
        verify=ctx,
        timeout=cfg.timeout_seconds,
    )


def explain_connection_error(exc: httpx.TransportError) -> str:
    """Zamienia błąd połączenia na podpowiedź, co sprawdzić.

    Brak tunelu i zły certyfikat to zupełnie różne problemy, a httpx zgłasza
    oba jako ConnectError. Rozróżniamy je po przyczynie.
    """
    text = f"{exc} {exc.__cause__ or ''}"
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text:
        return (
            "certyfikat indexera nie pasuje do ca_file. Jeśli serwer był odbudowany "
            "od czystego obrazu, pobierz nowy root-ca.pem (README: Certyfikat CA)."
        )
    if isinstance(exc, httpx.ConnectError):
        return "brak połączenia z indexerem. Czy tunel (gcloud + ssh) działa?"
    if isinstance(exc, httpx.TimeoutException):
        return "indexer nie odpowiada w zadanym czasie (timeout_seconds)."
    return f"błąd połączenia: {exc}"


def build_query(
    *,
    min_level: int,
    until: datetime,
    after: Cursor | None,
    start: datetime | None,
    page_size: int,
) -> dict[str, Any]:
    """Zapytanie o alerty od poziomu min_level, posortowane od najstarszego.

    after:  kontynuacja od kursora (search_after), gdy już coś przeczytaliśmy;
    start:  dolna granica czasu przy pierwszym uruchomieniu, gdy kursora nie ma;
    until:  górna granica czasu. Ustawiamy ją kilka minut przed "teraz", bo alerty
            trafiają do indexera z opóźnieniem. Alert z czasem 12:00:00 może pojawić
            się w indexerze o 12:00:20, a kursor przesunięty wcześniej na 12:00:10
            by go przeskoczył.
    """
    time_range: dict[str, str] = {"lte": until.isoformat()}
    if after is None and start is not None:
        time_range["gte"] = start.isoformat()

    query: dict[str, Any] = {
        "size": page_size,
        "_source": SOURCE_FIELDS,
        "sort": [{"timestamp": "asc"}, {"id": "asc"}],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"rule.level": {"gte": min_level}}},
                    {"range": {"timestamp": time_range}},
                ],
                "must_not": [{"terms": {"rule.groups": EXCLUDED_GROUPS}}],
            }
        },
    }
    if after is not None:
        query["search_after"] = [after.timestamp_ms, after.alert_id]
    return query


def parse_hit(hit: dict[str, Any]) -> Alert:
    """Zamienia jeden wynik z indexera na Alert."""
    src = hit["_source"]
    rule = src.get("rule", {})
    sort = hit.get("sort")
    return Alert(
        id=src["id"],
        timestamp=datetime.fromisoformat(src["timestamp"]),
        rule_id=str(rule.get("id", "")),
        rule_level=int(rule.get("level", 0)),
        rule_description=rule.get("description", ""),
        rule_groups=list(rule.get("groups", [])),
        agent_name=src.get("agent", {}).get("name", ""),
        mitre_ids=list(rule.get("mitre", {}).get("id", [])),
        data=src.get("data", {}),
        cursor=Cursor(timestamp_ms=int(sort[0]), alert_id=str(sort[1])) if sort else None,
    )


def fetch_alerts(
    client: httpx.Client,
    *,
    min_level: int,
    until: datetime,
    after: Cursor | None = None,
    start: datetime | None = None,
    page_size: int = 100,
    max_alerts: int = 1000,
) -> list[Alert]:
    """Pobiera wszystkie nowe alerty, strona po stronie.

    max_alerts to bezpiecznik: po długiej przerwie (albo burzy alertów) nie
    ściągamy w jednym przebiegu nieograniczonej liczby. Reszta przyjdzie
    w następnym przebiegu, bo kursor przesunie się tylko do ostatniego pobranego.
    """
    alerts: list[Alert] = []
    cursor = after
    while len(alerts) < max_alerts:
        size = min(page_size, max_alerts - len(alerts))
        body = build_query(
            min_level=min_level, until=until, after=cursor, start=start, page_size=size
        )
        response = client.post(f"/{ALERTS_INDEX}/_search", json=body)
        if response.status_code == 401:
            raise IndexerError(
                "indexer: HTTP 401, złe hasło albo login. Ustaw hasło ponownie: "
                "python -m keyring set wazuh-ai-agent wazuh-ai"
            )
        if response.status_code != 200:
            # Treść błędu z OpenSearch mówi, co poszło nie tak (np. security_exception)
            raise IndexerError(f"indexer: HTTP {response.status_code}: {response.text[:300]}")

        hits = response.json()["hits"]["hits"]
        page = [parse_hit(h) for h in hits]
        alerts.extend(page)
        if len(hits) < size:
            break  # ostatnia strona
        cursor = page[-1].cursor
    return alerts
