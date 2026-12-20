"""Grupowanie alertów w serie (README: Decyzje projektowe).

Seria to alerty z jednego węzła (agent.name), między którymi nie ma przerwy
dłuższej niż `quiet`, i nie dłuższa niż `max_span` od pierwszego alertu.
Model analizuje serię, nie pojedynczy alert: 24 alerty 100159 co 15 sekund
to jedno zdarzenie, a utworzenie roli i jej przypisanie w tej samej sekundzie też.

Moduł jest czystą logiką: bez sieci, bez zapisu, bez zegara. Czas "teraz"
przychodzi z zewnątrz (`until`), więc testy są w pełni powtarzalne.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from wazuh_ai.indexer import Alert

DEFAULT_QUIET = timedelta(minutes=5)
DEFAULT_MAX_SPAN = timedelta(minutes=15)


@dataclass(frozen=True)
class Series:
    agent_name: str
    alerts: tuple[Alert, ...]

    @property
    def start(self) -> datetime:
        return self.alerts[0].timestamp

    @property
    def end(self) -> datetime:
        return self.alerts[-1].timestamp

    @property
    def max_level(self) -> int:
        return max(a.rule_level for a in self.alerts)

    @property
    def rule_counts(self) -> Counter[str]:
        """Ile alertów każdej reguły, np. {"100159": 24}."""
        return Counter(a.rule_id for a in self.alerts)

    @property
    def key(self) -> str:
        """Stały identyfikator serii: ID pierwszego alertu. Posłuży do pamiętania,
        które serie zostały już przeanalizowane."""
        return self.alerts[0].id


def _sort_key(alert: Alert) -> tuple[datetime, str]:
    return (alert.timestamp, alert.id)


def group_into_series(
    alerts: list[Alert],
    *,
    until: datetime,
    quiet: timedelta = DEFAULT_QUIET,
    max_span: timedelta = DEFAULT_MAX_SPAN,
) -> tuple[list[Series], list[Alert]]:
    """Dzieli alerty na serie zamknięte i alerty serii, które jeszcze trwają.

    until: do kiedy mamy pełną wiedzę (górna granica zapytania do indexera).
    Seria jest zamknięta, gdy od jej ostatniego alertu do `until` minęło co
    najmniej `quiet` (nic nowego nie dojdzie) albo osiągnęła `max_span`
    (kolejne alerty i tak zaczną nową serię).

    Zwraca (zamknięte serie od najstarszej, alerty otwartych serii). Alerty
    otwartych serii wołający przechowuje i podaje znowu w następnym przebiegu,
    razem z nowymi.
    """
    by_agent: dict[str, list[list[Alert]]] = {}
    for alert in sorted(alerts, key=_sort_key):
        groups = by_agent.setdefault(alert.agent_name, [])
        current = groups[-1] if groups else None
        if (
            current is None
            or alert.timestamp - current[-1].timestamp > quiet
            or alert.timestamp - current[0].timestamp > max_span
        ):
            groups.append([alert])
        else:
            current.append(alert)

    closed: list[Series] = []
    still_open: list[Alert] = []
    for agent_name, groups in by_agent.items():
        for group in groups:
            first, last = group[0].timestamp, group[-1].timestamp
            if until - last >= quiet or until - first >= max_span:
                closed.append(Series(agent_name=agent_name, alerts=tuple(group)))
            else:
                still_open.extend(group)

    closed.sort(key=lambda s: _sort_key(s.alerts[0]))
    still_open.sort(key=_sort_key)
    return closed, still_open
