"""Testy grupowania. Dane na wzór prawdziwych alertów z 19.12.2026
(testy lab-atak), z adresem dokumentacyjnym zamiast prawdziwego IP."""

from datetime import UTC, datetime, timedelta

from wazuh_ai.indexer import Alert
from wazuh_ai.series import group_into_series

T0 = datetime(2026, 12, 19, 13, 28, 41, tzinfo=UTC)
_counter = iter(range(1_000_000))


def alert(ts: datetime, rule_id: str = "100159", agent: str = "k3s-master") -> Alert:
    n = next(_counter)
    return Alert(
        id=f"{int(ts.timestamp())}.{n}",
        timestamp=ts,
        rule_id=rule_id,
        rule_level=12,
        rule_description=f"reguła {rule_id}",
        rule_groups=["k8s_audit"],
        agent_name=agent,
        data={"srcip": "203.0.113.7"},
    )


def role_and_binding() -> list[Alert]:
    """Utworzenie roli i jej przypisanie: dwie reguły w tej samej sekundzie."""
    return [alert(T0, "100156"), alert(T0, "100153")]


def loopback_series(start: datetime, n: int = 24) -> list[Alert]:
    """Pod przez loopback hosta: alert co 15 sekund."""
    return [alert(start + timedelta(seconds=15 * i)) for i in range(n)]


def test_real_day_gives_two_series():
    """26 alertów z 19.12 to dwa zdarzenia, nie 26 i nie 3."""
    later = T0 + timedelta(hours=2, minutes=20)
    alerts = role_and_binding() + loopback_series(later)
    closed, still_open = group_into_series(alerts, until=later + timedelta(hours=1))

    assert [s.rule_counts for s in closed] == [{"100156": 1, "100153": 1}, {"100159": 24}]
    assert still_open == []


def test_series_still_going_is_not_closed():
    """Ostatni alert 2 min przed `until`: seria może jeszcze trwać, więc czekamy."""
    alerts = loopback_series(T0, n=8)  # 8 alertów, ostatni o T0 + 105 s
    until = alerts[-1].timestamp + timedelta(minutes=2)
    closed, still_open = group_into_series(alerts, until=until)

    assert closed == []
    assert still_open == alerts


def test_open_series_closes_in_next_run():
    """Alerty otwartej serii wracają w następnym przebiegu i wtedy seria się zamyka."""
    alerts = loopback_series(T0, n=8)
    _, still_open = group_into_series(alerts, until=alerts[-1].timestamp + timedelta(minutes=2))
    closed, still_open = group_into_series(
        still_open, until=alerts[-1].timestamp + timedelta(minutes=6)
    )

    assert len(closed) == 1
    assert len(closed[0].alerts) == 8
    assert still_open == []


def test_long_activity_is_split_by_max_span():
    """Alert co minutę przez 40 min: żadna seria nie trwa dłużej niż 15 min."""
    alerts = [alert(T0 + timedelta(minutes=m)) for m in range(40)]
    closed, still_open = group_into_series(alerts, until=T0 + timedelta(hours=1))

    assert len(closed) == 3
    assert all(s.end - s.start <= timedelta(minutes=15) for s in closed)
    assert sum(len(s.alerts) for s in closed) == 40


def test_long_series_closes_at_max_span_even_if_still_active():
    """Seria trwa już 15 min: zamykamy ją, choć ostatni alert był przed chwilą."""
    alerts = [alert(T0 + timedelta(minutes=m)) for m in range(16)]
    closed, still_open = group_into_series(alerts, until=T0 + timedelta(minutes=15, seconds=30))

    assert len(closed) == 1
    assert len(closed[0].alerts) == 16
    assert still_open == []


def test_different_nodes_are_separate_series():
    """Ta sama chwila na dwóch węzłach to dwie serie."""
    alerts = [alert(T0, agent="k3s-master"), alert(T0, agent="k3s-worker-1")]
    closed, _ = group_into_series(alerts, until=T0 + timedelta(hours=1))

    assert sorted(s.agent_name for s in closed) == ["k3s-master", "k3s-worker-1"]


def test_input_order_does_not_matter():
    alerts = role_and_binding() + loopback_series(T0 + timedelta(hours=2))
    until = T0 + timedelta(hours=3)
    forward, _ = group_into_series(alerts, until=until)
    backward, _ = group_into_series(list(reversed(alerts)), until=until)

    assert [s.key for s in forward] == [s.key for s in backward]


def test_empty_input():
    assert group_into_series([], until=T0) == ([], [])
