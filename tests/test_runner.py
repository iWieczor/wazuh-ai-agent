"""Testy pętli agenta: co jest wysłane, co czeka, co dzieje się po błędach.
Bez sieci: pobieranie, model i Slack to proste funkcje-atrapy."""

from datetime import UTC, datetime, timedelta

import pytest

from wazuh_ai.indexer import Alert, Cursor
from wazuh_ai.llm import Analysis, LlmError, LlmUnavailable
from wazuh_ai.runner import process_tick
from wazuh_ai.slack import SlackError
from wazuh_ai.state import State

T0 = datetime(2026, 12, 19, 13, 28, 41, tzinfo=UTC)
OK = Analysis(verdict="OK", summary="Odbudowa klastra.", reasoning="r", next_steps=[])


def alert(n: int, ts: datetime) -> Alert:
    return Alert(
        id=f"a.{n}",
        timestamp=ts,
        rule_id="100103",
        rule_level=12,
        rule_description="plik k3s",
        rule_groups=[],
        agent_name="k3s-master",
        cursor=Cursor(timestamp_ms=int(ts.timestamp() * 1000), alert_id=f"a.{n}"),
    )


class Fake:
    """Atrapy z pamięcią: co pobrano, co wysłano, ile razy zapisano stan."""

    def __init__(self, batches: list[list[Alert]]):
        self.batches = batches
        self.posted: list[str] = []
        self.saves = 0
        self.cursors: list[Cursor | None] = []

    def fetch(self, cursor, until):
        self.cursors.append(cursor)
        return self.batches.pop(0) if self.batches else []

    def post(self, text):
        self.posted.append(text)

    def save(self, state):
        self.saves += 1

    def tick(self, state, until, analyze=lambda s: OK, post=None):
        return process_tick(
            state,
            until=until,
            fetch=self.fetch,
            analyze=analyze,
            post=post or self.post,
            save=self.save,
        )


def test_closed_series_is_posted_once():
    state = State()
    fake = Fake([[alert(1, T0), alert(2, T0)]])
    until = T0 + timedelta(minutes=10)

    assert fake.tick(state, until) == 1
    assert fake.tick(state, until) == 0  # drugi przebieg: nic nowego, nic dwa razy
    assert len(fake.posted) == 1
    assert "OK" in fake.posted[0]
    assert state.pending == []
    assert state.done == ["a.1"]


def test_cursor_moves_forward_and_is_used_next_time():
    state = State()
    fake = Fake([[alert(1, T0)], []])
    fake.tick(state, T0 + timedelta(minutes=1))
    fake.tick(state, T0 + timedelta(minutes=2))

    assert fake.cursors[0] is None
    assert fake.cursors[1] == alert(1, T0).cursor


def test_open_series_waits_in_pending():
    """Seria jeszcze trwa: nic nie wysyłamy, alerty czekają, kursor i tak idzie dalej."""
    state = State()
    fake = Fake([[alert(1, T0)]])

    assert fake.tick(state, T0 + timedelta(minutes=2)) == 0
    assert [a.id for a in state.pending] == ["a.1"]
    assert state.cursor is not None

    assert fake.tick(state, T0 + timedelta(minutes=6)) == 1  # 5 min ciszy: seria zamknięta
    assert state.pending == []


def test_slack_down_keeps_series_for_next_run():
    state = State()
    fake = Fake([[alert(1, T0)]])

    def broken_post(text):
        raise SlackError("HTTP 500")

    with pytest.raises(SlackError):
        fake.tick(state, T0 + timedelta(minutes=10), post=broken_post)
    assert [a.id for a in state.pending] == ["a.1"]
    assert state.done == []

    assert fake.tick(state, T0 + timedelta(minutes=11)) == 1  # Slack wrócił
    assert state.done == ["a.1"]


def test_ollama_down_keeps_series_for_next_run():
    state = State()
    fake = Fake([[alert(1, T0)]])

    def ollama_down(series):
        raise LlmUnavailable("connection refused")

    with pytest.raises(LlmUnavailable):
        fake.tick(state, T0 + timedelta(minutes=10), analyze=ollama_down)
    assert fake.posted == []
    assert [a.id for a in state.pending] == ["a.1"]


def test_bad_model_answer_still_notifies_human():
    """Zła odpowiedź modelu nie blokuje kolejki: idzie informacja o nieudanej analizie."""
    state = State()
    fake = Fake([[alert(1, T0)]])

    def bad_answer(series):
        raise LlmError("nieznana ocena: 'MAYBE'")

    assert fake.tick(state, T0 + timedelta(minutes=10), analyze=bad_answer) == 1
    assert "Analiza nieudana" in fake.posted[0]
    assert state.done == ["a.1"]


def test_alert_fetched_twice_is_not_duplicated():
    state = State()
    a = alert(1, T0)
    fake = Fake([[a], [a]])
    fake.tick(state, T0 + timedelta(minutes=1))
    fake.tick(state, T0 + timedelta(minutes=2))
    assert len(state.pending) == 1
