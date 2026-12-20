"""Testy zapisu i odczytu stanu."""

from datetime import UTC, datetime

from wazuh_ai.indexer import Alert, Cursor
from wazuh_ai.state import MAX_DONE, State, load_state, save_state

A = Alert(
    id="a.1",
    timestamp=datetime(2026, 12, 19, 13, 28, 41, 6000, tzinfo=UTC),
    rule_id="100159",
    rule_level=12,
    rule_description="k3s: pod łączy się z API przez loopback hosta",
    rule_groups=["k8s_audit"],
    agent_name="k3s-master",
    mitre_ids=["T1610"],
    data={"sourceIPs": ["127.0.0.1"]},
    cursor=Cursor(timestamp_ms=1797766121006, alert_id="a.1"),
)


def test_first_run_has_empty_state(tmp_path):
    assert load_state(tmp_path / "state.json") == State()


def test_roundtrip(tmp_path):
    path = tmp_path / "state" / "state.json"  # katalog jeszcze nie istnieje
    state = State(cursor=A.cursor, pending=[A], done=["x.1"])
    save_state(path, state)
    assert load_state(path) == state
    assert not path.with_suffix(".tmp").exists()  # plik tymczasowy podmieniony


def test_done_is_bounded():
    state = State()
    for i in range(MAX_DONE + 5):
        state.mark_done(f"k.{i}")
    assert len(state.done) == MAX_DONE
    assert state.done[-1] == f"k.{MAX_DONE + 4}"
