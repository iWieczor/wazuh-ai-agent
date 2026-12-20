"""Testy formatowania wiadomości dla Slacka."""

from datetime import UTC, datetime

from wazuh_ai.indexer import Alert
from wazuh_ai.llm import Analysis
from wazuh_ai.series import Series
from wazuh_ai.slack import escape, format_analysis

SERIES = Series(
    agent_name="k3s-master",
    alerts=(
        Alert(
            id="a.1",
            timestamp=datetime(2026, 12, 19, 13, 28, 41, tzinfo=UTC),
            rule_id="100153",
            rule_level=12,
            rule_description="RBAC",
            rule_groups=[],
            agent_name="k3s-master",
        ),
    ),
)


def test_escape_blocks_slack_commands():
    """<!channel> z danych alertu nie może powiadomić całego kanału."""
    assert escape("<!channel> a & b") == "&lt;!channel&gt; a &amp; b"


def test_message_contains_verdict_and_steps():
    analysis = Analysis(
        verdict="PILNE", summary="S <!here>", reasoning="R", next_steps=["krok 1", "krok 2"]
    )
    text = format_analysis(SERIES, analysis)
    assert "*PILNE*" in text
    assert "&lt;!here&gt;" in text and "<!here>" not in text
    assert "• krok 1" in text
    assert "100153 x1" in text
