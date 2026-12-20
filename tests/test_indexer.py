"""Testy modułu indexer z atrapą serwera (httpx.MockTransport), bez sieci i bez tunelu."""

import json
from datetime import UTC, datetime

import httpx
import pytest

from wazuh_ai.indexer import (
    Cursor,
    IndexerError,
    build_query,
    explain_connection_error,
    fetch_alerts,
)

UNTIL = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def make_hit(n: int, level: int = 12) -> dict:
    """Wynik z indexera w takim kształcie, jaki zwraca prawdziwy OpenSearch."""
    ts_ms = 1797767385000 + n
    return {
        "_source": {
            "id": f"1797767385.{n}",
            "timestamp": "2026-12-20T11:49:45.006+0000",
            "rule": {
                "id": "100153",
                "level": level,
                "description": "k3s: utworzono ClusterRoleBinding spoza automatyzacji",
                "groups": ["local", "k8s_audit"],
                "mitre": {"id": ["T1098"]},
            },
            "agent": {"name": "k3s-master"},
            "data": {"user": {"username": "system:admin"}},
        },
        "sort": [ts_ms, f"1797767385.{n}"],
    }


def client_with(handler) -> httpx.Client:
    return httpx.Client(base_url="https://indexer.test", transport=httpx.MockTransport(handler))


# --- zapytanie ---


def test_query_filters_level_and_excludes_vulnerabilities():
    q = build_query(min_level=12, until=UNTIL, after=None, start=None, page_size=100)
    flt = q["query"]["bool"]["filter"]
    assert {"range": {"rule.level": {"gte": 12}}} in flt
    assert q["query"]["bool"]["must_not"] == [
        {"terms": {"rule.groups": ["vulnerability-detector"]}}
    ]


def test_query_first_run_uses_start_time():
    start = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    q = build_query(min_level=12, until=UNTIL, after=None, start=start, page_size=100)
    time_range = q["query"]["bool"]["filter"][1]["range"]["timestamp"]
    assert time_range == {"gte": start.isoformat(), "lte": UNTIL.isoformat()}
    assert "search_after" not in q


def test_query_with_cursor_uses_search_after_not_start():
    start = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    cursor = Cursor(timestamp_ms=1797767385006, alert_id="1797767385.7")
    q = build_query(min_level=12, until=UNTIL, after=cursor, start=start, page_size=100)
    assert q["search_after"] == [1797767385006, "1797767385.7"]
    # z kursorem dolna granica czasu jest zbędna: wyznacza ją search_after
    assert "gte" not in q["query"]["bool"]["filter"][1]["range"]["timestamp"]


# --- pobieranie ---


def test_parses_alert_fields():
    def handler(request):
        return httpx.Response(200, json={"hits": {"hits": [make_hit(1)]}})

    [alert] = fetch_alerts(client_with(handler), min_level=12, until=UNTIL)
    assert alert.rule_id == "100153"
    assert alert.rule_level == 12
    assert alert.agent_name == "k3s-master"
    assert alert.mitre_ids == ["T1098"]
    assert alert.timestamp == datetime(2026, 12, 20, 11, 49, 45, 6000, tzinfo=UTC)
    assert alert.cursor == Cursor(timestamp_ms=1797767385001, alert_id="1797767385.1")


def test_pages_through_results_with_search_after():
    """Dwie pełne strony po 2 i jedna niepełna: 5 alertów, 3 zapytania."""
    all_hits = [make_hit(n) for n in range(5)]
    requests = []

    def handler(request):
        body = json.loads(request.content)
        requests.append(body)
        if "search_after" in body:
            last_ts = body["search_after"][0]
            rest = [h for h in all_hits if h["sort"][0] > last_ts]
        else:
            rest = all_hits
        return httpx.Response(200, json={"hits": {"hits": rest[: body["size"]]}})

    alerts = fetch_alerts(client_with(handler), min_level=12, until=UNTIL, page_size=2)
    assert [a.id for a in alerts] == [f"1797767385.{n}" for n in range(5)]
    assert len(requests) == 3


def test_max_alerts_limits_one_run():
    def handler(request):
        size = json.loads(request.content)["size"]
        return httpx.Response(200, json={"hits": {"hits": [make_hit(n) for n in range(size)]}})

    alerts = fetch_alerts(client_with(handler), min_level=12, until=UNTIL, max_alerts=3)
    assert len(alerts) == 3


def test_unauthorized_tells_how_to_fix_password():
    def handler(request):
        return httpx.Response(401)

    with pytest.raises(IndexerError, match="keyring set"):
        fetch_alerts(client_with(handler), min_level=12, until=UNTIL)


def test_forbidden_raises_with_reason():
    def handler(request):
        return httpx.Response(403, json={"error": {"type": "security_exception"}})

    with pytest.raises(IndexerError, match="403.*security_exception"):
        fetch_alerts(client_with(handler), min_level=12, until=UNTIL)


# --- komunikaty o błędach połączenia ---


def test_explains_missing_tunnel():
    exc = httpx.ConnectError("[WinError 10061] No connection could be made")
    assert "tunel" in explain_connection_error(exc)


def test_explains_bad_certificate():
    exc = httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    assert "root-ca.pem" in explain_connection_error(exc)
