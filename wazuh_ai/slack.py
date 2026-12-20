"""Wysyłanie analiz na Slacka przez Incoming Webhook.

Adres webhooka to sekret (kto go zna, pisze na kanał), więc jest w magazynie
haseł, nie w config.toml.
"""

from __future__ import annotations

import httpx

from wazuh_ai.llm import Analysis
from wazuh_ai.series import Series

KEYRING_WEBHOOK = "slack-webhook"

ICONS = {
    "OK": ":large_green_circle:",
    "DO_SPRAWDZENIA": ":large_yellow_circle:",
    "PILNE": ":red_circle:",
}


class SlackError(Exception):
    """Slack nie przyjął wiadomości. Seria zostanie wysłana w następnym przebiegu."""


def escape(text: str) -> str:
    """Slack traktuje <...> jako polecenia, np. <!channel> powiadamia cały kanał.
    Tekst modelu powstaje z danych alertu, które częściowo kontroluje atakujący,
    więc znaki specjalne zamieniamy, zgodnie z dokumentacją Slacka."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def series_header(series: Series) -> str:
    start = series.start.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    end = series.end.astimezone().strftime("%H:%M:%S")
    rules = ", ".join(f"{rule} x{n}" for rule, n in series.rule_counts.items())
    return f"{start}-{end} · {escape(series.agent_name)} · alertów: {len(series.alerts)} [{rules}]"


def format_analysis(series: Series, analysis: Analysis) -> str:
    lines = [
        f"{ICONS[analysis.verdict]} *{analysis.verdict}*: {escape(analysis.summary)}",
        f"*Seria:* {series_header(series)}",
        f"*Uzasadnienie:* {escape(analysis.reasoning)}",
    ]
    if analysis.next_steps:
        lines.append("*Do sprawdzenia:*")
        lines.extend(f"• {escape(step)}" for step in analysis.next_steps)
    return "\n".join(lines)


def format_failure(series: Series, reason: str) -> str:
    """Model nie dał poprawnej odpowiedzi: człowiek i tak powinien wiedzieć o serii."""
    return (
        f":warning: *Analiza nieudana*: {escape(reason)}\n"
        f"*Seria:* {series_header(series)}\n"
        "Sprawdź alerty w panelu Wazuha."
    )


def post(client: httpx.Client, webhook_url: str, text: str) -> None:
    try:
        response = client.post(webhook_url, json={"text": text})
    except httpx.TransportError as e:
        raise SlackError(f"brak połączenia ze Slackiem: {e}") from e
    if response.status_code != 200:
        # Nie wypisujemy adresu webhooka: to sekret
        raise SlackError(f"Slack: HTTP {response.status_code}: {response.text[:200]}")
