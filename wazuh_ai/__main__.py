"""Uruchamianie agenta: python -m wazuh_ai <polecenie>.

Polecenia na razie tylko czytają i wypisują: niczego nie zapisują i nie przesuwają
punktu kontrolnego, więc można je uruchamiać dowolnie wiele razy.
  fetch    pobiera alerty (albo serie) i wypisuje je
  analyze  pobiera alerty, grupuje w serie i wypisuje ocenę modelu dla każdej
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import keyring

from wazuh_ai.config import KEYRING_SERVICE, Config, ConfigError, load_config
from wazuh_ai.indexer import (
    Alert,
    IndexerError,
    explain_connection_error,
    fetch_alerts,
    make_client,
)
from wazuh_ai.llm import LlmError, analyze_series
from wazuh_ai.series import group_into_series


class MissingPassword(Exception):
    pass


def _fetch(cfg: Config, hours: int | None) -> tuple[list[Alert], datetime, int]:
    """Wspólne dla fetch i analyze: hasło z magazynu haseł i pobranie alertów."""
    password = keyring.get_password(KEYRING_SERVICE, cfg.indexer.user)
    if not password:
        raise MissingPassword

    now = datetime.now(UTC)
    until = now - timedelta(minutes=cfg.alerts.lag_minutes)
    hours = hours if hours is not None else cfg.alerts.first_run_hours
    with make_client(cfg.indexer, password) as client:
        alerts = fetch_alerts(
            client,
            min_level=cfg.alerts.min_level,
            until=until,
            start=now - timedelta(hours=hours),
            max_alerts=cfg.alerts.max_per_run,
        )
    return alerts, until, hours


def cmd_fetch(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    alerts, until, hours = _fetch(cfg, args.hours)

    if args.series:
        print_series(alerts, until)
        return 0

    for a in alerts:
        local = a.timestamp.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        print(
            f"{local}  {a.rule_level:>2}  {a.rule_id:>6}  {a.agent_name:<14}  {a.rule_description}"
        )
    print(f"\nRazem: {len(alerts)} (poziom od {cfg.alerts.min_level}, ostatnie {hours} h)")
    return 0


def print_series(alerts: list[Alert], until: datetime) -> None:
    """Podgląd grupowania: co agent przekazałby modelowi."""
    closed, still_open = group_into_series(alerts, until=until)
    for s in closed:
        start = s.start.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        end = s.end.astimezone().strftime("%H:%M:%S")
        rules = ", ".join(f"{rule} x{n}" for rule, n in s.rule_counts.items())
        print(f"{start}-{end}  {s.agent_name:<14}  alertów: {len(s.alerts):>3}  [{rules}]")
    print(
        f"\nSerie zamknięte: {len(closed)}, alerty w seriach jeszcze trwających: {len(still_open)}"
    )


def cmd_analyze(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    alerts, until, _ = _fetch(cfg, args.hours)
    closed, _ = group_into_series(alerts, until=until)
    selected = closed[-args.limit :] if args.limit else closed
    print(f"Serie zamknięte: {len(closed)}, analizuję: {len(selected)}\n")

    with httpx.Client(base_url=cfg.ollama.url, timeout=cfg.ollama.timeout_seconds) as ollama:
        for s in selected:
            start = s.start.astimezone().strftime("%Y-%m-%d %H:%M:%S")
            rules = ", ".join(f"{rule} x{n}" for rule, n in s.rule_counts.items())
            print(f"=== {start}  {s.agent_name}  [{rules}]")
            began = time.monotonic()
            result = analyze_series(ollama, s, model=cfg.ollama.model, num_ctx=cfg.ollama.num_ctx)
            print(f"{result.verdict}: {result.summary}")
            print(f"Uzasadnienie: {result.reasoning}")
            for step in result.next_steps:
                print(f"  - {step}")
            print(f"({time.monotonic() - began:.0f} s)\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m wazuh_ai")
    parser.add_argument(
        "--config", type=Path, default=Path("config.toml"), help="plik konfiguracji"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_fetch = sub.add_parser("fetch", help="pobierz alerty i wypisz (bez zapisu)")
    p_fetch.add_argument("--hours", type=int, help="ile godzin wstecz (domyślnie z konfiguracji)")
    p_fetch.add_argument("--series", action="store_true", help="pokaż serie zamiast alertów")
    p_fetch.set_defaults(func=cmd_fetch)

    p_analyze = sub.add_parser("analyze", help="oceń serie modelem i wypisz (bez wysyłania)")
    p_analyze.add_argument("--hours", type=int, help="ile godzin wstecz (domyślnie z konfiguracji)")
    p_analyze.add_argument(
        "--limit", type=int, default=3, help="tylko N najnowszych serii (0 = wszystkie)"
    )
    p_analyze.set_defaults(func=cmd_analyze)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except MissingPassword:
        print(
            f"Brak hasła w magazynie haseł. Ustaw je:\n"
            f"  python -m keyring set {KEYRING_SERVICE} wazuh-ai",
            file=sys.stderr,
        )
        return 2
    except ConfigError as e:
        print(f"Błąd konfiguracji: {e}", file=sys.stderr)
    except httpx.TransportError as e:
        print(f"Błąd połączenia: {explain_connection_error(e)}", file=sys.stderr)
    except IndexerError as e:
        print(f"Błąd indexera: {e}", file=sys.stderr)
    except LlmError as e:
        print(f"Błąd modelu: {e}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
