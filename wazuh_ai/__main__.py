"""Uruchamianie agenta: python -m wazuh_ai <polecenie>.

Na razie jedno polecenie, `fetch`: pobiera alerty i wypisuje je na ekran.
Nic nie zapisuje i nie przesuwa punktu kontrolnego, więc można je uruchamiać
dowolnie wiele razy.
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import keyring

from wazuh_ai.config import KEYRING_SERVICE, ConfigError, load_config
from wazuh_ai.indexer import (
    Alert,
    IndexerError,
    explain_connection_error,
    fetch_alerts,
    make_client,
)
from wazuh_ai.series import group_into_series


def cmd_fetch(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)

    password = keyring.get_password(KEYRING_SERVICE, cfg.indexer.user)
    if not password:
        print(
            f"Brak hasła w magazynie haseł. Ustaw je:\n"
            f"  python -m keyring set {KEYRING_SERVICE} {cfg.indexer.user}",
            file=sys.stderr,
        )
        return 2

    now = datetime.now(UTC)
    until = now - timedelta(minutes=cfg.alerts.lag_minutes)
    hours = args.hours if args.hours is not None else cfg.alerts.first_run_hours
    with make_client(cfg.indexer, password) as client:
        alerts = fetch_alerts(
            client,
            min_level=cfg.alerts.min_level,
            until=until,
            start=now - timedelta(hours=hours),
            max_alerts=cfg.alerts.max_per_run,
        )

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

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as e:
        print(f"Błąd konfiguracji: {e}", file=sys.stderr)
    except httpx.TransportError as e:
        print(f"Błąd połączenia: {explain_connection_error(e)}", file=sys.stderr)
    except IndexerError as e:
        print(f"Błąd indexera: {e}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
