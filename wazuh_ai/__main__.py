"""Uruchamianie agenta: python -m wazuh_ai <polecenie>.

  run      właściwy agent: zestawia tunel i co minutę sprawdza nowe alerty,
           ocenia zamknięte serie i wysyła na Slacka; działa do Ctrl+C
  fetch    podgląd: pobiera alerty (albo serie) i wypisuje je
  analyze  podgląd: ocenia serie modelem i wypisuje, bez wysyłania
fetch i analyze niczego nie zapisują i wymagają ręcznie zestawionego tunelu.
"""

from __future__ import annotations

import argparse
import logging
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
from wazuh_ai.llm import LlmError, LlmUnavailable, analyze_series
from wazuh_ai.runner import process_tick
from wazuh_ai.series import group_into_series
from wazuh_ai.slack import KEYRING_WEBHOOK, SlackError, post
from wazuh_ai.state import load_state, save_state
from wazuh_ai.tunnel import Tunnel, TunnelError

log = logging.getLogger("wazuh_ai")


class MissingSecret(Exception):
    """Brak sekretu w magazynie haseł; args[0] to nazwa wpisu."""


def _secret(name: str) -> str:
    value = keyring.get_password(KEYRING_SERVICE, name)
    if not value:
        raise MissingSecret(name)
    return value


def _fetch(cfg: Config, hours: int | None) -> tuple[list[Alert], datetime, int]:
    """Wspólne dla fetch i analyze: hasło z magazynu haseł i pobranie alertów."""
    password = _secret(cfg.indexer.user)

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


def cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S"
    )
    # httpx na poziomie INFO wypisuje adres każdego zapytania, w tym adres webhooka
    # Slacka, który jest sekretem. Zostawiamy tylko ostrzeżenia i błędy.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    password = _secret(cfg.indexer.user)
    webhook = _secret(KEYRING_WEBHOOK)
    state = load_state(cfg.run.state_file)
    tunnel = Tunnel(cfg.tunnel, cfg.run.state_file.parent) if cfg.tunnel.enabled else None

    indexer = make_client(cfg.indexer, password)
    ollama = httpx.Client(base_url=cfg.ollama.url, timeout=cfg.ollama.timeout_seconds)
    slack = httpx.Client(timeout=30)

    def fetch(cursor, until):
        start = None if cursor else datetime.now(UTC) - timedelta(hours=cfg.alerts.first_run_hours)
        return fetch_alerts(
            indexer,
            min_level=cfg.alerts.min_level,
            until=until,
            after=cursor,
            start=start,
            max_alerts=cfg.alerts.max_per_run,
        )

    log.info(
        "start: co %d s, alerty od poziomu %d, stan w %s",
        cfg.run.interval_seconds,
        cfg.alerts.min_level,
        cfg.run.state_file,
    )
    try:
        while True:
            try:
                if tunnel and not tunnel.alive():
                    tunnel.start()
                process_tick(
                    state,
                    until=datetime.now(UTC) - timedelta(minutes=cfg.alerts.lag_minutes),
                    fetch=fetch,
                    analyze=lambda s: analyze_series(
                        ollama, s, model=cfg.ollama.model, num_ctx=cfg.ollama.num_ctx
                    ),
                    post=lambda text: post(slack, webhook, text),
                    save=lambda st: save_state(cfg.run.state_file, st),
                )
            except httpx.TransportError as e:
                log.warning("przebieg przerwany: %s", explain_connection_error(e))
                if tunnel:
                    tunnel.stop()  # w następnym przebiegu zestawimy go od nowa
            except (TunnelError, IndexerError, LlmUnavailable, SlackError) as e:
                log.warning("przebieg przerwany: %s", e)
            if args.once:
                break
            time.sleep(cfg.run.interval_seconds)
    except KeyboardInterrupt:
        log.info("zatrzymano (Ctrl+C)")
    finally:
        if tunnel:
            tunnel.stop()
        for client in (indexer, ollama, slack):
            client.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m wazuh_ai")
    parser.add_argument(
        "--config", type=Path, default=Path("config.toml"), help="plik konfiguracji"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="uruchom agenta (do Ctrl+C)")
    p_run.add_argument("--once", action="store_true", help="tylko jeden przebieg, potem wyjście")
    p_run.set_defaults(func=cmd_run)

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
    except MissingSecret as e:
        print(
            f"Brak wpisu '{e.args[0]}' w magazynie haseł. Ustaw go:\n"
            f"  python -m keyring set {KEYRING_SERVICE} {e.args[0]}",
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
