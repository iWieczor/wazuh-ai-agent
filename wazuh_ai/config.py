"""Konfiguracja agenta z pliku TOML.

Hasło do indexera NIE jest w pliku: bierzemy je z systemowego magazynu haseł
(na Windowsie Menedżer poświadczeń) przez bibliotekę keyring.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

KEYRING_SERVICE = "wazuh-ai-agent"


class ConfigError(Exception):
    """Błąd w pliku konfiguracyjnym: brak pola, zła wartość."""


@dataclass(frozen=True)
class IndexerConfig:
    url: str
    user: str
    ca_file: Path
    timeout_seconds: float = 30


@dataclass(frozen=True)
class AlertsConfig:
    min_level: int = 12
    lag_minutes: int = 3
    first_run_hours: int = 24
    max_per_run: int = 1000


@dataclass(frozen=True)
class OllamaConfig:
    url: str = "http://127.0.0.1:11434"
    model: str = "qwen3:8b"
    num_ctx: int = 16384
    timeout_seconds: float = 300


@dataclass(frozen=True)
class Config:
    indexer: IndexerConfig
    alerts: AlertsConfig
    ollama: OllamaConfig


def load_config(path: Path) -> Config:
    """Wczytuje i sprawdza konfigurację. Błąd zgłasza od razu, przy starcie,
    a nie godzinę później w połowie pracy."""
    try:
        with path.open("rb") as f:  # tomllib wymaga trybu binarnego
            raw = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f"brak pliku {path} (skopiuj config.example.toml)") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: błąd składni TOML: {e}") from None

    base = path.parent
    try:
        idx = raw["indexer"]
        indexer = IndexerConfig(
            url=idx["url"],
            user=idx["user"],
            ca_file=(base / idx["ca_file"]).resolve(),
            timeout_seconds=float(idx.get("timeout_seconds", 30)),
        )
    except KeyError as e:
        raise ConfigError(f"{path}: brak pola {e} w sekcji [indexer]") from None

    alerts = AlertsConfig(**raw.get("alerts", {}))
    ollama = OllamaConfig(**raw.get("ollama", {}))

    _validate(indexer, alerts, ollama)
    return Config(indexer=indexer, alerts=alerts, ollama=ollama)


def _validate(indexer: IndexerConfig, alerts: AlertsConfig, ollama: OllamaConfig) -> None:
    url = urlparse(indexer.url)
    if url.scheme != "https":
        # Hasło w Basic Auth po zwykłym HTTP szłoby jawnym tekstem
        raise ConfigError(f"indexer.url musi zaczynać się od https://, jest: {indexer.url}")
    if url.hostname not in ("127.0.0.1", "localhost"):
        # Agent łączy się tylko przez lokalny koniec tunelu, nigdy bezpośrednio
        raise ConfigError(f"indexer.url musi wskazywać na tunel (127.0.0.1), jest: {url.hostname}")
    if not 0 <= alerts.min_level <= 15:
        raise ConfigError(f"alerts.min_level poza zakresem 0-15: {alerts.min_level}")
    if alerts.lag_minutes < 1:
        raise ConfigError("alerts.lag_minutes musi być co najmniej 1")
    if urlparse(ollama.url).hostname not in ("127.0.0.1", "localhost"):
        # Alerty zawierają dane osobowe: model ma działać na tym komputerze
        raise ConfigError(f"ollama.url musi wskazywać na ten komputer, jest: {ollama.url}")
