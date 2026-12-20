"""Testy wczytywania konfiguracji: poprawny plik i typowe błędy."""

from pathlib import Path

import pytest

from wazuh_ai.config import ConfigError, load_config

EXAMPLE = Path(__file__).parent.parent / "config.example.toml"


def write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "config.toml"
    p.write_text(text, encoding="utf-8")
    return p


def test_example_config_is_valid():
    """Przykład w repo musi się wczytywać: to też dokumentacja."""
    cfg = load_config(EXAMPLE)
    assert cfg.alerts.min_level == 12
    assert cfg.indexer.url == "https://127.0.0.1:19200"


def test_ca_file_is_relative_to_config_dir(tmp_path):
    cfg = load_config(EXAMPLE.parent / "config.example.toml")
    assert cfg.indexer.ca_file == (EXAMPLE.parent / "state" / "root-ca.pem").resolve()


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="config.example.toml"):
        load_config(tmp_path / "nie-ma.toml")


def test_missing_field(tmp_path):
    p = write(tmp_path, '[indexer]\nurl = "https://127.0.0.1:19200"\n')
    with pytest.raises(ConfigError, match="brak pola 'user'"):
        load_config(p)


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://127.0.0.1:19200", "https://"),
        ("https://10.20.0.10:9200", "tunel"),
    ],
)
def test_rejects_unsafe_indexer_url(tmp_path, url, message):
    p = write(tmp_path, f'[indexer]\nurl = "{url}"\nuser = "x"\nca_file = "ca.pem"\n')
    with pytest.raises(ConfigError, match=message):
        load_config(p)


def test_rejects_level_out_of_range(tmp_path):
    p = write(
        tmp_path,
        '[indexer]\nurl = "https://127.0.0.1:19200"\nuser = "x"\nca_file = "ca.pem"\n'
        "[alerts]\nmin_level = 16\n",
    )
    with pytest.raises(ConfigError, match="0-15"):
        load_config(p)


def test_rejects_remote_ollama(tmp_path):
    """Alerty zawierają dane osobowe: model musi działać lokalnie."""
    p = write(
        tmp_path,
        '[indexer]\nurl = "https://127.0.0.1:19200"\nuser = "x"\nca_file = "ca.pem"\n'
        '[ollama]\nurl = "https://api.example.com"\n',
    )
    with pytest.raises(ConfigError, match="ollama.url"):
        load_config(p)


def test_tunnel_port_must_match_indexer_url(tmp_path):
    p = write(
        tmp_path,
        '[indexer]\nurl = "https://127.0.0.1:19200"\nuser = "x"\nca_file = "ca.pem"\n'
        '[tunnel]\nproject = "p"\nzone = "z"\nservice_account = "s"\nssh_user = "u"\n'
        "local_port = 29200\n",
    )
    with pytest.raises(ConfigError, match="local_port"):
        load_config(p)
