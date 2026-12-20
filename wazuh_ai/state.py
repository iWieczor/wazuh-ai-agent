"""Stan agenta między przebiegami i między uruchomieniami (state/state.json).

- cursor:  miejsce w indexerze, do którego alerty zostały pobrane;
- pending: alerty pobrane, ale jeszcze nie wysłane (seria trwa albo wysyłka się
           nie udała). W następnym przebiegu wracają do grupowania;
- done:    klucze serii już wysłanych, żeby żadna nie poszła dwa razy.

W pliku są tylko alerty, które czekają. Po wysłaniu zostaje sam klucz serii
(ID alertu), więc plik nie gromadzi danych osobowych.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from wazuh_ai.indexer import Alert, Cursor

MAX_DONE = 1000


@dataclass
class State:
    cursor: Cursor | None = None
    pending: list[Alert] = field(default_factory=list)
    done: list[str] = field(default_factory=list)

    def mark_done(self, key: str) -> None:
        self.done.append(key)
        del self.done[:-MAX_DONE]  # pamiętamy tylko ostatnie MAX_DONE serii


def _alert_to_dict(a: Alert) -> dict[str, Any]:
    d = asdict(a)
    d["timestamp"] = a.timestamp.isoformat()
    return d


def _alert_from_dict(d: dict[str, Any]) -> Alert:
    cursor = d.get("cursor")
    return Alert(
        **{
            **d,
            "timestamp": datetime.fromisoformat(d["timestamp"]),
            "cursor": Cursor(**cursor) if cursor else None,
        }
    )


def load_state(path: Path) -> State:
    if not path.exists():
        return State()  # pierwsze uruchomienie
    raw = json.loads(path.read_text(encoding="utf-8"))
    return State(
        cursor=Cursor(**raw["cursor"]) if raw.get("cursor") else None,
        pending=[_alert_from_dict(a) for a in raw.get("pending", [])],
        done=list(raw.get("done", [])),
    )


def save_state(path: Path, state: State) -> None:
    """Zapis atomowy: najpierw plik tymczasowy, potem podmiana. Wyłączenie komputera
    w połowie zapisu zostawi stary albo nowy stan, nigdy uszkodzony plik."""
    data = {
        "cursor": asdict(state.cursor) if state.cursor else None,
        "pending": [_alert_to_dict(a) for a in state.pending],
        "done": state.done,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)
