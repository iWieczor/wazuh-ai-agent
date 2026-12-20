"""Pętla agenta: co minutę pobierz nowe alerty, pogrupuj, oceń zamknięte serie,
wyślij na Slacka, zapamiętaj miejsce.

process_tick robi jeden przebieg i nie wie nic o sieci: pobieranie, ocenę i
wysyłkę dostaje jako funkcje. Dzięki temu testy sprawdzają całą logikę stanu
(co jest wysłane, co czeka, co po błędzie) bez indexera, Ollamy i Slacka.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime

from wazuh_ai.indexer import Alert, Cursor
from wazuh_ai.llm import Analysis, LlmError, LlmUnavailable
from wazuh_ai.series import Series, group_into_series
from wazuh_ai.slack import format_analysis, format_failure
from wazuh_ai.state import State

log = logging.getLogger(__name__)

FetchFn = Callable[[Cursor | None, datetime], list[Alert]]
AnalyzeFn = Callable[[Series], Analysis]
PostFn = Callable[[str], None]
SaveFn = Callable[[State], None]


def process_tick(
    state: State,
    *,
    until: datetime,
    fetch: FetchFn,
    analyze: AnalyzeFn,
    post: PostFn,
    save: SaveFn,
) -> int:
    """Jeden przebieg. Zwraca liczbę wysłanych serii.

    Kolejność ma znaczenie dla odporności na błędy:
    1. nowe alerty trafiają do pending i kursor idzie do przodu, zapis stanu;
    2. każda zamknięta seria: ocena, wysyłka, oznaczenie jako wysłana, zapis.
    Błąd w punkcie 2 (Ollama albo Slack nie działa) przerywa przebieg, a seria
    zostaje w pending i wraca w następnym przebiegu. Nic nie ginie i nic nie idzie
    dwa razy: kursor nie cofa się, a wysłane serie są w state.done.
    """
    new_alerts = fetch(state.cursor, until)
    if new_alerts:
        known = {a.id for a in state.pending}
        state.pending.extend(a for a in new_alerts if a.id not in known)
        state.cursor = new_alerts[-1].cursor
        save(state)
        log.info("nowe alerty: %d", len(new_alerts))

    closed, _ = group_into_series(state.pending, until=until)
    sent = 0
    for series in closed:
        if series.key not in state.done:
            try:
                text = format_analysis(series, analyze(series))
            except LlmUnavailable:
                raise  # Ollama nie działa: spróbujemy w następnym przebiegu
            except LlmError as e:
                # Zła odpowiedź modelu powtórzy się pewnie przy każdej próbie.
                # Zamiast blokować kolejkę, wysyłamy informację, że analiza się nie udała.
                log.warning("analiza serii %s nieudana: %s", series.key, e)
                text = format_failure(series, str(e))
            post(text)
            state.mark_done(series.key)
            sent += 1
            log.info("wysłano serię %s (%d alertów)", series.key, len(series.alerts))
        ids = {a.id for a in series.alerts}
        state.pending = [a for a in state.pending if a.id not in ids]
        save(state)
    return sent
