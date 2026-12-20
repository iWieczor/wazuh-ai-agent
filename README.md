# wazuh-ai-agent

Lokalny agent AI do analizy alertów Wazuha z projektu [wazuh-gcp](https://github.com/iWieczor/wazuh-gcp).
Działa na komputerze z GPU (Ollama, `qwen3:8b`), pobiera alerty z indexera przez tunel IAP
i wysyła analizy na osobny kanał Slacka `#wazuh-ai`. Wyłączenie komputera nie wpływa na działanie Wazuha.

> Status: w budowie.

## Jak to działa

```
projekt wazuh-lab (GCP)                               komputer z GPU (Windows 11)
┌───────────────────────────────┐                     ┌───────────────────────────────────┐
│ VM "wazuh"                    │   tunel IAP + SSH   │ agent (Python, w tle)             │
│  indexer 127.0.0.1:9200  ◄────┼─────────────────────┼─ odczyt alertów (konto read-only) │
│  integratord ──► #wazuh-alerty│   -L 19200 → 9200   │  Ollama + qwen3:8b na GPU         │
│  (bez zmian, działa zawsze)   │                     │  SQLite: punkt kontrolny          │
└───────────────────────────────┘                     └────────────────┬──────────────────┘
                                                                       ▼
                                                             Slack #wazuh-ai
```

1. Agent co minutę pobiera z indexera nowe alerty od poziomu 12.
2. Grupuje je w serie i dla każdej serii zbiera kontekst (powiązane zdarzenia).
3. Model ocenia serię (OK / do sprawdzenia / pilne) i uzasadnia ocenę.
4. Wynik trafia na `#wazuh-ai`, a punkt kontrolny przesuwa się dopiero po udanym wysłaniu.

## Decyzje projektowe

Pomiar z indexera (7 dni do 20.12.2026, alerty od poziomu 12): ok. 215 alertów, z czego 155
to podatności (reguła 23506, grupa `vulnerability-detector`).

- **Próg: poziom 12**, ten sam co powiadomienia Slacka w wazuh-gcp. Każdy alert z `#wazuh-alerty`
  dostaje wyjaśnienie na `#wazuh-ai`. Alertów od poziomu 10 jest ponad 10 000 tygodniowo
  (głównie 100120 i 100113), więc ich analiza nie zmieściłaby się w czasie pracy GPU.
- **Bez podatności.** Alert CVE to fakt (pakiet, wersja, ocena), do którego model nic nie dodaje,
  a jego wiedza o CVE kończy się na dacie treningu. Filtr po grupie reguły, nie po ID:
  agent zależy od kontraktu (grupy, poziomy, pola), a nie od numeracji reguł w wazuh-gcp.
- **Analiza serii, nie pojedynczych alertów.** Klucz: `rule.id` + `agent.name`. Seria jest zamknięta
  po 5 min ciszy albo 15 min od pierwszego alertu. Odbudowa klastra daje kilkanaście alertów 100103,
  a model dostaje je jako jedną serię. Szacowane obciążenie: 2–3 analizy dziennie po ok. 20 s.
- **Model: `qwen3:8b` przez Ollamę**, instrukcje po angielsku, odpowiedź po polsku. Model mieści się
  w całości w 12 GB VRAM (`ollama ps`: 100% GPU). W teście z instrukcjami po polsku model pomylił
  adres dokumentacyjny (203.0.113.0/24) z prywatnym; z instrukcjami po angielsku nie.
- **Fakty liczy kod, nie model.** Typ adresu IP (sieć klastra, publiczny, dokumentacyjny), liczba
  alertów w serii i czas trwania serii są wyliczane w Pythonie i podawane modelowi gotowe.
- **Pull, nie push.** Wazuh nie wie o agencie: nie ma bloku `<integration>`, który by do niego dzwonił.
  Wyłączony komputer oznacza brak analiz i nic więcej. Po włączeniu agent nadrabia zaległości
  od punktu kontrolnego (alerty są w indexerze 30 dni).
- **Analiza serii, nie pojedynczych alertów.** Klucz: `agent.name`. Seria jest zamknięta po 5 min
  ciszy albo 15 min od pierwszego alertu. Pierwotny klucz `rule.id` + `agent.name` zmieniony po
  pomiarze (19.12.2026): utworzenie roli i jej przypisanie (100156 i 100153) przychodzi w tej samej
  sekundzie i jest jednym działaniem, a z tamtym kluczem byłoby dwiema seriami. 26 alertów tego dnia
  to 2 serie. Seria jeszcze trwająca nie jest analizowana: jej alerty czekają do następnego przebiegu.
  Szacowane obciążenie: 2–3 analizy dziennie po ok. 20 s.

## Bezpieczeństwo

- **Bez kluczy do GCP.** Agent działa jako konto `wazuh-ai-reader`, pod które właściciel podszywa się
  swoim zalogowanym `gcloud`. Konto ma tylko tunel IAP i OS Login **bez sudo** na maszynie Wazuha.
  Sprawdzone: `sudo` niedostępne, brak dostępu do `/var/ossec/logs/alerts`.
- **Indexer tylko do odczytu.** Użytkownik `wazuh-ai` z rolą `wazuh_ai_read`: odczyt `wazuh-alerts-*`.
  Sprawdzone (403): inwentarz agentów `wazuh-states-*`, zapis do `wazuh-alerts-*`,
  lista użytkowników indexera, ustawienia klastra.
  Ryzyko szczątkowe: wbudowana rola OpenSearch `own_index` pozwala każdemu użytkownikowi pisać
  do indeksu o nazwie równej loginowi (`wazuh-ai`). Alertów to nie dotyczy. Usunięcie tej roli
  dotknęłoby wszystkich użytkowników indexera, łącznie z panelem.
- **Tunel tylko lokalnie.** Przekierowany port nasłuchuje na `127.0.0.1:19200`, nie w sieci domowej.
  Klucz serwera SSH jest sprawdzany (`StrictHostKeyChecking=yes`).
- **Dane osobowe nie opuszczają komputera.** Model działa lokalnie, więc adresy IP i loginy z alertów
  nie trafiają do zewnętrznego API. Ollama nasłuchuje tylko na `127.0.0.1`.
- **Prompt injection.** Treść alertu (login, ścieżka URL, nazwa poda) kontroluje atakujący. Agent ma
  wyłącznie narzędzia do odczytu i nie może wyciszyć alertu: zwykłe powiadomienie i tak trafia
  na `#wazuh-alerty`. Najgorszy skutek to błędna opinia na `#wazuh-ai`.

## Powiązane zmiany w wazuh-gcp

- `tofu/iam.tf`: konto `wazuh-ai-reader`, podszywanie się, tunel IAP, `compute.osLogin` na maszynie;
  `restore.yml`: nowe uprawnienie na liście zasobów odtwarzanych razem z maszyną.
- `ansible/roles/wazuh_manager/tasks/ai_reader.yml`: rola, przypisanie i użytkownik indexera,
  hasło z Vaulta (`vault_wazuh_ai_reader_password`). Drugi przebieg deployu: `changed=0`.
