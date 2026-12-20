# wazuh-ai-agent

Lokalny agent AI do analizy alertów Wazuha z projektu [wazuh-gcp](https://github.com/iWieczor/wazuh-gcp).
Działa na komputerze z GPU (Ollama, `qwen3:8b`), pobiera alerty z indexera przez tunel IAP
i wysyła analizy na osobny kanał Slacka `#wazuh-ai`. Uruchamiany ręcznie; wyłączenie komputera
nie wpływa na działanie Wazuha.

## Jak to działa

```
projekt wazuh-lab (GCP)                               komputer z GPU (Windows 11)
┌───────────────────────────────┐                     ┌───────────────────────────────────┐
│ VM "wazuh"                    │   tunel IAP + SSH   │ agent (python -m wazuh_ai run)    │
│  indexer 127.0.0.1:9200  ◄────┼─────────────────────┼─ odczyt alertów (konto read-only) │
│  integratord ──► #wazuh-alerty│   -L 19200 → 9200   │  Ollama + qwen3:8b na GPU         │
│  (bez zmian, działa zawsze)   │                     │  state/state.json: punkt kontrolny│
└───────────────────────────────┘                     └────────────────┬──────────────────┘
                                                                       ▼
                                                             Slack #wazuh-ai
```

Po uruchomieniu agent sam zestawia tunel (gcloud + ssh), a potem co minutę:

1. pobiera z indexera nowe alerty od poziomu 12 (bez podatności);
2. grupuje je w serie; seria jeszcze trwająca czeka do następnego przebiegu;
3. model ocenia każdą zamkniętą serię (OK / DO_SPRAWDZENIA / PILNE) i uzasadnia ocenę;
4. wynik trafia na `#wazuh-ai`, seria jest oznaczana jako wysłana, stan zapisywany.

Działa do `Ctrl+C`; wtedy zamyka tunel. Po ponownym uruchomieniu nadrabia zaległości od punktu
kontrolnego i nie wysyła drugi raz serii już wysłanych.

## Uruchomienie

Wymagania: Windows 11 (albo Linux), Python 3.12, Ollama z modelem `qwen3:8b`, `gcloud` zalogowany
kontem z prawem podszywania się pod `wazuh-ai-reader` (wazuh-gcp, `tofu/iam.tf`), klient OpenSSH.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
Copy-Item config.example.toml config.toml      # uzupełnij ssh_user
```

Jednorazowo:

- **klucz SSH agenta** zarejestrowany w OS Login dla konta serwisowego:
  ```powershell
  ssh-keygen -t ed25519 -f $HOME\.ssh\wazuh_ai -C "wazuh-ai-agent"
  gcloud compute os-login ssh-keys add --key-file=$HOME\.ssh\wazuh_ai.pub `
    --impersonate-service-account=wazuh-ai-reader@wazuh-lab-516914.iam.gserviceaccount.com
  ```
  Pierwsze połączenie ręczne (zapisuje klucz serwera w `known_hosts` pod nazwą `wazuh`).
- **certyfikat CA indexera** (publiczny, ale specyficzny dla serwera, więc w `state/`):
  ```powershell
  gcloud compute ssh wazuh --tunnel-through-iap --project=wazuh-lab-516914 --zone=europe-central2-a `
    --command="sudo cat /etc/wazuh-indexer/certs/root-ca.pem" | Set-Content -Encoding ascii state\root-ca.pem
  ```
  Po odbudowie serwera od czystego obrazu instalator tworzy nowe CA: agent zgłosi błąd certyfikatu,
  a ten krok trzeba powtórzyć.
- **sekrety w Menedżerze poświadczeń Windows** (nie w plikach):
  ```powershell
  python -m keyring set wazuh-ai-agent wazuh-ai        # hasło indexera (Vault wazuh-gcp)
  python -m keyring set wazuh-ai-agent slack-webhook   # adres webhooka #wazuh-ai
  ```

Praca:

```powershell
python -m wazuh_ai run                         # agent, do Ctrl+C
python -m wazuh_ai fetch --series --hours 48   # podgląd serii (tunel ręcznie)
python -m wazuh_ai analyze --limit 3           # podgląd ocen bez wysyłania (tunel ręcznie)
```

Problemy z tunelem: `state\tunnel.log` (komunikaty gcloud i ssh).

## Decyzje projektowe

Pomiar z indexera (7 dni do 20.12.2026, alerty od poziomu 12): ok. 215 alertów, z czego 155
to podatności (reguła 23506, grupa `vulnerability-detector`).

- **Próg: poziom 12**, ten sam co powiadomienia Slacka w wazuh-gcp. Każdy alert z `#wazuh-alerty`
  dostaje wyjaśnienie na `#wazuh-ai`. Alertów od poziomu 10 jest ponad 10 000 tygodniowo
  (głównie 100120 i 100113), więc ich analiza nie zmieściłaby się w czasie pracy GPU.
- **Bez podatności.** Alert CVE to fakt (pakiet, wersja, ocena), do którego model nic nie dodaje,
  a jego wiedza o CVE kończy się na dacie treningu. Filtr po grupie reguły, nie po ID:
  agent zależy od kontraktu (grupy, poziomy, pola), a nie od numeracji reguł w wazuh-gcp.
- **Analiza serii, nie pojedynczych alertów.** Klucz: `agent.name`. Seria jest zamknięta po 5 min
  ciszy albo 15 min od pierwszego alertu. Pierwotny klucz `rule.id` + `agent.name` zmieniony po
  pomiarze (19.12.2026): utworzenie roli i jej przypisanie (100156 i 100153) przychodzi w tej samej
  sekundzie i jest jednym działaniem, a z tamtym kluczem byłoby dwiema seriami. 26 alertów tego dnia
  to 2 serie. Szacowane obciążenie: 2–3 analizy dziennie po ok. 20 s.
- **Model: `qwen3:8b` przez Ollamę**, instrukcje po angielsku, odpowiedź po polsku, format JSON
  wymuszony schematem i sprawdzany w kodzie. Model mieści się w całości w 12 GB VRAM
  (`ollama ps`: 100% GPU). W teście z instrukcjami po polsku model pomylił adres dokumentacyjny
  (203.0.113.0/24) z prywatnym; z instrukcjami po angielsku nie.
- **Fakty liczy kod, nie model.** Typ adresu IP (sieć podów, węzłów, dokumentacyjny, publiczny),
  liczba alertów w serii i czas trwania są wyliczane w Pythonie i podawane modelowi gotowe.
- **Pull, nie push.** Wazuh nie wie o agencie: nie ma bloku `<integration>`, który by do niego dzwonił.
  Wyłączony komputer oznacza brak analiz i nic więcej. Po włączeniu agent nadrabia zaległości
  od punktu kontrolnego (alerty są w indexerze 30 dni).
- **Uruchamiany ręcznie, nie w tle.** Bez autostartu i Harmonogramu zadań: agent działa, gdy
  właściciel go uruchomi, i wtedy sam co minutę sprawdza alerty.
- **Nic nie ginie, nic nie idzie dwa razy.** Seria jest oznaczana jako wysłana dopiero po udanej
  wysyłce (lepiej dostać coś dwa razy niż wcale). Ollama albo Slack niedostępne: seria czeka do
  następnego przebiegu. Zła odpowiedź modelu: idzie informacja „Analiza nieudana” zamiast blokady
  kolejki. Stan zapisywany atomowo (plik tymczasowy + podmiana), więc wyłączenie komputera
  w trakcie zapisu nie uszkodzi pliku. Sprawdzone: restart agenta nie wysyła ponownie.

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
- **Certyfikat indexera sprawdzany** względem CA Wazuha (`state/root-ca.pem`), bez systemowej listy
  zaufanych CA. Wyłączony jest tylko tryb ścisły Pythona 3.13+ (`VERIFY_X509_STRICT`), bo CA
  z instalatora Wazuha nie ma rozszerzenia Key Usage; łańcuch, podpis, ważność i nazwa są sprawdzane.
- **Tunel tylko lokalnie.** Przekierowany port nasłuchuje na `127.0.0.1:19200`, nie w sieci domowej.
  Klucz serwera SSH jest sprawdzany (`StrictHostKeyChecking=yes`), SSH bez pytań (`BatchMode=yes`).
- **Konfiguracja pilnuje granic:** indexer tylko przez `https://` i tunel, Ollama tylko na tym
  komputerze. Pomyłka w `config.toml` kończy się błędem przy starcie, a nie wysłaniem danych dalej.
- **Sekrety w Menedżerze poświadczeń Windows** (hasło indexera, webhook Slacka), nie w plikach.
  Biblioteka `httpx` jest wyciszona w logach, bo wypisywałaby adres webhooka.
- **Dane osobowe nie opuszczają komputera.** Model działa lokalnie, więc adresy IP i loginy z alertów
  nie trafiają do zewnętrznego API. Ollama nasłuchuje tylko na `127.0.0.1`. W `state.json` zostają
  tylko alerty serii, które jeszcze czekają; po wysłaniu sam klucz serii.
- **Prompt injection.** Treść alertu (login, ścieżka URL, nazwa poda) kontroluje atakujący. Dane są
  w wydzielonym bloku `<alerts>` z instrukcją, by nie wykonywać poleceń z niego. Agent nie ma żadnych
  narzędzi i nie może wyciszyć alertu: zwykłe powiadomienie i tak trafia na `#wazuh-alerty`.
  Tekst na Slacka jest escapowany (`<!channel>` z danych nie powiadomi kanału).
  Najgorszy skutek to błędna opinia na `#wazuh-ai`.

## Dalsze kroki

- **Instrukcje modelu ufają nazwom.** Prompt mówi, że `lab-atak` i `wazuh-test` to przestrzenie testowe;
  w teście seria 100159 z `lab-atak` dostała OK. Nazwę namespace'u wybiera ten, kto go tworzy, więc
  atakujący może ją podrobić. Do zmiany: usunąć tę podpowiedź i dopisać, że nazwy nie obniżają oceny.
- **Kontekst z wcześniejszych alertów.** Seria 100159 (16:48) i zmiana RBAC w tym samym namespace
  (14:28) to jeden łańcuch, a model widzi je osobno. Narzędzie: przed oceną pobrać alerty z ostatnich
  24 h z tym samym namespace'em, użytkownikiem albo IP.
- **Seria na poziomie klastra.** Odbudowa klastra to dziś trzy serie (po jednej na węzeł); bez podziału
  na węzły byłaby jedną, a jednoczesność na wszystkich węzłach odróżnia odbudowę od incydentu.

## Powiązane zmiany w wazuh-gcp

- `tofu/iam.tf`: konto `wazuh-ai-reader`, podszywanie się, tunel IAP, `compute.osLogin` na maszynie;
  `restore.yml`: nowe uprawnienie na liście zasobów odtwarzanych razem z maszyną.
- `ansible/roles/wazuh_manager/tasks/ai_reader.yml`: rola, przypisanie i użytkownik indexera,
  hasło z Vaulta (`vault_wazuh_ai_reader_password`). Drugi przebieg deployu: `changed=0`.
