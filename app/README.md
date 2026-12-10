# SafeDrop

Mała aplikacja Flask do przekazywania plików przez partnerów zewnętrznych.
Partner wysyła plik, który po zapisie w `staging` i rejestracji (baza + dziennik) trafia atomowo
do katalogu `incoming` ze statusem `received`. Osobny proces skanujący (`safedrop.scanner`, poza
aplikacją) ustawia status `clean` lub `quarantined` i kopiuje plik do `clean` albo `quarantine`. Recenzent widzi wyłącznie listę plików
`clean` oraz liczbę plików w kwarantannie (bez nazw).

**Konta aplikacji nie są kontami systemowymi.** Użytkownicy żyją tylko w tabeli
`users` w SQLite; nie mają powłoki, UID-a ani dostępu do plików w systemie.
Aplikacja działa jako użytkownik systemowy `safedrop-web`.

## Uruchomienie

```
cd /opt/safedrop/app
/opt/safedrop/venv/bin/gunicorn --workers 2 --bind 127.0.0.1:8000 'safedrop:create_app()'
```

Za nginx (reverse proxy, HTTPS), który przekazuje `X-Forwarded-For` i
`X-Forwarded-Proto` (aplikacja używa `ProxyFix(x_for=1, x_proto=1)`).
Ciasteczka sesji mają `Secure`, `HttpOnly`, `SameSite=Lax`, więc bez HTTPS
logowanie nie zadziała.

## Zmienne środowiskowe (`/etc/safedrop/safedrop.env`)

| Zmienna | Domyślnie | Opis |
|---|---|---|
| `SAFEDROP_SECRET_KEY` | (wymagana) | klucz podpisywania sesji; brak = aplikacja się nie uruchomi |
| `SAFEDROP_DB` | `/var/lib/safedrop/safedrop.db` | plik SQLite |
| `SAFEDROP_INCOMING` | `/srv/safedrop/incoming` | katalog na świeżo przesłane pliki |
| `SAFEDROP_CLEAN` | `/srv/safedrop/clean` | katalog na pliki uznane za czyste |
| `SAFEDROP_STAGING` | `/srv/safedrop/staging` | katalog tymczasowy uploadu (ten sam system plików co `incoming`) |
| `SAFEDROP_QUARANTINE` | `/srv/safedrop/quarantine` | kwarantanna (używa jej skaner; aplikacja tylko czyta konfigurację) |
| `SAFEDROP_LEDGER` | `/var/lib/safedrop/ledger.jsonl` | dziennik przyjęć z łańcuchem skrótów (musi istnieć, tworzy go root) |
| `SAFEDROP_MAX_MB` | `20` | limit rozmiaru żądania (`MAX_CONTENT_LENGTH`) |

Skaner (`safedrop.scanner`) **nie** czyta `safedrop.env` (jest tam sekret). Dostaje `SAFEDROP_DB`,
`SAFEDROP_INCOMING`, `SAFEDROP_CLEAN`, `SAFEDROP_QUARANTINE` i `SAFEDROP_LEDGER` z `Environment=` w jednostce systemd.

Przykładowy klucz: `python3 -c 'import secrets; print(secrets.token_hex(32))'`.

## Baza (SQLite)

- `users(id, login UNIQUE, pw_hash, role IN ('partner','reviewer'), active, created_at)`
- `uploads(id, uuid UNIQUE, owner_id -> users.id, orig_name, stored_name, sha256, size,
  status IN ('received','clean','quarantined'), client_ip, received_at, scanned_at, scan_result)`

Hasła są hashowane przez `werkzeug.security`.

## Role

- `partner` - `/upload`, `/moje` (własne pliki ze statusem),
- `reviewer` - `/pliki` (pliki `clean` + liczba w kwarantannie).

Próba wejścia na trasę innej roli kończy się kodem 403 i wpisem `ACCESS_DENIED`.
`/health` jest publiczne (`{"status":"ok","db":true}`, 503 gdy baza niedostępna).

## Inicjalizacja bazy i użytkownicy

Jako `safedrop-web`, z załadowanymi zmiennymi z `safedrop.env`:

```
cd /opt/safedrop/app
flask --app safedrop init-db
flask --app safedrop add-user anna --role partner      # hasło pobierane interaktywnie, min. 12 znaków
flask --app safedrop add-user marek --role reviewer
flask --app safedrop list-users
```

## Logi

Na stderr (journald), format `safedrop LEVEL zdarzenie klucz=wartość ...`:
`LOGIN_OK`, `LOGIN_FAIL`, `LOGIN_LOCKED`, `UPLOAD_OK`, `UPLOAD_REJECT`, `ACCESS_DENIED`, `LEDGER_ERROR`.
Unit ma `SyslogIdentifier=safedrop-web`, więc `journalctl -t safedrop-web` i reguła rsyslog po `$programname` działają.
Wartości od użytkownika (login, nazwa pliku) są zabezpieczone przed wstrzyknięciem
nowych linii (znaki sterujące zamieniane na sekwencje `\n`, spacje na `_`).

## Zapis plików i przepływ uploadu

1. Plik trafia do `<staging>/<uuid4hex>__<secure_filename>` (pusta nazwa -> `plik`), zapisywany strumieniowo
   (`O_CREAT|O_EXCL|O_NOFOLLOW`, tryb `0640`) z liczeniem SHA-256 i rozmiaru.
2. W jednej transakcji: wiersz w `uploads` (`received`) + wpis `UPLOAD` w dzienniku. Błąd dziennika
   (np. brak pliku) kończy upload błędem 500 (fail closed), wiersz jest wycofywany, a plik ze `staging` usuwany.
3. `commit`, a dopiero potem `os.rename(staging -> incoming)` (atomowo, ten sam system plików). Commit musi
   poprzedzać `rename`, bo skaner startuje, gdy w `incoming` pojawi się plik, i musi już widzieć jego wiersz.
   Gdy `rename` się nie powiedzie, wiersz jest usuwany, a w dzienniku pojawia się `UPLOAD_ABORT`.

Oryginalna nazwa jest w bazie tylko do wyświetlania.

## Dziennik przyjęć (`ledger.py`)

Plik JSON Lines, jeden wpis na linię, z łańcuchem skrótów: `seq`, `ts` (UTC), `event`, pola zdarzenia
(`actor`, `ip`, `uuid`, `name`, `sha256`, `size`, `result`), `prev_hash`, `entry_hash`.
`entry_hash` = SHA-256 kanonicznego JSON-a wpisu bez `entry_hash` (klucze posortowane, bez spacji, UTF-8).
Pierwszy wpis ma `seq=1` i `prev_hash` złożony z 64 zer. `ledger.append` otwiera plik `O_WRONLY|O_APPEND`
(bez `O_CREAT`), trzyma `flock` na czas odczytu ostatniego wpisu i zapisu, zapisuje jedno `write` i `fsync`.
Zdarzenia: `UPLOAD`, `UPLOAD_ABORT` (aplikacja), `SCAN_CLEAN`, `SCAN_INFECTED`, `SCAN_ERROR`,
`SCAN_HASH_MISMATCH` (skaner). Na serwerze plik ma `chattr +a`.

## Skaner (`python -m safedrop.scanner`)

Uruchamiany przez `safedrop-scanner.service` (oneshot) po zdarzeniu `safedrop-scanner.path`
(`DirectoryNotEmpty=` na `incoming`). Pętla trwa, dopóki `incoming` nie jest pusty (pliki od kropki pomijane).
Dla każdego pliku: otwarcie `O_NOFOLLOW`, migawka + SHA-256, porównanie z bazą, `clamdscan -` (stdin),
kopia do `clean` (czysty) albo `quarantine` (zainfekowany, błąd skanu, niezgodny skrót; fail closed),
usunięcie źródła, aktualizacja bazy, wpis w dzienniku. Dowiązania i inne nie-zwykłe pliki są usuwane
(`SCAN_ERROR reason=not_regular`). Plik bez wiersza w bazie jest przetwarzany (`untracked=1`, `uuid` null).
Kopia zamiast `rename`, aby plik odziedziczył grupę i domyślne ACL katalogu docelowego.
Logi na stdout, jedna linia na zdarzenie; ostrzeżenia mają prefiks `<4>` (poziom WARNING w journald).
Kod wyjścia 1 oznacza, że jakiegoś pliku nie udało się obsłużyć albo nie powiódł się zapis do bazy/dziennika.

## Weryfikacja (`python -m safedrop.verify`)

```
python -m safedrop.verify ledger [--path /var/lib/safedrop/ledger.jsonl]
```

Sprawdza JSON, ciągłość `seq`, `prev_hash` i `entry_hash` każdego wpisu. Wypisuje `OK: N wpisów, ...`
(kod 0) albo listę `BŁĄD: wpis seq=... (linia ...): powód` (kod 1). Na serwerze: `safedrop-verify ledger`
(wrapper `scripts/bin/safedrop-verify`). Kolejne podkomendy (`receipt`, `restore`) dojdą w następnych tygodniach.

## Testy

```
cd app && python3 -m unittest -v          # biblioteka standardowa; testy uploadu wymagają Flaska
```

`tests/test_week3.py` używa atrapy `clamdscan` (skrypt na początku `PATH`) i katalogów tymczasowych.

## Ograniczenia

- Licznik nieudanych logowań (5 prób na login w 10 min) jest **w pamięci procesu**:
  każdy worker gunicorna ma własny licznik (przy 2 workerach efektywnie do ~10 prób),
  a restart usługi go zeruje. Liczy się po loginie, nie po IP. Produkcyjnie
  warto dodać limit w nginx lub współdzielony magazyn.
- Aplikacja nie skanuje plików i nie zmienia statusu na `clean`/`quarantined`
  (robi to zewnętrzny skaner).
- Jeśli `clamd` jeszcze się ładuje, skaner kwarantannuje plik (fail closed); ponownego skanu nie ma.
- Brak zarządzania użytkownikami przez WWW (tylko CLI), brak zmiany hasła, MFA i wygasania sesji
  poza domyślnym ciasteczkiem sesyjnym.
- Typ pliku nie jest weryfikowany; limit rozmiaru dotyczy całego żądania.
