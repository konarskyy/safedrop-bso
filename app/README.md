# SafeDrop

Mała aplikacja Flask do przekazywania plików przez partnerów zewnętrznych.
Partner wysyła plik, który ląduje w katalogu `incoming` ze statusem `received`.
Osobny proces skanujący (poza aplikacją) ustawia status `clean` lub `quarantined`
i przenosi plik do katalogu `clean`. Recenzent widzi wyłącznie listę plików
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
| `SAFEDROP_MAX_MB` | `20` | limit rozmiaru żądania (`MAX_CONTENT_LENGTH`) |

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
`LOGIN_OK`, `LOGIN_FAIL`, `LOGIN_LOCKED`, `UPLOAD_OK`, `UPLOAD_REJECT`, `ACCESS_DENIED`.
Wartości od użytkownika (login, nazwa pliku) są zabezpieczone przed wstrzyknięciem
nowych linii (znaki sterujące zamieniane na sekwencje `\n`, spacje na `_`).

## Zapis plików

Plik trafia do `<incoming>/<uuid4hex>__<secure_filename>` (pusta nazwa -> `plik`),
zapisywany strumieniowo (`O_CREAT|O_EXCL`, tryb `0640`) z liczeniem SHA-256 i rozmiaru.
Wpis w bazie powstaje po zapisie. Oryginalna nazwa jest w bazie tylko do wyświetlania.

## Ograniczenia

- Licznik nieudanych logowań (5 prób na login w 10 min) jest **w pamięci procesu**:
  każdy worker gunicorna ma własny licznik (przy 2 workerach efektywnie do ~10 prób),
  a restart usługi go zeruje. Liczy się po loginie, nie po IP. Produkcyjnie
  warto dodać limit w nginx lub współdzielony magazyn.
- Aplikacja nie skanuje plików i nie zmienia statusu na `clean`/`quarantined`
  (robi to zewnętrzny skaner).
- Brak zarządzania użytkownikami przez WWW (tylko CLI), brak zmiany hasła, MFA i wygasania sesji
  poza domyślnym ciasteczkiem sesyjnym.
- Typ pliku nie jest weryfikowany; limit rozmiaru dotyczy całego żądania.
