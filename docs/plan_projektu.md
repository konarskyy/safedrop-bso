# SafeDrop – bezpieczny punkt przyjmowania plików

**Projekt zaliczeniowy:** Bezpieczeństwo systemów operacyjnych
**Autor:** Kacper Konarski
**Temat ramowy:** Projekt, wdrożenie i weryfikacja zabezpieczeń systemu Linux realizującego wybraną usługę informatyczną
**Nawiązanie do listy inspiracji:** temat 4 – *Punkt przyjmowania plików* (rozszerzony o dostęp SFTP)

---

## 1. Do czego służy system

SafeDrop to wydzielony serwer, na który **zewnętrzni partnerzy firmy dostarczają pliki** (faktury, raporty CSV,
dokumenty). Przyjęte pliki trafiają najpierw do strefy przyjęć. Pracownicy dostają je dopiero wtedy, gdy
przejdą **automatyczne skanowanie antywirusowe**. Pliki podejrzane trafiają do **kwarantanny**, do której
dostęp ma tylko administrator bezpieczeństwa.

Przepływ danych:

```
partner ──HTTPS (formularz)──┐
partner ──SFTP (chroot)──────┴──► incoming/ ──► skaner ClamAV ──┬──► clean/       ──► pracownicy (odczyt)
                                                                └──► quarantine/  ──► tylko secadmin
```

## 2. Użytkownicy i role

| Rola (grupa)     | Kto to                       | Uprawnienia                                                                 |
|------------------|------------------------------|-----------------------------------------------------------------------------|
| `sd-partners`    | partner zewnętrzny           | tylko wgrywanie plików (SFTP w chroot lub HTTPS), brak shella, nie widzi plików innych partnerów |
| `sd-reviewers`   | pracownik / analityk         | tylko odczyt plików czystych (`clean/`), nadany przez ACL                    |
| `sd-secadmin`    | administrator bezpieczeństwa | kwarantanna, logi, `sudo` ograniczone do usług SafeDrop                     |
| `safedrop-web`, `safedrop-scan` | konta usługowe | `nologin`, bez katalogu domowego, dostęp tylko do potrzebnych katalogów |

## 3. Chronione dane

- pliki partnerów: `/srv/safedrop/incoming`, `clean`, `quarantine` (**poufność i integralność**),
- konfiguracja usług, klucze SSH i certyfikat TLS (**poufność**),
- dzienniki zdarzeń (**integralność**, ślad audytowy),
- dostępność samej usługi przyjmowania plików i możliwość odtworzenia danych (**dostępność**).

## 4. Najważniejsze zagrożenia (wynikające z charakteru usługi)

1. Wgranie złośliwego pliku, który trafi do pracowników.
2. Partner odczytuje albo nadpisuje pliki innego partnera.
3. Przejęcie procesu aplikacji web (np. path traversal), a potem dostęp do reszty systemu.
4. Brute-force haseł SSH/SFTP albo wyjście partnera poza swój katalog (brak chroota, dostęp do shella).
5. Dostęp sieciowy do portów, które nie powinny być wystawione (np. backend aplikacji, zbędne usługi).
6. Utrata danych (awaria, usunięcie, ransomware).

## 5. Środowisko

Wirtualizacja: **UTM na macOS (Apple Silicon)**, sieć wydzielona między maszynami.

| Maszyna | System | Rola |
|---|---|---|
| `safedrop-srv` | Ubuntu Server 24.04 LTS (ARM64) | serwer: nginx (HTTPS) → aplikacja Flask/gunicorn, skaner ClamAV, OpenSSH (SFTP), nftables, journald, restic |
| `safedrop-client` | Ubuntu Desktop | klient i stanowisko testowe: Nmap, ssh-audit, curl, sftp – rozpoznanie wyłącznie w sieci laboratoryjnej |

Aplikacja jest celowo prosta (formularz uploadu i lista statusów). Projekt skupia się na zabezpieczeniach systemu,
a nie na funkcjonalności biznesowej.

## 6. Realizacja wymagań

| Lp. | Wymaganie | Jak zostanie zrealizowane w SafeDrop |
|---|---|---|
| 1 | Opis systemu | niniejszy dokument, aktualizowany zgodnie z faktycznym wdrożeniem |
| 2 | Konta i grupy | grupy `sd-*`, konta testowe każdej roli, konta usługowe `nologin`, polityka haseł (`chage`), `sudoers.d` dla secadmin |
| 3 | Dostęp do plików | prawa standardowe + `setgid` + ACL (`setfacl`): reviewers czytają `clean/`, nie mają dostępu do `quarantine/`; test `sudo -u` dozwolony i zabroniony |
| 4 | Usługa systemowa | `safedrop-web.service` i `safedrop-scanner.service`: stan, start/stop/restart, autostart |
| 5 | Zbędne usługi i porty | `ss -tulpn` przed zmianami, trwałe wyłączenie zbędnych usług (np. `ModemManager`, `multipathd`), backend tylko na `127.0.0.1`, ponowna kontrola |
| 6 | Skanowanie plików | ClamAV skanuje `incoming/`, wykrycie próbki EICAR, odczyt raportu (test sygnatur, a nie rzeczywista infekcja) |
| 7 | Kwarantanna | `quarantine/` z prawami 0700, automatyczne przeniesienie wykrytego pliku; sumy SHA256 pozostałych plików bez zmian |
| 8 | Utwardzenie systemu | `sysctl` (`kptr_restrict`, `fs.protected_*`, `rp_filter`, `tcp_syncookies`) i blokada modułu `usb-storage`; pokazanie stanu i sposobu cofnięcia zmian |
| 9 | Izolacja programu | sandboxing systemd dla aplikacji (`ProtectSystem=strict`, `ReadWritePaths`, `NoNewPrivileges`, `PrivateTmp`…); `systemd-analyze security` przed i po; zapis poza dozwolonym katalogiem kończy się odmową, upload dalej działa |
| 10 | Diagnostyka procesu | proces gunicorna: użytkownik, argumenty, otwarte pliki i gniazda (`ps`, `/proc`, `lsof`, `ss -p`) |
| 11 | Analiza aplikacji | Bandit dla kodu aplikacji i Trivy dla zależności; omówienie zgłoszenia, poprawka i ponowny skan |
| 12 | Dzienniki | logi usług w journald; wyszukiwanie po czasie (`--since/--until`) i priorytecie |
| 13 | Zdarzenie bezpieczeństwa | kontrolowane zdarzenia: nieudane logowanie SFTP i upload próbki EICAR; odtworzenie przebiegu z logów |
| 14 | Audyt | Lynis oraz własna lista kontrolna (konfiguracja SSH, uprawnienia `/srv/safedrop`); lista niezgodności z oceną znaczenia |
| 15 | Ponowna kontrola | usunięcie wybranych niezgodności, porównanie wyniku audytu przed i po |
| 16 | Rozpoznanie SSH | z maszyny klienta: Nmap (`-sV`, skrypty NSE) i `ssh-audit`; wersja usługi, algorytmy, metody uwierzytelniania |
| 17 | Test dostępu | stan błędny: logowanie partnera hasłem z dostępem do shella; poprawka: `Match Group sd-partners` (tylko SFTP, chroot, klucze); ponowny test |
| 18 | Reguły zapory | nftables z polityką domyślnego odrzucania; 443 dostępny, 22 tylko z sieci laboratoryjnej, reszta zablokowana; test z klienta |
| 19 | Kontrola ruchu | liczniki i logowanie reguł (`log prefix`), powiązanie prób połączeń z klienta z konkretną regułą |
| 20 | Kopia zapasowa | restic: dane z `clean/` i konfiguracja (`/etc/safedrop`, unity systemd, nginx, sshd); `snapshots`, `ls`, `check` |
| 21 | Odtwarzanie | symulowane usunięcie danych, `restic restore`, porównanie zawartości (`diff`, `sha256sum`) i uprawnień (`getfacl`); usługa działa dalej |

## 7. Harmonogram

| Tydzień | Termin | Zakres prac | Wymagania |
|---|---|---|---|
| 0 | 26–29.11.2026 | przedstawienie planu, repozytorium, przygotowanie dokumentacji | – |
| 1 | 30.11–06.12 | instalacja maszyn wirtualnych i sieci, konta, grupy, uprawnienia, ACL | 1, 2, 3 |
| 2 | 07–13.12 | aplikacja jako usługa systemd, analiza usług i portów, diagnostyka procesu | 4, 5, 10 |
| 3 | 14–20.12 | ClamAV, automatyczny skaner, kwarantanna, dzienniki, zdarzenie bezpieczeństwa | 6, 7, 12, 13 |
| 4 | 21.12–03.01 | sysctl i moduły jądra, izolacja usługi, Bandit i Trivy (okres świąteczny, tydzień buforowy) | 8, 9, 11 |
| 5 | 04–10.01.2027 | SFTP z chroot, Nmap i ssh-audit, test dostępu, nftables z licznikami i logami | 16, 17, 18, 19 |
| 6 | 11–17.01 | audyt i poprawki, kopia zapasowa i odtwarzanie, sprawozdanie, **oddanie projektu** | 14, 15, 20, 21 |
| 7 | do ostatnich zajęć | próba obrony: odtworzenie środowiska i przejście wszystkich testów | – |

## 8. Sposób dokumentowania i oddania

- Każde wymaganie ma **skrypt testowy** (`scripts/tests/test_RXX_*.sh`), który pokazuje operację dozwoloną
  i zabronioną. Wynik jest zapisywany w `evidence/RXX/`. Ten sam skrypt posłuży do pokazu na obronie.
- Konfiguracja jest odtwarzalna skryptami z `provision/`, a instrukcja uruchomienia jest w `README.md`.
- Do oddania: krótkie sprawozdanie z dowodem dla każdego z 21 wymagań oraz archiwum konfiguracji, skryptów,
  danych testowych i wyników testów przypisanych do numerów wymagań.
- Kod źródłowy jest prowadzony w repozytorium Git (GitHub), bez kluczy prywatnych i haseł.
