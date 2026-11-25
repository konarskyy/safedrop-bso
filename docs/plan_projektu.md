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
| `safedrop-srv` | Ubuntu Server 24.04 LTS (ARM64), 4 GB RAM | serwer: nginx (HTTPS) → aplikacja Flask/gunicorn, skaner ClamAV, OpenSSH (SFTP), nftables, AppArmor, journald + rsyslog + auditd, restic |
| `safedrop-client` | Ubuntu Desktop | klient i stanowisko testowe: Nmap, ssh-audit, curl, sftp – rozpoznanie wyłącznie w sieci laboratoryjnej |

Aplikacja jest celowo prosta (formularz uploadu i lista statusów). Projekt skupia się na zabezpieczeniach systemu,
a nie na funkcjonalności biznesowej.

**Spójność z laboratoriami:** projekt wykorzystuje narzędzia i techniki z zajęć L1–L10: ACL i SGID, drop-in
`sudoers.d` (L1); drop-iny systemd i `systemd-analyze security` (L2); `clamscan` z `--move` (L3); `sysctl.d`,
`modprobe.d`, AppArmor (L4); `/proc`, `lsof`, auditd, Bandit, Trivy (L5); journald, rsyslog, logrotate, SHA256SUMS
dla dowodów (L6); Lynis i lista kontrolna z oceną ryzyka (L7); Nmap NSE, ssh-audit, `sshd -T` (L8); nftables
z licznikami, logowaniem i limitami (L9); restic z timerem systemd (L10).

## 6. Realizacja wymagań

| Lp. | Wymaganie | Jak zostanie zrealizowane w SafeDrop |
|---|---|---|
| 1 | Opis systemu | niniejszy dokument, aktualizowany zgodnie z faktycznym wdrożeniem |
| 2 | Konta i grupy | grupy `sd-*`, konta testowe każdej roli, konta usługowe `nologin`, polityka haseł (`chage`), `sudoers.d` dla secadmin |
| 3 | Dostęp do plików | prawa standardowe + `setgid` + ACL (`setfacl`): reviewers czytają `clean/`, nie mają dostępu do `quarantine/`; test `sudo -u` dozwolony i zabroniony |
| 4 | Usługa systemowa | `safedrop-web.service` i `safedrop-scanner.service`: stan, start/stop/restart, autostart |
| 5 | Zbędne usługi i porty | `ss -tulpn` przed zmianami, trwałe wyłączenie zbędnych usług (np. `ModemManager`, `multipathd`), backend tylko na `127.0.0.1`, ponowna kontrola |
| 6 | Skanowanie plików | usługa `safedrop-scanner` uruchamia `clamscan -r -i --log` na `incoming/` (bez demona clamd, który zajmuje ponad 1 GB RAM); wykrycie próbki EICAR, odczyt raportu i kodu wyjścia (test sygnatur, a nie rzeczywista infekcja) |
| 7 | Kwarantanna | `quarantine/` z prawami 0700, automatyczne przeniesienie wykrytego pliku (`--move`); plik znika z `incoming/`, sumy SHA256 pozostałych plików bez zmian |
| 8 | Utwardzenie systemu | `/etc/sysctl.d/`: `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `fs.suid_dumpable=0`, `fs.protected_*`, `accept_redirects=0`, `rp_filter=1`, `tcp_syncookies=1`; `/etc/modprobe.d/`: `install usb-storage /bin/false` (serwer nie przyjmuje danych z nośników USB); pokazanie stanu i sposobu cofnięcia zmian |
| 9 | Izolacja programu | drop-in systemd dla aplikacji (`ProtectSystem=strict`, `ReadWritePaths=` tylko `incoming/`, `NoNewPrivileges`, `PrivateTmp`, `CapabilityBoundingSet=`, `RestrictAddressFamilies`, `MemoryMax`); `systemd-analyze security` przed i po; dodatkowo profil AppArmor dla skanera (najpierw w trybie complain, potem enforce); zapis poza dozwolonym katalogiem kończy się odmową, a upload dalej działa |
| 10 | Diagnostyka procesu | proces gunicorna: użytkownik, argumenty, `/proc/PID/{status,exe,fd}`, otwarte pliki i gniazda (`ps`, `lsof`, `ss -p`) |
| 11 | Analiza aplikacji | `bandit -r app/` i `trivy fs` dla zależności (wyniki w JSON); omówienie zgłoszenia, poprawka (np. aktualizacja zależności, `debug=False`, bezpieczna obsługa nazw plików) i ponowny skan |
| 12 | Dzienniki | logi usług w journald i osobny plik logu aplikacji przez rsyslog z logrotate; reguły auditd (zmiany konfiguracji, dostęp do `quarantine/`); wyszukiwanie po czasie (`--since/--until`), priorytecie i kluczu (`ausearch -k`) |
| 13 | Zdarzenie bezpieczeństwa | kontrolowane zdarzenia: seria nieudanych logowań SFTP z klienta i upload próbki EICAR; odtworzenie przebiegu z journald, auditd i logów zapory; dowody zabezpieczone sumami SHA256 |
| 14 | Audyt | Lynis (`audit system`) i lista kontrolna: konta z UID 0, `NOPASSWD`, pliki SUID/SGID, katalogi world-writable, nasłuchujące porty, sysctl, konfiguracja SSH, uprawnienia `/srv/safedrop`; co najmniej 3 potwierdzone niezgodności i 1 odrzucone podejrzenie, ocena ryzyka (prawdopodobieństwo × wpływ) |
| 15 | Ponowna kontrola | usunięcie wybranych niezgodności, porównanie wyniku audytu (w tym hardening index Lynis) przed i po, potwierdzenie, że usługa działa |
| 16 | Rozpoznanie SSH | z maszyny klienta: `nmap -sT -Pn -sV -p 22` ze skryptami NSE `ssh-hostkey`, `ssh-auth-methods` oraz `ssh-audit`; po stronie serwera `sshd -T`; wersja usługi, algorytmy, metody uwierzytelniania |
| 17 | Test dostępu | stan błędny: partner loguje się hasłem i dostaje shell poza swoim katalogiem; poprawka: `PasswordAuthentication no`, `PermitRootLogin no`, `MaxAuthTries`, `Match Group sd-partners` (`ForceCommand internal-sftp`, `ChrootDirectory`); ponowny test (negatywny i pozytywny) |
| 18 | Reguły zapory | nftables: `policy drop`, `ct state established,related accept`, `ct state invalid drop`; 443 dostępny, 22 tylko z sieci laboratoryjnej i z limitem prób (zbiór dynamiczny przeciw zgadywaniu haseł); ruch wychodzący konta `safedrop-web` zablokowany (`meta skuid`); test z klienta (`curl`, `nc`, `ssh`) |
| 19 | Kontrola ruchu | liczniki (`counter`) i logowanie reguł (`log prefix "SD-DROP "`); `nft -a list ruleset` i `journalctl -k` powiązane z próbami połączeń z klienta |
| 20 | Kopia zapasowa | restic uruchamiany timerem systemd: dane z `clean/` i konfiguracja (`/etc/safedrop`, unity systemd, nginx, sshd, nftables); hasło repozytorium w pliku 600; `snapshots`, `ls`, `check --read-data`, polityka retencji `forget --keep-daily 7 --keep-weekly 4` |
| 21 | Odtwarzanie | symulowane usunięcie danych, `restic restore`, porównanie zawartości (`diff -r`, `sha256sum`) i uprawnień oraz ACL (`getfacl`), pomiar czasu odtworzenia (RTO); usługa działa dalej |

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
