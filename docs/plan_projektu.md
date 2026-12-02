# SafeDrop – plan realizacji projektu

**Projekt zaliczeniowy:** Bezpieczeństwo systemów operacyjnych · **Autor:** Kacper Konarski
**Podstawa:** `docs/wymagania.md` (wersja z 26.11.2026) · **Opis systemu do akceptacji:** [`docs/opis_systemu.md`](opis_systemu.md)

## 1. Warunki zaliczenia, które wyznaczają priorytety

- Ocena zależy **wyłącznie od liczby wymagań spełnionych w całości** (21 → 5,0; 18–20 → 4,5; 16–17 → 4,0;
  14–15 → 3,5; 11–13 → 3,0). Realizacja częściowa niczego nie dodaje.
- **Do zaliczenia trzeba w pełni spełnić R1, R3, R4, R9, R18 i R21** (w tabeli oznaczone ★), a także co najmniej jedno
  wymaganie z każdego laboratorium L1–L10.
- Każdy test musi mieć **przypadek dozwolony i zabroniony**, wynik przed zmianą i po niej oraz wyjaśnienie.
  Na obronie prowadzący wybiera co najmniej dwa sprawdzenia, a ja wykonuję je sam na żywym systemie.
- Podstawowa polityka dostępu musi zostać zachowana w końcowej konfiguracji. Kontrolowane niezgodności
  (R15, R17) wprowadzam tylko na kopii lub migawce VM i po teście cofam.

## 2. Środowisko

| Element | Wybór |
|---|---|
| Wirtualizacja | UTM na macOS (Apple Silicon), sieć host-only odizolowana od gospodarza i innych urządzeń |
| Główna VM `safedrop-srv` | Ubuntu Server 26.04 LTS ARM64, 2 vCPU, 4 GB RAM, dysk 32 GB + osobny dysk 10 GB na `/backup` |
| Klient testowy `safedrop-client` | Ubuntu Desktop 26.04.1 LTS ARM64, 2 vCPU, 3 GB RAM, 30 GB: Nmap, ssh-audit, curl, sftp, nc |
| Usługi | nginx, Flask + gunicorn, SQLite, ClamAV (`clamscan` + `clamav-freshclam`), OpenSSH, nftables, AppArmor, journald/rsyslog/auditd, restic |
| Cofanie zmian | klon VM w UTM przed tygodniem 4 (hardening) i 5 (SSH, zapora) oraz przed testami odtwarzania |

## 3. Realizacja wymagań i plan testów

| R | Lab | Realizacja | Test pełnej realizacji (dowód) |
|---|---|---|---|
| 1★ | – | `docs/opis_systemu.md` ze schematem, aktualizowany do stanu faktycznego | opis zgodny z `systemctl`, `ss`, `getfacl`; co najmniej 2 zagrożenia powiązane z zabezpieczeniami |
| 2 | L1 | grupy `sd-reviewers`, `sd-secadmin`, `sd-partners`; konta usług `nologin`; `sudoers.d` dla secadmin; konta aplikacji osobno w bazie | `id`, `getent group`, `sudo -l -U`, `chage -l`; wskazanie konta usługi (`systemctl show -p User`) |
| 3★ | L1 | `/srv/safedrop`: właściciele, SGID, ACL (reviewers r-x tylko na `clean/`, domyślne ACL, maska) | `ls -l`, `stat`, `getfacl`; `sudo -u reviewer1 cat clean/x` → OK, `sudo -u reviewer1 ls quarantine/` → odmowa (testy z kont użytkowników, nie z roota) |
| 4★ | L2 | `safedrop-web.service` (autostart), `safedrop-scanner.path` (na żądanie), `safedrop-backup.timer`, nginx | `systemctl status/is-enabled/list-timers`; stop → start → restart `safedrop-web`, a po restarcie `curl -k https://…/health` i upload działa |
| 5 | L2 | stan bazowy zaraz po instalacji; trwałe wyłączenie zbędnych usług (np. `ModemManager`, `multipathd`, `udisks2`), gunicorn tylko na `127.0.0.1` | `ss -tulpn` i lista usług przed i po (zachowane pliki), `systemctl is-enabled` → `disabled`/`masked`, upload nadal działa |
| 6 | L3 | `clamscan -r -i --log` na `incoming/`, baza sygnatur z freshclam | `sigtool --info` / `clamscan --version` (wersja bazy); EICAR wykryty, czysty plik kontrolny bez zgłoszenia, kod wyjścia 1; interpretacja: test sygnatur ≠ infekcja |
| 7 | L3 | `quarantine/` 0700 `safedrop-scan:sd-secadmin`, `--move` | brak pliku w `incoming/`; `sudo -u reviewer1 ls quarantine/` → odmowa; `sha256sum -c` dla plików kontrolnych bez zmian |
| 8 | L4 | `/etc/sysctl.d/60-safedrop.conf` (`kptr_restrict=2`, `dmesg_restrict=1`, `fs.suid_dumpable=0`, `fs.protected_*`, `rp_filter`, `tcp_syncookies`, brak przekierowań ICMP); `/etc/modprobe.d/`: `install usb-storage /bin/false` | uzasadnienie zagrożeniem (wyciek adresów jądra po przejęciu aplikacji, SYN flood, dane z nośnika USB); `sysctl` wartości efektywnych, `modprobe -n -v usb-storage`; opisany sposób cofnięcia; upload działa |
| 9★ | L4 | drop-in `safedrop-web.service.d/hardening.conf`: `ProtectSystem=strict`, `ReadWritePaths=` tylko `incoming/` i bazy, `ProtectHome`, `PrivateTmp`, `NoNewPrivileges`, `CapabilityBoundingSet=`, `RestrictAddressFamilies`; profil AppArmor dla skanera | `systemd-analyze security` przed i po; operacja zabroniona **w kontekście procesu** (`nsenter -t <PID> -m` + `setpriv` jako `safedrop-web`) do ścieżki, na którą prawa DAC pozwalają → `Read-only file system`, czyli odmowa z mechanizmu, a nie z uprawnień; ta sama operacja bez sandboxa się udaje; wpis `apparmor="DENIED"` w logu; upload działa |
| 10 | L5 | proces gunicorna | `systemctl show -p MainPID`, `ps -o pid,user,args`, `/proc/PID/{status,exe,fd}`, `lsof -p`, `ss -ltnp`; wyjaśnienie: gniazdo 127.0.0.1:8000, otwarty plik bazy |
| 11 | L5 | `bandit -r app/`, `trivy fs` dla `requirements.txt` (raporty JSON) | wskazanie zgłoszenia (np. przestarzała zależność, `debug=True`, niebezpieczna nazwa pliku), poprawka, ponowny skan, aplikacja działa; jeśli brak zgłoszeń, ta sama procedura na powiązanej próbce testowej |
| 12 | L6 | journald dla usług, osobny log aplikacji przez rsyslog z logrotate, reguły auditd (`-w /etc/safedrop`, dostęp do `quarantine/`) | wygenerowanie zdarzenia, `journalctl -u safedrop-web --since … --until …`, `-p warning`, `ausearch -k … -i` |
| 13 | L6 | zdarzenia: seria nieudanych logowań SFTP z klienta i upload EICAR | z logów: czas, źródło (IP klienta, konto, proces), rezultat; opis przebiegu zgodny z wpisami; sumy SHA256 zebranych logów |
| 14 | L7 | polityka audytu (`docs/polityka_audytu.md`) i Lynis | co najmniej po jednej kontroli: konta (UID 0, `NOPASSWD`), dostęp do danych (ACL, world-writable, SUID), usługi (nasłuchy, autostart), zabezpieczenia (sysctl, sandbox, zapora); dla każdej stan oczekiwany i faktyczny, dowód, zgodność, ryzyko |
| 15 | L7 | usunięcie niezgodności z audytu (albo kontrolowanej, w kopii VM) | ta sama kontrola przed i po, test funkcjonalny |
| 16 | L8 | rozpoznanie z klienta | `nmap -sT -Pn -sV -p22 --script ssh-hostkey,ssh-auth-methods`, `ssh-audit`, po stronie serwera `sshd -T`; znaczenie dla dostępu administracyjnego i partnerów |
| 17 | L8 | kontrolowana nieprawidłowość (na kopii VM): partner loguje się hasłem i dostaje shell poza chroot → poprawka `sshd_config.d/` (`PasswordAuthentication no`, `PermitRootLogin no`, `MaxAuthTries`, `Match Group sd-partners` + `ForceCommand internal-sftp` + `ChrootDirectory`) | test przed: dostęp niedozwolony działa; po: jest blokowany, a partner z kluczem nadal wgrywa przez SFTP, admin nadal loguje się przez SSH |
| 18★ | L9 | `/etc/nftables.conf`: `policy drop`, `ct state established,related accept`, `invalid drop`, 443 dla wszystkich, 22 z sieci lab z limitem, ruch wychodzący `safedrop-web` zablokowany (`meta skuid`) | z klienta: `curl` 443 → OK, `nc` do 8000 i innych portów → odrzucone; wykazanie, że usługa działa lokalnie (`curl 127.0.0.1:8000`), a blokada wynika z reguły; `nft -f /etc/nftables.conf` przeładowuje politykę |
| 19 | L9 | reguły z `counter` i `log prefix "SD-…"` | liczniki przed próbami i po nich (`nft -a list ruleset`), wpisy `journalctl -k`, przypisanie przyjęcia i odrzucenia do konkretnych reguł (po handle), odróżnienie od innego ruchu |
| 20 | L10 | `safedrop-backup.service` + timer: `sqlite3 .backup` (spójny eksport bazy), `getfacl -R` (metadane ACL), restic do `/backup/restic` (0700, poza danymi) | `restic snapshots/ls/check --read-data`, odczyt pliku z kopii, `ls -ld /backup` (dostęp tylko dla uprawnionych) |
| 21★ | L10 | kontrolowana utrata `clean/` i bazy | `restic restore`, `setfacl --restore`; porównanie `sha256sum`, `diff -r`, `getfacl` przed i po; aplikacja ponownie wyświetla odzyskane pliki z bazy; pomiar czasu odtworzenia (RTO) |

## 4. Elementy wyróżniające projekt

Elementy wyróżniające nie są dodatkowymi wymaganiami. Każdy z nich wzmacnia dowody kilku wymagań
i opiera się na mechanizmach systemu operacyjnego, a nie wyłącznie na kodzie aplikacji.

### 4.1. Dziennik przyjęć z łańcuchem skrótów i podpisane pokwitowania

| Składnik | Realizacja | Mechanizm OS / wymaganie |
|---|---|---|
| `ledger.jsonl` | jeden wpis JSON na zdarzenie (`seq`, czas, zdarzenie, konto, IP, SHA-256 pliku, `prev_hash`, `entry_hash`); zapisują go aplikacja i skaner | `chattr +a` (tylko dopisywanie, nawet dla właściciela), auditd obserwuje `chattr` i plik → R12, R14 |
| pokwitowanie | JSON podpisany Ed25519 (biblioteka `cryptography`), do pobrania przez partnera; klucz publiczny pod `/pubkey` | klucz 0400 root, przekazywany usłudze przez systemd `LoadCredential=`, więc konto `safedrop-web` nie czyta pliku klucza bezpośrednio → R9; zależność `cryptography` w skanie Trivy → R11 |
| zakotwiczenie | timer zapisuje codziennie ostatni `entry_hash` do journald i do kopii | wykrywa nawet przepisanie całego łańcucha → R4, R12 |
| `safedrop-verify` | `ledger`: sprawdza łańcuch i wskazuje pierwszy zmieniony wpis; `receipt`: sprawdza podpis i plik; `restore`: porównuje `clean/` po odtworzeniu ze skrótami z łańcucha | dowód integralności → R13, R14, R21 |

Demonstracja na obronie (na kopii VM): root zdejmuje `chattr +a` i podmienia wpis → `safedrop-verify ledger`
wskazuje numer wpisu, auditd pokazuje, kto i kiedy zmienił atrybut, a pokwitowanie partnera nadal dowodzi
oryginalnego skrótu.

### 4.2. Pliki-pułapki (honeyfiles)

- Pliki z wiarygodnymi, fałszywymi danymi: `clean/_archiwum/hasla_partnerow.xlsx` (widoczny dla `sd-reviewers`,
  przynęta na ciekawskiego pracownika) i `/etc/safedrop/backup_credentials.txt`.
- Reguła auditd: `-a always,exit -F path=… -F perm=rwa -F auid>=1000 -F auid!=unset -k honeyfile`. Filtr `auid`
  pomija skaner i kopię zapasową uruchamiane przez systemd, czyli eliminuje fałszywe alarmy.
- `safedrop-honeywatch.timer` co minutę wywołuje `ausearch -k honeyfile --checkpoint` i przy nowym trafieniu
  zapisuje `logger -p auth.crit "SAFEDROP HONEYFILE …"` z kontem, procesem i czasem.
- Dowód: kontrolowane otwarcie pułapki z konta `reviewer1` → alarm → odtworzenie przebiegu z auditd (R13);
  odczyt przez skaner i restic nie generuje alarmu (R12, R14).

## 5. Harmonogram

| Tydzień | Termin | Zakres prac | Wymagania |
|---|---|---|---|
| 0 | 26–29.11.2026 | opis systemu do akceptacji, repozytorium, dokumentacja | 1 (wstępnie) |
| 1 | 30.11–06.12 | instalacja VM i sieci, **zapis stanu bazowego** (procesy, porty, usługi), uruchomienie logowania, kopia robocza `/etc`, konta, grupy, prawa, ACL | 2, 3, 5 (przed) |
| 2 | 07–13.12 | aplikacja Flask z SQLite i kontami aplikacji, nginx z TLS, unity systemd, ograniczenie usług, diagnostyka procesu | 4, 5, 10 |
| 3 | 14–20.12 | ClamAV, `safedrop-scanner.path`, kwarantanna, dzienniki (rsyslog, auditd), zdarzenie bezpieczeństwa; **dziennik przyjęć z łańcuchem i `chattr +a`, pliki-pułapki** | 6, 7, 12, 13 |
| 4 | 21.12–03.01 | sysctl i moduły, sandboxing systemd i AppArmor, **podpisane pokwitowania z `LoadCredential=`**, Bandit i Trivy (okres świąteczny, tydzień buforowy) | 8, 9, 11 |
| 5 | 04–10.01.2027 | SFTP z chroot, Nmap i ssh-audit, kontrolowana nieprawidłowość i poprawka, nftables z licznikami i logami | 16, 17, 18, 19 |
| 6 | 11–17.01 | polityka audytu, Lynis, poprawki, kopia i odtwarzanie, **`safedrop-verify restore`**, końcowa kontrola usług, sprawozdanie PDF, archiwum ZIP, **oddanie** | 14, 15, 20, 21 |
| 7 | do ostatnich zajęć | próba obrony: każdy test z `evidence/` wykonany na żywo; środowisko utrzymane do końca obrony | – |

## 6. Dokumentowanie i oddanie

- Na bieżąco: `evidence/RXX/` zawiera `polecenia.md` (polecenia w kolejności wykonania, przygotowanie stanu
  początkowego, wynik oczekiwany i uzyskany, interpretacja, status) oraz pliki z wynikami przed i po.
- `config/etc/…` odwzorowuje docelowe ścieżki zmienionych plików, `app/` zawiera kod i `requirements.txt`.
- W sprawozdaniu: dystrybucja i wersja, pakiety z wersjami, sposób uruchomienia usług i przygotowania testów.
- Oddanie: jedno archiwum ZIP (sprawozdanie PDF, konfiguracja, kod, skrypty, dane testowe, wyniki),
  najpóźniej 7 dni przed ostatnimi zajęciami. Bez haseł, kluczy prywatnych, `/etc/shadow` i danych osobowych.
- Przed oddaniem: ponowne sprawdzenie głównej usługi i kluczowych zabezpieczeń w końcowej konfiguracji.
