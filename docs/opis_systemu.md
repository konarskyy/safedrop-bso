# SafeDrop – opis planowanego systemu (do akceptacji)

**Przedmiot:** Bezpieczeństwo systemów operacyjnych · **Autor:** Kacper Konarski
**Nawiązanie:** temat 4 „Punkt przyjmowania plików” (Flask, ClamAV), rozszerzony o dostęp SFTP

**Przeznaczenie i funkcje.** SafeDrop przyjmuje pliki od zewnętrznych partnerów firmy (faktury, raporty CSV,
dokumenty). Partner wgrywa plik przez stronę HTTPS albo przez SFTP. Plik trafia do strefy przyjęć i jest
automatycznie skanowany ClamAV-em. Plik czysty jest udostępniany pracownikom do odczytu, a podejrzany trafia do
kwarantanny, którą obsługuje wyłącznie administrator bezpieczeństwa. Aplikacja zapisuje metadane każdego pliku
w bazie SQLite: kto wgrał plik, kiedy, sumę SHA-256 i status.

**Element wyróżniający: odporny na manipulację dziennik przyjęć i pliki-pułapki.**
- Każde zdarzenie (przyjęcie, wynik skanu, kwarantanna) trafia do dziennika `ledger.jsonl`, w którym każdy wpis
  zawiera skrót SHA-256 poprzedniego. Plik ma atrybut `chattr +a`, więc można do niego tylko dopisywać.
- Partner otrzymuje **pokwitowanie podpisane kluczem Ed25519** (plik, skrót, czas, wynik skanu). Dzięki temu
  może udowodnić dostarczenie pliku, a firma, że plik nie został podmieniony.
- Narzędzie `safedrop-verify` wskazuje miejsce przerwania łańcucha, sprawdza pokwitowania oraz zgodność
  danych odtworzonych z kopii.
- Atrakcyjnie nazwane **pliki-pułapki** (np. `hasla_partnerow.xlsx`) są obserwowane przez auditd. Każdy dostęp
  do nich z konta użytkownika generuje alarm krytyczny, co pozwala wykryć nadużycie uprawnień przez osobę z wewnątrz.

```mermaid
flowchart LR
  subgraph K["Klient testowy (VM, Ubuntu Desktop 26.04)"]
    P[partner – przeglądarka / sftp]
    A[admin – ssh]
    T[Nmap, ssh-audit, curl]
  end
  subgraph S["safedrop-srv – Ubuntu Server 26.04 LTS ARM64 (UTM)"]
    FW[nftables]
    N[nginx :443]
    W["safedrop-web<br/>Flask + gunicorn 127.0.0.1:8000"]
    DB[(SQLite: metadane,<br/>konta aplikacji)]
    SSH[OpenSSH :22<br/>SFTP chroot / admin]
    SC["safedrop-scanner<br/>(.path + clamscan)"]
    I[/incoming/]
    C[/clean/]
    Q[/quarantine/]
    L[journald · rsyslog · auditd]
    B[(restic – /backup)]
  end
  P -- HTTPS --> FW --> N --> W --> I
  P -- SFTP --> FW --> SSH --> I
  A -- SSH --> FW
  W --- DB
  W & SC -- zdarzenia --> LG[("ledger.jsonl<br/>łańcuch SHA-256, chattr +a")]
  W -. podpisane pokwitowanie Ed25519 .-> P
  I --> SC
  SC -- czysty --> C
  SC -- EICAR / zagrożenie --> Q
  C -. odczyt przez ACL .-> R[pracownicy sd-reviewers]
  S -. logi .-> L
  C & DB -. kopia .-> B
```

**Role i konta.**
- *Konta systemowe:*
  - `sd-reviewers`: pracownicy, tylko odczyt `clean/` (ACL);
  - `sd-secadmin`: administrator bezpieczeństwa, dostęp do kwarantanny i logów, SSH tylko z kluczem, `sudo` ograniczone do usług SafeDrop;
  - `sd-partners`: partnerzy korzystający z SFTP, tylko zapis do swojego katalogu w chroot, bez shella;
  - konta usług `safedrop-web` i `safedrop-scan`: `nologin`, każde ma dostęp tylko do potrzebnych katalogów.
- *Konta aplikacji* (w bazie SafeDrop, nie w `/etc/passwd`):
  - `partner`: wgrywa pliki i widzi tylko status własnych plików;
  - `reviewer`: przegląda listę plików czystych.

**Dane chronione.**
- Pliki partnerów w `/srv/safedrop/{incoming,clean,quarantine}`.
- Baza `/var/lib/safedrop/safedrop.db` (metadane i skróty haseł kont aplikacji) oraz dziennik przyjęć
  `/var/lib/safedrop/ledger.jsonl`.
- Klucz prywatny do podpisywania pokwitowań (`/etc/safedrop/keys/`, przekazywany usłudze przez `LoadCredential=`).
- Konfiguracja `/etc/safedrop`, klucze SSH i certyfikat TLS.
- Dzienniki zdarzeń.

**Usługi i zależności.**
- `nftables` → `nginx` → `safedrop-web` (zależy od bazy SQLite i katalogu `incoming/`).
- `safedrop-scanner.path` uruchamia `safedrop-scanner.service`, gdy w `incoming/` pojawi się nowy plik. Skaner korzysta z ClamAV, a bazę sygnatur aktualizuje `clamav-freshclam`.
- `ssh` obsługuje SFTP partnerów i dostęp administracyjny.
- `safedrop-backup.timer` uruchamia kopię restic.

**Najważniejsze zagrożenia i powiązane zabezpieczenia.**

| Zagrożenie | Zabezpieczenie (wymaganie) |
|---|---|
| złośliwy plik przekazany pracownikom | automatyczny skan ClamAV i kwarantanna 0700 (R6, R7) |
| partner odczytuje albo nadpisuje pliki innych | prawa, SGID i ACL; SFTP w chroot, bez shella, tylko klucze (R3, R17) |
| przejęcie procesu aplikacji web (np. path traversal) | konto `nologin`, sandboxing systemd i AppArmor, analiza Bandit/Trivy (R9, R11) |
| zgadywanie haseł SSH, dostęp do portów wewnętrznych | nftables: tylko 443 i 22 (22 z limitem prób, tylko z sieci laboratoryjnej), port 8000 niedostępny z zewnątrz (R18, R19) |
| utrata lub uszkodzenie danych | restic, eksport SQLite, zapis ACL, test odtworzenia (R20, R21) |
| spór o dostarczenie pliku, podmiana pliku lub zatarcie śladów w logach | łańcuch skrótów w `ledger.jsonl` z `chattr +a`, podpisane pokwitowania, `safedrop-verify` (R12–R14, R21) |
| nadużycie uprawnień przez pracownika lub intruza z dostępem do konta | pliki-pułapki pod nadzorem auditd, alarm w journald (R12, R13) |

**Zasady dostępu i potrzebne połączenia.**
- Klient → 443/tcp (HTTPS): partnerzy i pracownicy.
- Sieć laboratoryjna → 22/tcp: administrator przez SSH, partnerzy przez SFTP.
- Port 8000 tylko lokalnie, od nginx do aplikacji.
- Ruch wychodzący: aktualizacja sygnatur i pakietów. Konto `safedrop-web` nie może otwierać połączeń wychodzących.
- Pozostały ruch przychodzący jest odrzucany.

**Co odzyskać po awarii.**
- Katalog `clean/` (z ACL), bazę SQLite (eksport `.backup`) i dziennik `ledger.jsonl`. Po odtworzeniu
  `safedrop-verify` potwierdza zgodność plików ze skrótami zapisanymi w łańcuchu.
- Konfigurację: `/etc/safedrop`, unity systemd, nginx, `sshd_config.d`, `nftables.conf`.
- Kopia trafia do `/backup/restic`, poza katalogiem danych, z dostępem tylko dla roota i `sd-secadmin`.

**Środowisko.**
- UTM na macOS (Apple Silicon): główna VM `safedrop-srv` i VM kliencka do testów sieciowych, w izolowanej sieci host-only.
- Dane są syntetyczne. Do testów wykrywania służy wyłącznie próbka EICAR.
- Przed zmianami wpływającymi na dostępność systemu VM jest klonowana albo robiona jest jej migawka.
