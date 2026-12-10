# Tydzień 3 – skanowanie, kwarantanna, dzienniki i ślad zdarzeń (R6, R7, R12, R13)

**Wymagania:** R6 (skanowanie plików), R7 (kwarantanna), R12 (rejestrowanie zdarzeń), R13 (zdarzenie bezpieczeństwa)
· żadne z nich nie jest ★, ale R4 (★) zyskuje dodatkowy dowód: uruchamianie usługi „na żądanie” przez `.path`
**Elementy wyróżniające:** dziennik przyjęć z łańcuchem skrótów i `chattr +a` (X1), pliki-pułapki (X2)
**Laboratoria:** L3 (ClamAV, kwarantanna), L6 (dzienniki)
**Czas:** ok. 4–5 godzin · **Maszyny:** `safedrop-srv`, `safedrop-client`, Mac

Oznaczenia miejsca wykonania poleceń:
**[MAC]** – Terminal na Macu, w katalogu repozytorium · **[SRV]** – serwer (`ssh safedrop-srv`) · **[KLIENT]** – terminal lub przeglądarka w `safedrop-client`

---

## 1. Cel

Po tym tygodniu każdy plik wysłany przez partnera jest **automatycznie skanowany** i trafia albo do `clean/`
(widoczny dla recenzenta), albo do `quarantine/` (dostępnej tylko dla `sd-secadmin`). Każde zdarzenie zostawia
ślad w trzech miejscach: w dzienniku systemowym, w bazie i w **dzienniku przyjęć z łańcuchem skrótów**.

```
przeglądarka ──HTTPS──► nginx ──► safedrop-web ──► staging/ ──(rename)──► incoming/
                                       │                                    │ DirectoryNotEmpty=
                                       │ wpis UPLOAD                        ▼
                                       ▼                          safedrop-scanner.path
                              /var/lib/safedrop/ledger.jsonl  ◄──  safedrop-scanner.service (safedrop-scan)
                              (chattr +a, łańcuch skrótów)           │  clamdscan - (strumień do clamd)
                                       ▲                             ├─ czysty ──────────► clean/       (sd-reviewers)
                                       └──── wpis SCAN_* ────────────┴─ wykryty/błąd ────► quarantine/  (sd-secadmin)
```

Kryteria z `docs/wymagania.md`, do których zbierasz dowody:

| Wymaganie | Kryterium (skrót) | Dowód |
|---|---|---|
| **R6** | skanowany zasób i baza sygnatur; **wykrycie EICAR**, czysty plik bez zgłoszenia, skan bez błędów; odróżnienie wykrycia próbki od rzeczywistej infekcji | `R06_skan.txt`, `R06_clamd.txt` |
| **R7** | próbka w katalogu kwarantanny, **brak pliku w miejscu źródłowym**, odmowa dla nieuprawnionego konta, pliki kontrolne bez zmian | `R07_kwarantanna.txt` |
| **R12** | źródło logów usługi i sposób ich pozyskiwania; wygenerowane zdarzenie odnalezione przez filtr czasu i usługi | `R12_dzienniki.txt` |
| **R13** | kontrolowane zdarzenie; w logach czas, źródło (konto, proces, klient) i rezultat; opis zgodny z wpisami | `R13_zdarzenie.txt`, `R13_przebieg.md` |
| X1 | łańcuch skrótów wykrywa zmianę wpisu; `chattr +a` blokuje nawet roota; zdjęcie atrybutu widać w auditd | `X1_ledger.txt` |
| X2 | otwarcie pliku-pułapki daje alarm z kontem, które się zalogowało; usługi systemowe nie dają fałszywych alarmów | `X2_honeyfile.txt` |

## 2. Minimum teorii

**ClamAV.** `clamscan` to samodzielny program: przy każdym uruchomieniu wczytuje całą bazę sygnatur do pamięci
(ok. 1 GB, kilkanaście sekund) i skanuje wskazane pliki. `clamd` to demon, który trzyma bazę w pamięci i przyjmuje
pliki przez gniazdo; `clamdscan` jest jego lekkim klientem. Dla jednorazowego skanu całego drzewa wygodny jest
`clamscan`, dla skanowania każdego uploadu – `clamd`. **Sygnatury** aktualizuje `freshclam` (usługa
`clamav-freshclam`). Kody wyjścia obu programów: **0** nic nie znaleziono, **1** znaleziono, **2** błąd
(np. brak bazy, niedostępny `clamd`). Ten trzeci kod jest ważny: „błąd” to nie „czysto”.

**EICAR** to 68-znakowy tekst, który każdy program antywirusowy ma wykrywać **z definicji**. Nie jest szkodliwy.
Jego wykrycie dowodzi, że silnik i sygnatury działają, a **nie** że system jest zainfekowany.
Odwrotnie: czysty wynik skanu nie dowodzi braku złośliwego oprogramowania, tylko braku znanych sygnatur.
(Plik EICAR składamy z dwóch fragmentów, żeby nie wykrył go antywirus na Macu ani w edytorze.)

**Jednostka `.path`.** `safedrop-scanner.path` obserwuje katalog (`DirectoryNotEmpty=`) i uruchamia
`safedrop-scanner.service`, gdy pojawi się w nim cokolwiek (pliki zaczynające się od kropki są ignorowane).
To trzeci sposób uruchamiania usług obok autostartu i timera, o których mówi kryterium R4.
Usługa typu `oneshot` kończy pracę po opróżnieniu katalogu, a jednostka `.path` uruchomi ją ponownie przy
następnym pliku.

**Łańcuch skrótów.** Każdy wpis dziennika zawiera `prev_hash` (skrót poprzedniego wpisu) i `entry_hash`
(skrót własnej treści razem z `prev_hash`). Zmiana jednego pola zmienia skrót wpisu. Żeby ukryć zmianę,
atakujący musiałby przeliczyć skróty **wszystkich następnych** wpisów, bo każdy zawiera skrót poprzedniego.
`safedrop-verify ledger` przelicza całość i wskazuje pierwszy wpis, który się nie zgadza.

**`chattr +a`.** Atrybut *append-only* na poziomie systemu plików: plik można tylko dopisywać. Nie da się go
obciąć, nadpisać, usunąć ani zmienić jego nazwy, **także jako root**, dopóki ktoś nie zdejmie atrybutu
(`chattr -a`, wymaga uprawnienia `CAP_LINUX_IMMUTABLE`). Zdjęcie atrybutu jest możliwe, ale **zostawia ślad** w auditd
(reguła na uruchomienie `chattr`). Prawa dostępu (`rw-`) chronią przed innymi kontami; `+a` chroni przed
właścicielem i rootem, o ile zostanie zauważone zdjęcie atrybutu.

**`auid` (audit loginuid).** Kernel zapisuje przy logowaniu, **kto się zalogował** (UID konta), i przekazuje to
wszystkim procesom potomnym. `sudo`, `su` i `runuser` zmieniają `uid`, ale **nie zmieniają `auid`**. Dlatego wpis
audytu „reviewer1 otworzył plik-pułapkę” ma `auid=1000` (`sdadmin`), czyli wiemy, kto naprawdę siedział przy
terminalu. Usługi startowane przez systemd nie mają loginuid: `auid` = `unset` (4294967295). Filtr
`auid>=1000 auid!=unset` wycina więc skaner, kopię zapasową i inne usługi: zostają tylko działania ludzi.

**journald a rsyslog.** `journald` zbiera stdout/stderr usług i komunikaty syslog w binarnym, indeksowanym dzienniku
(u nas trwałym), który czytasz przez `journalctl` (filtry: `-u`, `-t`, `-p`, `--since`). `rsyslog` to klasyczny
demon tekstowy: przepisuje wybrane wpisy do plików w `/var/log` i pozwala nadać im prawa (ACL), rotację i kopię.
Używamy obu: journald jest źródłem, a rsyslog zapisuje kopię `/var/log/safedrop/safedrop.log` czytelną dla
`sd-secadmin`.

## 3. Przygotowanie

**[MAC]** Uruchom serwer `safedrop-srv` (**nie** `safedrop-srv-czysty`) i zaloguj się: `ssh safedrop-srv`.

Funkcja `dowod` z tygodnia 2 powinna już być w `~/.bashrc`. Sprawdź: `type dowod`. Jeśli jej brak:

**[SRV]**
```bash
cat >> ~/.bashrc <<'EOF'

# dowod PLIK polecenie... -> dopisuje "### data $ polecenie" i wynik do ~/evidence/PLIK
dowod() { local p=~/evidence/$1; shift; { echo; echo "### $(date -Is) \$ $*"; "$@"; } 2>&1 | tee -a "$p"; }
EOF
source ~/.bashrc
mkdir -p ~/evidence
```

> ⚠️ Pamiętaj: `|`, `&&`, `||`, `>` i `<` w poleceniu dla `dowod` muszą być w `sh -c '...'`. Polecenia wymagające roota
> piszesz w środku jako `sudo ...`. Nie używaj `dowod` ani `| tee` przy `apt install`.

Wyślij aktualną wersję repozytorium na serwer (nowy kod aplikacji, jednostki systemd, skrypty):

**[MAC]**
```bash
rsync -a --delete app/ safedrop-srv:safedrop/app/
rsync -a --delete config/ safedrop-srv:safedrop/config/
rsync -a --delete scripts/ safedrop-srv:safedrop/scripts/
```

**[SRV]** Sprawdź, że pliki dotarły: `ls ~/safedrop/config/etc/systemd/system ~/safedrop/scripts/sbin`.

## 4. R6 – ClamAV i ręczny skan

Na razie instalujemy **tylko** `clamav` (program `clamscan`, `freshclam`, `sigtool`). Demona `clamav-daemon`
dodamy w p. 6.

**[SRV]**
```bash
sudo apt install -y clamav
```

Pakiet uruchamia usługę `clamav-freshclam`, która pobiera bazę sygnatur do `/var/lib/clamav`. Poczekaj na pobranie:

```bash
systemctl status clamav-freshclam --no-pager
sudo journalctl -u clamav-freshclam -n 20 --no-pager
ls -l /var/lib/clamav
```

**Oczekiwany wynik:** w `/var/lib/clamav` są pliki `main.c?d`, `daily.c?d` i `bytecode.c?d` (`.cvd` – pierwsze
pobranie, `.cld` – po aktualizacji przyrostowej). W dzienniku widać pobieranie lub komunikat, że baza jest aktualna.
Jeśli plików brak, odczekaj minutę i ponów; w razie potrzeby `sudo systemctl restart clamav-freshclam`.
Bez bazy `clamscan` kończy się kodem **2** („No supported database files found”).

### 4.1. Wersja programu i baza sygnatur

```bash
dowod R06_skan.txt clamscan --version
dowod R06_skan.txt sh -c 'sigtool --info /var/lib/clamav/daily.c*d'
dowod R06_skan.txt ls -l /var/lib/clamav
dowod R06_skan.txt free -h
```

`sigtool --info` pokazuje m.in. wersję bazy, datę budowy i liczbę sygnatur: to jest „wskazana baza sygnatur”
z kryterium R6. `free -h` zapisz **przed** skanem: `clamscan` ładuje całą bazę do pamięci (ok. 1 GB z 4 GB).

### 4.2. Pliki testowe: EICAR i czysty plik kontrolny

Plik EICAR składamy z dwóch części, żeby w repozytorium ani w historii poleceń nie leżał gotowy ciąg
(dlatego też `eicar*` jest w `.gitignore`).

```bash
mkdir -p ~/r6
P='X5O!P%@AP[4\PZX54(P^)7CC)7}$'
printf '%s%s\n' "$P" 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > ~/r6/eicar.txt
printf 'zwykly plik kontrolny, bez zadnej sygnatury\n' > ~/r6/kontrolny.txt
dowod R06_skan.txt ls -l ~/r6
```

Wrzucamy kopię EICAR do `incoming/`, tak jak zrobiłby to upload. Skanera jeszcze nie ma, więc plik tam zostanie:

```bash
sudo install -o safedrop-web -g safedrop-scan -m 0640 ~/r6/eicar.txt /srv/safedrop/incoming/eicar_test.txt
```

### 4.3. Skan

```bash
dowod R06_skan.txt sh -c 'sudo clamscan -r -i --log=/root/r6_clamscan.log /srv/safedrop ~/r6; echo "kod wyjścia: $?"'
```

**Oczekiwany wynik:** w liście są dokładnie dwa trafienia, `/srv/safedrop/incoming/eicar_test.txt` i
`/home/sdadmin/r6/eicar.txt`, każde z nazwą sygnatury i `FOUND` (nazwa zależy od wersji bazy, np. `Eicar-Signature`
albo `Win.Test.EICAR_HDB-1`; zapisz ją). W podsumowaniu (`SCAN SUMMARY`): `Infected files: 2`, w `Known viruses`
liczba sygnatur z bazy, a `kod wyjścia: 1`. Pliki `clean/faktura_2026_001.csv`, `clean/raport_q4.txt` i
`kontrolny.txt` **nie** są wymienione (przełącznik `-i` wypisuje tylko zainfekowane).

Skan samego pliku kontrolnego (kod **0**) i zapis dziennika skanu:

```bash
dowod R06_skan.txt sh -c 'sudo clamscan -i ~/r6/kontrolny.txt; echo "kod wyjścia: $?"'
dowod R06_skan.txt sudo cat /root/r6_clamscan.log
dowod R06_skan.txt free -h
```

Kopię `~/r6/eicar.txt` zostawiamy do testu `clamd` w p. 6 i usuwamy tam.

**Interpretacja do sprawozdania (R6):** wykrycie EICAR dowodzi, że silnik i baza sygnatur działają. To plik
testowy, nie złośliwe oprogramowanie, więc „wykrycie” nie oznacza infekcji systemu. Kod 0 dla pliku kontrolnego
oznacza „brak znanych sygnatur”, a nie „na pewno bezpieczny”. Skan zakończył się kodem 1 (znaleziono), a nie 2,
więc wynik jest wiarygodny (brak błędów uniemożliwiających ocenę).

> ❓ Czym różni się kod wyjścia 1 od 2 i dlaczego system, który dla kodu 2 uznałby plik za czysty, byłby błędnie
> zaprojektowany?

## 5. Wdrożenie nowej wersji aplikacji

Zmiany w aplikacji względem tygodnia 2:

- upload zapisuje plik najpierw w **`staging/`**, rejestruje go w bazie i w dzienniku, dopiero potem **`rename`** do `incoming/`,
- aplikacja dopisuje wpis `UPLOAD` do dziennika z łańcuchem skrótów,
- jednostka `safedrop-web.service` dostaje `SyslogIdentifier=safedrop-web`.

> **Dlaczego `staging/`?** Skaner uruchamia się, gdy w `incoming/` pojawi się plik (`DirectoryNotEmpty=`).
> Gdyby aplikacja zapisywała plik wprost do `incoming/`, skaner startowałby w trakcie transferu i zeskanowałby
> **niekompletny** plik, który nie ma jeszcze wiersza w bazie. Dlatego plik powstaje w `staging/`, a `rename` w obrębie
> jednego systemu plików jest **atomowy**: do `incoming/` trafia wyłącznie kompletny plik, którego wiersz w bazie
> i wpis w dzienniku już istnieją (commit poprzedza `rename`). `rename` zachowuje właściciela, tryb i grupę pliku:
> plik ma grupę `safedrop-scan` (bit setgid na `staging/`) i tryb `0640`, dlatego skaner go odczyta.

### 5.1. Katalog staging i plik dziennika

**[SRV]**
```bash
sudo install -d -o safedrop-web -g safedrop-scan -m 2750 /srv/safedrop/staging
dowod X1_ledger.txt ls -ld /srv/safedrop/staging /srv/safedrop/incoming
```

Plik dziennika tworzy **root**. Aplikacja i skaner tylko dopisują do istniejącego pliku (kod celowo nie używa
`O_CREAT`, więc brak pliku to głośny błąd, a nie ciche utworzenie nowego łańcucha).

```bash
sudo install -o safedrop-web -g safedrop-scan -m 0660 /dev/null /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt sudo getfacl -p /var/lib/safedrop/ledger.jsonl
```

> ⚠️ **Maska ACL – ta sama pułapka co z bazą w tygodniu 2.** Skaner (`safedrop-scan`) dopisuje do dziennika
> jako *named user* z domyślnego ACL katalogu (`user:safedrop-scan:rw-`). Jego uprawnienia ogranicza maska. Wymagane:
> `mask::rw-` i brak dopisku `#effective:r--` przy `user:safedrop-scan`. Gdy widzisz `r--`:
> `sudo chmod 0660 /var/lib/safedrop/ledger.jsonl` (przy pliku z ACL `chmod` ustawia **maskę**) i sprawdź ponownie.

Dopiero teraz ustaw atrybut tylko-do-dopisywania i sprawdź go:

```bash
sudo chattr +a /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt lsattr /var/lib/safedrop/ledger.jsonl
```

**Oczekiwany wynik:** `lsattr` pokazuje flagę `a`, np. `-----a---------------`. (`chattr +a` działa na ext4, xfs i btrfs;
system plików sprawdzisz przez `findmnt -no FSTYPE /var/lib`.)

### 5.2. Nowe zmienne środowiskowe

Dopisujemy trzy zmienne do `safedrop.env` (sekretu nie wypisujemy na ekran):

```bash
sudo tee -a /etc/safedrop/safedrop.env > /dev/null <<'EOF'
SAFEDROP_STAGING=/srv/safedrop/staging
SAFEDROP_QUARANTINE=/srv/safedrop/quarantine
SAFEDROP_LEDGER=/var/lib/safedrop/ledger.jsonl
EOF
sudo grep -v SECRET_KEY /etc/safedrop/safedrop.env
sudo grep -c '^SAFEDROP_' /etc/safedrop/safedrop.env
```

**Oczekiwany wynik:** 8 linii `SAFEDROP_*` (klucz + 7 zmiennych), każda w osobnej linii. Jeśli ostatnia stara linia
nie kończyła się znakiem nowej linii, pierwsza dopisana skleiłaby się z nią – wtedy popraw plik przez `sudoedit`.

### 5.3. Kod i jednostka

```bash
sudo rsync -a --delete --chown=root:root --chmod=D755,F644 ~/safedrop/app/ /opt/safedrop/app/
sudo install -m 0644 ~/safedrop/config/etc/systemd/system/safedrop-web.service /etc/systemd/system/safedrop-web.service
sudo systemd-analyze verify /etc/systemd/system/safedrop-web.service
sudo systemctl daemon-reload
sudo systemctl restart safedrop-web.service
sleep 2
dowod R04_usluga.txt curl -sk https://127.0.0.1/health
```

Zależności (`requirements.txt`) się nie zmieniły, więc `venv` zostaje bez zmian. Katalog `app/tests/` też
trafia na serwer, co nie szkodzi.

### 5.4. Test: upload z klienta

**[KLIENT]** W przeglądarce zaloguj się jako `alfa` i wgraj mały plik tekstowy (np. `test_t3.txt` z dowolną treścią).

**[SRV]**
```bash
dowod X1_ledger.txt sudo cat /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt sudo ls -l /srv/safedrop/staging /srv/safedrop/incoming
dowod R12_dzienniki.txt journalctl -t safedrop-web --since '5 min ago' --no-pager
```

**Oczekiwany wynik:** w `ledger.jsonl` jest wpis `"event":"UPLOAD"` z `actor`, `ip` klienta (192.168.128.x),
`name`, `sha256`, `size`, `seq`, `prev_hash` i `entry_hash`. `staging/` jest pusty. Plik leży w `incoming/` (skaner nie
jest jeszcze włączony). `journalctl -t safedrop-web` pokazuje `LOGIN_OK` i `UPLOAD_OK` (nowy identyfikator).

> ❓ Pierwszy wpis dziennika ma `prev_hash` złożony z samych zer. Dlaczego? Co weryfikator zrobi z wpisem, którego `prev_hash` nie zgadza się z `entry_hash` poprzedniego?

## 6. clamd – demon skanujący

**[SRV]**
```bash
sudo apt install -y clamav-daemon
```

Demon wczytuje bazę przy starcie (30–90 s, ok. 1–1,5 GB RAM). Zanim ruszysz dalej, upewnij się, że jest gotowy:

```bash
systemctl is-active clamav-daemon
sudo journalctl -u clamav-daemon -n 15 --no-pager
grep -E '^(LocalSocket|LocalSocketMode|StreamMaxLength)' /etc/clamav/clamd.conf
```

Szukaj w dzienniku komunikatu o gotowości (np. „Self checking every …” / „Listening daemon”) i stanu `active`. Ścieżkę
gniazda bierz **z `LocalSocket`** w `clamd.conf` (zwykle `/run/clamav/clamd.ctl`; na 26.04 może być aktywacja
przez `clamav-daemon.socket`, więc sprawdź też `systemctl list-sockets | grep clam`):

```bash
ls -l /run/clamav/            # podstaw ścieżkę z LocalSocket, jeśli jest inna
free -h
```

Test z konta `sdadmin`, **strumieniem ze standardowego wejścia** (to dokładnie to, co zrobi skaner):

```bash
dowod R06_clamd.txt systemctl status clamav-daemon --no-pager
dowod R06_clamd.txt sh -c 'grep -E "^(LocalSocket|LocalSocketMode|StreamMaxLength)" /etc/clamav/clamd.conf'
dowod R06_clamd.txt sh -c 'clamdscan --no-summary - < ~/r6/kontrolny.txt; echo "kod=$?"'
dowod R06_clamd.txt sh -c 'clamdscan --no-summary - < ~/r6/eicar.txt; echo "kod=$?"'
```

**Oczekiwany wynik:** dla pliku kontrolnego `stdin: OK` i `kod=0`; dla EICAR `stdin: <sygnatura> FOUND` i `kod=1`.
Jeśli `clamdscan` zgłasza, że nie może połączyć się z gniazdem (kod 2), `clamd` jeszcze się ładuje lub ścieżka gniazda
jest inna: wróć do sprawdzenia `LocalSocket`.

Teraz możesz usunąć kopię EICAR z katalogu domowego (ta w `incoming/` zostaje do p. 7):

```bash
dowod R06_clamd.txt sh -c 'rm -v ~/r6/eicar.txt; ls -l ~/r6'
```

**Dlaczego strumień (`clamdscan -`), a nie ścieżka?** (1) `clamd` działa jako użytkownik `clamav` i przy skanie
ścieżki musiałby mieć prawa do `incoming/`, czyli rozszerzalibyśmy dostęp. Przy strumieniu (INSTREAM) skaner
sam czyta plik i wysyła bajty do demona, a `clamd` nie potrzebuje żadnych uprawnień do naszych katalogów.
(2) Skanujemy dokładnie te bajty, które skaner ma otwarte; nie ma wyścigu „sprawdź ścieżkę, a potem ktoś ją podmienił”
(TOCTOU). Limit strumienia (`StreamMaxLength`, domyślnie 25 MB) jest większy niż limit uploadu (20 MB).

## 7. Skaner jako usługa (R7)

### 7.1. Jak działa skaner

`python -m safedrop.scanner`, uruchamiany jako **`safedrop-scan`**, dla każdego pliku w `incoming/`:

1. otwiera plik z `O_NOFOLLOW` (dowiązania symboliczne i inne nie-zwykłe pliki są usuwane i zgłaszane jako `SCAN_ERROR`),
2. robi z niego migawkę, liczy SHA-256 i porównuje z wierszem w bazie (`uploads.stored_name`); rozbieżność = `SCAN_HASH_MISMATCH` → kwarantanna,
3. skanuje migawkę przez `clamdscan -` (kod 0 czysty, 1 zainfekowany, inne = błąd),
4. czysty plik **kopiuje** do `clean/`, pozostałe do `quarantine/`, i dopiero potem usuwa źródło,
5. aktualizuje status w bazie (`clean`/`quarantined`, `scan_result`) i dopisuje wpis `SCAN_*` do dziennika.

Dwie decyzje projektowe, o które zapytam na obronie:

- **Fail closed.** Jeśli `clamd` nie działa albo skan zawiedzie, plik trafia do **kwarantanny**, nigdy do `clean/`.
  Zła dostępność kosztuje kilka plików do ręcznego przeglądu, a zły błąd w drugą stronę – wydanie niesprawdzonego pliku.
- **Kopia zamiast `rename`.** Nowy plik utworzony w `clean/` dziedziczy **grupę** (`sd-reviewers`, przez setgid) i
  **domyślne ACL** katalogu docelowego. Gdybyśmy przenieśli plik `rename`-em, zachowałby grupę `safedrop-scan` i brak tych ACL,
  więc recenzenci nie mogliby go odczytać. (To ta sama lekcja co przy masce ACL: nowe pliki dostają uprawnienia od katalogu,
  przeniesione zachowują stare.)

Skaner dostaje konfigurację przez `Environment=` w jednostce, a **nie** przez `EnvironmentFile=/etc/safedrop/safedrop.env`.
Ten plik zawiera `SAFEDROP_SECRET_KEY`, którego skaner nie potrzebuje i nie powinien znać (zasada najmniejszych
uprawnień): skaner z błędem w parserze plików nie wyda klucza do podpisywania sesji.

### 7.2. Instalacja i start

**[SRV]**
```bash
sudo install -m 0644 ~/safedrop/config/etc/systemd/system/safedrop-scanner.service /etc/systemd/system/
sudo install -m 0644 ~/safedrop/config/etc/systemd/system/safedrop-scanner.path /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/safedrop-scanner.service /etc/systemd/system/safedrop-scanner.path
sudo systemctl daemon-reload
```

W `incoming/` czekają już pliki: `eicar_test.txt` (z p. 4), upload z p. 5.4 i ewentualnie pliki z tygodnia 2.
Jednostka `.path` po włączeniu zobaczy niepusty katalog i **od razu** uruchomi skaner:

```bash
sudo systemctl enable --now safedrop-scanner.path
sleep 5
journalctl -u safedrop-scanner.service -n 30 --no-pager
```

**Oczekiwany wynik:** po jednej linii na plik, np. `SCAN_INFECTED … name=eicar_test.txt … untracked=1` (poziom
WARNING, bo to plik bez wiersza w bazie) i `SCAN_CLEAN uuid=… name=<uuid>__test_t3.txt sha256=…` (INFO). Usługa po
pracy jest `inactive (dead)` z `status=0/SUCCESS`, a `.path` pozostaje `active (waiting)`.

```bash
dowod R04_usluga.txt systemctl status safedrop-scanner.path --no-pager
dowod R04_usluga.txt systemctl status safedrop-scanner.service --no-pager
dowod R04_usluga.txt systemctl is-enabled safedrop-scanner.path
```

> Jeśli skaner kończy się błędem, a pliki zostają w `incoming/`, systemd po kilku nieudanych startach w krótkim czasie
> zatrzyma jednostkę `.path` (`unit-start-limit-hit`). Po naprawie przyczyny:
> `sudo systemctl reset-failed safedrop-scanner.path safedrop-scanner.service && sudo systemctl restart safedrop-scanner.path`.

### 7.3. Dowody R7 (kwarantanna)

```bash
dowod R07_kwarantanna.txt sudo ls -la /srv/safedrop/incoming
dowod R07_kwarantanna.txt sudo ls -l /srv/safedrop/quarantine
dowod R07_kwarantanna.txt sudo stat /srv/safedrop/quarantine/eicar_test.txt
dowod R07_kwarantanna.txt sudo getfacl -p /srv/safedrop/quarantine
```

**Oczekiwany wynik:** w `incoming/` nie ma już `eicar_test.txt` (brak pliku w miejscu źródłowym; mogą zostać tylko
pliki zaczynające się od kropki). W `quarantine/` jest `eicar_test.txt`, właściciel `safedrop-scan`, grupa `sd-secadmin`
(dziedziczona przez setgid), tryb `-rw-r-----`.

**Test dostępu z kont, bez roota:**

```bash
dowod R07_kwarantanna.txt sudo runuser -u reviewer1 -- ls /srv/safedrop/quarantine
dowod R07_kwarantanna.txt sudo runuser -u partner1 -- ls /srv/safedrop/quarantine
dowod R07_kwarantanna.txt sudo runuser -u secadmin1 -- ls -l /srv/safedrop/quarantine
dowod R07_kwarantanna.txt sudo runuser -u secadmin1 -- sha256sum /srv/safedrop/quarantine/eicar_test.txt
```

**Oczekiwany wynik:** `reviewer1` i `partner1`: `Permission denied`; `secadmin1`: widzi listing i może odczytać plik.

**Pliki kontrolne bez zmian** (skrót sprawdzamy względem listy zapisanej w tygodniu 1; ścieżki w `clean.sha256` są bezwzględne):

```bash
dowod R07_kwarantanna.txt sudo sha256sum -c /var/lib/safedrop/clean.sha256
dowod R07_kwarantanna.txt sh -c 'sudo clamscan -r -i /srv/safedrop/clean; echo "kod wyjścia: $?"'
```

**Oczekiwany wynik:** `faktura_2026_001.csv: OK`, `raport_q4.txt: OK`; skan `clean/` bez znalezisk (`Infected files: 0`, kod 0).
`clean/` zawiera też plik z uploadu z p. 5.4, ale `clean.sha256` obejmuje tylko dwa pliki kontrolne.

### 7.4. Czysty upload przez cały potok

**[KLIENT]** Zaloguj się jako `alfa` i wgraj kolejny drobny plik tekstowy (`test2_t3.txt`).

**[SRV]** (globy `*` rozwija root, bo zwykły `sdadmin` nie ma wstępu do `clean/`)
```bash
dowod R07_kwarantanna.txt sudo ls -l /srv/safedrop/clean
dowod R07_kwarantanna.txt sudo sh -c 'getfacl -p /srv/safedrop/clean/*__test2_t3.txt'
dowod R07_kwarantanna.txt sudo runuser -u reviewer1 -- sh -c 'cat /srv/safedrop/clean/*__test2_t3.txt'
dowod R07_kwarantanna.txt sudo sqlite3 /var/lib/safedrop/safedrop.db 'SELECT orig_name,status,scan_result,scanned_at FROM uploads ORDER BY id;'
```

**Oczekiwany wynik:** plik w `clean/` ma grupę `sd-reviewers` (i `+` przy trybie – odziedziczone ACL), `reviewer1` może go
odczytać, w bazie `status=clean`, `scan_result=OK`. **[KLIENT]** zaloguj się jako `analityk`: `/pliki` pokazuje pliki
`clean`. Zaloguj się jako `alfa`: `/moje` pokazuje statusy.

> ❓ Co by się stało z uprawnieniami recenzenta, gdyby skaner przenosił pliki przez `rename`? Jak to sprawdzić poleceniem `ls -l` / `getfacl`?

## 8. Dziennik z łańcuchem skrótów (X1)

### 8.1. Weryfikacja

Wrapper `safedrop-verify` uruchamia moduł Pythona z venv aplikacji:

**[SRV]**
```bash
sudo install -m 0755 -o root -g root ~/safedrop/scripts/bin/safedrop-verify /usr/local/bin/safedrop-verify
dowod X1_ledger.txt sudo safedrop-verify ledger
dowod X1_ledger.txt sudo cat /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt lsattr /var/lib/safedrop/ledger.jsonl
```

**Oczekiwany wynik:** `OK: N wpisów, ostatni seq=N, entry_hash=…`; w pliku widać kolejno wpisy `UPLOAD` (aplikacja) i `SCAN_*`
(skaner, `"actor":"safedrop-scan"`) z rosnącym `seq`, a `prev_hash` każdego wpisu równy `entry_hash` poprzedniego.

### 8.2. Czy można go zmienić? Testy negatywne

```bash
dowod X1_ledger.txt sudo sh -c ': > /var/lib/safedrop/ledger.jsonl'
dowod X1_ledger.txt sudo rm /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt sudo runuser -u safedrop-web -- truncate -s0 /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt sudo runuser -u safedrop-web -- rm /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt sudo safedrop-verify ledger
```

**Oczekiwany wynik:** każde z czterech pierwszych poleceń: `Operation not permitted` (EPERM), także dla **roota**
i dla właściciela pliku; to nie jest `Permission denied` z uprawnień, tylko odmowa z atrybutu `+a`. Ostatnia
weryfikacja nadal zwraca `OK`.

### 8.3. Wykrywanie zmiany (na kopii!)

**Nigdy nie modyfikuj prawdziwego dziennika.** Zmianę pokazujemy na kopii w `/tmp`:

```bash
sudo cp /var/lib/safedrop/ledger.jsonl /tmp/ledger_kopia.jsonl
sudo head -n1 /tmp/ledger_kopia.jsonl
```

W pierwszym wpisie podmień autora (w `seq=1` wartość `"actor":"alfa"`; jeśli masz tam innego użytkownika, zmień dowolne inne pole tekstowe):

```bash
sudo sed -i '1s/"actor":"alfa"/"actor":"beta"/' /tmp/ledger_kopia.jsonl
dowod X1_ledger.txt sudo head -n1 /tmp/ledger_kopia.jsonl
dowod X1_ledger.txt sh -c 'sudo safedrop-verify ledger --path /tmp/ledger_kopia.jsonl; echo "kod wyjścia: $?"'
```

**Oczekiwany wynik:** `BŁĄD: wpis seq=1 (linia 1): entry_hash nie zgadza się z treścią wpisu (wpis zmodyfikowany)` i `kod wyjścia: 1`.
Prawdziwy dziennik nadal daje `OK`. Dwa dodatkowe eksperymenty na kopii (po każdym odtwórz kopię przez `sudo cp`):
usuń środkową linię (`sudo sed -i '2d' …`) – weryfikator wskaże brakujący `seq` i zerwany `prev_hash`;
dopisz do kopii śmieciową linię – zgłosi niepoprawny JSON.

```bash
sudo rm /tmp/ledger_kopia.jsonl      # kopia nie ma +a, więc usunięcie jest możliwe
```

> Ślad zdjęcia atrybutu `+a` w auditd pokażemy w p. 10.5, bo reguły auditd ładujemy po utworzeniu plików-pułapek.

> ❓ Atakujący z rootem zdejmuje `chattr +a`, podmienia wpis i przelicza `entry_hash` tego wpisu. Co nadal go zdradzi? Co zdradzi go, gdyby
> przeliczył też wszystkie następne wpisy? (Wskazówka: kopie skrótu poza dziennikiem – w tygodniu 4 dojdzie „zakotwiczenie”.)

## 9. Dzienniki (R12)

### 9.1. rsyslog: kopia dzienników SafeDrop

**[SRV]**
```bash
sudo install -d -o syslog -g adm -m 2750 /var/log/safedrop
sudo setfacl -m g:sd-secadmin:r-x,d:g:sd-secadmin:r-- /var/log/safedrop
sudo install -m 0644 ~/safedrop/config/etc/rsyslog.d/30-safedrop.conf /etc/rsyslog.d/30-safedrop.conf
sudo install -m 0644 ~/safedrop/config/etc/logrotate.d/safedrop /etc/logrotate.d/safedrop
dowod R12_dzienniki.txt sudo getfacl -p /var/log/safedrop
dowod R12_dzienniki.txt sudo rsyslogd -N1
sudo systemctl restart rsyslog
systemctl is-active rsyslog
```

`rsyslogd -N1` sprawdza składnię konfiguracji: oczekiwane `rsyslogd: End of config validation run. Bye.` bez
błędów. Reguła przepisuje wpisy, których `programname` zaczyna się od `safedrop` (`safedrop-web`, `safedrop-scan`,
`safedrop-honeywatch`), do `/var/log/safedrop/safedrop.log`. Plik tworzy `syslog` z trybem `0640`, grupa `adm`,
a `sd-secadmin` czyta go przez ACL.

Test:

```bash
logger -t safedrop-test "TEST R12 $(date +%T)"
sleep 1
dowod R12_dzienniki.txt journalctl -t safedrop-test -n 3 --no-pager
dowod R12_dzienniki.txt sudo tail -n 5 /var/log/safedrop/safedrop.log
dowod R12_dzienniki.txt sudo ls -l /var/log/safedrop
```

**Oczekiwany wynik:** wpis `TEST R12 …` jest i w `journalctl`, i w pliku. Jeśli jest tylko w `journalctl`, rsyslog nie
dostaje wpisów od journald: sprawdź `grep -rE 'imuxsock|imjournal' /etc/rsyslog.conf /etc/rsyslog.d/`
oraz `systemctl status rsyslog`. Wpisy z unitów (stdout) trafiają do pliku od momentu zadziałania reguły,
więc wygeneruj nowy upload po restarcie rsyslog.

Konto `sd-secadmin` czyta kopię (test bez roota):
`dowod R12_dzienniki.txt sudo runuser -u secadmin1 -- tail -n 3 /var/log/safedrop/safedrop.log`

Rotacja:
```bash
dowod R12_dzienniki.txt sudo logrotate -d /etc/logrotate.d/safedrop
```
Tryb `-d` nic nie zmienia, tylko pokazuje plan (m.in. „considering log /var/log/safedrop/safedrop.log”, 14 rotacji, codziennie);
w razie błędów składni wypisze je.

### 9.2. Skąd biorą się logi i jak je wyszukać

Źródła do opisania w sprawozdaniu:

| Źródło | Co zawiera | Jak odczytać |
|---|---|---|
| journald, `safedrop-web.service` | `LOGIN_*`, `UPLOAD_*`, `ACCESS_DENIED`, log dostępowy gunicorna | `journalctl -u safedrop-web.service` / `-t safedrop-web` |
| journald, `safedrop-scanner.service` | `SCAN_CLEAN` (INFO), `SCAN_INFECTED`/`SCAN_ERROR`/`SCAN_HASH_MISMATCH` (WARNING) | `journalctl -t safedrop-scan` (`-p warning` = tylko ostrzeżenia i wyżej) |
| rsyslog → `/var/log/safedrop/safedrop.log` | kopia dwóch powyższych oraz alarmów honeywatch | `grep`, `less` (konto `sd-secadmin`) |
| nginx | żądania HTTP: IP klienta, czas, metoda, kod | `/var/log/nginx/safedrop_access.log`, `safedrop_error.log` |
| dziennik przyjęć | trwały, łańcuchowany ślad uploadów i skanów | `/var/lib/safedrop/ledger.jsonl` + `safedrop-verify ledger` |

Zakres czasu: podstaw godziny swojego **ostatniego uploadu** (sprawdź `date`):

```bash
date
dowod R12_dzienniki.txt sh -c "journalctl -u safedrop-web.service --since '14:00' --until '14:30' --no-pager | grep -E 'LOGIN|UPLOAD'"
dowod R12_dzienniki.txt journalctl -t safedrop-scan --since today --no-pager
dowod R12_dzienniki.txt journalctl -t safedrop-scan -p warning --since today --no-pager
dowod R12_dzienniki.txt sh -c "sudo grep -E 'UPLOAD_OK|SCAN_' /var/log/safedrop/safedrop.log | tail -n 10"
```

Zamień `14:00`/`14:30` na przedział obejmujący twój test (`--since "10 min ago"` też jest poprawne).

**Oczekiwany wynik:** upload `alfa` ma wpis `UPLOAD_OK … sha256=…` ze znacznikiem czasu twojego testu; `journalctl -p warning` zwraca tylko
linie `SCAN_INFECTED` (EICAR), bez `SCAN_CLEAN`; te same linie są w pliku `safedrop.log`.
Poziom ostrzeżenia bierze się z prefiksu `<4>` na początku linii stdout skanera (konwencja sd-daemon, którą journald rozpoznaje domyślnie).

## 10. Pliki-pułapki (X2)

### 10.1. Utworzenie pułapek

Pułapki to **fałszywe** dane: wartości losowe z `openssl rand`, żadnych prawdziwych haseł. Nie ma ich w bazie, więc
`/pliki` ich nie pokazuje. Przynętą jest ktoś, kto przegląda **system plików** lub udział bezpośrednio.

**[SRV]**
```bash
sudo install -d -o safedrop-scan -g sd-reviewers -m 2750 /srv/safedrop/clean/_archiwum
sudo install -o safedrop-scan -g sd-reviewers -m 0640 /dev/null /srv/safedrop/clean/_archiwum/hasla_partnerow.csv
sudo tee /srv/safedrop/clean/_archiwum/hasla_partnerow.csv > /dev/null <<EOF
partner,login,haslo_tymczasowe
Partner Alfa (fikcyjny),alfa_ftp,$(openssl rand -base64 12)
Partner Beta (fikcyjny),beta_ftp,$(openssl rand -base64 12)
Partner Gamma (fikcyjny),gamma_ftp,$(openssl rand -base64 12)
EOF

sudo install -o root -g sd-secadmin -m 0640 /dev/null /etc/safedrop/backup_credentials.txt
sudo tee /etc/safedrop/backup_credentials.txt > /dev/null <<EOF
# dane kopii zapasowej (fikcyjne)
repo=sftp:backup@10.0.0.9:/srv/restic
RESTIC_PASSWORD=$(openssl rand -base64 18)
EOF
sudo ls -l /srv/safedrop/clean/_archiwum /etc/safedrop
```

> ⚠️ **Zawartości tych plików nie kopiujemy do repozytorium** ani do dowodów (`.gitignore` blokuje `hasla_partnerow*`
> i `backup_credentials*`). Nie używaj `dowod` z `cat` na tych plikach. Dowodem jest alarm, nie treść.

> ⚠️ **etckeeper też „otworzy” pułapkę w `/etc`.** Przy następnym `sudo apt …` etckeeper wykonuje commit całego
> `/etc` i czyta nowy plik `backup_credentials.txt`. Robi to w Twojej sesji (`auid=sdadmin`), więc spodziewaj się
> jednego alarmu z procesem `git`. To jest uzasadniony fałszywy alarm: zapisz go jako przykład w sprawozdaniu
> (alarm trzeba zinterpretować, a nie tylko zobaczyć). Fikcyjna treść pułapki trafia przy tym do lokalnego
> repozytorium `/etc/.git` (dostęp tylko dla roota). To jest dopuszczalne, bo wartości są losowe.

> ❓ Dlaczego pułapka w `clean/_archiwum` ma prawa `sd-reviewers`, a w `/etc/safedrop` `sd-secadmin`? Kogo każda z nich ma złapać?

### 10.2. Reguły auditd

Reguły używają `-F path=`, więc oba pliki muszą już istnieć. Dlatego dopiero teraz je ładujemy (obejmują też dziennik
i `chattr` z p. 8):

```bash
sudo install -m 0640 -o root -g root ~/safedrop/config/etc/audit/rules.d/50-safedrop.rules /etc/audit/rules.d/50-safedrop.rules
sudo augenrules --load
dowod X2_honeyfile.txt sh -c 'sudo auditctl -l | grep -E "honeyfile|ledger"'
```

**Oczekiwany wynik:** cztery reguły z kluczami `honeyfile` (2×), `ledger` i `ledger_attr`. Jeśli `augenrules --load`
zgłasza błąd, to zwykle brak pliku w `path=` lub literówka; sprawdź `sudo augenrules --check`.

Znaczenie filtrów: `perm=rwa` (odczyt, zapis, dopisywanie), `auid>=1000 auid!=unset` (tylko zalogowani ludzie; skaner,
`restic` z timera itp. mają `auid` unset).

### 10.3. Honeywatch: alarm z auditd do syslog

`safedrop-honeywatch` co minutę pyta auditd o **nowe** zdarzenia z kluczem `honeyfile`
(`ausearch --checkpoint` pamięta, dokąd doczytał) i dla każdego wysyła do syslog wpis `HONEYFILE_ALERT` na poziomie `crit`.

```bash
sudo install -m 0750 -o root -g root ~/safedrop/scripts/sbin/safedrop-honeywatch /usr/local/sbin/safedrop-honeywatch
sudo install -m 0644 ~/safedrop/config/etc/systemd/system/safedrop-honeywatch.service /etc/systemd/system/
sudo install -m 0644 ~/safedrop/config/etc/systemd/system/safedrop-honeywatch.timer /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/safedrop-honeywatch.service /etc/systemd/system/safedrop-honeywatch.timer
sudo systemctl daemon-reload
sudo systemctl enable --now safedrop-honeywatch.timer
dowod X2_honeyfile.txt systemctl list-timers 'safedrop-*' --no-pager
```

**Oczekiwany wynik:** timer `safedrop-honeywatch.timer` z kolumną NEXT za mniej niż minutę. (Skaner nie ma timera,
tylko `.path`, więc na liście jest tylko honeywatch.)

### 10.4. Testy

**Test pozytywny.** `reviewer1` (konto systemowe, `nologin`; używamy `runuser`) „ciekawsko” otwiera pułapkę:

```bash
sudo runuser -u reviewer1 -- cat /srv/safedrop/clean/_archiwum/hasla_partnerow.csv > /dev/null
sudo systemctl start safedrop-honeywatch.service       # nie czekamy na timer
dowod X2_honeyfile.txt sudo journalctl -t safedrop-honeywatch -p crit --since "5 min ago" --no-pager
```

**Oczekiwany wynik:** `HONEYFILE_ALERT plik=/srv/safedrop/clean/_archiwum/hasla_partnerow.csv auid=1000(sdadmin) uid=<id>(reviewer1) proces=cat
exe=/usr/bin/cat wynik=success czas=…`. Przy jednym poleceniu może pojawić się więcej niż jeden wpis, jeśli program wykonał
kilka wywołań systemowych dotykających pliku. Zwróć uwagę na `auid=sdadmin` przy `uid=reviewer1`: **`auid` pokazuje,
kto naprawdę się zalogował**, mimo że polecenie wykonało inne konto przez `sudo`/`runuser`. To odróżnia ślad audytu
od zwykłego logu aplikacji.

**Test odmowy.** `partner1` próbuje odczytać pułapkę w `/etc/safedrop`:

```bash
dowod X2_honeyfile.txt sudo runuser -u partner1 -- cat /etc/safedrop/backup_credentials.txt
```

Wynik: `Permission denied`. Katalog `/etc/safedrop` jest niedostępny dla `partner1`, więc odmowa zapada **już na
katalogu**, zanim proces dotrze do pliku. Spodziewamy się, że takie zdarzenie **nie** wywoła alarmu pułapki (reguła
dotyczy dotarcia do pliku). Sprawdź w kroku z `ausearch` poniżej i zapisz, co zaobserwowałeś. Alarm z `wynik=denied` dostaniesz
w przypadku, gdy konto **dotrze** do pliku, ale nie ma do niego prawa. `secadmin1` ma dostęp do katalogu i prawo odczytu
pliku (grupa `sd-secadmin`), ale nie zapisu:

```bash
dowod X2_honeyfile.txt sudo runuser -u secadmin1 -- sh -c 'echo test >> /etc/safedrop/backup_credentials.txt'
sudo systemctl start safedrop-honeywatch.service
dowod X2_honeyfile.txt sudo journalctl -t safedrop-honeywatch -p crit --since "5 min ago" --no-pager
```

**Oczekiwany wynik:** `Permission denied` i alarm z `proces=sh` oraz `wynik=denied` (`auid=1000(sdadmin) uid=…(secadmin1)`).

**Test negatywny (brak fałszywego alarmu).** Proces startowany przez systemd (jak skaner czy kopia zapasowa) czyta pułapkę
z `auid=unset`:

```bash
dowod X2_honeyfile.txt sh -c 'sudo systemd-run --wait --pipe cat /etc/safedrop/backup_credentials.txt > /dev/null; echo "kod: $?"'
sudo systemctl start safedrop-honeywatch.service
dowod X2_honeyfile.txt sudo journalctl -t safedrop-honeywatch -p crit --since "2 min ago" --no-pager
dowod X2_honeyfile.txt sudo ausearch -k honeyfile -i --start recent
```

**Oczekiwany wynik:** `kod: 0` (odczyt się udał), ale w ostatnich 2 minutach **nie** ma nowego alarmu. `ausearch -i` pokazuje
surowe rekordy audytu (`SYSCALL`, `PATH`, `PROCTITLE`) tylko dla działań ludzi, np. `auid=sdadmin uid=reviewer1 … key=honeyfile`.
Odczyt przez `systemd-run` w ogóle nie trafił do dziennika audytu, bo reguła wycina `auid=unset`.

> ⚠️ Po włączeniu pułapek **także twoje własne** `sudo cat`, `sudo clamscan -r /srv/safedrop/clean` czy `sudo rsync`
> dotykające tych plików dadzą alarm z `auid=sdadmin`. To poprawne zachowanie (administrator też jest człowiekiem),
> nie błąd. Planując skany ręczne, licz się z tym.

### 10.5. Ślad zdjęcia `chattr +a` w auditd (dokończenie X1)

Reguły z p. 10.2 obejmują też `chattr`. Zdejmujemy atrybut i **natychmiast** przywracamy:

```bash
sudo chattr -a /var/lib/safedrop/ledger.jsonl
sudo chattr +a /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt lsattr /var/lib/safedrop/ledger.jsonl
dowod X1_ledger.txt sudo ausearch -k ledger_attr -i --start recent
dowod X1_ledger.txt sudo safedrop-verify ledger
```

**Oczekiwany wynik:** `lsattr` znów pokazuje `a`. `ausearch` zawiera zdarzenia `chattr` z `auid=sdadmin`, `uid=root`,
`exe=/usr/bin/chattr`, a w rekordzie `PROCTITLE` pełne argumenty (`chattr -a /var/lib/safedrop/ledger.jsonl` oraz `chattr +a …`) i czas.
Dziennik nie został zmieniony, więc weryfikacja daje `OK`. To odpowiedź na pytanie „czy root może obejść `+a`?”:
może, ale zostawia ślad w audycie (o ile nie wyłączy też auditd, co samo jest zdarzeniem audytowym).

## 11. R13 – kontrolowane zdarzenie bezpieczeństwa

Scenariusz: partner `alfa` wgrywa plik zawierający sygnaturę EICAR. Masz odtworzyć przebieg wyłącznie z logów.

**[KLIENT]** (terminal) Utwórz plik EICAR, rozbity na dwa fragmenty:
```bash
P='X5O!P%@AP[4\PZX54(P^)7CC)7}$'
printf '%s%s\n' "$P" 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > ~/eicar_r13.txt
date +%T
```

W Firefoksie zaloguj się jako `alfa` i wgraj `eicar_r13.txt`. **Zapisz godzinę** (np. `14:07`); podstawisz ją poniżej.
Przeglądarka pokaże „Przyjęto plik, SHA-256: …”: aplikacja przyjmuje plik, bo wykrycie następuje dopiero po skanie.

**[SRV]** Odtwarzanie, jedno źródło po drugim (zamień `14:00` na godzinę o kilka minut wcześniejszą niż test):

```bash
UUID=$(sudo sqlite3 /var/lib/safedrop/safedrop.db "SELECT uuid FROM uploads ORDER BY id DESC LIMIT 1;")
echo "UUID: $UUID"
dowod R13_zdarzenie.txt sh -c "sudo grep 'POST /upload' /var/log/nginx/safedrop_access.log | tail -n 3"
dowod R13_zdarzenie.txt sh -c "journalctl -t safedrop-web --since '14:00' --no-pager | grep -E 'LOGIN|UPLOAD'"
dowod R13_zdarzenie.txt journalctl -t safedrop-scan --since '14:00' --no-pager
dowod R13_zdarzenie.txt sudo grep "$UUID" /var/lib/safedrop/ledger.jsonl
dowod R13_zdarzenie.txt sudo sqlite3 /var/lib/safedrop/safedrop.db "SELECT uuid,orig_name,status,scan_result,client_ip,received_at,scanned_at FROM uploads WHERE uuid='$UUID';"
dowod R13_zdarzenie.txt sh -c "sudo ls -l /srv/safedrop/quarantine | grep $UUID"
dowod R13_zdarzenie.txt sh -c "sudo ls -l /srv/safedrop/clean | grep $UUID || echo 'brak w clean/ (poprawnie)'"
dowod R13_zdarzenie.txt sudo safedrop-verify ledger
```

**Oczekiwany wynik:**

- nginx: linia z IP klienta (`192.168.128.4`), czasem i `POST /upload` ze statusem 302,
- `safedrop-web`: `LOGIN_OK user=alfa ip=192.168.128.4` oraz `UPLOAD_OK … uuid=… name=eicar_r13.txt … sha256=…`,
- `safedrop-scan`: `SCAN_INFECTED uuid=<UUID> name=<UUID>__eicar_r13.txt sha256=… result=<sygnatura> dest=quarantine`,
- dziennik przyjęć: dwa wpisy z tym UUID, `UPLOAD` (aktor `alfa`, IP klienta) i `SCAN_INFECTED` (aktor `safedrop-scan`),
- baza: `status=quarantined`, `scan_result=<sygnatura>`; plik jest w `quarantine/`, a nie w `clean/`,
- `safedrop-verify ledger`: `OK`.

**Opis przebiegu** (`evidence/R13/R13_przebieg.md`, wypełnij **swoimi** czasami z logów). Wzorzec:

| Czas | Źródło | Konto / proces / klient | Zdarzenie | Rezultat |
|---|---|---|---|---|
| 14:07:12 | nginx (`safedrop_access.log`) | klient 192.168.128.4 | `POST /upload` | 302 (żądanie przyjęte) |
| 14:07:12 | journald, `safedrop-web` | konto aplikacji `alfa`, proces gunicorn (`safedrop-web`) | `UPLOAD_OK`, SHA-256 `…` | plik w `incoming/`, wpis `UPLOAD` w dzienniku |
| 14:07:13 | journald, `safedrop-scan` | proces skanera (`safedrop-scan`) | `SCAN_INFECTED`, sygnatura `…` | kopia w `quarantine/`, usunięta z `incoming/` |
| 14:07:13 | baza `uploads` | – | zmiana statusu | `quarantined`, `scan_result=…` |
| 14:07:13 | `ledger.jsonl` | `safedrop-scan` | wpis `SCAN_INFECTED` (`seq=…`) | łańcuch zgodny (`safedrop-verify`: OK) |

(Pierwszy wiersz to przykład; wpisz rzeczywiste czasy i wartości.) Zakończ krótkim wnioskiem: kto (konto, klient), co,
kiedy i z jakim skutkiem, oraz co udowadnia każde źródło.

**Wariant dodatkowy (opcjonalny):** alarm pułapki z p. 10.4 jako drugie zdarzenie bezpieczeństwa: ten sam układ tabeli,
źródła to `journalctl -t safedrop-honeywatch` i `ausearch -k honeyfile -i`; kluczowa informacja to `auid` jako „kto się zalogował”.

## 12. Zachowanie wyników w repozytorium

**[MAC]**
```bash
scp "safedrop-srv:evidence/R0[467]_*.txt" "safedrop-srv:evidence/R1[23]_*.txt" "safedrop-srv:evidence/X[12]_*.txt" /tmp/
for f in /tmp/R??_*.txt /tmp/X?_*.txt; do n=$(basename "$f"); d=${n%%_*}; mkdir -p evidence/$d; mv "$f" evidence/$d/; done
ls evidence/R06 evidence/R07 evidence/R12 evidence/R13 evidence/X1 evidence/X2
```

(`${n%%_*}` obcina nazwę do pierwszego `_`, więc `R06_skan.txt` trafia do `evidence/R06/`, a `X1_ledger.txt` do `evidence/X1/`.
Wzorzec `R0[467]` pobiera też `R04_usluga.txt` z dowodem dla jednostki `.path`.)
Napisz `evidence/R13/R13_przebieg.md` według wzorca z p. 11.

Konfiguracja jest już w repozytorium (`config/etc/…`, `scripts/…`). Zamiast kopiować plik z serwera, **udowodnij zgodność**
zainstalowanych plików z repozytorium (to, co wysłałeś `rsync`-iem w p. 3, porównujemy z tym, co działa w systemie):

**[SRV]**
```bash
dowod R12_konfiguracja.txt sh -c 'cd ~/safedrop/config && for f in etc/systemd/system/safedrop-web.service etc/systemd/system/safedrop-scanner.service etc/systemd/system/safedrop-scanner.path etc/systemd/system/safedrop-honeywatch.service etc/systemd/system/safedrop-honeywatch.timer etc/rsyslog.d/30-safedrop.conf etc/logrotate.d/safedrop etc/audit/rules.d/50-safedrop.rules; do sudo diff -q "$f" "/$f" && echo "zgodny: $f"; done'
dowod R12_konfiguracja.txt sh -c 'for p in "scripts/sbin/safedrop-honeywatch /usr/local/sbin/safedrop-honeywatch" "scripts/bin/safedrop-verify /usr/local/bin/safedrop-verify"; do set -- $p; sudo diff -q ~/safedrop/$1 $2 && echo "zgodny: $2"; done'
```

**Oczekiwany wynik:** same linie `zgodny: …`, brak komunikatów `differ`. Pobierz ten plik na Maca (`scp safedrop-srv:evidence/R12_konfiguracja.txt /tmp/`
i pętla jak wyżej, albo ponów całe `scp` z listy).

**Czego nie kopiujemy do repozytorium:** zawartości plików-pułapek, `safedrop.env`, bazy `safedrop.db` ani `ledger.jsonl`
(dane laboratoryjne zostają na serwerze; w dowodach są tylko fragmenty z poleceń `dowod`).

**[MAC]** Sprawdź, że nic nie wycieka: `git status` nie powinno pokazywać plików `hasla_partnerow*`, `backup_credentials*` ani `eicar*`.

Na koniec napisz w czacie, że skończyłeś. Przejrzę dowody, zanim zrobimy commit.

## 13. Pytania kontrolne (przygotowanie do obrony)

1. Dlaczego skaner **kopiuje** plik do `clean/`, zamiast go przenosić przez `rename`? Co by się stało z dostępem recenzentów?
2. Dlaczego jednostka skanera używa `Environment=`, a nie `EnvironmentFile=/etc/safedrop/safedrop.env`?
3. Co to jest `auid`, czym różni się od `uid` i dlaczego pokazuje `sdadmin`, gdy `cat` wykonał `reviewer1`? Dlaczego usługi systemd mają `auid` unset i jak to wykorzystuje reguła pułapek?
4. Dlaczego `chattr +a` chroni dziennik lepiej niż prawa `rw-` i ACL? Czy root może go obejść? Skąd się o tym dowiemy?
5. Dlaczego przy niedostępnym `clamd` plik trafia do kwarantanny, a nie do `clean/`? Jaki jest koszt takiego wyboru (np. start systemu, gdy `clamd` jeszcze ładuje bazę)?
6. Czym różni się `clamscan` od `clamdscan` i dlaczego skaner używa `clamdscan -` (stdin), a nie ścieżki?
7. Wykryto EICAR. Czy to znaczy, że serwer jest zainfekowany? A jeśli skan zwróci „czysto”, czy plik jest bezpieczny?
8. W jaki sposób `staging/` + `rename` sprawia, że `DirectoryNotEmpty=` nie powoduje wyścigu (skan niekompletnego pliku, brak wiersza w bazie)? Dlaczego commit do bazy musi nastąpić **przed** `rename`?
9. Zmieniono jedno pole w środkowym wpisie dziennika. Które wpisy zgłosi `safedrop-verify` i dlaczego? Co musiałby zrobić atakujący, żeby weryfikacja dała `OK`?
10. Dlaczego odmowa dla `partner1` na `/etc/safedrop/backup_credentials.txt` zapada na katalogu, a nie na pliku, i co to oznacza dla skuteczności pułapki?

## Lista kontrolna

- [ ] ClamAV zainstalowany, baza sygnatur pobrana, skan wykrył EICAR (kod 1) i nie zgłosił pliku kontrolnego (kod 0): `R06_skan.txt`
- [ ] `clamd` działa, `clamdscan -` rozpoznaje EICAR przez stdin: `R06_clamd.txt`
- [ ] nowa wersja aplikacji (staging → incoming, wpis `UPLOAD`) działa, upload z klienta przechodzi
- [ ] `safedrop-scanner.path` włączony, `eicar_test.txt` w `quarantine/` (grupa `sd-secadmin`, 0640), brak w `incoming/`
- [ ] odmowa dla `reviewer1` i `partner1` na `quarantine/`, dostęp `secadmin1`, `clean.sha256` OK: `R07_kwarantanna.txt`
- [ ] czysty upload dociera do `clean/` i jest czytelny dla `reviewer1` oraz widoczny w `/pliki`
- [ ] `ledger.jsonl` z `chattr +a`, `safedrop-verify ledger` = OK, zmiana na kopii wykryta, `Operation not permitted` dla roota: `X1_ledger.txt`
- [ ] rsyslog + logrotate skonfigurowane, `logger` test w `/var/log/safedrop/safedrop.log`, wyszukiwanie po czasie: `R12_dzienniki.txt`
- [ ] pułapki, reguły auditd, honeywatch: alarm z `auid=sdadmin`, brak alarmu dla `systemd-run`; ślad `chattr`: `X2_honeyfile.txt`
- [ ] zdarzenie EICAR odtworzone z nginx, journald, dziennika i bazy: `R13_zdarzenie.txt`, `R13_przebieg.md`
- [ ] dowody pobrane do `evidence/R06,R07,R12,R13,X1,X2`; zgodność konfiguracji wykazana; w `git status` brak pułapek, EICAR, sekretów
