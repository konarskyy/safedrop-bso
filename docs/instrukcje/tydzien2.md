# Tydzień 2 – Usługa SafeDrop pod kontrolą systemd

**Wymagania:** R4 (zarządzanie usługami) ★, R5 (ograniczanie powierzchni ataku), R10 (diagnostyka procesu)
**Laboratoria:** L2 (systemd, porty), L5 (procesy, /proc)
**Czas:** ok. 3 godziny · **Maszyny:** `safedrop-srv`, `safedrop-client`, Mac

Oznaczenia miejsca wykonania poleceń:
**[MAC]** – Terminal na Macu, w katalogu repozytorium · **[SRV]** – serwer (`ssh safedrop-srv`) · **[KLIENT]** – terminal w maszynie `safedrop-client`

---

## 1. Cel

Po tym tygodniu na serwerze działa aplikacja SafeDrop dostępna przez HTTPS:

```
klient ──HTTPS:443──► nginx (reverse proxy, TLS) ──HTTP──► gunicorn 127.0.0.1:8000 ──► aplikacja Flask
                                                              │                         ├─ /var/lib/safedrop/safedrop.db
                                                              └─ usługa safedrop-web    └─ /srv/safedrop/incoming/
```

Udowodnisz, że:
- usługa jest zarządzana przez systemd: stan, autostart, zatrzymanie, uruchomienie, restart (R4),
- zbędne usługi zostały trwale wyłączone, a port aplikacji nie jest wystawiony na zewnątrz (R5),
- wiesz, jako kto działa proces, z jakimi argumentami i jakich zasobów używa (R10).

## 2. Minimum teorii

**Dlaczego nginx przed aplikacją?** gunicorn to serwer aplikacji Pythona. Nie powinien sam obsługiwać TLS
ani bezpośrednio przyjmować połączeń z sieci. nginx kończy TLS, ogranicza rozmiar żądań (`client_max_body_size`),
ukrywa wersję i przekazuje żądanie dalej. Aplikacja nasłuchuje tylko na `127.0.0.1`, więc nikt z sieci nie
dojdzie do niej z pominięciem nginx. To pierwszy element ograniczania ekspozycji (R5).

**Jednostka systemd** (`.service`) opisuje, **jak** uruchomić program, **jako kto** (`User=`), skąd wziąć
konfigurację (`EnvironmentFile=`) i co robić przy awarii (`Restart=`). `enable` decyduje o autostarcie,
`start` o uruchomieniu teraz. To dwie różne rzeczy, a kryterium R4 wymaga pokazania obu.

**Uruchomienie na żądanie:** SSH na Ubuntu 26.04 startuje przez `ssh.socket`. systemd nasłuchuje na porcie 22
i uruchamia `ssh.service` dopiero przy połączeniu. Kryterium R4 wspomina właśnie o różnych sposobach
uruchamiania (autostart, timer, na żądanie), więc warto to pokazać.

**Rozdział własności kodu i danych:** kod aplikacji należy do roota i jest tylko do odczytu dla usługi.
Gdyby ktoś przejął proces `safedrop-web`, nie podmieni kodu. Usługa może pisać wyłącznie tam, gdzie musi:
do `incoming/` i do `/var/lib/safedrop`.

## 3. Przygotowanie: zapisywanie dowodów

Kryteria wymagają **wyników poleceń**, a nie deklaracji. Dodaj na serwerze funkcję, która wykonuje polecenie
i dopisuje do pliku dowodu zarówno samo polecenie z datą, jak i jego wynik.

**[SRV]**
```bash
cat >> ~/.bashrc <<'EOF'

# dowod PLIK polecenie... -> dopisuje "### data $ polecenie" i wynik do ~/evidence/PLIK
dowod() { local p=~/evidence/$1; shift; { echo; echo "### $(date -Is) \$ $*"; "$@"; } 2>&1 | tee -a "$p"; }
EOF
source ~/.bashrc
mkdir -p ~/evidence
```

Przykład: `dowod R04_usluga.txt systemctl status ssh.socket --no-pager`

> ⚠️ `dowod` zapisuje tylko **jedno** polecenie. Jeśli używasz `|`, `&&` albo `||`, opakuj całość w `sh -c '...'`,
> bo inaczej dalsza część wykona się poza funkcją i jej wynik nie trafi do pliku. Przykład:
> `dowod R12_upload.txt sh -c 'journalctl -u safedrop-web --no-pager | grep UPLOAD'`

> ⚠️ Nie używaj `dowod` ani `| tee` przy `apt install`. W tygodniu 1 taki zapis wstrzymał proces `apt`.

## 4. Instalacja pakietów

**[SRV]**
```bash
sudo apt update
sudo apt install -y python3-venv nginx sqlite3
```

**Sprawdź od razu:** `sudo ss -tlnp | grep nginx`. nginx zaraz po instalacji **sam się uruchomił i nasłuchuje na
porcie 80** na wszystkich interfejsach z domyślną stroną „Welcome to nginx”. To typowy przykład ekspozycji,
którą wprowadza instalacja pakietu. Zapisz to:

```bash
dowod R05_nginx_po_instalacji.txt sudo ss -tlnp
```

## 5. Wdrożenie kodu aplikacji

Kod leży w repozytorium w `app/`. Kopiujemy go do katalogu domowego na serwerze, a potem instalujemy w `/opt` jako root.

**[MAC]**
```bash
rsync -a --delete app/ safedrop-srv:safedrop/app/
```

**[SRV]**
```bash
sudo install -d -o root -g root -m 0755 /opt/safedrop
sudo rsync -a --delete --chown=root:root --chmod=D755,F644 ~/safedrop/app/ /opt/safedrop/app/
sudo python3 -m venv /opt/safedrop/venv
sudo /opt/safedrop/venv/bin/pip install --require-virtualenv -r /opt/safedrop/app/requirements.txt
dowod R11_zaleznosci.txt /opt/safedrop/venv/bin/pip freeze
ls -la /opt/safedrop /opt/safedrop/app
```

**Oczekiwany wynik:** wszystko w `/opt/safedrop` należy do `root:root` i nie jest zapisywalne dla innych.

> ❓ Dlaczego kod instalujemy jako root, a uruchamiamy jako `safedrop-web`? Co by się stało, gdyby
> `safedrop-web` był właścicielem `/opt/safedrop/app`?

## 6. Konfiguracja i baza danych

### 6.1. Plik z sekretem

Aplikacja podpisuje sesje kluczem `SAFEDROP_SECRET_KEY`. Klucz nie może trafić do repozytorium.

**[SRV]**
```bash
python3 -c 'import secrets; print(secrets.token_hex(32))'     # skopiuj wynik
sudo install -m 0640 -o root -g safedrop-web /dev/null /etc/safedrop/safedrop.env
sudoedit /etc/safedrop/safedrop.env
```

Treść pliku (wklej wygenerowany klucz):
```ini
SAFEDROP_SECRET_KEY=<wklej_tutaj_64_znaki_hex>
SAFEDROP_DB=/var/lib/safedrop/safedrop.db
SAFEDROP_INCOMING=/srv/safedrop/incoming
SAFEDROP_CLEAN=/srv/safedrop/clean
SAFEDROP_MAX_MB=20
```

Sprawdź uprawnienia z punktu widzenia różnych kont:
```bash
dowod R03_sekret.txt ls -l /etc/safedrop/safedrop.env                                  # jako sdadmin: Permission denied (tez dowod!)
dowod R03_sekret.txt sudo ls -l /etc/safedrop/safedrop.env                             # wlasciciel i prawa
dowod R03_sekret.txt getfacl -p /etc/safedrop
dowod R03_sekret.txt sudo runuser -u secadmin1 -- cat /etc/safedrop/safedrop.env      # oczekiwane: Permission denied
dowod R03_sekret.txt sudo runuser -u safedrop-web -- sh -c 'test -r /etc/safedrop/safedrop.env && echo "safedrop-web: odczyt OK" || echo "safedrop-web: BRAK odczytu"'
```

> ❓ `secadmin1` może wylistować `/etc/safedrop` (ACL `g:sd-secadmin:r-x` na katalogu), ale nie odczyta klucza.
> Dlaczego? Wskazówka: czy ACL katalogu przechodzi na plik utworzony przez `install`?

### 6.2. Inicjalizacja bazy i konta aplikacji

Polecenia aplikacji uruchamiamy **dokładnie w takim kontekście jak usługa**: to samo konto i ta sama konfiguracja.
Służy do tego `systemd-run`, który tworzy tymczasową jednostkę.

**[SRV]**
```bash
sudo systemd-run --wait --pipe -p User=safedrop-web -p EnvironmentFile=/etc/safedrop/safedrop.env \
     -p WorkingDirectory=/opt/safedrop/app /opt/safedrop/venv/bin/flask --app safedrop init-db
```

Konta **aplikacji** (to nie są konta systemowe, istnieją tylko w bazie SafeDrop). Hasło podajesz interaktywnie,
min. 12 znaków:
```bash
for u in "alfa partner" "beta partner" "analityk reviewer"; do set -- $u
  sudo systemd-run --wait --pty -p User=safedrop-web -p EnvironmentFile=/etc/safedrop/safedrop.env \
       -p WorkingDirectory=/opt/safedrop/app /opt/safedrop/venv/bin/flask --app safedrop add-user "$1" --role "$2"
done
```

Sprawdź:
```bash
dowod R02_konta_aplikacji.txt sudo sqlite3 /var/lib/safedrop/safedrop.db 'SELECT id,login,role,active,created_at FROM users;'
dowod R02_konta_aplikacji.txt sh -c 'getent passwd alfa beta analityk || echo "brak w /etc/passwd - to konta aplikacji, nie systemowe"'
dowod R03_baza.txt sudo ls -l /var/lib/safedrop
dowod R03_baza.txt sudo getfacl -p /var/lib/safedrop/safedrop.db
```

**Oczekiwany wynik:** `safedrop.db` należy do `safedrop-web`, a z domyślnego ACL katalogu dziedziczy `user:safedrop-scan:rw-`.
Skaner w tygodniu 3 będzie aktualizował statusy plików.

> ⚠️ **Pułapka maski ACL.** Jeśli `getfacl` pokazuje `user:safedrop-scan:rw-	#effective:r--` i `mask::r--`, skaner
> faktycznie ma tylko odczyt. Maskę wyznaczają bity grupy trybu pliku przy jego tworzeniu (tu `0640`).
> Naprawa: `sudo chmod g+w /var/lib/safedrop/safedrop.db` (przy pliku z ACL `chmod` na grupie zmienia **maskę**).
> Na przyszłość usługa ma `UMask=0007` (p. 7).

## 7. Jednostka systemd `safedrop-web.service`

**[SRV]** `sudoedit /etc/systemd/system/safedrop-web.service`

```ini
[Unit]
Description=SafeDrop - aplikacja przyjmowania plikow (gunicorn)
Documentation=file:///opt/safedrop/app/README.md
After=network.target

[Service]
Type=simple
User=safedrop-web
Group=safedrop-web
WorkingDirectory=/opt/safedrop/app
EnvironmentFile=/etc/safedrop/safedrop.env
ExecStart=/opt/safedrop/venv/bin/gunicorn --workers 2 --bind 127.0.0.1:8000 --access-logfile - 'safedrop:create_app()'
Restart=on-failure
RestartSec=3
UMask=0007

[Install]
WantedBy=multi-user.target
```

> **Dlaczego `UMask=0007`, a nie `0027`?** Pliki, które tworzy usługa (baza SQLite i jej pliki `-journal`), muszą
> mieć bit zapisu dla grupy. Od bitów grupy zależy **maska ACL** nowego pliku, a maska ogranicza wpis
> `user:safedrop-scan:rw-` odziedziczony z katalogu. Przy `0027` skaner dostałby efektywnie tylko `r--`.
> Dostęp „others” i tak jest zamknięty (`7` na końcu), a pliki uploadu aplikacja tworzy jawnie z trybem `0640`.
>
> Celowo **nie** dodajemy jeszcze żadnego utwardzenia (`ProtectSystem=` itp.). W tygodniu 4 zrobimy to drop-inem
> i porównamy `systemd-analyze security` **przed i po** (R9). Teraz zapisujemy stan „przed”.

```bash
sudo systemd-analyze verify /etc/systemd/system/safedrop-web.service     # brak komunikatów = OK
sudo systemctl daemon-reload
sudo systemctl enable --now safedrop-web.service
dowod R04_usluga.txt systemctl status safedrop-web.service --no-pager
dowod R04_usluga.txt curl -s http://127.0.0.1:8000/health
dowod R09_przed.txt systemd-analyze security safedrop-web.service --no-pager
```

**Oczekiwany wynik:** `active (running)`, `enabled`, `/health` zwraca `{"db":true,"status":"ok"}`, a ocena
`systemd-analyze security` wynosi ok. 9 („UNSAFE”). To nasz punkt wyjścia do R9.

## 8. nginx z TLS

### 8.1. Certyfikat (self-signed, laboratoryjny)

**[SRV]**
```bash
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout /etc/ssl/private/safedrop.key -out /etc/ssl/certs/safedrop.crt \
  -subj "/CN=safedrop.lab" -addext "subjectAltName=DNS:safedrop.lab,IP:192.168.64.6,IP:192.168.128.2"
sudo chmod 600 /etc/ssl/private/safedrop.key
ls -l /etc/ssl/private/safedrop.key /etc/ssl/certs/safedrop.crt
openssl x509 -in /etc/ssl/certs/safedrop.crt -noout -subject -dates -fingerprint -sha256
```

### 8.2. Konfiguracja witryny

**[SRV]** `sudoedit /etc/nginx/sites-available/safedrop`

```nginx
# HTTP -> tylko przekierowanie na HTTPS
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    http2 on;
    server_name _;

    ssl_certificate     /etc/ssl/certs/safedrop.crt;
    ssl_certificate_key /etc/ssl/private/safedrop.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    server_tokens off;                      # nie ujawniaj wersji nginx
    client_max_body_size 20m;               # zgodnie z SAFEDROP_MAX_MB
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy no-referrer always;

    access_log /var/log/nginx/safedrop_access.log;
    error_log  /var/log/nginx/safedrop_error.log;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

```bash
sudo rm /etc/nginx/sites-enabled/default                     # usuwamy domyslna strone "Welcome to nginx"
sudo ln -s /etc/nginx/sites-available/safedrop /etc/nginx/sites-enabled/safedrop
dowod R04_nginx.txt sudo nginx -t
sudo systemctl reload nginx
dowod R04_nginx.txt curl -skI https://127.0.0.1/health
```

**Oczekiwany wynik:** `nginx -t` zwraca `syntax is ok` / `test is successful`, a `curl` zwraca `HTTP/2 200`
**bez** nagłówka `Server: nginx/1.x.y` (w nagłówku zostaje samo `nginx`).

## 9. Test z perspektywy klienta

**[KLIENT]** (terminal w `safedrop-client`)
```bash
sudo apt install -y curl nmap
curl -k https://192.168.128.2/health                     # oczekiwane: {"db":true,"status":"ok"}
curl -kI http://192.168.128.2/                           # oczekiwane: 301 -> https
curl -m 3 http://192.168.128.2:8000/health; echo "kod: $?"   # oczekiwane: Connection refused (port tylko lokalny)
```

Potem otwórz w przeglądarce klienta `https://192.168.128.2`, zaakceptuj ostrzeżenie o certyfikacie
(self-signed), zaloguj się jako `alfa` i wgraj mały plik tekstowy. Zapisz SHA-256 z komunikatu.

**[SRV]** Zobacz ślad tego uploadu w trzech miejscach:
```bash
dowod R12_upload.txt sudo ls -l /srv/safedrop/incoming
dowod R12_upload.txt sudo sh -c 'sha256sum /srv/safedrop/incoming/*'   # musi = hash z komunikatu w przeglądarce
dowod R12_upload.txt sudo sqlite3 /var/lib/safedrop/safedrop.db 'SELECT uuid,orig_name,size,sha256,status,client_ip,received_at FROM uploads;'
dowod R12_upload.txt sh -c "journalctl -u safedrop-web.service --since '15 min ago' --no-pager | grep -E 'LOGIN|UPLOAD'"
dowod R12_upload.txt sudo tail -n 5 /var/log/nginx/safedrop_access.log
```

> ❓ Czy `client_ip` w bazie to adres klienta (192.168.128.x), czy 127.0.0.1? Który element konfiguracji nginx
> i aplikacji (`ProxyFix`) za to odpowiada?

## 10. R4 – zarządzanie usługą (★ wymaganie obowiązkowe)

Kryterium: *stan i sposób uruchamiania potrzebnych usług; dla jednej z nich zatrzymanie, uruchomienie i restart;
test funkcjonalny potwierdza ponowne działanie.*

**[SRV]**
```bash
# stan i sposob uruchamiania potrzebnych uslug
dowod R04_usluga.txt systemctl is-enabled safedrop-web.service nginx.service ssh.socket
dowod R04_usluga.txt systemctl is-active  safedrop-web.service nginx.service ssh.socket ssh.service
dowod R04_usluga.txt systemctl show safedrop-web.service -p User -p MainPID -p ExecStart -p Restart -p UnitFileState
dowod R04_usluga.txt systemctl list-sockets ssh.socket --no-pager           # SSH: uruchamianie na zadanie

# stop -> test -> start -> test -> restart (zmiana PID) -> test
dowod R04_usluga.txt sudo systemctl stop safedrop-web.service
dowod R04_usluga.txt curl -sk -o /dev/null -w "HTTP %{http_code}\n" https://127.0.0.1/health    # oczekiwane: 502
dowod R04_usluga.txt sudo systemctl start safedrop-web.service
sleep 2
dowod R04_usluga.txt curl -sk https://127.0.0.1/health                                       # oczekiwane: ok
dowod R04_usluga.txt systemctl show -p MainPID safedrop-web.service
dowod R04_usluga.txt sudo systemctl restart safedrop-web.service
sleep 2
dowod R04_usluga.txt systemctl show -p MainPID safedrop-web.service                         # inny PID niz wyzej
dowod R04_usluga.txt sh -c "journalctl -u safedrop-web.service --since '5 min ago' --no-pager | grep -E 'Stopp|Start|Listening'"
```

**Autostart:** zrestartuj serwer (`sudo reboot`), zaloguj się ponownie i bez ręcznego uruchamiania sprawdź:
```bash
dowod R04_usluga.txt uptime
dowod R04_usluga.txt systemctl is-active safedrop-web.service nginx.service
```
**[KLIENT]** `curl -k https://192.168.128.2/health` → odpowiedź `ok` to dowód, że po restarcie system sam podniósł usługę.

## 11. R5 – ograniczanie powierzchni ataku

Stan sprzed zmian masz już w `evidence/R05/przed/` (z 3.12). Przyjmij **uzasadnienie dla każdej wyłączanej usługi**:

| Usługa | Co robi | Dlaczego zbędna na tym serwerze |
|---|---|---|
| `ModemManager` | obsługa modemów GSM/LTE | VM nie ma modemu; usługa działa jako root i rozmawia z urządzeniami |
| `multipathd` (+ `.socket`) | ścieżki wielokrotne do macierzy SAN | jeden dysk wirtualny, brak SAN |
| `udisks2` | montowanie nośników na żądanie (D-Bus) | serwer nie obsługuje nośników wymiennych; mniej kodu jako root |
| `serial-getty@ttyAMA0` | login na porcie szeregowym | port szeregowy niepodłączony; zbędny punkt logowania |

**[SRV]**
```bash
dowod R05_zmiana.txt systemctl is-active ModemManager multipathd udisks2 serial-getty@ttyAMA0
sudo systemctl disable --now ModemManager.service udisks2.service multipathd.service multipathd.socket
sudo systemctl mask ModemManager.service udisks2.service multipathd.service multipathd.socket serial-getty@ttyAMA0.service
sudo systemctl stop serial-getty@ttyAMA0.service
dowod R05_zmiana.txt systemctl is-enabled ModemManager udisks2 multipathd multipathd.socket serial-getty@ttyAMA0
dowod R05_zmiana.txt systemctl is-active  ModemManager udisks2 multipathd serial-getty@ttyAMA0
```

**Oczekiwany wynik:** `masked` / `inactive`. `mask` jest silniejsze niż `disable`, bo usługi nie uruchomi nawet inna
jednostka ani zdarzenie D-Bus.

Stan „po” zbierz tym samym skryptem co w tygodniu 1, potem porównaj:
```bash
sudo bash ~/safedrop/scripts/baseline/collect_baseline.sh po-tydz2
```

**[MAC]** Pobierz wynik i porównaj z „przed”:
```bash
mkdir -p evidence/R05/po-tydz2
scp "safedrop-srv:baseline/po-tydz2-*.tar.gz" /tmp/ && tar -xzf /tmp/po-tydz2-*.tar.gz -C evidence/R05/po-tydz2 --strip-components=1
diff <(sed 1,4d evidence/R05/przed/04-svc-running.txt) <(sed 1,4d evidence/R05/po-tydz2/04-svc-running.txt)
diff <(sed 1,4d evidence/R05/przed/02-ss-listen.txt | awk '{print $1,$5}') <(sed 1,4d evidence/R05/po-tydz2/02-ss-listen.txt | awk '{print $1,$5}')
```

**Interpretacja do sprawozdania:** zniknęły 4 usługi; doszły porty 80 i 443 (nginx, **potrzebne**);
port 8000 jest tylko na `127.0.0.1` (z klienta: `Connection refused`, test z p. 9); usługa nadal działa (`/health`).
Trwałość potwierdza restart z p. 10.

## 12. R10 – diagnostyka procesu

Kryterium: *PID, konto, argumenty, co najmniej jeden rzeczywiście używany zasób (plik lub gniazdo) i wyjaśnienie
związku z bezpieczeństwem.*

**[SRV]**
```bash
PID=$(systemctl show -p MainPID --value safedrop-web.service); echo "Master PID: $PID"
dowod R10_proces.txt ps -o pid,ppid,user,group,etime,args --pid "$PID" --ppid "$PID"
dowod R10_proces.txt sh -c "tr '\0' ' ' < /proc/$PID/cmdline; echo"     # tu sh -c jest potrzebne przez '<'
dowod R10_proces.txt grep -E '^(Name|PPid|Uid|Gid|Groups|CapInh|CapPrm|CapEff|NoNewPrivs|Seccomp)' /proc/$PID/status
dowod R10_proces.txt sudo ls -l /proc/$PID/cwd /proc/$PID/exe
dowod R10_proces.txt sudo ls -l /proc/$PID/fd
dowod R10_proces.txt sudo ss -ltnp 'sport = :8000'
dowod R10_proces.txt sudo lsof -nP -p "$PID"
dowod R10_proces.txt cat /proc/$PID/cgroup
```

W trakcie uploadu dużego pliku (np. 15 MB z klienta) w drugim oknie zobacz, że **worker** ma otwarty plik w `incoming/`:
```bash
for w in $(pgrep -P "$PID"); do sudo ls -l /proc/$w/fd 2>/dev/null | grep -E 'incoming|safedrop.db'; done
```

**Do wyjaśnienia w sprawozdaniu (i na obronie):**
- `Uid`/`Gid` = `safedrop-web`, a nie root. Przejęcie procesu daje tylko uprawnienia tego konta.
- `CapEff: 0000000000000000`: proces nie ma żadnych uprawnień (capabilities) roota.
- `NoNewPrivs: 0`: proces **mógłby** podnieść uprawnienia przez binarkę SUID. Naprawimy to w R9 (`NoNewPrivileges=yes`).
- Gniazdo `127.0.0.1:8000` w stanie LISTEN: to dlatego aplikacja jest nieosiągalna z sieci.
- Master + 2 workery (`--workers 2`), `cgroup` = `/system.slice/safedrop-web.service`. Dzięki temu systemd wie,
  które procesy należą do usługi, i zatrzymuje je razem.

## 13. Zachowanie wyników i konfiguracji w repozytorium

**[MAC]**
```bash
scp "safedrop-srv:evidence/R0[2-5]_*.txt" "safedrop-srv:evidence/R1[0-2]_*.txt" "safedrop-srv:evidence/R09_*.txt" /tmp/
for f in /tmp/R??_*.txt; do r=$(basename "$f" | cut -c1-3); mkdir -p evidence/$r; mv "$f" evidence/$r/; done

scp safedrop-srv:/etc/systemd/system/safedrop-web.service config/etc/systemd/system/
scp safedrop-srv:/etc/nginx/sites-available/safedrop config/etc/nginx/sites-available/
```

Plik `/etc/safedrop/safedrop.env` **nie** trafia do repozytorium, bo zawiera sekret. Utwórz wzór bez klucza:
**[MAC]**
```bash
cat > config/etc/safedrop/safedrop.env.example <<'EOF'
SAFEDROP_SECRET_KEY=<generuj: python3 -c 'import secrets; print(secrets.token_hex(32))'>
SAFEDROP_DB=/var/lib/safedrop/safedrop.db
SAFEDROP_INCOMING=/srv/safedrop/incoming
SAFEDROP_CLEAN=/srv/safedrop/clean
SAFEDROP_MAX_MB=20
EOF
git status
```

Na koniec napisz w czacie, że skończyłeś. Przejrzę dowody, zanim zrobimy commit.

## 14. Pytania kontrolne (przygotowanie do obrony)

1. Czym różni się `systemctl enable` od `systemctl start`? Co pokazuje `is-enabled`, a co `is-active`?
2. Co się stanie z `ssh.service`, gdy nikt się nie łączy? Dlaczego mimo to port 22 jest otwarty?
3. Dlaczego `curl` z klienta na port 8000 kończy się „Connection refused”, a nie „timeout”? (Po tygodniu 5,
   z zaporą `policy drop`, odpowiedź się zmieni. Zastanów się, jak i dlaczego.)
4. Czym `mask` różni się od `disable`? Jak cofnąć `mask`?
5. Co oznacza `CapEff: 0000000000000000` i dlaczego mimo to proces może być groźny po przejęciu?
6. Gdzie aplikacja przechowuje hasła swoich użytkowników i dlaczego nie są to konta w `/etc/passwd`?
7. Dlaczego sekret aplikacji jest w `/etc/safedrop/safedrop.env` z prawami `0640 root:safedrop-web`, a nie w kodzie?

## Lista kontrolna

- [ ] `safedrop-web` działa, jest `enabled`, przetrwał restart serwera
- [ ] HTTPS działa z klienta, port 8000 niedostępny z klienta
- [ ] upload z przeglądarki klienta widoczny w `incoming/`, bazie i logach
- [ ] 4 usługi `masked`, stan „po” zebrany, diff zrobiony
- [ ] dowody R04, R05, R10 (+ R02/R03/R09/R11/R12 przy okazji) pobrane na Maca
- [ ] konfiguracja skopiowana do `config/etc/…`, `safedrop.env.example` utworzony
