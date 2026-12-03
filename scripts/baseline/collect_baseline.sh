#!/usr/bin/env bash
# Zbiera "stan bazowy" systemu (tylko odczyt) - dowod do porownan przed/po (R5).
# Uzycie: sudo bash collect_baseline.sh [etykieta]   (domyslnie: przed)
set -uo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "Blad: uruchom jako root: sudo bash $0 [etykieta]" >&2
    exit 1
fi

ETYKIETA="${1:-przed}"
# etykieta trafia do nazwy katalogu - tylko bezpieczne znaki
case "$ETYKIETA" in
    *[!A-Za-z0-9._-]*|"") echo "Blad: etykieta moze zawierac tylko A-Z a-z 0-9 . _ -" >&2; exit 1 ;;
esac

WLASCICIEL="${SUDO_USER:-root}"
BAZA="/home/${WLASCICIEL}/baseline"
[ "$WLASCICIEL" = "root" ] && BAZA="/root/baseline"
NAZWA_KAT="${ETYKIETA}-$(date +%Y%m%d-%H%M%S)"
OUT="${BAZA}/${NAZWA_KAT}"
mkdir -p "$OUT" || { echo "Blad: nie mozna utworzyc $OUT" >&2; exit 1; }

# run NAZWA -- polecenie...  -> NAZWA.txt (naglowek, wynik, kod wyjscia)
run() {
    local nazwa="$1"; shift
    [ "${1:-}" = "--" ] && shift
    local plik="$OUT/${nazwa}.txt"
    {
        echo "# polecenie: $*"
        echo "# data: $(date -Is)"
        echo "# host: $(hostname 2>/dev/null || echo nieznany)"
        echo
    } > "$plik"
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "niedostepne: $1" >> "$plik"
        return 0
    fi
    "$@" >> "$plik" 2>&1
    local kod=$?
    printf '\n# kod wyjscia: %s\n' "$kod" >> "$plik"
    return 0
}

# --- 01 system ---
run 01-os-release   -- cat /etc/os-release
run 01-uname        -- uname -a
run 01-hostnamectl  -- hostnamectl
run 01-uptime       -- uptime
run 01-timedatectl  -- timedatectl
run 01-lsblk        -- lsblk -f
run 01-df           -- df -hT
run 01-findmnt      -- findmnt --real
run 01-free         -- free -m

# --- 02 siec ---
run 02-ip-addr      -- ip -br a
run 02-ip-route     -- ip r
run 02-ss-listen    -- ss -tulpn
run 02-ss-estab     -- ss -tanp state established
run 02-resolvectl   -- resolvectl status

# --- 03 procesy ---
run 03-ps-forest    -- ps -eo pid,ppid,user,group,comm,args --forest
run 03-ps-users     -- bash -c 'ps -eo user | sort | uniq -c'

# --- 04 systemd ---
run 04-svc-running  -- systemctl list-units --type=service --state=running --no-pager
run 04-svc-enabled  -- systemctl list-unit-files --type=service --state=enabled --no-pager
run 04-sockets      -- systemctl list-sockets --all --no-pager
run 04-timers       -- systemctl list-timers --all --no-pager
run 04-failed       -- systemctl --failed --no-pager
run 04-analyze-sec  -- systemd-analyze security --no-pager

# --- 05 konta ---
run 05-passwd       -- getent passwd
run 05-group        -- getent group
run 05-uid0         -- awk -F: '$3==0' /etc/passwd
run 05-login-shell  -- bash -c "getent passwd | awk -F: '\$7 !~ /(nologin|false)\$/'"
run 05-sudoers-d    -- ls -la /etc/sudoers.d
run 05-sudoers      -- bash -c "grep -rhv '^#' /etc/sudoers /etc/sudoers.d | grep -v '^\$'"
if command -v lastlog2 >/dev/null 2>&1; then
    run 05-lastlog  -- lastlog2
else
    run 05-lastlog  -- lastlog
fi
# zamiast /etc/shadow - tylko status kont
run 05-passwd-S     -- passwd -S -a

# --- 06 pliki (tylko system plikow /, -xdev) ---
run 06-suid-sgid    -- bash -c 'find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort'
run 06-world-writ   -- bash -c 'find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | sort'

# --- 07 bezpieczenstwo ---
run 07-sshd-T       -- bash -c 'sshd -T 2>&1 | sort'
run 07-sysctl       -- bash -c 'sysctl -a 2>/dev/null | sort'
run 07-lsmod        -- lsmod
run 07-aa-status    -- aa-status
run 07-nft          -- nft list ruleset
run 07-ufw          -- ufw status verbose
run 07-cmdline      -- cat /proc/cmdline

# --- 08 pakiety ---
run 08-dpkg         -- dpkg-query -W -f='${Package}\t${Version}\n'
run 08-apt-upgr     -- bash -c 'apt list --upgradable 2>/dev/null'
run 08-snap         -- snap list

# --- 09 logi ---
run 09-journal-disk -- journalctl --disk-usage
run 09-journal-warn -- bash -c 'journalctl -b -p warning --no-pager | tail -n 200'
run 09-var-log      -- ls -la /var/log

# --- sumy kontrolne i archiwum ---
( cd "$OUT" && sha256sum ./*.txt > SHA256SUMS )
ARCH="${BAZA}/${NAZWA_KAT}.tar.gz"
tar -czf "$ARCH" -C "$BAZA" "$NAZWA_KAT"

# --- podsumowanie ---
PORTY=$(ss -H -tuln 2>/dev/null | wc -l)
USLUGI=$(systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | wc -l)
LPLIKOW=$(find "$OUT" -maxdepth 1 -name '*.txt' | wc -l)

chmod 700 "$OUT"
chown -R "$WLASCICIEL": "$OUT" "$ARCH" 2>/dev/null || chown -R "$WLASCICIEL" "$OUT" "$ARCH"

echo "Archiwum: $ARCH"
echo "Katalog:  $OUT"
echo "Plikow .txt: $LPLIKOW"
echo "Nasluchujace porty TCP/UDP: $PORTY"
echo "Dzialajace uslugi: $USLUGI"
