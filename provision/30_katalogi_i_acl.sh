#!/usr/bin/env bash
# 30_katalogi_i_acl.sh (R3) - struktura katalogow SafeDrop, wlasciciele, tryby i ACL.
# Uruchamianie: sudo bash ~/safedrop/provision/30_katalogi_i_acl.sh
# Wymaga wczesniejszego uruchomienia 20_konta_i_grupy.sh. ACL ustawiane od nowa przy kazdym uruchomieniu.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[BLAD] Uruchom jako root: sudo bash $0" >&2
  exit 1
fi

for p in setfacl getfacl tree; do
  command -v "$p" >/dev/null || { echo "[BLAD] Brak polecenia $p (uruchom 10_*.sh)" >&2; exit 1; }
done
for k in safedrop-web safedrop-scan; do
  id "$k" >/dev/null 2>&1 || { echo "[BLAD] Brak konta $k (uruchom 20_*.sh)" >&2; exit 1; }
done
for g in sd-reviewers sd-secadmin; do
  getent group "$g" >/dev/null || { echo "[BLAD] Brak grupy $g (uruchom 20_*.sh)" >&2; exit 1; }
done

# ustaw_katalog <sciezka> <wlasciciel> <grupa> <tryb> <acl_zwykle|-> <acl_domyslne|->
ustaw_katalog() {
  local sciezka=$1 wl=$2 gr=$3 tryb=$4 acl=$5 dacl=$6
  install -d -o "$wl" -g "$gr" -m "$tryb" "$sciezka"
  # ponownie chmod: install -d nie zmienia trybu istniejacego katalogu z setgid
  chmod "$tryb" "$sciezka"
  setfacl -b "$sciezka"
  local reguly=""
  [[ $acl != "-" ]] && reguly="$acl"
  if [[ $dacl != "-" ]]; then
    reguly="${reguly:+$reguly,}$dacl"
  fi
  if [[ -n $reguly ]]; then
    setfacl -m "$reguly" "$sciezka"
  fi
  # setfacl -m moze zmienic maske/bity grupy; przywroc tryb (maska zostaje rwx dla ACL)
  echo "[OK] $sciezka $wl:$gr $tryb (ACL ustawione od nowa)"
}

ustaw_katalog /srv/safedrop root root 0755 - -

ustaw_katalog /srv/safedrop/incoming safedrop-scan safedrop-scan 2770 \
  "u:safedrop-web:rwx" \
  "d:u:safedrop-scan:rwx,d:u:safedrop-web:rwx,d:g::---,d:o::---"

# staging (tydzien 3): aplikacja zapisuje tu caly plik, potem rename do incoming/ (wyzwala skaner)
ustaw_katalog /srv/safedrop/staging safedrop-web safedrop-scan 2750 - -

ustaw_katalog /srv/safedrop/clean safedrop-scan sd-reviewers 2750 \
  "g:sd-secadmin:r-x,u:safedrop-web:r-x" \
  "d:g:sd-reviewers:r-x,d:g:sd-secadmin:r-x,d:u:safedrop-web:r-x,d:u:safedrop-scan:rwx,d:o::---"

ustaw_katalog /srv/safedrop/quarantine safedrop-scan sd-secadmin 2770 - "-"
# brak ACL; others brak (tryb 2770 => o::---)

ustaw_katalog /var/lib/safedrop safedrop-web safedrop-web 0750 \
  "u:safedrop-scan:rwx" \
  "d:u:safedrop-scan:rw-,d:u:safedrop-web:rw-"

ustaw_katalog /etc/safedrop root safedrop-web 0750 "g:sd-secadmin:r-x" "-"

# --- Dane testowe (syntetyczne), tworzone jako safedrop-scan, aby odziedziczyly default ACL ---
CLEAN=/srv/safedrop/clean
if [[ ! -e $CLEAN/faktura_2026_001.csv ]]; then
  runuser -u safedrop-scan -- sh -c "cat > $CLEAN/faktura_2026_001.csv" <<'CSV'
nr_faktury,kontrahent,kwota_pln,data
FV/2026/001,Partner Alfa sp. z o.o. (fikcyjny),1230.00,2026-01-15
FV/2026/002,Partner Beta S.A. (fikcyjny),4560.50,2026-01-20
FV/2026/003,Partner Alfa sp. z o.o. (fikcyjny),780.25,2026-02-03
CSV
  echo "[OK] Utworzono $CLEAN/faktura_2026_001.csv"
else
  echo "[SKIP] $CLEAN/faktura_2026_001.csv juz istnieje"
fi
if [[ ! -e $CLEAN/raport_q4.txt ]]; then
  runuser -u safedrop-scan -- sh -c "cat > $CLEAN/raport_q4.txt" <<'TXT'
Raport Q4 (dane syntetyczne, fikcyjne)
Liczba przyjetych plikow: 42
Liczba plikow w kwarantannie: 1
Status: bez uwag
TXT
  echo "[OK] Utworzono $CLEAN/raport_q4.txt"
else
  echo "[SKIP] $CLEAN/raport_q4.txt juz istnieje"
fi

# --- Plik kontrolny sum (zawsze odswiezany z biezacej zawartosci clean/) ---
SUMY=/var/lib/safedrop/clean.sha256
( cd "$CLEAN" && find . -maxdepth 1 -type f -printf '%P\n' | sort | xargs -r sha256sum ) > "$SUMY.tmp"
# sciezki bezwzgledne, aby `sha256sum -c` dzialalo z dowolnego katalogu
sed -i "s#  #  $CLEAN/#" "$SUMY.tmp"
mv "$SUMY.tmp" "$SUMY"
chown safedrop-web:safedrop-web "$SUMY"
chmod 0640 "$SUMY"
echo "[OK] Zapisano $SUMY"

# --- Podsumowanie ---
echo
echo "== getfacl =="
getfacl -p /srv/safedrop /srv/safedrop/incoming /srv/safedrop/clean /srv/safedrop/quarantine /var/lib/safedrop /etc/safedrop
echo
echo "== tree =="
tree -pug /srv/safedrop
