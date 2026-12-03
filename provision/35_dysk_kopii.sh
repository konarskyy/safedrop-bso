#!/usr/bin/env bash
# 35_dysk_kopii.sh (R20) - przygotowanie dysku na kopie zapasowe, montowanie w /backup.
# Uzycie: sudo bash 35_dysk_kopii.sh [/dev/vdb] [--yes]
# UWAGA: formatuje CALY dysk (mkfs.ext4 bez partycji). Pyta o potwierdzenie (TAK), chyba ze --yes.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[BLAD] Uruchom jako root: sudo bash $0" >&2
  exit 1
fi

DEV=/dev/vdb
TAK_AUTO=0
for a in "$@"; do
  case "$a" in
    --yes) TAK_AUTO=1 ;;
    /dev/*) DEV=$a ;;
    *) echo "[BLAD] Nieznany argument: $a" >&2; exit 1 ;;
  esac
done

blad() { echo "[BLAD] $*" >&2; exit 1; }

[[ -b $DEV ]] || blad "Urzadzenie $DEV nie istnieje lub nie jest blokowe"
DEV=$(readlink -f "$DEV")

# --- Czy /backup juz zamontowany z tego dysku? ---
if mountpoint -q /backup; then
  ZRODLO=$(findmnt -no SOURCE /backup || true)
  if [[ $(readlink -f "$ZRODLO" 2>/dev/null || echo "$ZRODLO") == "$DEV" ]]; then
    echo "[SKIP] /backup jest juz zamontowany z $DEV"
    findmnt /backup
    ls -ld /backup /backup/restic 2>/dev/null || true
    exit 0
  fi
  blad "/backup jest zamontowany z innego zrodla ($ZRODLO)"
fi

# --- Kontrole bezpieczenstwa ---
TYP=$(lsblk -dno TYPE "$DEV")
[[ $TYP == "disk" ]] || blad "$DEV nie jest dyskiem (TYPE=$TYP)"

ROZMIAR=$(lsblk -bdno SIZE "$DEV")
OCZEK=$((10 * 1024 * 1024 * 1024))
MIN=$((OCZEK * 95 / 100))
MAX=$((OCZEK * 105 / 100))
if (( ROZMIAR < MIN || ROZMIAR > MAX )); then
  blad "Rozmiar $DEV = $ROZMIAR B, oczekiwano ok. 10 GiB (+-5%)"
fi

LICZBA_PART=$(lsblk -nr -o TYPE "$DEV" | grep -c '^part$' || true)
(( LICZBA_PART == 0 )) || blad "$DEV ma partycje ($LICZBA_PART)"

FSTYPE=$(lsblk -no FSTYPE "$DEV" | tr -d ' \n')
[[ -z $FSTYPE ]] || blad "$DEV zawiera system plikow/sygnature: $FSTYPE"

if blkid -p "$DEV" >/dev/null 2>&1; then
  blad "blkid -p wykryl sygnature na $DEV"
fi

if [[ -n $(lsblk -no MOUNTPOINTS "$DEV" | tr -d ' \n') ]] || grep -q "^$DEV " /proc/mounts; then
  blad "$DEV jest zamontowany"
fi
echo "[OK] Kontrole bezpieczenstwa dla $DEV zaliczone"

# --- Potwierdzenie ---
echo
echo "Zostanie sformatowane (ext4, etykieta safedrop-backup):"
lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS "$DEV"
echo "Wszystkie dane na $DEV zostana utracone."
if (( TAK_AUTO == 0 )); then
  read -r -p "Wpisz TAK aby kontynuowac: " ODP
  [[ $ODP == "TAK" ]] || blad "Przerwano przez uzytkownika"
else
  echo "[OK] Podano --yes, pomijam potwierdzenie"
fi

# --- Formatowanie i montowanie ---
mkfs.ext4 -L safedrop-backup "$DEV"
echo "[OK] Sformatowano $DEV"

udevadm settle 2>/dev/null || true
UUID=$(blkid -s UUID -o value "$DEV")
[[ -n $UUID ]] || blad "Nie udalo sie odczytac UUID"

if grep -qE "^[^#]*[[:space:]]/backup[[:space:]]" /etc/fstab; then
  echo "[SKIP] Wpis /backup w /etc/fstab juz istnieje"
else
  echo "UUID=$UUID /backup ext4 defaults,nodev,nosuid,noexec,nofail 0 2" >> /etc/fstab
  echo "[OK] Dodano wpis do /etc/fstab (UUID=$UUID)"
  systemctl daemon-reload
fi

mkdir -p /backup
mount /backup
echo "[OK] Zamontowano /backup"

chown root:sd-secadmin /backup
chmod 0750 /backup
install -d -o root -g root -m 0700 /backup/restic
echo "[OK] Ustawiono uprawnienia /backup i /backup/restic"

findmnt /backup
ls -ld /backup /backup/restic
