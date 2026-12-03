#!/usr/bin/env bash
# 10_pakiety_i_kopia_etc.sh - aktualizacja systemu, pakiety bazowe, etckeeper, kopia /etc.
# Uruchamianie: sudo bash ~/safedrop/provision/10_pakiety_i_kopia_etc.sh
# Skrypt jest idempotentny.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[BLAD] Uruchom jako root: sudo bash $0" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

# --- 1. Aktualizacja systemu ---
echo "[..] apt-get update"
apt-get update
echo "[..] apt-get full-upgrade"
apt-get -y full-upgrade
echo "[OK] System zaktualizowany"

# --- 2. Konfiguracja git dla roota (wymagana przez etckeeper) ---
if [[ -z "$(git config --global user.name 2>/dev/null || true)" ]]; then
  # git moze nie byc jeszcze zainstalowany - doinstalowujemy
  command -v git >/dev/null 2>&1 || apt-get -y install git
  git config --global user.name "safedrop-srv root"
  echo "[OK] git user.name ustawione dla roota"
else
  echo "[SKIP] git user.name juz ustawione"
fi
if [[ -z "$(git config --global user.email 2>/dev/null || true)" ]]; then
  command -v git >/dev/null 2>&1 || apt-get -y install git
  git config --global user.email "root@safedrop-srv.local"
  echo "[OK] git user.email ustawione dla roota"
else
  echo "[SKIP] git user.email juz ustawione"
fi

# --- 3. Instalacja pakietow ---
apt-get -y install acl auditd etckeeper tree
echo "[OK] Pakiety acl auditd etckeeper tree zainstalowane"

# --- 4. etckeeper ---
if [[ ! -d /etc/.git ]]; then
  etckeeper init
  etckeeper commit "Stan bazowy /etc po instalacji"
  echo "[OK] etckeeper zainicjowany, utworzono commit bazowy"
else
  if etckeeper unclean; then
    etckeeper commit "Zmiany w /etc wykryte przez 10_pakiety_i_kopia_etc.sh"
    echo "[OK] etckeeper: zatwierdzono zmiany w /etc"
  else
    echo "[SKIP] etckeeper: brak niezatwierdzonych zmian"
  fi
fi

# --- 5. Kopia tar katalogu /etc ---
BACKUP_DIR=/root/etc-backup
install -d -o root -g root -m 0700 "$BACKUP_DIR"
DZIS=$(date +%Y%m%d)
if compgen -G "$BACKUP_DIR/etc-${DZIS}-*.tar.gz" >/dev/null; then
  echo "[SKIP] Kopia /etc z dzisiejsza data juz istnieje w $BACKUP_DIR"
else
  PLIK="$BACKUP_DIR/etc-$(date +%Y%m%d-%H%M%S).tar.gz"
  tar --acls --xattrs -czpf "$PLIK" -C / etc
  chmod 0600 "$PLIK"
  echo "[OK] Utworzono kopie: $PLIK"
fi

# --- 6. auditd ---
systemctl enable --now auditd
echo "[OK] auditd wlaczony; stan: $(systemctl is-active auditd || true)"

# --- 7. Restart ---
if [[ -e /var/run/reboot-required ]]; then
  echo
  echo "################################################"
  echo "# UWAGA: WYMAGANY RESTART: sudo reboot"
  echo "################################################"
fi
