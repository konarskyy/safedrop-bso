#!/usr/bin/env bash
# 20_konta_i_grupy.sh (R2) - grupy, konta uslug, uzytkownicy, sudoers dla sd-secadmin.
# Uruchamianie: sudo bash ~/safedrop/provision/20_konta_i_grupy.sh
# Brak hasel: konta sa zablokowane (passwd -l), logowanie tylko kluczami SSH.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[BLAD] Uruchom jako root: sudo bash $0" >&2
  exit 1
fi

# --- Grupy systemowe ---
for g in sd-partners sd-reviewers sd-secadmin; do
  if getent group "$g" >/dev/null; then
    echo "[SKIP] Grupa $g juz istnieje"
  else
    groupadd -r "$g"
    echo "[OK] Utworzono grupe $g"
  fi
done

# --- Konta uslug ---
utworz_usluge() {
  local nazwa=$1 opis=$2
  if id "$nazwa" >/dev/null 2>&1; then
    echo "[SKIP] Konto uslugi $nazwa juz istnieje"
  else
    useradd -r -U -M -d /nonexistent -s /usr/sbin/nologin -c "$opis" "$nazwa"
    echo "[OK] Utworzono konto uslugi $nazwa"
  fi
  usermod -L "$nazwa"
  echo "[OK] Konto $nazwa zablokowane (usermod -L)"
}
utworz_usluge safedrop-web "SafeDrop web"
utworz_usluge safedrop-scan "SafeDrop skaner"

# --- Uzytkownicy ---
# argumenty: nazwa opis grupa_dodatkowa powloka [data_wygasniecia]
utworz_uzytkownika() {
  local nazwa=$1 opis=$2 grupa=$3 powloka=$4 wygasa=${5:-}
  if id "$nazwa" >/dev/null 2>&1; then
    echo "[SKIP] Uzytkownik $nazwa juz istnieje"
  else
    useradd -m -s "$powloka" -c "$opis" -G "$grupa" "$nazwa"
    # nowe konto: haslo zablokowane (idempotentnie, tylko przy tworzeniu)
    passwd -l "$nazwa" >/dev/null
    echo "[OK] Utworzono uzytkownika $nazwa (haslo zablokowane)"
  fi
  # dopilnuj czlonkostwa w grupie dodatkowej (idempotentnie)
  if id -nG "$nazwa" | tr ' ' '\n' | grep -qx "$grupa"; then
    echo "[SKIP] $nazwa juz w grupie $grupa"
  else
    usermod -aG "$grupa" "$nazwa"
    echo "[OK] Dodano $nazwa do grupy $grupa"
  fi
  if [[ -n "$wygasa" ]]; then
    chage -E "$wygasa" "$nazwa"
    echo "[OK] Konto $nazwa wygasa $wygasa"
  fi
  chmod 750 "/home/$nazwa"
  echo "[OK] /home/$nazwa ustawiony na 0750"
}

utworz_uzytkownika reviewer1  "Analityk 1" sd-reviewers /bin/bash
utworz_uzytkownika reviewer2  "Analityk 2" sd-reviewers /bin/bash
utworz_uzytkownika secadmin1  "Administrator bezpieczenstwa" sd-secadmin /bin/bash
utworz_uzytkownika partner1   "Partner Alfa sp. z o.o. (fikcyjny)" sd-partners /usr/sbin/nologin 2027-06-30
utworz_uzytkownika partner2   "Partner Beta S.A. (fikcyjny)" sd-partners /usr/sbin/nologin 2027-06-30

# Katalog domowy istniejacego konta administracyjnego
if [[ -d /home/sdadmin ]]; then
  chmod 750 /home/sdadmin
  echo "[OK] /home/sdadmin ustawiony na 0750"
else
  echo "[SKIP] Brak /home/sdadmin"
fi

# --- sudoers dla sd-secadmin ---
SUDOERS=/etc/sudoers.d/safedrop-secadmin
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
cat > "$TMP" <<'SUD'
# SafeDrop - uprawnienia administratorow bezpieczenstwa (grupa sd-secadmin).
# Tylko jawne polecenia z pelnymi sciezkami i argumentami (bez wildcardow, bez NOPASSWD).
%sd-secadmin ALL=(root) /usr/bin/systemctl status safedrop-web.service, /usr/bin/systemctl restart safedrop-web.service, /usr/bin/systemctl status safedrop-scanner.service, /usr/bin/systemctl restart safedrop-scanner.service, /usr/bin/journalctl -u safedrop-web.service, /usr/bin/journalctl -u safedrop-scanner.service, /usr/sbin/ausearch -k safedrop
SUD
if ! visudo -cf "$TMP"; then
  echo "[BLAD] visudo odrzucil skladnie sudoers - plik NIE zostal zainstalowany" >&2
  exit 1
fi
if [[ -f "$SUDOERS" ]] && cmp -s "$TMP" "$SUDOERS" \
   && [[ "$(stat -c '%a %U:%G' "$SUDOERS")" == "440 root:root" ]]; then
  echo "[SKIP] $SUDOERS bez zmian"
else
  install -m 0440 -o root -g root "$TMP" "$SUDOERS"
  echo "[OK] Zainstalowano $SUDOERS"
fi
visudo -c

# --- Podsumowanie ---
echo
echo "== Konta (id) =="
for u in sdadmin reviewer1 reviewer2 secadmin1 partner1 partner2 safedrop-web safedrop-scan; do
  id "$u" 2>/dev/null || echo "(brak konta $u)"
done
