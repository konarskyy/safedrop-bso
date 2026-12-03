#!/usr/bin/env bash
# test_R03_acl.sh - dowody dla R3: uprawnienia i ACL katalogow SafeDrop.
# Uruchamianie: sudo bash test_R03_acl.sh | tee ~/evidence/R03_$(date +%F).txt
# Operacje testowe wykonywane sa jako wlasciwe konta (runuser -u), nie jako root.
set -uo pipefail
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib_testy.sh
source "$DIR/lib_testy.sh"
wymagaj_roota
naglowek "R03 uprawnienia i ACL"

KATALOGI=(/srv/safedrop/incoming /srv/safedrop/clean /srv/safedrop/quarantine /var/lib/safedrop /etc/safedrop)

echo "### Diagnostyka"
for d in "${KATALOGI[@]}"; do
  echo "--- $d"
  ls -ld "$d"
  stat -c '%U:%G %a %n' "$d"
  getfacl -p "$d"
  echo
done

echo "### Przypadki testowe"
echo
przypadek R03-T1  "reviewer1 czyta plik z clean/" DOZWOLONE reviewer1 cat /srv/safedrop/clean/raport_q4.txt
przypadek R03-T2  "reviewer1 tworzy plik w clean/" ZABRONIONE reviewer1 sh -c 'echo x > /srv/safedrop/clean/test_reviewer.txt'
przypadek R03-T3  "reviewer1 listuje quarantine/" ZABRONIONE reviewer1 ls /srv/safedrop/quarantine
przypadek R03-T4  "reviewer1 listuje incoming/" ZABRONIONE reviewer1 ls /srv/safedrop/incoming
przypadek R03-T5  "partner1 listuje clean/" ZABRONIONE partner1 ls /srv/safedrop/clean
przypadek R03-T6  "secadmin1 listuje quarantine/" DOZWOLONE secadmin1 ls /srv/safedrop/quarantine
przypadek R03-T7  "secadmin1 czyta clean/faktura_2026_001.csv (przez ACL)" DOZWOLONE secadmin1 cat /srv/safedrop/clean/faktura_2026_001.csv
przypadek R03-T8  "secadmin1 listuje /etc/safedrop" DOZWOLONE secadmin1 ls /etc/safedrop
przypadek R03-T9  "reviewer1 listuje /etc/safedrop" ZABRONIONE reviewer1 ls /etc/safedrop
przypadek R03-T10 "safedrop-web tworzy plik w incoming/" DOZWOLONE safedrop-web sh -c 'echo test > /srv/safedrop/incoming/test_web_upload.txt'
echo "== [R03-T10b] ACL pliku utworzonego przez safedrop-web (dziedziczenie, oczekiwane: u:safedrop-scan:rwx)"
echo "\$ getfacl -p /srv/safedrop/incoming/test_web_upload.txt"
ACL_PLIKU=$(getfacl -p /srv/safedrop/incoming/test_web_upload.txt 2>&1)
echo "$ACL_PLIKU"
if grep -q '^user:safedrop-scan:rwx' <<<"$ACL_PLIKU"; then
  echo "=> wynik: ACL odziedziczone (zgodne z oczekiwanym) [PASS]"; PASS=$((PASS+1))
else
  echo "=> wynik: brak odziedziczonego ACL (NIEZGODNE) [FAIL]"; FAIL=$((FAIL+1))
fi
echo
przypadek R03-T11 "safedrop-web zapisuje do clean/" ZABRONIONE safedrop-web sh -c 'echo x > /srv/safedrop/clean/test_web.txt'
przypadek R03-T12 "partner1 zapisuje do incoming/ bezposrednio" ZABRONIONE partner1 sh -c 'echo x > /srv/safedrop/incoming/test_partner.txt'
przypadek R03-T13 "safedrop-scan usuwa plik z incoming/ (skaner przenosi/usuwa pliki)" DOZWOLONE safedrop-scan rm /srv/safedrop/incoming/test_web_upload.txt

sprawdz R03-T14 "kontrola integralnosci: sha256sum -c clean.sha256 (root)" TAK "sha256sum -c /var/lib/safedrop/clean.sha256"

# sprzatanie ewentualnych resztek po nieudanych przypadkach
rm -f /srv/safedrop/incoming/test_web_upload.txt /srv/safedrop/incoming/test_partner.txt \
      /srv/safedrop/clean/test_reviewer.txt /srv/safedrop/clean/test_web.txt

podsumowanie
