#!/usr/bin/env bash
# test_R02_konta.sh - dowody dla R2: konta, grupy, powloki, wygasanie, sudo.
# Uruchamianie: sudo bash test_R02_konta.sh | tee ~/evidence/R02_$(date +%F).txt
set -uo pipefail
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib_testy.sh
source "$DIR/lib_testy.sh"
wymagaj_roota
naglowek "R02 konta i grupy"

KONTA_UZYTK="sdadmin reviewer1 reviewer2 secadmin1 partner1 partner2"
KONTA_USLUG="safedrop-web safedrop-scan"

echo "### Grupy"
echo "\$ getent group sd-partners sd-reviewers sd-secadmin"
getent group sd-partners sd-reviewers sd-secadmin
echo

echo "### id kont"
for u in $KONTA_UZYTK $KONTA_USLUG; do echo "\$ id $u"; id "$u" 2>&1; done
echo

echo "### Powloka, status hasla, wygasanie"
for u in $KONTA_UZYTK $KONTA_USLUG; do
  echo "--- $u"
  echo "\$ getent passwd $u";  getent passwd "$u"
  echo "\$ passwd -S $u";      passwd -S "$u"
  echo "\$ chage -l $u";       chage -l "$u"
done
echo
echo "(oczekiwane: partner1 i partner2 -> Account expires: Jun 30, 2027)"
for u in partner1 partner2; do
  echo "\$ chage -l $u | grep 'Account expires'"
  chage -l "$u" | grep 'Account expires'
done
echo

echo "### sudo -l (uprawnienia sudo)"
for u in secadmin1 reviewer1 partner1; do
  echo "\$ sudo -l -U $u"
  sudo -l -U "$u" 2>&1 || true
  echo
done
echo "### Plik sudoers"
ls -l /etc/sudoers.d/safedrop-secadmin
cat /etc/sudoers.d/safedrop-secadmin
echo

echo "### Konta uslug: powloka i katalog domowy"
for u in $KONTA_USLUG; do
  echo "\$ getent passwd $u | cut -d: -f6,7"
  getent passwd "$u" | cut -d: -f6,7
  echo "\$ ls -ld /home/$u"
  ls -ld "/home/$u" 2>&1 || true
done
echo
echo "### Login shell partner1"
echo "\$ getent passwd partner1 | cut -d: -f7"
getent passwd partner1 | cut -d: -f7
echo "\$ runuser -u partner1 -- /bin/true; echo \$?"
runuser -u partner1 -- /bin/true; echo "$?"
echo

echo "### Testy PASS/FAIL"
echo
sprawdz R02-T1 "secadmin1 nalezy do sd-secadmin" TAK "id -nG secadmin1 | tr ' ' '\n' | grep -qx sd-secadmin"
sprawdz R02-T2 "reviewer1 NIE nalezy do sd-secadmin" NIE "id -nG reviewer1 | tr ' ' '\n' | grep -qx sd-secadmin"
sprawdz R02-T3 "partner1 ma powloke /usr/sbin/nologin" TAK "[ \"\$(getent passwd partner1 | cut -d: -f7)\" = /usr/sbin/nologin ]"
sprawdz R02-T4 "safedrop-web nie nalezy do zadnej grupy sd-*" NIE "id -nG safedrop-web | tr ' ' '\n' | grep -q '^sd-'"
sprawdz R02-T5 "safedrop-scan nie nalezy do zadnej grupy sd-*" NIE "id -nG safedrop-scan | tr ' ' '\n' | grep -q '^sd-'"
sprawdz R02-T6 "plik sudoers przechodzi visudo -c" TAK "visudo -cf /etc/sudoers.d/safedrop-secadmin"
sprawdz R02-T7 "sudoers bez NOPASSWD i bez wildcardow" NIE "grep -v '^#' /etc/sudoers.d/safedrop-secadmin | grep -E 'NOPASSWD|\*'"
sprawdz R02-T8 "partner1 wygasa 2027-06-30" TAK "[ \"\$(chage -l partner1 | grep 'Account expires' | cut -d: -f2 | xargs)\" = 'Jun 30, 2027' ]"
sprawdz R02-T9 "partner2 wygasa 2027-06-30" TAK "[ \"\$(chage -l partner2 | grep 'Account expires' | cut -d: -f2 | xargs)\" = 'Jun 30, 2027' ]"
sprawdz R02-T10 "konta uslug bez katalogu domowego" NIE "test -d /home/safedrop-web -o -d /home/safedrop-scan"
sprawdz R02-T11 "konta uslug maja powloke nologin" TAK "[ \"\$(getent passwd safedrop-web | cut -d: -f7)\" = /usr/sbin/nologin ] && [ \"\$(getent passwd safedrop-scan | cut -d: -f7)\" = /usr/sbin/nologin ]"
sprawdz R02-T12 "hasla kont zablokowane (L/LK w passwd -S)" TAK "for u in reviewer1 reviewer2 secadmin1 partner1 partner2 safedrop-web safedrop-scan; do passwd -S \$u | awk '{print \$2}' | grep -qE '^(L|LK)\$' || exit 1; done"
sprawdz R02-T13 "katalogi domowe 0750" TAK "for u in sdadmin reviewer1 reviewer2 secadmin1 partner1 partner2; do [ \"\$(stat -c %a /home/\$u)\" = 750 ] || exit 1; done"
# test wykonywany z uprawnieniami konta (nie root)
przypadek R02-T14 "partner1 moze uruchomic /bin/true (konto dziala)" DOZWOLONE partner1 /bin/true

podsumowanie
