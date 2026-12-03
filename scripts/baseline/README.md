# Stan bazowy systemu (baseline)

`collect_baseline.sh` zapisuje stan serwera (procesy, porty, usługi systemd, konta, SUID/SGID, konfiguracja SSH/sysctl, pakiety, logi) jako dowód do porównań przed/po (R5) i punkt odniesienia dla audytu.

Uruchomienie na serwerze: `sudo bash collect_baseline.sh <etykieta>` (np. `przed`, `po-tydz2`; domyślnie `przed`).

Wyniki: `/home/$SUDO_USER/baseline/<etykieta>-<data-czas>/` (pliki `NN-nazwa.txt`, `SHA256SUMS`, katalog z chmod 700) oraz archiwum `.tar.gz` obok katalogu.

Skrypt tylko czyta stan systemu; nie zbiera `/etc/shadow` (tylko `passwd -S -a`) ani kluczy prywatnych.
Porównanie: `diff -r przed-.../ po-.../` (pomijając nagłówki z datą).
