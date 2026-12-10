# Struktura config/

Struktura `config/` odpowiada ścieżkom w systemie docelowym (`config/etc/X` → `/etc/X`), a każdy plik wgrywa się poleceniem `sudo install -m <tryb> config/etc/X /etc/X`, przy czym pliki w `sudoers.d` sprawdza się przed instalacją poleceniem `visudo -cf`.

Pliki z tygodnia 3: `systemd/system/safedrop-scanner.{path,service}`, `safedrop-honeywatch.{service,timer}`,
`rsyslog.d/30-safedrop.conf`, `logrotate.d/safedrop`, `audit/rules.d/50-safedrop.rules` (reguły z `-F path=`
ładuj dopiero po utworzeniu plików-pułapek). Skrypty pomocnicze leżą w `scripts/bin` i `scripts/sbin`.
