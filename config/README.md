# Struktura config/

Struktura `config/` odpowiada ścieżkom w systemie docelowym (`config/etc/X` → `/etc/X`), a każdy plik wgrywa się poleceniem `sudo install -m <tryb> config/etc/X /etc/X`, przy czym pliki w `sudoers.d` sprawdza się przed instalacją poleceniem `visudo -cf`.
