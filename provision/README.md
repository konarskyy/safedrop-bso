# Provisioning SafeDrop

Skrypty kopiujemy na serwer do `~/safedrop/` i uruchamiamy kolejno jako root.
Wszystkie sa idempotentne (ponowne uruchomienie nic nie psuje).

| Kolejnosc | Skrypt | Co robi |
|---|---|---|
| 1 | `10_pakiety_i_kopia_etc.sh` | update + full-upgrade, pakiety acl/auditd/etckeeper/tree, etckeeper (commit bazowy), kopia tar `/etc` w `/root/etc-backup`, wlaczenie auditd; ostrzega o koniecznosci restartu |
| 2 | `20_konta_i_grupy.sh` (R2) | grupy sd-*, konta uslug, uzytkownicy (bez hasel, zablokowane), `chage -E` dla partnerow, katalogi domowe 0750, sudoers dla sd-secadmin |
| 3 | `30_katalogi_i_acl.sh` (R3) | struktura `/srv/safedrop`, `/var/lib/safedrop`, `/etc/safedrop`, ACL, dane testowe, `clean.sha256` |
| 4 | `35_dysk_kopii.sh` (R20) | **formatuje caly dysk `/dev/vdb`** (ext4, bez partycji), montuje w `/backup` |

Przyklad:

```
sudo bash ~/safedrop/provision/10_pakiety_i_kopia_etc.sh
sudo reboot   # jesli skrypt wypisze WYMAGANY RESTART
sudo bash ~/safedrop/provision/20_konta_i_grupy.sh
sudo bash ~/safedrop/provision/30_katalogi_i_acl.sh
sudo bash ~/safedrop/provision/35_dysk_kopii.sh          # pyta o potwierdzenie: wpisz TAK
```

`35_dysk_kopii.sh [urzadzenie] [--yes]` odmawia pracy, gdy dysk ma partycje, system plikow
lub sygnature, jest zamontowany, nie jest dyskiem ok. 10 GiB. Bez `--yes` wymaga wpisania `TAK`.
