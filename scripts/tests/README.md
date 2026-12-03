# Testy SafeDrop

Skrypty uruchamiane na serwerze jako root (`sudo`). Operacje testowe wykonywane sa
z uprawnieniami wlasciwych kont przez `runuser -u <konto> --`.

Pliki: `test_R02_konta.sh`, `test_R03_acl.sh`, wspolne funkcje w `lib_testy.sh`
(musi lezec w tym samym katalogu).

Uruchomienie i zapis dowodu:

```
mkdir -p ~/evidence
cd ~/safedrop/scripts/tests
sudo bash test_R02_konta.sh | tee ~/evidence/R02_$(date +%F).txt
sudo bash test_R03_acl.sh   | tee ~/evidence/R03_$(date +%F).txt
```

Na koncu wypisywane jest `PASS: x  FAIL: y`; kod wyjscia 1, gdy FAIL > 0
(przy `| tee` kod wyjscia mozna odczytac przez `${PIPESTATUS[0]}`).
Wymagane wczesniejsze uruchomienie skryptow z `provision/` (20, 30).
