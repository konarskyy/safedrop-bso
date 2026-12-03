#!/usr/bin/env bash
# Wspolne funkcje testowe (ladowane przez test_R02_konta.sh i test_R03_acl.sh).
PASS=0
FAIL=0

wymagaj_roota() {
  if [[ $EUID -ne 0 ]]; then
    echo "[BLAD] Uruchom jako root: sudo bash $0" >&2
    exit 1
  fi
}

naglowek() {
  echo "# Test: $1"
  echo "# Data:     $(date '+%F %T %z')"
  echo "# Host:     $(hostname)"
  echo "# Uruchomil: $(id)"
  echo
}

# przypadek <id> <opis> <DOZWOLONE|ZABRONIONE> <konto> <polecenie...>
# Polecenie wykonywane z uprawnieniami konta: runuser -u <konto> -- <polecenie...>
przypadek() {
  local id=$1 opis=$2 oczek=$3 konto=$4; shift 4
  echo "== [$id] $opis (oczekiwane: $oczek)"
  echo "\$ runuser -u $konto -- $*"
  local wyj rc=0 wynik
  wyj=$(runuser -u "$konto" -- "$@" 2>&1) || rc=$?
  [[ -n $wyj ]] && echo "$wyj"
  if (( rc == 0 )); then wynik=DOZWOLONE; else wynik=ZABRONIONE; fi
  if [[ $wynik == "$oczek" ]]; then
    echo "=> wynik: $wynik (zgodne z oczekiwanym) [PASS]"
    PASS=$((PASS+1))
  else
    echo "=> wynik: $wynik (NIEZGODNE z oczekiwanym: $oczek) [FAIL]"
    FAIL=$((FAIL+1))
  fi
  echo
}

# sprawdz <id> <opis> <oczekiwane> <polecenie-powloki jako string>  - warunek wykonywany jako root (kontrola konfiguracji)
sprawdz() {
  local id=$1 opis=$2 oczek=$3 cmd=$4
  echo "== [$id] $opis (oczekiwane: $oczek)"
  echo "\$ $cmd"
  local wyj rc=0 wynik
  wyj=$(bash -c "$cmd" 2>&1) || rc=$?
  [[ -n $wyj ]] && echo "$wyj"
  if (( rc == 0 )); then wynik=TAK; else wynik=NIE; fi
  if [[ $wynik == "$oczek" ]]; then
    echo "=> wynik: $wynik (zgodne z oczekiwanym) [PASS]"
    PASS=$((PASS+1))
  else
    echo "=> wynik: $wynik (NIEZGODNE z oczekiwanym: $oczek) [FAIL]"
    FAIL=$((FAIL+1))
  fi
  echo
}

podsumowanie() {
  echo "=============================="
  echo "PASS: $PASS  FAIL: $FAIL"
  (( FAIL == 0 )) || exit 1
}
