"""Weryfikacja integralności: ``python -m safedrop.verify ledger [--path P]``.

Podkomendy kolejnych tygodni (``receipt``, ``restore``) dojdą jako kolejne parsery.
"""
import argparse
import sys

from . import ledger

DEFAULT_LEDGER = "/var/lib/safedrop/ledger.jsonl"


def check_ledger(path):
    """Sprawdza cały łańcuch; zwraca (liczba_wpisów, ostatni_wpis, lista_błędów)."""
    problems = []
    count = 0
    last = None
    prev_seq = 0
    prev_hash = ledger.GENESIS_HASH
    for lineno, entry, err in ledger.iter_entries(path):
        if err:
            problems.append("BŁĄD: wpis seq=? (linia %d): %s" % (lineno, err))
            continue
        count += 1
        seq = entry.get("seq")
        label = "BŁĄD: wpis seq=%s (linia %d): " % (seq, lineno)
        if seq != prev_seq + 1:
            problems.append(label + "oczekiwano seq=%d (brakujący lub zduplikowany wpis)"
                            % (prev_seq + 1))
        if entry.get("prev_hash") != prev_hash:
            problems.append(label + "prev_hash nie zgadza się z entry_hash poprzedniego wpisu")
        recomputed = ledger.canonical_hash(entry)
        if entry.get("entry_hash") != recomputed:
            problems.append(label + "entry_hash nie zgadza się z treścią wpisu (wpis zmodyfikowany)")
        # kolejny wpis porównujemy z tym, co ZAPISANO, aby jedna zmiana
        # nie generowała lawiny błędów w całym dalszym łańcuchu
        prev_seq = seq if isinstance(seq, int) else prev_seq + 1
        prev_hash = entry.get("entry_hash")
        last = entry
    return count, last, problems


def cmd_ledger(args):
    try:
        count, last, problems = check_ledger(args.path)
    except OSError as e:
        print("BŁĄD: nie można odczytać %s: %s" % (args.path, e), file=sys.stderr)
        return 2
    for p in problems:
        print(p)
    if problems:
        return 1
    if last is None:
        print("OK: 0 wpisów (dziennik pusty)")
    else:
        print("OK: %d wpisów, ostatni seq=%s, entry_hash=%s"
              % (count, last["seq"], last["entry_hash"]))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="safedrop-verify", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ledger = sub.add_parser("ledger", help="sprawdź łańcuch skrótów dziennika")
    p_ledger.add_argument("--path", default=DEFAULT_LEDGER, help="plik dziennika")
    p_ledger.set_defaults(func=cmd_ledger)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
