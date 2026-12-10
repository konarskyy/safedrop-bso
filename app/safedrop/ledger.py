"""Dziennik przyjęć z łańcuchem skrótów (ledger.jsonl). Tylko biblioteka standardowa.

Każdy wpis to jedna linia JSON. Pole ``entry_hash`` to SHA-256 z kanonicznego zapisu wpisu
bez tego pola, a ``prev_hash`` wskazuje ``entry_hash`` poprzedniego wpisu. Zmiana lub
usunięcie dowolnego wpisu przerywa łańcuch od tego miejsca.

Plik tworzy root (patrz instrukcja tygodnia 3) i ustawia ``chattr +a``, dlatego
``append`` celowo NIE używa ``O_CREAT``: brak pliku ma być głośnym błędem.
"""
import fcntl
import hashlib
import json
import os
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64
_TAIL_BLOCK = 4096


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(obj):
    """Kanoniczny zapis JSON (posortowane klucze, bez zbędnych spacji)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_hash(entry):
    """SHA-256 wpisu liczony bez pola ``entry_hash``."""
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def _last_line(path):
    """Ostatnia niepusta linia pliku (bajty) albo None; czyta od końca pliku."""
    with open(path, "rb") as f:
        pos = f.seek(0, os.SEEK_END)
        data = b""
        while pos > 0:
            step = min(_TAIL_BLOCK, pos)
            pos -= step
            f.seek(pos)
            data = f.read(step) + data
            stripped = data.rstrip(b"\r\n")
            if b"\n" in stripped:
                return stripped.rsplit(b"\n", 1)[1]
        stripped = data.rstrip(b"\r\n")
        return stripped or None


def _last_state(path):
    """Zwraca (seq, entry_hash) ostatniego wpisu albo (0, GENESIS_HASH)."""
    line = _last_line(path)
    if line is None:
        return 0, GENESIS_HASH
    last = json.loads(line.decode("utf-8"))
    return int(last["seq"]), last["entry_hash"]


def append(path, event, **fields):
    """Dopisuje wpis do dziennika i zwraca go jako słownik.

    Blokada ``flock`` obejmuje odczyt ostatniego wpisu i zapis, więc równoległe
    procesy (aplikacja i skaner) nie rozgałęziają łańcucha.
    """
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        seq, prev_hash = _last_state(path)
        entry = {"seq": seq + 1, "ts": now_iso(), "event": event}
        entry.update({k: v for k, v in fields.items() if v is not None})
        entry["prev_hash"] = prev_hash
        entry["entry_hash"] = canonical_hash(entry)
        line = (_canonical(entry) + "\n").encode("utf-8")
        written = os.write(fd, line)
        if written != len(line):
            raise OSError("niepełny zapis do dziennika (%d z %d bajtów)" % (written, len(line)))
        os.fsync(fd)
        return entry
    finally:
        os.close(fd)  # zamknięcie zwalnia też flock


def iter_entries(path):
    """Generator (numer_linii, wpis_lub_None, tekst_błędu_lub_None) dla niepustych linii."""
    with open(path, "rb") as f:
        for lineno, raw in enumerate(f, start=1):
            if not raw.strip():
                continue
            try:
                entry = json.loads(raw.decode("utf-8"))
                if not isinstance(entry, dict):
                    raise ValueError("wpis nie jest obiektem JSON")
            except (ValueError, UnicodeDecodeError) as e:
                yield lineno, None, "niepoprawny JSON (%s)" % e
                continue
            yield lineno, entry, None
