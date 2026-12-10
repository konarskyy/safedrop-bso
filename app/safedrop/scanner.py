"""Skaner plików: ``python -m safedrop.scanner`` (uruchamiany przez safedrop-scanner.service).

Dla każdego pliku w ``incoming``:
  1. otwiera go raz (O_NOFOLLOW), kopiuje bajty do prywatnej migawki i liczy SHA-256,
  2. przesyła migawkę do clamd (``clamdscan -`` czyta ze stdin, INSTREAM),
  3. czysty plik trafia do ``clean``, a zainfekowany, błędny lub z niezgodnym skrótem
     do ``quarantine`` (fail closed: gdy skan się nie uda, plik nigdy nie jest zwalniany),
  4. aktualizuje wiersz w bazie i dopisuje wpis do dziennika z łańcuchem skrótów.

Skaner nie dostaje sekretu aplikacji: konfigurację czyta z kilku zmiennych środowiskowych
ustawionych w jednostce systemd (bez EnvironmentFile).
"""
import errno
import hashlib
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from urllib.parse import quote

from . import ledger

ACTOR = "safedrop-scan"
CHUNK = 64 * 1024
SCAN_TIMEOUT = 300
WARN_EVENTS = ("SCAN_INFECTED", "SCAN_ERROR", "SCAN_HASH_MISMATCH")


def load_config(env=None):
    env = os.environ if env is None else env
    return {
        "db": env.get("SAFEDROP_DB", "/var/lib/safedrop/safedrop.db"),
        "incoming": env.get("SAFEDROP_INCOMING", "/srv/safedrop/incoming"),
        "clean": env.get("SAFEDROP_CLEAN", "/srv/safedrop/clean"),
        "quarantine": env.get("SAFEDROP_QUARANTINE", "/srv/safedrop/quarantine"),
        "ledger": env.get("SAFEDROP_LEDGER", "/var/lib/safedrop/ledger.jsonl"),
    }


def _clean_value(value, limit=200):
    """Jak w aplikacji: bez znaków sterujących i spacji (ochrona przed wstrzyknięciem linii)."""
    return repr(str(value)[:limit])[1:-1].replace(" ", "_")


def log(event, /, **fields):
    """Jedna linia na stdout. Prefiks <4> to poziom WARNING dla journald (sd-daemon)."""
    warn = event in WARN_EVENTS or event.endswith("_ERROR")
    items = " ".join("%s=%s" % (k, _clean_value(v)) for k, v in fields.items() if v is not None)
    print("%ssafedrop-scan %s %s %s" % ("<4>" if warn else "", "WARNING" if warn else "INFO",
                                        event, items), flush=True)


# --- skan ---------------------------------------------------------------

def snapshot(fd):
    """Kopiuje zawartość deskryptora do anonimowego pliku tymczasowego.

    Zwraca (plik_tymczasowy, sha256, rozmiar). Dalsze kroki (skan, kopia do celu) działają
    na tej migawce, więc to, co skanujemy, jest bajt w bajt tym, co zwolnimy.
    """
    tmp = tempfile.TemporaryFile()
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = os.read(fd, CHUNK)
        if not chunk:
            break
        digest.update(chunk)
        size += len(chunk)
        tmp.write(chunk)
    tmp.flush()
    tmp.seek(0)
    return tmp, digest.hexdigest(), size


def clamd_scan(tmp):
    """Skanuje plik przez clamdscan (stdin). Zwraca ('clean'|'infected'|'error', opis)."""
    tmp.seek(0)
    try:
        proc = subprocess.run(["clamdscan", "--no-summary", "-"], stdin=tmp,
                              capture_output=True, text=True, timeout=SCAN_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        return "error", "clamdscan: %s" % e
    out = (proc.stdout or "").strip()
    if proc.returncode == 0:
        return "clean", "OK"
    if proc.returncode == 1:
        for line in out.splitlines():
            if line.endswith(" FOUND"):
                sig = line.rsplit(": ", 1)[-1][: -len(" FOUND")].strip()
                return "infected", sig or "FOUND"
        return "infected", "FOUND"
    msg = (proc.stderr or out or "kod %d" % proc.returncode).strip().replace("\n", " ")
    return "error", "clamdscan kod %d: %s" % (proc.returncode, msg[:150])


# --- przenoszenie -------------------------------------------------------

def deliver(tmp, dest_dir, name):
    """Tworzy NOWY plik w katalogu docelowym i kopiuje do niego migawkę; zwraca ścieżkę.

    Kopia zamiast rename: nowy plik dziedziczy grupę setgid i domyślne ACL katalogu
    docelowego (np. sd-reviewers w clean/), a przeniesiony plik zachowałby grupę
    safedrop-scan z incoming/ i recenzenci nie mogliby go czytać.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    n = 0
    while True:
        target = os.path.join(dest_dir, name if n == 0 else "%s-%d" % (name, n))
        try:
            fd = os.open(target, flags, 0o640)
            break
        except FileExistsError:
            n += 1
    try:
        tmp.seek(0)
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(tmp, out, CHUNK)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        try:
            os.unlink(target)
        except OSError:
            pass
        raise
    return target


def remove_entry(path):
    """Usuwa cokolwiek, co nie jest zwykłym plikiem (dowiązanie, FIFO, katalog)."""
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        os.unlink(path)


# --- baza i dziennik ----------------------------------------------------

def db_lookup(conn, stored_name):
    return conn.execute("SELECT uuid, sha256 FROM uploads WHERE stored_name = ?",
                        (stored_name,)).fetchone()


def db_update(conn, stored_name, status, result):
    conn.execute("UPDATE uploads SET status = ?, scanned_at = ?, scan_result = ?"
                 " WHERE stored_name = ?", (status, ledger.now_iso(), result, stored_name))
    conn.commit()


# --- obsługa jednego pliku ----------------------------------------------

def process_file(cfg, conn, name):
    """Skanuje i przenosi jeden plik. Zwraca True, gdy plik opuścił incoming."""
    src = os.path.join(cfg["incoming"], name)
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return True
    except OSError as e:
        if e.errno != errno.ELOOP:
            log("SCAN_ERROR", name=name, reason="open_failed:%s" % e.strerror)
            return False
        fd = None
    if fd is None or not stat.S_ISREG(os.fstat(fd).st_mode):
        if fd is not None:
            os.close(fd)
        return _discard_irregular(cfg, name, src)

    try:
        tmp, sha, size = snapshot(fd)
    finally:
        os.close(fd)
    try:
        row = db_lookup(conn, name)
        verdict, detail = _verdict(tmp, sha, row)
        return _finish(cfg, conn, name, src, tmp, sha, size, row, verdict, detail)
    finally:
        tmp.close()


def _verdict(tmp, sha, row):
    """Zwraca (werdykt, opis): clean | infected | error | mismatch."""
    if row is not None and row["sha256"] != sha:
        return "mismatch", "HASH_MISMATCH"
    return clamd_scan(tmp)


def _discard_irregular(cfg, name, src):
    try:
        remove_entry(src)
    except OSError as e:
        log("SCAN_ERROR", name=name, reason="not_regular_unremovable:%s" % e.strerror)
        return False
    log("SCAN_ERROR", name=name, reason="not_regular")
    _ledger(cfg, "SCAN_ERROR", None, name, None, None, "not_regular")
    return True


_EVENTS = {"clean": "SCAN_CLEAN", "infected": "SCAN_INFECTED",
           "error": "SCAN_ERROR", "mismatch": "SCAN_HASH_MISMATCH"}


def _finish(cfg, conn, name, src, tmp, sha, size, row, verdict, detail):
    clean = verdict == "clean"
    dest_dir = cfg["clean"] if clean else cfg["quarantine"]
    try:
        dest = deliver(tmp, dest_dir, name)
    except OSError as e:
        log("SCAN_ERROR", name=name, reason="deliver_failed:%s" % e.strerror, dest=dest_dir)
        return False
    try:
        os.unlink(src)
    except OSError as e:
        log("SCAN_ERROR", name=name, reason="unlink_failed:%s" % e.strerror)
        return False

    uuid = row["uuid"] if row is not None else None
    event = _EVENTS[verdict]
    result = detail if verdict != "error" else "ERROR: %s" % detail
    fields = {"uuid": uuid, "name": name, "sha256": sha, "result": result}
    if row is None:
        fields["untracked"] = 1
    log(event, dest=os.path.basename(dest_dir), **fields)
    if row is not None:
        try:
            db_update(conn, name, "clean" if clean else "quarantined", result)
        except sqlite3.Error as e:
            _soft_error("DB_ERROR", name=name, reason=str(e))
    _ledger(cfg, event, uuid, name, sha, size, result)
    return True


# Błędy po przeniesieniu pliku (baza, dziennik): plik jest już obsłużony, ale kod wyjścia != 0
# sprawia, że jednostka systemd pokazuje błąd.
_soft_errors = []


def _soft_error(event, /, **fields):
    _soft_errors.append(event)
    log(event, **fields)


def _ledger(cfg, event, uuid, name, sha, size, result):
    try:
        ledger.append(cfg["ledger"], event, actor=ACTOR, uuid=uuid, name=name,
                      sha256=sha, size=size, result=result)
    except (OSError, ValueError, KeyError) as e:
        _soft_error("LEDGER_ERROR", event=event, name=name, reason=str(e))


# --- pętla główna -------------------------------------------------------

def pending(incoming):
    """Nazwy pozycji do przetworzenia (bez plików zaczynających się od kropki)."""
    return sorted(n for n in os.listdir(incoming) if not n.startswith("."))


def run(cfg):
    """Przetwarza incoming, aż będzie pusty. Zwraca kod wyjścia (0 = wszystko obsłużone)."""
    failed = set()
    del _soft_errors[:]
    # mode=rw: brak pliku bazy ma być błędem, a nie cichym utworzeniem pustej bazy
    conn = sqlite3.connect("file:%s?mode=rw" % quote(cfg["db"]), uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        while True:
            todo = [n for n in pending(cfg["incoming"]) if n not in failed]
            if not todo:
                break
            for name in todo:
                if not process_file(cfg, conn, name):
                    failed.add(name)  # nie próbujemy w kółko; jednostka zakończy się błędem
    finally:
        conn.close()
    return 1 if failed or _soft_errors else 0


def main():
    return run(load_config())


if __name__ == "__main__":
    sys.exit(main())
