"""Testy tygodnia 3: dziennik z łańcuchem, weryfikacja, skaner, honeywatch, upload.

Uruchomienie (z katalogu app/):  python3 -m unittest -v
Tylko biblioteka standardowa; testy uploadu wymagają Flaska i są pomijane bez niego.
"""
import importlib.machinery
import importlib.util
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.dirname(APP_DIR)
sys.path.insert(0, APP_DIR)

from safedrop import ledger, scanner, verify  # noqa: E402

try:
    import flask  # noqa: F401
    HAVE_FLASK = True
except ImportError:
    HAVE_FLASK = False

EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

FAKE_CLAMDSCAN = """#!/bin/sh
# Atrapa clamdscan: czyta stdin; FAKE_CLAMD_MODE=error -> kod 2.
if [ "$FAKE_CLAMD_MODE" = "error" ]; then
  echo "ERROR: Could not connect to clamd" >&2
  exit 2
fi
if grep -q EICAR; then
  echo "stdin: Eicar-Test-Signature FOUND"
  exit 1
fi
echo "stdin: OK"
exit 0
"""

SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY, login TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
    role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE uploads (id INTEGER PRIMARY KEY, uuid TEXT UNIQUE NOT NULL, owner_id INTEGER NOT NULL,
    orig_name TEXT NOT NULL, stored_name TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'received' CHECK(status IN ('received','clean','quarantined')),
    client_ip TEXT, received_at TEXT NOT NULL, scanned_at TEXT, scan_result TEXT);
"""


def sha256(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def read_lines(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class TmpCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        self.ledger_path = os.path.join(self.root, "ledger.jsonl")
        open(self.ledger_path, "w").close()


class LedgerTests(TmpCase):
    def test_chain_and_verify_ok(self):
        e1 = ledger.append(self.ledger_path, "UPLOAD", actor="alfa", size=3, nic=None)
        e2 = ledger.append(self.ledger_path, "SCAN_CLEAN", actor="safedrop-scan")
        self.assertEqual((e1["seq"], e2["seq"]), (1, 2))
        self.assertEqual(e1["prev_hash"], "0" * 64)
        self.assertEqual(e2["prev_hash"], e1["entry_hash"])
        self.assertNotIn("nic", e1)
        self.assertEqual(e1["entry_hash"], ledger.canonical_hash(e1))
        count, last, problems = verify.check_ledger(self.ledger_path)
        self.assertEqual((count, problems), (2, []))
        self.assertEqual(last["seq"], 2)

    def test_missing_file_fails_loudly(self):
        with self.assertRaises(FileNotFoundError):
            ledger.append(os.path.join(self.root, "brak.jsonl"), "UPLOAD")

    def test_unicode_and_long_tail(self):
        for i in range(3):
            ledger.append(self.ledger_path, "UPLOAD", name="zażółć_%d_%s" % (i, "x" * 6000))
        self.assertEqual(ledger.append(self.ledger_path, "UPLOAD")["seq"], 4)
        self.assertEqual(verify.check_ledger(self.ledger_path)[2], [])

    def _make(self, n=4):
        for i in range(n):
            ledger.append(self.ledger_path, "UPLOAD", actor="alfa", size=i)

    def test_tampered_entry_is_reported(self):
        self._make()
        lines = open(self.ledger_path, encoding="utf-8").read().splitlines()
        lines[1] = lines[1].replace('"size":1', '"size":999')
        open(self.ledger_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        _, _, problems = verify.check_ledger(self.ledger_path)
        self.assertEqual(len(problems), 1)
        self.assertIn("seq=2", problems[0])
        self.assertIn("linia 2", problems[0])

    def test_tampered_and_rehashed_entry_breaks_next(self):
        self._make()
        entries = read_lines(self.ledger_path)
        entries[1]["size"] = 999
        entries[1]["entry_hash"] = ledger.canonical_hash(entries[1])
        with open(self.ledger_path, "w", encoding="utf-8") as f:
            for e in entries:
                f.write(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n")
        _, _, problems = verify.check_ledger(self.ledger_path)
        self.assertEqual(len(problems), 1)
        self.assertIn("seq=3", problems[0])

    def test_deleted_middle_line_is_reported(self):
        self._make()
        lines = open(self.ledger_path, encoding="utf-8").read().splitlines()
        del lines[1]
        open(self.ledger_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        _, _, problems = verify.check_ledger(self.ledger_path)
        self.assertTrue(problems)
        self.assertIn("seq=3", problems[0])

    def test_invalid_json_line(self):
        self._make(2)
        with open(self.ledger_path, "a") as f:
            f.write("to nie jest json\n")
        _, _, problems = verify.check_ledger(self.ledger_path)
        self.assertEqual(len(problems), 1)
        self.assertIn("linia 3", problems[0])

    def test_cli_exit_codes(self):
        self._make(2)
        env = dict(os.environ, PYTHONPATH=APP_DIR)
        ok = subprocess.run([sys.executable, "-m", "safedrop.verify", "ledger", "--path",
                             self.ledger_path], capture_output=True, text=True, env=env)
        self.assertEqual(ok.returncode, 0)
        self.assertTrue(ok.stdout.startswith("OK: 2 wpisów, ostatni seq=2, entry_hash="))
        with open(self.ledger_path, "a") as f:
            f.write('{"seq":9}\n')
        bad = subprocess.run([sys.executable, "-m", "safedrop.verify", "ledger", "--path",
                              self.ledger_path], capture_output=True, text=True, env=env)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("BŁĄD: wpis seq=9", bad.stdout)


class ScannerTests(TmpCase):
    def setUp(self):
        super().setUp()
        r = self.root
        self.cfg = {k: os.path.join(r, k) for k in ("incoming", "clean", "quarantine")}
        for d in self.cfg.values():
            os.mkdir(d)
        self.cfg["db"] = os.path.join(r, "safedrop.db")
        self.cfg["ledger"] = self.ledger_path
        conn = sqlite3.connect(self.cfg["db"])
        conn.executescript(SCHEMA)
        conn.execute("INSERT INTO users VALUES (1,'alfa','x','partner',1,'2026-01-01T00:00:00Z')")
        conn.commit()
        conn.close()
        fake = os.path.join(r, "bin")
        os.mkdir(fake)
        path = os.path.join(fake, "clamdscan")
        with open(path, "w") as f:
            f.write(FAKE_CLAMDSCAN)
        os.chmod(path, 0o755)
        patcher = mock.patch.dict(os.environ, {"PATH": fake + os.pathsep + os.environ["PATH"]})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop("FAKE_CLAMD_MODE", None)

    def add(self, name, data, track=True, claimed_sha=None):
        with open(os.path.join(self.cfg["incoming"], name), "wb") as f:
            f.write(data)
        if track:
            conn = sqlite3.connect(self.cfg["db"])
            conn.execute(
                "INSERT INTO uploads (uuid, owner_id, orig_name, stored_name, sha256, size, status,"
                " client_ip, received_at) VALUES (?,?,?,?,?,?,'received','10.0.0.1','t')",
                ("u-" + name, 1, name, name, claimed_sha or sha256(data), len(data)))
            conn.commit()
            conn.close()

    def row(self, name):
        conn = sqlite3.connect(self.cfg["db"])
        conn.row_factory = sqlite3.Row
        try:
            return conn.execute("SELECT * FROM uploads WHERE stored_name=?", (name,)).fetchone()
        finally:
            conn.close()

    def ls(self, key):
        return sorted(os.listdir(self.cfg[key]))

    def run_scanner(self):
        with mock.patch("sys.stdout") as out:
            rc = scanner.run(self.cfg)
        return rc, "".join(c.args[0] + "\n" for c in out.write.call_args_list if c.args[0] != "\n")

    def test_clean_file_released(self):
        self.add("a.txt", b"zwykla tresc")
        rc, _ = self.run_scanner()
        self.assertEqual(rc, 0)
        self.assertEqual((self.ls("incoming"), self.ls("clean"), self.ls("quarantine")),
                         ([], ["a.txt"], []))
        r = self.row("a.txt")
        self.assertEqual((r["status"], r["scan_result"]), ("clean", "OK"))
        self.assertIsNotNone(r["scanned_at"])
        mode = stat.S_IMODE(os.stat(os.path.join(self.cfg["clean"], "a.txt")).st_mode)
        self.assertEqual(mode & 0o007, 0)  # brak dostępu dla "others"

    def test_eicar_to_quarantine(self):
        self.add("e.txt", EICAR.encode())
        rc, out = self.run_scanner()
        self.assertEqual(rc, 0)
        self.assertEqual((self.ls("incoming"), self.ls("clean"), self.ls("quarantine")),
                         ([], [], ["e.txt"]))
        r = self.row("e.txt")
        self.assertEqual((r["status"], r["scan_result"]), ("quarantined", "Eicar-Test-Signature"))
        self.assertIn("<4>safedrop-scan WARNING SCAN_INFECTED", out)
        self.assertIn("name=e.txt", out)

    def test_clamd_error_fails_closed(self):
        self.add("b.txt", b"niewinny plik")
        os.environ["FAKE_CLAMD_MODE"] = "error"
        rc, out = self.run_scanner()
        self.assertEqual(rc, 0)
        self.assertEqual((self.ls("clean"), self.ls("quarantine")), ([], ["b.txt"]))
        r = self.row("b.txt")
        self.assertEqual(r["status"], "quarantined")
        self.assertTrue(r["scan_result"].startswith("ERROR:"))
        self.assertIn("SCAN_ERROR", out)

    def test_missing_clamdscan_fails_closed(self):
        self.add("b.txt", b"x")
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
            self.run_scanner()
        self.assertEqual((self.ls("clean"), self.ls("quarantine")), ([], ["b.txt"]))

    def test_untracked_file_processed(self):
        self.add("reczny.txt", b"dolozony recznie", track=False)
        _, out = self.run_scanner()
        self.assertEqual(self.ls("clean"), ["reczny.txt"])
        self.assertIn("untracked=1", out)
        e = read_lines(self.ledger_path)[0]
        self.assertEqual(e["event"], "SCAN_CLEAN")
        self.assertNotIn("uuid", e)

    def test_hash_mismatch_quarantined(self):
        self.add("m.txt", b"podmieniona tresc", claimed_sha=sha256(b"oryginal"))
        _, out = self.run_scanner()
        self.assertEqual((self.ls("clean"), self.ls("quarantine")), ([], ["m.txt"]))
        r = self.row("m.txt")
        self.assertEqual((r["status"], r["scan_result"]), ("quarantined", "HASH_MISMATCH"))
        self.assertEqual(read_lines(self.ledger_path)[0]["event"], "SCAN_HASH_MISMATCH")

    def test_symlink_removed_target_untouched(self):
        outside = os.path.join(self.root, "poza.txt")
        open(outside, "w").write("tajne")
        os.symlink(outside, os.path.join(self.cfg["incoming"], "link.txt"))
        rc, out = self.run_scanner()
        self.assertEqual(rc, 0, out)
        self.assertEqual((self.ls("incoming"), self.ls("clean"), self.ls("quarantine")),
                         ([], [], []))
        self.assertEqual(open(outside).read(), "tajne")
        self.assertIn("reason=not_regular", out)
        self.assertEqual(read_lines(self.ledger_path)[0]["result"], "not_regular")

    def test_dotfiles_ignored_and_name_collision(self):
        self.add(".ukryty", b"x", track=False)
        open(os.path.join(self.cfg["clean"], "c.txt"), "w").write("stary")
        self.add("c.txt", b"nowy")
        self.run_scanner()
        self.assertEqual(self.ls("incoming"), [".ukryty"])
        self.assertEqual(self.ls("clean"), ["c.txt", "c.txt-1"])
        self.assertEqual(open(os.path.join(self.cfg["clean"], "c.txt")).read(), "stary")

    def test_ledger_chain_after_mixed_run(self):
        self.add("a.txt", b"ok")
        self.add("e.txt", EICAR.encode())
        self.run_scanner()
        entries = read_lines(self.ledger_path)
        self.assertEqual(sorted(e["event"] for e in entries), ["SCAN_CLEAN", "SCAN_INFECTED"])
        for e in entries:
            self.assertEqual(e["actor"], "safedrop-scan")
            self.assertEqual(len(e["sha256"]), 64)
        inf = [e for e in entries if e["event"] == "SCAN_INFECTED"][0]
        self.assertEqual(inf["result"], "Eicar-Test-Signature")
        self.assertEqual(inf["uuid"], "u-e.txt")
        self.assertEqual(verify.check_ledger(self.ledger_path)[2], [])

    def test_missing_ledger_logged_but_file_still_moved(self):
        self.cfg["ledger"] = os.path.join(self.root, "brak.jsonl")
        self.add("a.txt", b"ok")
        rc, out = self.run_scanner()
        self.assertEqual(rc, 1)
        self.assertEqual(self.ls("clean"), ["a.txt"])
        self.assertIn("LEDGER_ERROR", out)

    def test_subprocess_entrypoint(self):
        self.add("e.txt", EICAR.encode())
        env = dict(os.environ, PYTHONPATH=APP_DIR, SAFEDROP_DB=self.cfg["db"],
                   SAFEDROP_INCOMING=self.cfg["incoming"], SAFEDROP_CLEAN=self.cfg["clean"],
                   SAFEDROP_QUARANTINE=self.cfg["quarantine"], SAFEDROP_LEDGER=self.ledger_path)
        p = subprocess.run([sys.executable, "-m", "safedrop.scanner"], env=env,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("SCAN_INFECTED", p.stdout)
        self.assertEqual(self.ls("quarantine"), ["e.txt"])


RAW_SAMPLE = """\
type=PROCTITLE msg=audit(1765360201.100:901): proctitle=636174002F6574632F73616665
type=PATH msg=audit(1765360201.100:901): item=0 name="/srv/safedrop/clean/_archiwum/hasla_partnerow.csv" inode=131 dev=fe:00 mode=0100640 ouid=998 ogid=1002 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=CWD msg=audit(1765360201.100:901): cwd="/home/sdadmin"
type=SYSCALL msg=audit(1765360201.100:901): arch=c00000b7 syscall=56 success=yes exit=3 a0=ffffff9c items=1 ppid=2000 pid=2001 auid=1000 uid=1001 gid=1001 euid=1001 suid=1001 fsuid=1001 egid=1001 sgid=1001 fsgid=1001 tty=pts0 ses=4 comm="cat" exe="/usr/bin/cat" subj=unconfined key="honeyfile"
type=PATH msg=audit(1765360261.250:902): item=0 name=2F7372762F612062 inode=7 dev=fe:00 mode=0100640 ouid=0 ogid=1002 rdev=00:00 nametype=NORMAL cap_fp=0
type=SYSCALL msg=audit(1765360261.250:902): arch=c00000b7 syscall=56 success=no exit=-13 a0=ffffff9c items=1 ppid=2000 pid=2002 auid=1000 uid=1003 gid=1003 euid=1003 suid=1003 fsuid=1003 egid=1003 sgid=1003 fsgid=1003 tty=pts0 ses=4 comm=636174 exe="/usr/bin/cat" subj=unconfined key="honeyfile"
type=SYSCALL msg=audit(1765360300.000:903): arch=c00000b7 syscall=56 success=yes exit=3 items=1 pid=1 auid=4294967295 uid=0 comm="cat" exe="/usr/bin/cat" key="honeyfile"
"""


class HoneywatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.join(REPO_DIR, "scripts", "sbin", "safedrop-honeywatch")
        loader = importlib.machinery.SourceFileLoader("honeywatch", path)
        spec = importlib.util.spec_from_loader("honeywatch", loader)
        cls.hw = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.hw)
        cls.names = {0: "root", 1001: "reviewer1", 1003: "partner1", 1000: "sdadmin"}

    def resolver(self, uid):
        return self.names[uid]

    def test_parse_two_events_ordered(self):
        evs = self.hw.parse_events(RAW_SAMPLE)
        self.assertEqual([e["serial"] for e in evs], ["901", "902", "903"])
        e = evs[0]
        self.assertEqual((e["file"], e["auid"], e["uid"], e["comm"], e["exe"], e["success"]),
                         ("/srv/safedrop/clean/_archiwum/hasla_partnerow.csv", "1000", "1001",
                          "cat", "/usr/bin/cat", "yes"))

    def test_hex_decoding_and_denied(self):
        e = self.hw.parse_events(RAW_SAMPLE)[1]
        self.assertEqual(e["file"], "/srv/a b")
        self.assertEqual(e["comm"], "cat")
        msg = self.hw.format_alert(e, self.resolver)
        self.assertIn("wynik=denied", msg)
        self.assertIn("auid=1000(sdadmin) uid=1003(partner1)", msg)
        self.assertIn("czas=2025-12-10T09:51:01Z", msg)

    def test_format_success_and_unset(self):
        evs = self.hw.parse_events(RAW_SAMPLE)
        msg = self.hw.format_alert(evs[0], self.resolver)
        self.assertTrue(msg.startswith("HONEYFILE_ALERT plik=/srv/safedrop/clean/_archiwum/"))
        self.assertIn("auid=1000(sdadmin) uid=1001(reviewer1) proces=cat exe=/usr/bin/cat "
                      "wynik=success", msg)
        self.assertIn("auid=unset uid=0(root)", self.hw.format_alert(evs[2], self.resolver))

    def test_empty_input(self):
        self.assertEqual(self.hw.parse_events(""), [])


@unittest.skipUnless(HAVE_FLASK, "Flask niezainstalowany")
class UploadTests(TmpCase):
    def setUp(self):
        super().setUp()
        r = self.root
        self.dirs = {k: os.path.join(r, k) for k in ("incoming", "staging", "clean", "quarantine")}
        for d in self.dirs.values():
            os.mkdir(d)
        self.db_path = os.path.join(r, "safedrop.db")
        env = {"SAFEDROP_SECRET_KEY": "test", "SAFEDROP_DB": self.db_path,
               "SAFEDROP_INCOMING": self.dirs["incoming"], "SAFEDROP_STAGING": self.dirs["staging"],
               "SAFEDROP_CLEAN": self.dirs["clean"], "SAFEDROP_QUARANTINE": self.dirs["quarantine"],
               "SAFEDROP_LEDGER": self.ledger_path}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        from safedrop import create_app
        from safedrop.cli import create_user
        from safedrop.db import connect, init_schema
        conn = connect(self.db_path)
        init_schema(conn)
        create_user(conn, "alfa", "haslo-testowe-123", "partner")
        conn.close()
        self.app = create_app()
        self.client = self.app.test_client()
        self.base = "https://localhost"
        self.client.get("/login", base_url=self.base)
        with self.client.session_transaction() as s:
            tok = s["csrf"]
        self.client.post("/login", data={"login": "alfa", "password": "haslo-testowe-123",
                                         "csrf_token": tok}, base_url=self.base)
        with self.client.session_transaction() as s:
            self.csrf = s["csrf"]

    def post_file(self, data=b"zawartosc", name="plik.txt"):
        import io
        return self.client.post("/upload", base_url=self.base, content_type="multipart/form-data",
                                data={"csrf_token": self.csrf, "file": (io.BytesIO(data), name)})

    def rows(self):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute("SELECT stored_name, sha256, status FROM uploads").fetchall()
        finally:
            conn.close()

    def test_upload_goes_staging_to_incoming_with_ledger(self):
        resp = self.post_file()
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(os.listdir(self.dirs["staging"]), [])
        (stored, sha, status), = self.rows()
        self.assertEqual(os.listdir(self.dirs["incoming"]), [stored])
        self.assertEqual(status, "received")
        self.assertEqual(sha, sha256(b"zawartosc"))
        entries = read_lines(self.ledger_path)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual((e["event"], e["actor"], e["name"], e["sha256"], e["size"]),
                         ("UPLOAD", "alfa", "plik.txt", sha, 9))
        self.assertEqual(verify.check_ledger(self.ledger_path)[2], [])

    def test_ledger_failure_fails_closed(self):
        os.unlink(self.ledger_path)
        resp = self.post_file()
        self.assertEqual(resp.status_code, 500)
        self.assertEqual(os.listdir(self.dirs["staging"]), [])
        self.assertEqual(os.listdir(self.dirs["incoming"]), [])
        self.assertEqual(self.rows(), [])

    def test_upload_then_scanner_end_to_end(self):
        self.post_file(EICAR.encode(), "eicar.txt")
        fake = os.path.join(self.root, "bin")
        os.mkdir(fake)
        with open(os.path.join(fake, "clamdscan"), "w") as f:
            f.write(FAKE_CLAMDSCAN)
        os.chmod(os.path.join(fake, "clamdscan"), 0o755)
        cfg = scanner.load_config()
        with mock.patch.dict(os.environ, {"PATH": fake + os.pathsep + os.environ["PATH"]}), \
                mock.patch("sys.stdout"):
            self.assertEqual(scanner.run(cfg), 0)
        self.assertEqual(len(os.listdir(self.dirs["quarantine"])), 1)
        self.assertEqual(self.rows()[0][2], "quarantined")
        events = [e["event"] for e in read_lines(self.ledger_path)]
        self.assertEqual(events, ["UPLOAD", "SCAN_INFECTED"])
        self.assertEqual(verify.check_ledger(self.ledger_path)[2], [])


if __name__ == "__main__":
    unittest.main()
