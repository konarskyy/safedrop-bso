"""Trasy aplikacji."""
import hashlib
import os
import uuid
from datetime import datetime, timezone

from flask import (Blueprint, current_app, flash, jsonify, redirect,
                   render_template, request, url_for)
from werkzeug.utils import secure_filename

from . import ledger
from .auth import client_ip, current_user, log_event, role_required
from .db import get_db

bp = Blueprint("views", __name__)

CHUNK = 64 * 1024


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@bp.route("/health")
def health():
    try:
        get_db().execute("SELECT 1").fetchone()
        db_ok = True
    except Exception:  # noqa: BLE001 - endpoint zdrowia ma nie rzucać wyjątków
        db_ok = False
    return jsonify(status="ok", db=db_ok), (200 if db_ok else 503)


@bp.route("/")
def index():
    user = current_user()
    if user is None:
        return redirect(url_for("auth.login"))
    target = "views.upload" if user["role"] == "partner" else "views.pliki"
    return redirect(url_for(target))


def _save_stream(stream, directory, stored_name):
    """Zapisuje strumień do nowego pliku w staging/ (O_EXCL, O_NOFOLLOW, 0640); zwraca (sha256, rozmiar)."""
    path = os.path.join(directory, stored_name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    digest = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = stream.read(CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
                out.write(chunk)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return digest.hexdigest(), size, path


def _publish(db, user, file_uuid, orig, stored, sha, size, staged):
    """Rejestruje plik i dopiero potem wpuszcza go do incoming/.

    Kolejność: wiersz w bazie -> wpis UPLOAD w dzienniku -> commit -> rename staging/ -> incoming/.
    Commit musi poprzedzać rename, bo skaner startuje w chwili pojawienia się pliku w incoming/
    i musi już widzieć jego wiersz w bazie. Błąd dziennika kończy upload (fail closed).
    """
    db.execute(
        "INSERT INTO uploads (uuid, owner_id, orig_name, stored_name, sha256, size,"
        " status, client_ip, received_at) VALUES (?,?,?,?,?,?,'received',?,?)",
        (file_uuid, user["id"], orig[:255], stored, sha, size, client_ip(), now_iso()),
    )
    try:
        ledger.append(current_app.config["LEDGER_PATH"], "UPLOAD", actor=user["login"],
                      ip=client_ip(), uuid=file_uuid, name=orig[:255], sha256=sha, size=size)
    except Exception:
        db.rollback()
        log_event("LEDGER_ERROR", user=user["login"], uuid=file_uuid)
        current_app.logger.exception("Błąd zapisu do dziennika")
        raise
    db.commit()
    target = os.path.join(current_app.config["INCOMING_DIR"], stored)
    try:
        os.rename(staged, target)  # ten sam system plików, operacja atomowa
    except OSError:
        _abort_upload(db, user, file_uuid, stored)
        raise


def _abort_upload(db, user, file_uuid, stored):
    """Wycofuje zarejestrowany upload, którego pliku nie udało się wpuścić do incoming/."""
    try:
        db.execute("DELETE FROM uploads WHERE uuid = ?", (file_uuid,))
        db.commit()
        ledger.append(current_app.config["LEDGER_PATH"], "UPLOAD_ABORT",
                      actor=user["login"], uuid=file_uuid, name=stored)
    except Exception:  # noqa: BLE001 - wycofanie jest best-effort
        current_app.logger.exception("Nie udało się wycofać uploadu %s", file_uuid)


@bp.route("/upload", methods=["GET", "POST"])
@role_required("partner")
def upload():
    user = current_user()
    if request.method == "POST":
        f = request.files.get("file")
        if f is None or not f.filename:
            log_event("UPLOAD_REJECT", user=user["login"], reason="no_file")
            return render_template("upload.html", error="Nie wybrano pliku."), 400
        orig = f.filename
        safe = secure_filename(orig) or "plik"
        file_uuid = uuid.uuid4().hex
        stored = "%s__%s" % (file_uuid, safe)
        try:
            sha, size, staged = _save_stream(f.stream, current_app.config["STAGING_DIR"], stored)
        except OSError:
            current_app.logger.exception("Błąd zapisu pliku")
            log_event("UPLOAD_REJECT", user=user["login"], reason="write_error")
            return render_template("upload.html", error="Nie udało się zapisać pliku."), 500
        if size == 0:
            os.unlink(staged)
            log_event("UPLOAD_REJECT", user=user["login"], reason="empty_file")
            return render_template("upload.html", error="Plik jest pusty."), 400
        try:
            _publish(get_db(), user, file_uuid, orig, stored, sha, size, staged)
        except Exception:  # noqa: BLE001 - po błędzie sprzątamy i zgłaszamy 500
            try:
                os.unlink(staged)
            except OSError:
                pass
            log_event("UPLOAD_REJECT", user=user["login"], reason="register_error")
            return render_template("upload.html", error="Nie udało się zarejestrować pliku."), 500
        log_event("UPLOAD_OK", user=user["login"], uuid=file_uuid, name=orig[:255],
                  size=size, sha256=sha)
        flash("Przyjęto plik, SHA-256: %s" % sha)
        return redirect(url_for("views.upload"))
    return render_template("upload.html")


@bp.route("/moje")
@role_required("partner")
def moje():
    rows = get_db().execute(
        "SELECT orig_name, sha256, size, status, received_at FROM uploads"
        " WHERE owner_id = ? ORDER BY id DESC", (current_user()["id"],)
    ).fetchall()
    return render_template("moje.html", rows=rows)


@bp.route("/pliki")
@role_required("reviewer")
def pliki():
    db = get_db()
    rows = db.execute(
        "SELECT orig_name, sha256, size, received_at FROM uploads"
        " WHERE status = 'clean' ORDER BY id DESC"
    ).fetchall()
    quarantined = db.execute(
        "SELECT COUNT(*) FROM uploads WHERE status = 'quarantined'"
    ).fetchone()[0]
    return render_template("pliki.html", rows=rows, quarantined=quarantined)
