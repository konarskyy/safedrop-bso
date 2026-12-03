"""Logowanie, role i CSRF."""
import hmac
import logging
import secrets
import time
from functools import wraps

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db

log = logging.getLogger("safedrop")

bp = Blueprint("auth", __name__)

MAX_FAILS = 5
WINDOW_SECONDS = 600
# Licznik w pamięci procesu (osobny dla każdego workera gunicorna).
_failures = {}

# Hash używany do wyrównania czasu odpowiedzi dla nieistniejących loginów.
_DUMMY_HASH = generate_password_hash("safedrop-dummy-password")


def clean(value, limit=200):
    """Zabezpiecza wartość od użytkownika przed wstrzyknięciem linii do logów."""
    text = str(value)[:limit]
    return repr(text)[1:-1].replace(" ", "_")


def client_ip():
    return request.remote_addr or "-"


def log_event(event, user="-", **fields):
    """Zdarzenie jako klucz=wartość: user, ip, potem pozostałe pola."""
    items = [("user", user), ("ip", client_ip())] + list(fields.items())
    log.info("%s %s", event, " ".join("%s=%s" % (k, clean(v)) for k, v in items))


def current_user():
    return g.get("user")


@bp.before_app_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid is not None:
        row = get_db().execute(
            "SELECT id, login, role FROM users WHERE id = ? AND active = 1", (uid,)
        ).fetchone()
        if row is None:
            session.clear()
        else:
            g.user = row


# --- CSRF ---------------------------------------------------------------

def csrf_token():
    token = session.get("csrf")
    if not token:
        token = secrets.token_hex(32)
        session["csrf"] = token
    return token


def verify_csrf():
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf", "")
    if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
        abort(403)


@bp.before_app_request
def check_csrf():
    if request.method == "POST":
        verify_csrf()


@bp.app_context_processor
def inject_helpers():
    return {"csrf_token": csrf_token, "user": current_user()}


# --- role ---------------------------------------------------------------

def role_required(role):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                return redirect(url_for("auth.login"))
            if user["role"] != role:
                log_event("ACCESS_DENIED", user=user["login"], path=request.path,
                          role=user["role"])
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


# --- ograniczanie prób --------------------------------------------------

def _recent_fails(login):
    now = time.monotonic()
    fresh = [t for t in _failures.get(login, []) if now - t < WINDOW_SECONDS]
    if fresh:
        _failures[login] = fresh
    else:
        _failures.pop(login, None)
    return len(fresh)


def _is_locked(login):
    return _recent_fails(login) >= MAX_FAILS


def _register_fail(login):
    _failures.setdefault(login, []).append(time.monotonic())


# --- trasy --------------------------------------------------------------

@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_name = request.form.get("login", "").strip()[:64]
        password = request.form.get("password", "")
        if _is_locked(login_name):
            log_event("LOGIN_LOCKED", user=login_name)
            flash("Zbyt wiele nieudanych prób. Spróbuj ponownie za kilka minut.")
            return render_template("login.html"), 429
        row = get_db().execute(
            "SELECT id, pw_hash, active FROM users WHERE login = ?", (login_name,)
        ).fetchone()
        ok = check_password_hash(row["pw_hash"] if row else _DUMMY_HASH, password)
        if row is None or not ok or not row["active"]:
            reason = "unknown_user" if row is None else (
                "bad_password" if not ok else "inactive")
            _register_fail(login_name)
            log_event("LOGIN_FAIL", user=login_name, reason=reason)
            flash("Nieprawidłowy login lub hasło.")
            return render_template("login.html"), 401
        _failures.pop(login_name, None)
        session.clear()
        session["uid"] = row["id"]
        session["csrf"] = secrets.token_hex(32)
        log_event("LOGIN_OK", user=login_name)
        return redirect(url_for("views.index"))
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("auth.login"))


def hash_password(password):
    return generate_password_hash(password)
