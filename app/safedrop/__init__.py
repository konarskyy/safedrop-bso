"""SafeDrop - prosta aplikacja do bezpiecznego przekazywania plików."""
import logging
import os
import sys


def _configure_logging():
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("safedrop %(levelname)s %(message)s"))
    log = logging.getLogger("safedrop")
    log.handlers[:] = [handler]
    log.setLevel(logging.INFO)
    log.propagate = False


def create_app():
    # Flask importujemy tutaj, aby moduły pomocnicze (scanner, ledger, verify) działały
    # bez ładowania frameworka WWW.
    from flask import Flask, render_template
    from werkzeug.middleware.proxy_fix import ProxyFix

    secret = os.environ.get("SAFEDROP_SECRET_KEY", "")
    if not secret:
        raise RuntimeError(
            "Brak wymaganej zmiennej środowiskowej SAFEDROP_SECRET_KEY "
            "(ustaw ją w /etc/safedrop/safedrop.env)."
        )
    try:
        max_mb = int(os.environ.get("SAFEDROP_MAX_MB", "20"))
        if max_mb < 1:
            raise ValueError
    except ValueError:
        raise RuntimeError("SAFEDROP_MAX_MB musi być dodatnią liczbą całkowitą.") from None

    _configure_logging()

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secret,
        DATABASE=os.environ.get("SAFEDROP_DB", "/var/lib/safedrop/safedrop.db"),
        INCOMING_DIR=os.environ.get("SAFEDROP_INCOMING", "/srv/safedrop/incoming"),
        CLEAN_DIR=os.environ.get("SAFEDROP_CLEAN", "/srv/safedrop/clean"),
        STAGING_DIR=os.environ.get("SAFEDROP_STAGING", "/srv/safedrop/staging"),
        QUARANTINE_DIR=os.environ.get("SAFEDROP_QUARANTINE", "/srv/safedrop/quarantine"),
        LEDGER_PATH=os.environ.get("SAFEDROP_LEDGER", "/var/lib/safedrop/ledger.jsonl"),
        MAX_CONTENT_LENGTH=max_mb * 1024 * 1024,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    from . import auth, cli, db, views

    db.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(views.bp)
    cli.init_app(app)

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("403.html"), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("404.html"), 404

    @app.errorhandler(413)
    def too_large(_e):
        from .auth import current_user, log_event

        user = current_user()
        log_event("UPLOAD_REJECT", user=user["login"] if user else "-", reason="too_large")
        return render_template("upload.html", error="Plik jest za duży."), 413

    return app
