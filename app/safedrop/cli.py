"""Komendy: flask --app safedrop <cmd>."""
import sqlite3
from datetime import datetime, timezone

import click
from flask import current_app

from .auth import hash_password
from .db import connect, init_schema

MIN_PASSWORD = 12


def create_user(conn, login, password, role):
    if len(password) < MIN_PASSWORD:
        raise ValueError("Hasło musi mieć co najmniej %d znaków." % MIN_PASSWORD)
    conn.execute(
        "INSERT INTO users (login, pw_hash, role, active, created_at) VALUES (?,?,?,1,?)",
        (login, hash_password(password), role,
         datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
    )
    conn.commit()


def init_app(app):
    @app.cli.command("init-db")
    def init_db():
        """Tworzy tabele (idempotentnie)."""
        conn = connect(current_app.config["DATABASE"])
        try:
            init_schema(conn)
        finally:
            conn.close()
        click.echo("Baza zainicjowana.")

    @app.cli.command("add-user")
    @click.argument("login")
    @click.option("--role", type=click.Choice(["partner", "reviewer"]), required=True)
    def add_user(login, role):
        """Dodaje użytkownika aplikacji (nie systemowego)."""
        password = click.prompt("Hasło (min. 12 znaków)", hide_input=True,
                                confirmation_prompt=True)
        conn = connect(current_app.config["DATABASE"])
        try:
            create_user(conn, login, password, role)
        except ValueError as e:
            raise click.ClickException(str(e)) from None
        except sqlite3.IntegrityError:
            raise click.ClickException("Użytkownik '%s' już istnieje." % login) from None
        finally:
            conn.close()
        click.echo("Dodano użytkownika %s (%s)." % (login, role))

    @app.cli.command("list-users")
    def list_users():
        """Wypisuje użytkowników aplikacji."""
        conn = connect(current_app.config["DATABASE"])
        try:
            for r in conn.execute("SELECT id, login, role, active, created_at FROM users ORDER BY id"):
                click.echo("%d\t%s\t%s\t%s\t%s" % (
                    r["id"], r["login"], r["role"],
                    "aktywny" if r["active"] else "nieaktywny", r["created_at"]))
        finally:
            conn.close()
