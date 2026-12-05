# -*- coding: utf-8 -*-
"""Cakes Art Betty — petite application Flask (vitrine + espace client).

Sécurité démontrée dans ce fichier :
- Mots de passe HACHÉS (werkzeug, scrypt) — jamais stockés en clair.
- Protection CSRF sur tous les formulaires (jeton par session).
- Requêtes SQL PARAMÉTRÉES (pas d'injection SQL).
- Cookies de session HttpOnly + SameSite, Secure activable via HTTPS.
- En-têtes de sécurité (CSP, X-Content-Type-Options, X-Frame-Options...).
- Contrôle d'accès : un client ne voit QUE ses propres commandes.
"""
import os
import re
import sqlite3
import secrets
from functools import wraps
from datetime import datetime

from flask import (Flask, g, render_template, request, redirect, url_for,
                   session, flash, abort)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "cakesartbetty.db"))

app = Flask(__name__)
app.config.update(
    # En production, DÉFINIR SECRET_KEY via une variable d'environnement.
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,          # le cookie n'est pas lisible en JS
    SESSION_COOKIE_SAMESITE="Lax",         # limite le CSRF inter-site
    # Mettre COOKIE_SECURE=1 une fois le HTTPS activé (cookie envoyé en HTTPS seulement)
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=256 * 1024,         # limite la taille des requêtes
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------------------------------------------------------------- base de données
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            nom TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id),
            nom TEXT NOT NULL,
            email TEXT NOT NULL,
            tel TEXT,
            type TEXT NOT NULL,
            date_souhaitee TEXT,
            parts INTEGER,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    db.commit()
    db.close()


# --------------------------------------------------------------------- sécurité
@app.before_request
def ensure_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)


def check_csrf():
    sent = request.form.get("csrf_token", "")
    real = session.get("csrf_token", "")
    if not real or not sent or not secrets.compare_digest(sent, real):
        abort(400, description="Jeton CSRF invalide")


def current_user():
    uid = session.get("user_id")
    if uid is None:
        return None
    return get_db().execute(
        "SELECT id, email, nom FROM users WHERE id = ?", (uid,)
    ).fetchone()


@app.context_processor
def inject_globals():
    return {"csrf_token": session.get("csrf_token"), "current_user": current_user()}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    )
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("user_id") is None:
            flash("Connectez-vous pour accéder à votre espace.", "info")
            return redirect(url_for("connexion"))
        return view(*args, **kwargs)
    return wrapped


# ------------------------------------------------------------------------ routes
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/inscription", methods=["GET", "POST"])
def inscription():
    if request.method == "POST":
        check_csrf()
        nom = request.form.get("nom", "").strip()
        email = request.form.get("email", "").strip().lower()
        pwd = request.form.get("password", "")
        if not nom or not EMAIL_RE.match(email) or len(pwd) < 8:
            flash("Vérifiez vos informations (mot de passe : 8 caractères minimum).", "error")
            return render_template("inscription.html", nom=nom, email=email)
        db = get_db()
        if db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            flash("Un compte existe déjà avec cet e-mail.", "error")
            return render_template("inscription.html", nom=nom, email=email)
        db.execute(
            "INSERT INTO users(email, nom, password_hash, created_at) VALUES (?,?,?,?)",
            (email, nom, generate_password_hash(pwd), datetime.utcnow().isoformat()),
        )
        db.commit()
        flash("Compte créé avec succès. Vous pouvez vous connecter.", "success")
        return redirect(url_for("connexion"))
    return render_template("inscription.html")


@app.route("/connexion", methods=["GET", "POST"])
def connexion():
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", "").strip().lower()
        pwd = request.form.get("password", "")
        row = get_db().execute(
            "SELECT id, password_hash FROM users WHERE email = ?", (email,)
        ).fetchone()
        # message volontairement identique (on ne révèle pas si l'e-mail existe)
        if row is None or not check_password_hash(row["password_hash"], pwd):
            flash("E-mail ou mot de passe incorrect.", "error")
            return render_template("connexion.html", email=email)
        session.clear()                       # anti fixation de session
        session["user_id"] = row["id"]
        session["csrf_token"] = secrets.token_hex(16)
        flash("Connexion réussie.", "success")
        return redirect(url_for("mes_commandes"))
    return render_template("connexion.html")


@app.route("/deconnexion", methods=["POST"])
def deconnexion():
    check_csrf()
    session.clear()
    flash("Vous êtes déconnecté.", "info")
    return redirect(url_for("index"))


@app.route("/commande", methods=["POST"])
def commande():
    check_csrf()
    f = request.form
    nom = f.get("nom", "").strip()
    email = f.get("email", "").strip().lower()
    type_ = f.get("type", "").strip()
    message = f.get("message", "").strip()
    if not nom or not EMAIL_RE.match(email) or not type_ or not message:
        flash("Merci de remplir les champs obligatoires.", "error")
        return redirect(url_for("index") + "#commande")
    parts_raw = f.get("parts", "").strip()
    parts = int(parts_raw) if parts_raw.isdigit() else None
    db = get_db()
    db.execute(
        "INSERT INTO orders(user_id, nom, email, tel, type, date_souhaitee, parts, message, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (session.get("user_id"), nom, email, f.get("tel", "").strip(), type_,
         f.get("date", "").strip(), parts, message, datetime.utcnow().isoformat()),
    )
    db.commit()
    flash("Merci " + nom + " ! Votre demande est bien prise en compte, Betty vous recontacte vite.", "success")
    return redirect(url_for("index") + "#commande")


@app.route("/mes-commandes")
@login_required
def mes_commandes():
    # Contrôle d'accès : on ne lit QUE les commandes de l'utilisateur connecté.
    rows = get_db().execute(
        "SELECT type, date_souhaitee, parts, message, created_at "
        "FROM orders WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    ).fetchall()
    return render_template("mes_commandes.html", orders=rows)


# Initialise la base au démarrage (sous gunicorn comme en direct).
init_db()

if __name__ == "__main__":
    # Développement local uniquement. En production : gunicorn (voir deploy/).
    app.run(host="127.0.0.1", port=8000, debug=False)
