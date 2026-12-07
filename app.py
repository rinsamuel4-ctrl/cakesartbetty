# -*- coding: utf-8 -*-
"""Cakes Art Betty — petite application Flask (vitrine + espace client).

Base de données : PostgreSQL (RDS) si la variable DATABASE_URL est définie,
sinon SQLite en local. Le code SQL est écrit avec des '?' et adapté
automatiquement pour PostgreSQL.

Sécurité démontrée :
- Secret de la base lu via AWS Secrets Manager (jamais stocké en clair sur disque).
- Mots de passe HACHÉS (werkzeug, scrypt) — jamais en clair.
- Protection CSRF sur tous les formulaires (jeton par session).
- Requêtes SQL PARAMÉTRÉES (pas d'injection SQL).
- Cookies de session HttpOnly + SameSite, Secure activable via HTTPS.
- En-têtes de sécurité (CSP, X-Content-Type-Options, X-Frame-Options...).
- Contrôle d'accès : un client ne voit QUE ses propres commandes.
"""
import os
import re
import secrets
from functools import wraps
from datetime import datetime

from flask import (Flask, g, render_template, request, redirect, url_for,
                   session, flash, abort)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()


def _resolve_database_url():
    """Récupère DATABASE_URL depuis AWS Secrets Manager si DB_SECRET_NAME est défini.

    Avantage sécurité : le mot de passe de la base n'est JAMAIS écrit en clair
    sur le disque de l'instance. L'application le lit au démarrage via le rôle
    IAM de l'EC2 (principe du moindre privilège, modèle de responsabilité partagée).
    """
    secret_name = os.environ.get("DB_SECRET_NAME", "").strip()
    if not secret_name:
        return ""
    import json
    import boto3
    region = os.environ.get("AWS_REGION", "us-east-1")
    client = boto3.client("secretsmanager", region_name=region)
    resp = client.get_secret_value(SecretId=secret_name)
    return json.loads(resp["SecretString"]).get("DATABASE_URL", "").strip()


if not DATABASE_URL:
    DATABASE_URL = _resolve_database_url()

PG = DATABASE_URL.startswith("postgres")           # True => PostgreSQL (RDS)
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "cakesartbetty.db"))

if PG:
    import psycopg2
    import psycopg2.extras

# ------------------------------------------------------------------ stockage S3
S3_BUCKET = os.environ.get("S3_BUCKET", "").strip()
S3_REGION = os.environ.get("AWS_REGION", "us-east-1")
PRESIGN_TTL = 300  # durée de vie d'une URL présignée, en secondes (5 min)
# Types d'images autorisés -> extension de fichier correspondante (liste blanche)
ALLOWED_IMG = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}


def s3_client():
    import boto3
    return boto3.client("s3", region_name=S3_REGION)


def upload_photo(file_storage):
    """Téléverse une image vers S3 (objet PRIVÉ, chiffré). Renvoie la clé ou None.

    - Type contrôlé par liste blanche (jpg/png/webp), jamais le nom fourni par le client.
    - Clé aléatoire (uuid) -> pas d'énumération ni d'écrasement possible.
    - Taille bornée par MAX_CONTENT_LENGTH (Flask renvoie 413 au-delà).
    - Chiffrement au repos imposé à l'écriture (ServerSideEncryption).
    """
    if not S3_BUCKET or file_storage is None or not file_storage.filename:
        return None
    mimetype = (file_storage.mimetype or "").lower()
    ext = ALLOWED_IMG.get(mimetype)
    if ext is None:
        return None  # type non autorisé -> fichier ignoré
    import uuid
    key = "commandes/" + uuid.uuid4().hex + ext
    s3_client().put_object(
        Bucket=S3_BUCKET,
        Key=key,
        Body=file_storage.read(),
        ContentType=mimetype,
        ServerSideEncryption="AES256",
    )
    return key


def presign(key):
    """URL temporaire signée pour lire un objet PRIVÉ — valable PRESIGN_TTL secondes."""
    if not key or not S3_BUCKET:
        return None
    return s3_client().generate_presigned_url(
        "get_object",
        Params={"Bucket": S3_BUCKET, "Key": key},
        ExpiresIn=PRESIGN_TTL,
    )


app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,   # 5 Mo max (photos de commande)
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------------------------------------------------------------- base de données
def q(sql):
    """Adapte les placeholders '?' -> '%s' pour PostgreSQL."""
    return sql.replace("?", "%s") if PG else sql


def get_db():
    if "db" not in g:
        if PG:
            g.db = psycopg2.connect(DATABASE_URL,
                                    cursor_factory=psycopg2.extras.RealDictCursor)
        else:
            import sqlite3
            g.db = sqlite3.connect(DB_PATH)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def db_exec(sql, params=()):
    """Exécute une requête et renvoie le curseur (fetchone/fetchall dessus)."""
    cur = get_db().cursor()
    cur.execute(q(sql), params)
    return cur


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    id_col = "SERIAL PRIMARY KEY" if PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
    schema = f"""
        CREATE TABLE IF NOT EXISTS users(
            id {id_col},
            email TEXT UNIQUE NOT NULL,
            nom TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS orders(
            id {id_col},
            user_id INTEGER REFERENCES users(id),
            nom TEXT NOT NULL,
            email TEXT NOT NULL,
            tel TEXT,
            type TEXT NOT NULL,
            date_souhaitee TEXT,
            parts INTEGER,
            message TEXT NOT NULL,
            photo_key TEXT,
            created_at TEXT NOT NULL
        );
    """
    if PG:
        conn = psycopg2.connect(DATABASE_URL)
        cur = conn.cursor()
        cur.execute(schema)
        # Migration douce si la table orders existait déjà sans photo_key
        cur.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS photo_key TEXT")
        conn.commit()
        conn.close()
    else:
        import sqlite3
        conn = sqlite3.connect(DB_PATH)
        conn.executescript(schema)
        try:
            conn.execute("ALTER TABLE orders ADD COLUMN photo_key TEXT")
        except sqlite3.OperationalError:
            pass  # colonne déjà présente
        conn.commit()
        conn.close()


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
    return db_exec("SELECT id, email, nom FROM users WHERE id = ?", (uid,)).fetchone()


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
        "script-src 'self'; "
        "img-src 'self' data: https://*.s3.amazonaws.com https://*.s3.us-east-1.amazonaws.com; "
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
        if db_exec("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
            flash("Un compte existe déjà avec cet e-mail.", "error")
            return render_template("inscription.html", nom=nom, email=email)
        db_exec(
            "INSERT INTO users(email, nom, password_hash, created_at) VALUES (?,?,?,?)",
            (email, nom, generate_password_hash(pwd), datetime.utcnow().isoformat()),
        )
        get_db().commit()
        flash("Compte créé avec succès. Vous pouvez vous connecter.", "success")
        return redirect(url_for("connexion"))
    return render_template("inscription.html")


@app.route("/connexion", methods=["GET", "POST"])
def connexion():
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", "").strip().lower()
        pwd = request.form.get("password", "")
        row = db_exec("SELECT id, password_hash FROM users WHERE email = ?", (email,)).fetchone()
        if row is None or not check_password_hash(row["password_hash"], pwd):
            flash("E-mail ou mot de passe incorrect.", "error")
            return render_template("connexion.html", email=email)
        session.clear()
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
    photo_key = upload_photo(request.files.get("photo"))
    db_exec(
        "INSERT INTO orders(user_id, nom, email, tel, type, date_souhaitee, parts, message, photo_key, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (session.get("user_id"), nom, email, f.get("tel", "").strip(), type_,
         f.get("date", "").strip(), parts, message, photo_key, datetime.utcnow().isoformat()),
    )
    get_db().commit()
    flash("Merci " + nom + " ! Votre demande est bien prise en compte, Betty vous recontacte vite.", "success")
    return redirect(url_for("index") + "#commande")


@app.route("/mes-commandes")
@login_required
def mes_commandes():
    rows = db_exec(
        "SELECT type, date_souhaitee, parts, message, photo_key, created_at "
        "FROM orders WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    ).fetchall()
    orders = []
    for r in rows:
        d = dict(r)
        d["photo_url"] = presign(d.get("photo_key"))   # lien temporaire signé
        orders.append(d)
    return render_template("mes_commandes.html", orders=orders)


# Initialise la base au démarrage (SQLite ou PostgreSQL).
init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
