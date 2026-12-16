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
- Contrôle d'accès basé sur les rôles (RBAC) : partie admin réservée à Betty.
- Photos stockées sur S3 (privé, chiffré) et servies par URL présignée temporaire.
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


def upload_photo(file_storage, prefix="commandes"):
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
    key = prefix + "/" + uuid.uuid4().hex + ext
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


def delete_object(key):
    """Supprime un objet S3 (quand une création de galerie est retirée par l'admin)."""
    if not key or not S3_BUCKET:
        return
    try:
        s3_client().delete_object(Bucket=S3_BUCKET, Key=key)
    except Exception:
        pass


app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,   # 8 Mo max (photos de commande)
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Compte promu administrateur (Betty). Défini via la variable d'environnement.
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()

# ----------------------------------------------------------- e-mails (API Brevo)
# SES est restreint dans l'environnement pédagogique et Gmail refuse les connexions
# SMTP venant d'une IP EC2. L'envoi passe donc par l'API HTTP de Brevo (port 443,
# jamais bloqué). La clé d'API est lue depuis Secrets Manager (EMAIL_SECRET_NAME)
# ou via BREVO_API_KEY. L'expéditeur EMAIL_SENDER doit être un expéditeur vérifié Brevo.
EMAIL_SENDER = os.environ.get("EMAIL_SENDER", "").strip()
ADMIN_NOTIFY = os.environ.get("ADMIN_NOTIFY", "").strip()  # destinataire des alertes (Betty)
ENABLE_EMAIL = os.environ.get("ENABLE_EMAIL", "0") == "1"


def _email_api_key():
    key = os.environ.get("BREVO_API_KEY", "").strip()
    if key:
        return key
    name = os.environ.get("EMAIL_SECRET_NAME", "").strip()
    if not name:
        return ""
    try:
        import json, boto3
        resp = boto3.client(
            "secretsmanager", region_name=os.environ.get("AWS_REGION", "us-east-1")
        ).get_secret_value(SecretId=name)
        return json.loads(resp["SecretString"]).get("BREVO_API_KEY", "").strip()
    except Exception:
        return ""


def send_email(to, subject, body_text):
    """Envoie un e-mail via l'API Brevo (HTTPS). Best-effort : n'interrompt jamais la requête."""
    if not (ENABLE_EMAIL and EMAIL_SENDER and to):
        return
    key = _email_api_key()
    if not key:
        return
    try:
        import json, urllib.request
        payload = json.dumps({
            "sender": {"name": "Cakes Art Betty", "email": EMAIL_SENDER},
            "to": [{"email": to}],
            "subject": subject,
            "textContent": body_text,
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.brevo.com/v3/smtp/email", data=payload,
            headers={"api-key": key, "content-type": "application/json",
                     "accept": "application/json"},
        )
        urllib.request.urlopen(req, timeout=10).read()
    except Exception as e:
        import sys
        print("Email API failed:", e, file=sys.stderr)


# ------------------------------------------------------------------ paiement Stripe
# Clé secrète Stripe (mode test), lue depuis Secrets Manager (STRIPE_SECRET_NAME)
# ou via STRIPE_SECRET_KEY. Le paiement se fait sur une page hébergée par Stripe :
# aucune donnée bancaire ne transite par le serveur (conforme PCI-DSS).
STRIPE_SECRET_NAME = os.environ.get("STRIPE_SECRET_NAME", "").strip()


def _stripe_key():
    key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if key:
        return key
    if not STRIPE_SECRET_NAME:
        return ""
    try:
        import json, boto3
        resp = boto3.client(
            "secretsmanager", region_name=os.environ.get("AWS_REGION", "us-east-1")
        ).get_secret_value(SecretId=STRIPE_SECRET_NAME)
        return json.loads(resp["SecretString"]).get("STRIPE_SECRET_KEY", "").strip()
    except Exception:
        return ""


def stripe_enabled():
    return bool(_stripe_key())

# ---------------------------------------------------------------- Amazon Cognito
# Si USE_COGNITO=1, l'authentification (mot de passe, vérification e-mail, MFA TOTP,
# mot de passe oublié) est déléguée au service managé Cognito. Sinon : auth « maison ».
USE_COGNITO = os.environ.get("USE_COGNITO", "0") == "1"
COGNITO_POOL_ID = os.environ.get("COGNITO_POOL_ID", "").strip()
COGNITO_CLIENT_ID = os.environ.get("COGNITO_CLIENT_ID", "").strip()


def cognito():
    import boto3
    return boto3.client("cognito-idp", region_name=S3_REGION)


def _login_session(user_id, is_admin):
    """Ouvre une session applicative (commune à l'auth maison et Cognito)."""
    session.clear()
    session["user_id"] = user_id
    session["csrf_token"] = secrets.token_hex(16)
    session["is_admin"] = bool(is_admin)


def sync_local_user(sub, email, nom):
    """Relie un utilisateur Cognito à une ligne locale (lien commandes + rôle).
    Renvoie (user_id, is_admin)."""
    email = (email or "").lower()
    row = db_exec("SELECT id, is_admin FROM users WHERE cognito_sub = ?", (sub,)).fetchone()
    if row is None:
        existing = db_exec("SELECT id, is_admin FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            db_exec("UPDATE users SET cognito_sub = ? WHERE id = ?", (sub, existing["id"]))
            get_db().commit()
            row = existing
        else:
            db_exec(
                "INSERT INTO users(email, nom, password_hash, cognito_sub, created_at) VALUES (?,?,?,?,?)",
                (email, nom or email, "", sub, datetime.utcnow().isoformat()),
            )
            get_db().commit()
            row = db_exec("SELECT id, is_admin FROM users WHERE cognito_sub = ?", (sub,)).fetchone()
    is_admin = bool(row["is_admin"])
    if ADMIN_EMAIL and email == ADMIN_EMAIL and not is_admin:
        db_exec("UPDATE users SET is_admin = 1 WHERE id = ?", (row["id"],))
        get_db().commit()
        is_admin = True
    return row["id"], is_admin


def _finish_cognito_login(auth_result):
    """Après authentification Cognito réussie : synchronise l'utilisateur et ouvre la session."""
    access = auth_result["AccessToken"]
    u = cognito().get_user(AccessToken=access)
    attrs = {a["Name"]: a["Value"] for a in u["UserAttributes"]}
    uid, is_admin = sync_local_user(attrs.get("sub"), attrs.get("email"), attrs.get("name", ""))
    _login_session(uid, is_admin)
    session["cognito_access"] = access   # utile pour activer la MFA ensuite
    return is_admin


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
            is_admin INTEGER NOT NULL DEFAULT 0,
            cognito_sub TEXT,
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
            status TEXT NOT NULL DEFAULT 'Nouvelle',
            prix INTEGER,
            paye INTEGER NOT NULL DEFAULT 0,
            pay_token TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS gallery(
            id {id_col},
            rubrique TEXT NOT NULL,
            titre TEXT NOT NULL,
            description TEXT,
            photo_key TEXT,
            instagram_url TEXT,
            created_at TEXT NOT NULL
        );
    """
    if PG:
        conn = psycopg2.connect(DATABASE_URL)
        cur = conn.cursor()
        cur.execute(schema)
        # Migrations douces si les tables existaient déjà sans ces colonnes
        cur.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS photo_key TEXT")
        cur.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'Nouvelle'")
        cur.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS prix INTEGER")
        cur.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS paye INTEGER NOT NULL DEFAULT 0")
        cur.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS pay_token TEXT")
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin INTEGER NOT NULL DEFAULT 0")
        cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS cognito_sub TEXT")
        if ADMIN_EMAIL:
            cur.execute("UPDATE users SET is_admin = 1 WHERE email = %s", (ADMIN_EMAIL,))
        conn.commit()
        conn.close()
    else:
        import sqlite3
        conn = sqlite3.connect(DB_PATH)
        conn.executescript(schema)
        for stmt in ("ALTER TABLE orders ADD COLUMN photo_key TEXT",
                     "ALTER TABLE orders ADD COLUMN status TEXT NOT NULL DEFAULT 'Nouvelle'",
                     "ALTER TABLE orders ADD COLUMN prix INTEGER",
                     "ALTER TABLE orders ADD COLUMN paye INTEGER NOT NULL DEFAULT 0",
                     "ALTER TABLE orders ADD COLUMN pay_token TEXT",
                     "ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0",
                     "ALTER TABLE users ADD COLUMN cognito_sub TEXT"):
            try:
                conn.execute(stmt)
            except sqlite3.OperationalError:
                pass  # colonne déjà présente
        if ADMIN_EMAIL:
            conn.execute("UPDATE users SET is_admin = 1 WHERE email = ?", (ADMIN_EMAIL,))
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
    return db_exec("SELECT id, email, nom, is_admin FROM users WHERE id = ?", (uid,)).fetchone()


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
        "img-src 'self' data: blob: https://*.s3.amazonaws.com https://*.s3.us-east-1.amazonaws.com; "
        "form-action 'self' https://checkout.stripe.com; frame-ancestors 'none'; base-uri 'self'"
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


def admin_required(view):
    """RBAC : réserve l'accès à l'administratrice (Betty). Un client authentifié
    mais non-admin reçoit un 403 — séparation stricte des privilèges."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("user_id") is None:
            flash("Connectez-vous pour accéder à votre espace.", "info")
            return redirect(url_for("connexion"))
        if not session.get("is_admin"):
            abort(403)
        return view(*args, **kwargs)
    return wrapped


# ------------------------------------------------------------------------ routes
@app.route("/")
def index():
    rows = db_exec(
        "SELECT rubrique, titre, description, photo_key, instagram_url "
        "FROM gallery ORDER BY id DESC"
    ).fetchall()
    gallery = []
    for r in rows:
        d = dict(r)
        d["photo_url"] = presign(d.get("photo_key"))   # lien signé temporaire
        gallery.append(d)
    rubriques = []
    for g in gallery:
        if g["rubrique"] not in rubriques:
            rubriques.append(g["rubrique"])
    hero_image = next((g["photo_url"] for g in gallery if g.get("photo_url")), None)
    return render_template("index.html", gallery=gallery, rubriques=rubriques, hero_image=hero_image)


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
        if USE_COGNITO:
            try:
                cognito().sign_up(
                    ClientId=COGNITO_CLIENT_ID, Username=email, Password=pwd,
                    UserAttributes=[{"Name": "email", "Value": email}, {"Name": "name", "Value": nom}],
                )
            except Exception as e:
                name = type(e).__name__
                if name == "UsernameExistsException":
                    flash("Un compte existe déjà avec cet e-mail.", "error")
                elif name == "InvalidPasswordException":
                    flash("Mot de passe trop faible : 8 caractères, avec majuscule, minuscule et chiffre.", "error")
                else:
                    flash("Inscription impossible pour le moment.", "error")
                return render_template("inscription.html", nom=nom, email=email)
            session["pending_email"] = email
            flash("Un code de vérification vous a été envoyé par e-mail.", "info")
            return redirect(url_for("confirmer"))
        # --- auth maison ---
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
        if USE_COGNITO:
            try:
                resp = cognito().admin_initiate_auth(
                    UserPoolId=COGNITO_POOL_ID, ClientId=COGNITO_CLIENT_ID,
                    AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                    AuthParameters={"USERNAME": email, "PASSWORD": pwd},
                )
            except Exception as e:
                if type(e).__name__ == "UserNotConfirmedException":
                    session["pending_email"] = email
                    flash("Votre e-mail n'est pas encore vérifié. Entrez le code reçu.", "info")
                    return redirect(url_for("confirmer"))
                flash("E-mail ou mot de passe incorrect.", "error")
                return render_template("connexion.html", email=email)
            if resp.get("ChallengeName") == "SOFTWARE_TOKEN_MFA":
                session["mfa_session"] = resp["Session"]
                session["mfa_email"] = email
                return redirect(url_for("mfa"))
            is_admin = _finish_cognito_login(resp["AuthenticationResult"])
            flash("Connexion réussie.", "success")
            return redirect(url_for("admin") if is_admin else url_for("mes_commandes"))
        # --- auth maison ---
        row = db_exec("SELECT id, password_hash, is_admin FROM users WHERE email = ?", (email,)).fetchone()
        if row is None or not check_password_hash(row["password_hash"], pwd):
            flash("E-mail ou mot de passe incorrect.", "error")
            return render_template("connexion.html", email=email)
        is_admin = bool(row["is_admin"])
        # Promotion immédiate si c'est le compte admin déclaré (sans attendre un redémarrage)
        if ADMIN_EMAIL and email == ADMIN_EMAIL and not is_admin:
            db_exec("UPDATE users SET is_admin = 1 WHERE id = ?", (row["id"],))
            get_db().commit()
            is_admin = True
        _login_session(row["id"], is_admin)
        flash("Connexion réussie.", "success")
        return redirect(url_for("admin") if is_admin else url_for("mes_commandes"))
    return render_template("connexion.html")


@app.route("/confirmer", methods=["GET", "POST"])
def confirmer():
    """Saisie du code de vérification e-mail envoyé par Cognito à l'inscription."""
    if not USE_COGNITO:
        return redirect(url_for("connexion"))
    email = session.get("pending_email", "")
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", email).strip().lower()
        if request.form.get("resend"):
            try:
                cognito().resend_confirmation_code(ClientId=COGNITO_CLIENT_ID, Username=email)
                flash("Nouveau code envoyé.", "info")
            except Exception:
                flash("Impossible de renvoyer le code.", "error")
            return render_template("confirmer.html", email=email)
        code = request.form.get("code", "").strip()
        try:
            cognito().confirm_sign_up(ClientId=COGNITO_CLIENT_ID, Username=email, ConfirmationCode=code)
        except Exception:
            flash("Code invalide ou expiré.", "error")
            return render_template("confirmer.html", email=email)
        session.pop("pending_email", None)
        flash("E-mail vérifié ! Vous pouvez vous connecter.", "success")
        return redirect(url_for("connexion"))
    return render_template("confirmer.html", email=email)


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    """Défi MFA (TOTP) après la saisie du mot de passe."""
    if not USE_COGNITO or "mfa_session" not in session:
        return redirect(url_for("connexion"))
    if request.method == "POST":
        check_csrf()
        code = request.form.get("code", "").strip()
        try:
            resp = cognito().admin_respond_to_auth_challenge(
                UserPoolId=COGNITO_POOL_ID, ClientId=COGNITO_CLIENT_ID,
                ChallengeName="SOFTWARE_TOKEN_MFA", Session=session["mfa_session"],
                ChallengeResponses={"USERNAME": session.get("mfa_email", ""),
                                    "SOFTWARE_TOKEN_MFA_CODE": code},
            )
        except Exception:
            flash("Code MFA invalide.", "error")
            return render_template("mfa.html")
        session.pop("mfa_session", None)
        session.pop("mfa_email", None)
        is_admin = _finish_cognito_login(resp["AuthenticationResult"])
        flash("Connexion réussie.", "success")
        return redirect(url_for("admin") if is_admin else url_for("mes_commandes"))
    return render_template("mfa.html")


@app.route("/mot-de-passe-oublie", methods=["GET", "POST"])
def mot_de_passe_oublie():
    if not USE_COGNITO:
        flash("Contactez l'administratrice pour réinitialiser votre mot de passe.", "info")
        return redirect(url_for("connexion"))
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", "").strip().lower()
        try:
            cognito().forgot_password(ClientId=COGNITO_CLIENT_ID, Username=email)
        except Exception:
            pass  # on ne révèle pas si le compte existe (anti-énumération)
        session["reset_email"] = email
        flash("Si un compte existe, un code de réinitialisation a été envoyé par e-mail.", "info")
        return redirect(url_for("reinitialiser"))
    return render_template("mot_de_passe_oublie.html")


@app.route("/reinitialiser", methods=["GET", "POST"])
def reinitialiser():
    if not USE_COGNITO:
        return redirect(url_for("connexion"))
    email = session.get("reset_email", "")
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", email).strip().lower()
        code = request.form.get("code", "").strip()
        pwd = request.form.get("password", "")
        if len(pwd) < 8:
            flash("Mot de passe : 8 caractères minimum.", "error")
            return render_template("reinitialiser.html", email=email)
        try:
            cognito().confirm_forgot_password(ClientId=COGNITO_CLIENT_ID, Username=email,
                                              ConfirmationCode=code, Password=pwd)
        except Exception as e:
            if type(e).__name__ == "InvalidPasswordException":
                flash("Mot de passe trop faible (majuscule, minuscule, chiffre).", "error")
            else:
                flash("Code invalide ou expiré.", "error")
            return render_template("reinitialiser.html", email=email)
        session.pop("reset_email", None)
        flash("Mot de passe réinitialisé. Vous pouvez vous connecter.", "success")
        return redirect(url_for("connexion"))
    return render_template("reinitialiser.html", email=email)


@app.route("/securite", methods=["GET"])
@login_required
def securite():
    """Page d'activation de la MFA (TOTP) pour l'utilisateur connecté."""
    secret = None
    access = session.get("cognito_access")
    if USE_COGNITO and access:
        try:
            secret = cognito().associate_software_token(AccessToken=access)["SecretCode"]
        except Exception:
            secret = None
    return render_template("securite.html", cognito=USE_COGNITO, secret=secret)


@app.route("/securite/mfa", methods=["POST"])
@login_required
def securite_mfa():
    if not USE_COGNITO:
        abort(404)
    check_csrf()
    access = session.get("cognito_access")
    code = request.form.get("code", "").strip()
    if not access:
        flash("Reconnectez-vous pour activer la MFA.", "error")
        return redirect(url_for("connexion"))
    try:
        v = cognito().verify_software_token(AccessToken=access, UserCode=code)
        if v.get("Status") == "SUCCESS":
            cognito().set_user_mfa_preference(
                AccessToken=access,
                SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
            )
            flash("MFA activée ! Elle sera demandée à vos prochaines connexions.", "success")
        else:
            flash("Code invalide.", "error")
    except Exception:
        flash("Code invalide ou expiré.", "error")
    return redirect(url_for("securite"))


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

    # Confirmation au client + alerte à Betty (best-effort)
    parts_txt = f"\nNombre de parts : {parts}" if parts else ""
    date_txt = f"\nDate souhaitée : {f.get('date', '').strip()}" if f.get("date", "").strip() else ""
    send_email(
        email, "Votre demande de devis — Cakes Art Betty",
        f"Bonjour {nom},\n\n"
        f"Nous avons bien reçu votre demande de devis pour : {type_}.{parts_txt}{date_txt}\n\n"
        f"Votre message :\n{message}\n\n"
        f"Betty étudie votre projet et vous recontactera très vite avec une proposition.\n\n"
        f"À très bientôt,\nCakes Art Betty"
    )
    if ADMIN_NOTIFY:
        send_email(
            ADMIN_NOTIFY, f"Nouvelle demande de devis — {nom}",
            f"Nouvelle demande de devis.\n\n"
            f"Client : {nom} <{email}>\n"
            f"Téléphone : {f.get('tel', '').strip() or '—'}\n"
            f"Type : {type_}{parts_txt}{date_txt}\n\n"
            f"Message :\n{message}\n\n"
            f"Connecte-toi à l'espace admin pour répondre."
        )

    flash("Merci " + nom + " ! Votre demande est bien prise en compte, Betty vous recontacte vite.", "success")
    return redirect(url_for("index") + "#commande")


@app.route("/mes-commandes")
@login_required
def mes_commandes():
    rows = db_exec(
        "SELECT type, date_souhaitee, parts, message, photo_key, status, created_at "
        "FROM orders WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    ).fetchall()
    orders = []
    for r in rows:
        d = dict(r)
        d["photo_url"] = presign(d.get("photo_key"))   # lien temporaire signé
        orders.append(d)
    return render_template("mes_commandes.html", orders=orders)


# --------------------------------------------------------------------- admin (RBAC)
ORDER_STATUSES = ("Nouvelle", "En cours", "Devis envoyé", "Payée", "Terminée")


@app.route("/admin")
@admin_required
def admin():
    rows = db_exec(
        "SELECT id, nom, email, tel, type, date_souhaitee, parts, message, "
        "photo_key, status, prix, paye, created_at FROM orders ORDER BY id DESC"
    ).fetchall()
    orders = []
    for r in rows:
        d = dict(r)
        d["photo_url"] = presign(d.get("photo_key"))
        orders.append(d)
    return render_template("admin.html", orders=orders, statuses=ORDER_STATUSES,
                           stripe_ok=stripe_enabled())


@app.route("/admin/commande/<int:oid>/statut", methods=["POST"])
@admin_required
def admin_statut(oid):
    check_csrf()
    status = request.form.get("status", "").strip()
    if status not in ORDER_STATUSES:
        abort(400)
    db_exec("UPDATE orders SET status = ? WHERE id = ?", (status, oid))
    get_db().commit()
    flash("Statut mis à jour.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/commande/<int:oid>/devis", methods=["POST"])
@admin_required
def admin_devis(oid):
    """Betty fixe un prix et envoie le devis au client (avec un lien de paiement)."""
    check_csrf()
    prix_raw = request.form.get("prix", "").strip().replace(",", ".").replace("€", "").strip()
    try:
        euros = float(prix_raw)
        if euros <= 0:
            raise ValueError
    except ValueError:
        flash("Prix invalide.", "error")
        return redirect(url_for("admin"))
    cents = int(round(euros * 100))
    row = db_exec(
        "SELECT nom, email, type, parts, date_souhaitee, pay_token FROM orders WHERE id = ?", (oid,)
    ).fetchone()
    if row is None:
        abort(404)
    token = row["pay_token"] or secrets.token_urlsafe(16)
    db_exec("UPDATE orders SET prix = ?, pay_token = ?, status = ?, paye = 0 WHERE id = ?",
            (cents, token, "Devis envoyé", oid))
    get_db().commit()
    link = request.host_url.rstrip("/") + url_for("devis", oid=oid, token=token)
    parts_txt = f"\nNombre de parts : {row['parts']}" if row["parts"] else ""
    date_txt = f"\nDate souhaitée : {row['date_souhaitee']}" if row["date_souhaitee"] else ""
    send_email(
        row["email"], "Votre devis — Cakes Art Betty",
        f"Bonjour {row['nom']},\n\n"
        f"Voici votre devis pour : {row['type']}.{parts_txt}{date_txt}\n"
        f"Montant : {euros:.2f} €\n\n"
        f"Pour confirmer et régler en ligne (paiement sécurisé) :\n{link}\n\n"
        f"À très bientôt,\nCakes Art Betty"
    )
    flash(f"Devis à {euros:.2f} € envoyé au client.", "success")
    return redirect(url_for("admin"))


def _order_by_token(oid, token):
    row = db_exec(
        "SELECT id, nom, type, parts, date_souhaitee, message, prix, paye, pay_token "
        "FROM orders WHERE id = ?", (oid,)
    ).fetchone()
    if row is None or not row["pay_token"] or not secrets.compare_digest(str(row["pay_token"]), str(token)):
        abort(404)
    return row


@app.route("/devis/<int:oid>/<token>", methods=["GET", "POST"])
def devis(oid, token):
    """Page de devis accessible par lien signé (token). POST -> crée le paiement Stripe."""
    row = _order_by_token(oid, token)
    order = dict(row)
    order["prix_eur"] = (order["prix"] or 0) / 100.0
    if request.method == "POST":
        if order["paye"]:
            return redirect(url_for("devis", oid=oid, token=token))
        key = _stripe_key()
        if not key or not order["prix"]:
            flash("Le paiement n'est pas disponible pour le moment.", "error")
            return redirect(url_for("devis", oid=oid, token=token))
        try:
            import stripe
            stripe.api_key = key
            base = request.host_url.rstrip("/")
            sess = stripe.checkout.Session.create(
                mode="payment",
                line_items=[{
                    "price_data": {
                        "currency": "eur",
                        "product_data": {"name": f"Devis {order['type']} — Cakes Art Betty"},
                        "unit_amount": order["prix"],
                    },
                    "quantity": 1,
                }],
                success_url=f"{base}{url_for('devis_retour', oid=oid, token=token)}?session_id={{CHECKOUT_SESSION_ID}}",
                cancel_url=f"{base}{url_for('devis', oid=oid, token=token)}",
            )
            return redirect(sess.url, code=303)
        except Exception as e:
            import sys
            print("Stripe error:", e, file=sys.stderr)
            flash("Erreur lors de la création du paiement.", "error")
            return redirect(url_for("devis", oid=oid, token=token))
    return render_template("devis.html", order=order, token=token)


@app.route("/devis/<int:oid>/<token>/retour")
def devis_retour(oid, token):
    """Retour depuis Stripe : on vérifie que le paiement est bien réglé avant de marquer payé."""
    row = _order_by_token(oid, token)
    session_id = request.args.get("session_id", "")
    key = _stripe_key()
    paid = bool(row["paye"])
    if key and session_id and not paid:
        try:
            import stripe
            stripe.api_key = key
            sess = stripe.checkout.Session.retrieve(session_id)
            if sess.get("payment_status") == "paid":
                db_exec("UPDATE orders SET paye = 1, status = ? WHERE id = ?", ("Payée", oid))
                get_db().commit()
                paid = True
        except Exception as e:
            import sys
            print("Stripe verify error:", e, file=sys.stderr)
    return render_template("devis_merci.html", paid=paid)


@app.route("/admin/galerie")
@admin_required
def admin_galerie():
    rows = db_exec(
        "SELECT id, rubrique, titre, description, photo_key, instagram_url, created_at "
        "FROM gallery ORDER BY id DESC"
    ).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["photo_url"] = presign(d.get("photo_key"))
        items.append(d)
    rubriques = [r["rubrique"] for r in
                 db_exec("SELECT DISTINCT rubrique FROM gallery ORDER BY rubrique").fetchall()]
    return render_template("admin_galerie.html", items=items, rubriques=rubriques)


@app.route("/admin/galerie/ajouter", methods=["POST"])
@admin_required
def admin_galerie_ajouter():
    check_csrf()
    f = request.form
    rubrique = f.get("rubrique", "").strip()
    titre = f.get("titre", "").strip()
    description = f.get("description", "").strip()
    instagram_url = f.get("instagram_url", "").strip()
    if not rubrique or not titre:
        flash("Rubrique et titre sont obligatoires.", "error")
        return redirect(url_for("admin_galerie"))
    # On n'accepte qu'une URL Instagram (évite les liens javascript:/redirections)
    if instagram_url and not re.match(r"^https://(www\.)?instagram\.com/", instagram_url):
        flash("Le lien doit être une URL Instagram.", "error")
        return redirect(url_for("admin_galerie"))
    photo_key = upload_photo(request.files.get("photo"), prefix="galerie")
    db_exec(
        "INSERT INTO gallery(rubrique, titre, description, photo_key, instagram_url, created_at) "
        "VALUES (?,?,?,?,?,?)",
        (rubrique, titre, description or None, photo_key, instagram_url or None,
         datetime.utcnow().isoformat()),
    )
    get_db().commit()
    flash("Création ajoutée à la galerie.", "success")
    return redirect(url_for("admin_galerie"))


@app.route("/admin/galerie/<int:gid>/supprimer", methods=["POST"])
@admin_required
def admin_galerie_supprimer(gid):
    check_csrf()
    row = db_exec("SELECT photo_key FROM gallery WHERE id = ?", (gid,)).fetchone()
    if row:
        db_exec("DELETE FROM gallery WHERE id = ?", (gid,))
        get_db().commit()
        delete_object(row["photo_key"])   # on retire aussi l'objet S3
    flash("Création supprimée.", "info")
    return redirect(url_for("admin_galerie"))


# Initialise la base au démarrage (SQLite ou PostgreSQL).
init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
