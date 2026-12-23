import hmac
import ipaddress
import os
import re
import secrets
from datetime import timedelta
from pathlib import Path

import click
import psycopg
from dotenv import load_dotenv
from email_validator import EmailNotValidError, validate_email
from flask import Flask, jsonify, request, send_from_directory, session
from psycopg.rows import dict_row
from werkzeug.security import check_password_hash, generate_password_hash

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
ON_VERCEL = os.getenv("VERCEL") == "1"
SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USERNAME = re.compile(r"[a-zA-Z0-9_.-]{3,32}")
DUMMY_HASH = generate_password_hash(secrets.token_hex(32))

app = Flask(__name__, static_folder="public", static_url_path="")
app.config.update(
    SECRET_KEY=SECRET_KEY if len(SECRET_KEY) >= 32 else None,
    MAX_CONTENT_LENGTH=8192,
    SESSION_COOKIE_NAME="bunnini_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=ON_VERCEL,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    SESSION_REFRESH_EACH_REQUEST=False,
)


def connect():
    return psycopg.connect(
        DATABASE_URL,
        connect_timeout=8,
        prepare_threshold=None,
        row_factory=dict_row,
        autocommit=True,
    )


@app.get("/")
def storefront():
    return send_from_directory(ROOT / "templates", "index.html")


@app.cli.command("check-db")
def check_db():
    """Verifica se a conexão e as tabelas estão disponíveis."""
    if not DATABASE_URL:
        raise click.ClickException("Configure DATABASE_URL no ambiente.")
    try:
        with connect() as connection:
            connection.execute("SELECT 1 FROM bunnini_accounts LIMIT 1")
            connection.execute("SELECT 1 FROM bunnini_auth_attempts LIMIT 1")
    except psycopg.Error as error:
        raise click.ClickException(
            f"Falha ao verificar o banco ({type(error).__name__}). Confira a URL e o schema.sql."
        ) from None
    click.echo("Conexão e tabelas verificadas.")


def api_error(message, status):
    return jsonify(error=message), status


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def account_response():
    user = session.get("user")
    return jsonify(user=user, csrf=csrf_token())


def start_session(account):
    session.clear()
    session.permanent = True
    session["user"] = {"id": account["id"], "username": account["username"]}
    return account_response()


@app.before_request
def protect_account_api():
    if not request.path.startswith("/api/account/"):
        return None
    if not app.secret_key or not DATABASE_URL:
        return api_error("Serviço de contas indisponível. Tente mais tarde.", 503)
    if request.method == "POST":
        if not request.is_json:
            return api_error("Envie os dados em JSON.", 415)
        expected = session.get("csrf", "")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
            return api_error("Seu formulário expirou. Tente novamente.", 403)


@app.after_request
def response_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.path.startswith("/api/account/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(psycopg.Error)
def database_error(error):
    app.logger.error("Erro PostgreSQL: %s (SQLSTATE %s)", type(error).__name__, error.sqlstate)
    return api_error("Banco de dados temporariamente indisponível. Tente mais tarde.", 503)


def client_key():
    platform_ip = request.headers.get("X-Vercel-Forwarded-For") if ON_VERCEL else None
    address = platform_ip or request.remote_addr or "unknown"
    try:
        ip = ipaddress.ip_address(address)
        if ip.version == 6 and ip.ipv4_mapped is None:
            address = str(ipaddress.ip_network(f"{ip}/64", strict=False))
        else:
            address = str(getattr(ip, "ipv4_mapped", None) or ip)
    except ValueError:
        address = "unknown"
    return hmac.digest(app.secret_key.encode(), address.encode(), "sha256").hex()


def reserve_attempt(connection, action, maximum):
    attempt = connection.execute(
        """
        INSERT INTO bunnini_auth_attempts (action, client_key, expires_at, attempts)
        VALUES (%s, %s, CURRENT_TIMESTAMP + INTERVAL '15 minutes', 1)
        ON CONFLICT (action, client_key) DO UPDATE SET
            attempts = CASE
                WHEN bunnini_auth_attempts.expires_at <= CURRENT_TIMESTAMP THEN 1
                ELSE bunnini_auth_attempts.attempts + 1
            END,
            expires_at = CASE
                WHEN bunnini_auth_attempts.expires_at <= CURRENT_TIMESTAMP
                    THEN EXCLUDED.expires_at
                ELSE bunnini_auth_attempts.expires_at
            END
        WHERE bunnini_auth_attempts.expires_at <= CURRENT_TIMESTAMP
            OR bunnini_auth_attempts.attempts < %s
        RETURNING attempts
        """,
        (action, client_key(), maximum),
    ).fetchone()
    if attempt and secrets.randbelow(100) == 0:
        connection.execute(
            "DELETE FROM bunnini_auth_attempts WHERE expires_at < CURRENT_TIMESTAMP - INTERVAL '1 day'"
        )
    return attempt is not None


def credentials(min_password_length):
    payload = request.get_json(silent=True)
    print(payload)

    if not isinstance(payload, dict):
        print("1")
        return None, "Envie os dados em JSON."
    username, password = payload.get("username"), payload.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        print("2")
        return None, "Usuário ou senha inválidos."
    username = username.strip()

    if not min_password_length <= len(password) <= 128:
            print("3")  
            return None, "Use de 3 a 32 letras, números, pontos, hífens ou sublinhados no usuário e uma senha de 12 a 128 caracteres."
    
    if not USERNAME.fullmatch(username):
        print("4")  
        return None, "Usuário inválido."
    return username.lower(), password, payload


@app.get("/api/account/session")
def account_session():
    return account_response()


@app.post("/api/account/register")
def register():
    fields,msg = credentials(min_password_length=12)
    if fields is None:
        return api_error(msg, 400)
    
    username, password, payload = fields
    email = payload.get("email")
    if not isinstance(email, str) or len(email) > 254:
        return api_error("Informe um e-mail válido.", 400)
    try:
        email = validate_email(
            email.strip(), check_deliverability=False, allow_smtputf8=False
        ).normalized.casefold()
    except EmailNotValidError:
        return api_error("Informe um e-mail válido.", 400)

    with connect() as connection:
        if not reserve_attempt(connection, "register", 6):
            return api_error("Muitas tentativas. Aguarde alguns minutos.", 429)
        password_hash = generate_password_hash(password)
        account = connection.execute(
            """
            INSERT INTO bunnini_accounts (username, email, password_hash)
            VALUES (%s, %s, %s)
            ON CONFLICT DO NOTHING
            RETURNING id, username
            """,
            (username, email, password_hash),
        ).fetchone()
    if account is None:
        return api_error("Usuário ou e-mail já cadastrado.", 409)
    return start_session(account), 201


@app.post("/api/account/login")
def login():
    fields = credentials(min_password_length=1)
    if fields is None:
        return api_error("Usuário ou senha inválidos.", 401)
    username, password, _ = fields

    with connect() as connection:
        if not reserve_attempt(connection, "login", 15):
            return api_error("Muitas tentativas. Aguarde alguns minutos.", 429)
        account = connection.execute(
            "SELECT id, username, password_hash FROM bunnini_accounts WHERE username = %s",
            (username,),
        ).fetchone()
    password_hash = account["password_hash"] if account else DUMMY_HASH
    if not check_password_hash(password_hash, password) or account is None:
        return api_error("Usuário ou senha inválidos.", 401)
    return start_session(account)


@app.post("/api/account/logout")
def logout():
    session.clear()
    return account_response()


if __name__ == "__main__":
    app.run()
