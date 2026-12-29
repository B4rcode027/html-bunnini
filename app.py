import base64
import binascii
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import unicodedata
from datetime import timedelta
from pathlib import Path

import click
import psycopg
from dotenv import load_dotenv
from email_validator import EmailNotValidError, validate_email
from flask import Flask, Response, jsonify, redirect, render_template, request, send_from_directory, session, url_for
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
    MAX_CONTENT_LENGTH=1_200_000,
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


CATEGORY_PAGES = {
    "brincos": "Brincos",
    "colares": "Colares",
    "chaveiros": "Chaveiros",
    "broches": "Broches",
    "adesivos": "Adesivos",
    "blocos-de-notas": "Blocos de Notas",
    "das-feirinhas": "Das Feirinhas",
    "blocos-de-nota": "Blocos de Notas",
}


@app.get("/")
def storefront():
    return render_template("index.html", page_category="")


@app.get("/categoria/<category_slug>")
def category_storefront(category_slug):
    page_category = CATEGORY_PAGES.get(category_slug)
    if page_category is None:
        return "Categoria não encontrada.", 404
    return render_template("index.html", page_category=page_category)


@app.cli.command("check-db")
def check_db():
    """Verifica se a conexão e as tabelas estão disponíveis."""
    if not DATABASE_URL:
        raise click.ClickException("Configure DATABASE_URL no ambiente.")
    try:
        with connect() as connection:
            connection.execute("SELECT 1 FROM bunnini_accounts LIMIT 1")
            connection.execute("SELECT 1 FROM bunnini_auth_attempts LIMIT 1")
            connection.execute("SELECT 1 FROM bunnini_products LIMIT 1")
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
    session["user"] = {"id": account["id"], "username": account["username"], "is_admin": bool(account.get("is_admin"))}
    return account_response()


@app.before_request
def protect_account_api():
    if not request.path.startswith(("/api/account/", "/api/admin/")):
        return None
    if not app.secret_key or not DATABASE_URL:
        return api_error("Serviço de contas indisponível. Tente mais tarde.", 503)
    if request.method in {"POST", "PUT", "DELETE"}:
        if not request.is_json:
            return api_error("Envie os dados em JSON.", 415)
        expected = session.get("csrf", "")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
            return api_error("Seu formulário expirou. Tente novamente.", 403)


@app.after_request
def response_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.path.startswith(("/api/account/", "/api/admin/")) or request.path in {"/api/products", "/admin"}:
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(psycopg.Error)
def database_error(error):
    app.logger.error("Erro PostgreSQL: %s (SQLSTATE %s)", type(error).__name__, error.sqlstate)
    return api_error("Banco de dados temporariamente indisponível. Tente mais tarde.", 503)


@app.errorhandler(413)
def request_too_large(error):
    return api_error("A foto ficou grande demais. Tente uma imagem menor.", 413)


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

    if not isinstance(payload, dict):
        return None, "Envie os dados em JSON."
    username, password = payload.get("username"), payload.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return None, "Usuário ou senha inválidos."
    username = username.strip()

    if not min_password_length <= len(password) <= 128:
            return None, "Use de 3 a 32 letras, números, pontos, hífens ou sublinhados no usuário e uma senha de 12 a 128 caracteres."
    
    if not USERNAME.fullmatch(username):
        return None, "Usuário inválido."
    return (username.lower(), password, payload), None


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
            RETURNING id, username, is_admin
            """,
            (username, email, password_hash),
        ).fetchone()
    if account is None:
        return api_error("Usuário ou e-mail já cadastrado.", 409)
    return start_session(account), 201


@app.post("/api/account/login")
def login():
    fields, msg = credentials(min_password_length=1)
    if fields is None:
        return api_error("Usuário ou senha inválidos.", 401)
    username, password, _ = fields

    with connect() as connection:
        if not reserve_attempt(connection, "login", 15):
            return api_error("Muitas tentativas. Aguarde alguns minutos.", 429)
        account = connection.execute(
            "SELECT id, username, password_hash, is_admin FROM bunnini_accounts WHERE username = %s",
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


PRODUCT_ARTS = {"bow", "scrunchie", "necklace", "star", "pearl", "bunny"}
PRODUCT_IMAGE_COLUMNS = ("image_data", "image_data_2", "image_data_3")
PRODUCT_FIELDS = "id, slug, name, price_cents, stock, tag, description, art, category, active, sort_order, image_data, image_data_2, image_data_3"
MAX_PRODUCT_IMAGE_BYTES = 900_000
PRODUCT_IMAGE_DATA_URL = re.compile(r"data:image/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)")
_product_image_column_ready = False


def ensure_product_image_column(connection):
    """Migração idempotente para bancos criados antes do upload de foto."""
    global _product_image_column_ready
    if _product_image_column_ready:
        return
    connection.execute(
        "ALTER TABLE bunnini_products ADD COLUMN IF NOT EXISTS image_data TEXT NOT NULL DEFAULT ''"
    )
    connection.execute(
        "ALTER TABLE bunnini_products ADD COLUMN IF NOT EXISTS image_data_2 TEXT NOT NULL DEFAULT ''"
    )
    connection.execute(
        "ALTER TABLE bunnini_products ADD COLUMN IF NOT EXISTS image_data_3 TEXT NOT NULL DEFAULT ''"
    )
    _product_image_column_ready = True


def validated_product_image(value):
    if value is None or value == "":
        return value, None
    if not isinstance(value, str):
        return None, "Envie uma foto válida."
    match = PRODUCT_IMAGE_DATA_URL.fullmatch(value.strip())
    if not match:
        return None, "Envie uma foto JPG, PNG ou WebP válida."
    image_type, encoded = match.groups()
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return None, "A foto enviada está corrompida. Tente outra imagem."
    if not raw or len(raw) > MAX_PRODUCT_IMAGE_BYTES:
        return None, "A foto ficou grande demais. Tente uma imagem menor."
    signatures = {
        "jpeg": raw.startswith(b"\xff\xd8\xff"),
        "png": raw.startswith(b"\x89PNG\r\n\x1a\n"),
        "webp": len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP",
    }
    if not signatures[image_type]:
        return None, "O arquivo enviado não é uma foto válida."
    canonical = base64.b64encode(raw).decode("ascii")
    return f"data:image/{image_type};base64,{canonical}", None


def format_price(cents):
    return f"R$ {cents // 100},{cents % 100:02d}"


def public_product(row):
    image_urls = [
        f"/api/products/{row['id']}/image/{slot}?v={hashlib.sha256(row.get(column, '').encode()).hexdigest()[:12]}"
        for slot, column in enumerate(PRODUCT_IMAGE_COLUMNS, start=1)
        if row.get(column)
    ]
    return {
        "id": row["slug"],
        "db_id": row["id"],
        "name": row["name"],
        "price": format_price(row["price_cents"]),
        "price_cents": row["price_cents"],
        "stock": row["stock"],
        "tag": row["tag"],
        "desc": row["description"],
        "art": row["art"],
        "category": row["category"],
        "active": row["active"],
        "image_url": image_urls[0] if image_urls else "",
        "image_urls": image_urls,
    }


@app.get("/produto/<product_slug>")
def product_page(product_slug):
    if not DATABASE_URL:
        return "Catálogo indisponível.", 503
    with connect() as connection:
        ensure_product_image_column(connection)
        row = connection.execute(
            f"SELECT {PRODUCT_FIELDS} FROM bunnini_products WHERE slug = %s AND active",
            (product_slug,),
        ).fetchone()
    if row is None:
        return "Produto não encontrado.", 404
    product = public_product(row)
    category_slug = next(
        (slug for slug, label in CATEGORY_PAGES.items() if label == product["category"]),
        "",
    )
    return render_template(
        "index.html", page_category=product["category"], page_product=product,
        page_category_slug=category_slug,
    )


def slugify(name):
    normalized = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", normalized.lower()).strip("-")
    return slug[:60] or "produto"


def product_payload():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, "Envie os dados em JSON."
    name = payload.get("name")
    price_cents = payload.get("price_cents")
    stock = payload.get("stock")
    tag = payload.get("tag", "")
    description = payload.get("description", "")
    category = payload.get("category", "")
    art = payload.get("art", "bow")
    active = payload.get("active", True)
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
        return None, "Informe um nome de 1 a 80 caracteres."
    if isinstance(price_cents, bool) or not isinstance(price_cents, int) or not 0 <= price_cents <= 10_000_000:
        return None, "Informe um preço válido."
    if isinstance(stock, bool) or not isinstance(stock, int) or not 0 <= stock <= 100_000:
        return None, "Informe um estoque válido."
    for value, limit, label in ((tag, 40, "etiqueta"), (description, 500, "descrição"), (category, 40, "categoria")):
        if not isinstance(value, str) or len(value) > limit:
            return None, f"A {label} é longa demais."
    if art not in PRODUCT_ARTS:
        return None, "Escolha um desenho válido."
    if not isinstance(active, bool):
        return None, "Valor de ativo inválido."
    image_fields = {}
    for image_column in PRODUCT_IMAGE_COLUMNS:
        image_fields[image_column], image_message = validated_product_image(payload.get(image_column))
        if image_message:
            return None, image_message
    fields = {
        "name": name.strip(),
        "price_cents": price_cents,
        "stock": stock,
        "tag": tag.strip(),
        "description": description.strip(),
        "category": category.strip(),
        "art": art,
        "active": active,
        **image_fields,
    }
    if any("<" in str(value) or ">" in str(value) for key, value in fields.items() if key not in PRODUCT_IMAGE_COLUMNS):
        return None, "Não use os caracteres < ou > nos campos."
    return fields, None


def require_admin(connection):
    user = session.get("user")
    if not user:
        return None
    account = connection.execute(
        "SELECT id, username, is_admin FROM bunnini_accounts WHERE id = %s",
        (user["id"],),
    ).fetchone()
    return account if account and account["is_admin"] else None


@app.get("/admin")
def admin_page():
    if not app.secret_key or not DATABASE_URL or not session.get("user"):
        return redirect(url_for("storefront"))
    # O banco confirma a permissão atual, sem confiar apenas no cookie da sessão.
    with connect() as connection:
        if require_admin(connection) is None:
            return redirect(url_for("storefront"))
    return send_from_directory(ROOT / "templates", "admin.html")


@app.get("/api/products")
def list_products():
    if not DATABASE_URL:
        return api_error("Catálogo indisponível.", 503)
    with connect() as connection:
        ensure_product_image_column(connection)
        rows = connection.execute(
            f"SELECT {PRODUCT_FIELDS} FROM bunnini_products WHERE active ORDER BY sort_order, id"
        ).fetchall()
    return jsonify(products=[public_product(row) for row in rows])


@app.get("/api/admin/products")
def admin_list_products():
    with connect() as connection:
        ensure_product_image_column(connection)
        if require_admin(connection) is None:
            return api_error("Acesso restrito à administradora.", 403)
        rows = connection.execute(
            f"SELECT {PRODUCT_FIELDS} FROM bunnini_products ORDER BY sort_order, id"
        ).fetchall()
    return jsonify(products=[public_product(row) for row in rows])


@app.post("/api/admin/products")
def admin_create_product():
    fields, message = product_payload()
    if fields is None:
        return api_error(message, 400)
    slug = slugify(fields["name"])
    with connect() as connection:
        ensure_product_image_column(connection)
        if require_admin(connection) is None:
            return api_error("Acesso restrito à administradora.", 403)
        try:
            row = connection.execute(
                """
                INSERT INTO bunnini_products
                    (slug, name, price_cents, stock, tag, description, art, category, active,
                     image_data, image_data_2, image_data_3, sort_order)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM bunnini_products))
                RETURNING """ + PRODUCT_FIELDS,
                (slug, fields["name"], fields["price_cents"], fields["stock"], fields["tag"],
                 fields["description"], fields["art"], fields["category"], fields["active"],
                 fields["image_data"] or "", fields["image_data_2"] or "", fields["image_data_3"] or ""),
            ).fetchone()
        except psycopg.errors.UniqueViolation:
            return api_error("Já existe um produto com esse nome.", 409)
    return jsonify(product=public_product(row)), 201


@app.put("/api/admin/products/<int:product_id>")
def admin_update_product(product_id):
    fields, message = product_payload()
    if fields is None:
        return api_error(message, 400)
    with connect() as connection:
        ensure_product_image_column(connection)
        if require_admin(connection) is None:
            return api_error("Acesso restrito à administradora.", 403)
        row = connection.execute(
            """
            UPDATE bunnini_products
            SET name = %s, price_cents = %s, stock = %s, tag = %s, description = %s,
                art = %s, category = %s, active = %s,
                image_data = CASE WHEN %s THEN %s ELSE image_data END,
                image_data_2 = CASE WHEN %s THEN %s ELSE image_data_2 END,
                image_data_3 = CASE WHEN %s THEN %s ELSE image_data_3 END,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
            RETURNING """ + PRODUCT_FIELDS,
            (fields["name"], fields["price_cents"], fields["stock"], fields["tag"],
             fields["description"], fields["art"], fields["category"], fields["active"],
             fields["image_data"] is not None, fields["image_data"] or "",
             fields["image_data_2"] is not None, fields["image_data_2"] or "",
             fields["image_data_3"] is not None, fields["image_data_3"] or "", product_id),
        ).fetchone()
    if row is None:
        return api_error("Produto não encontrado.", 404)
    return jsonify(product=public_product(row))


@app.get("/api/products/<int:product_id>/image")
@app.get("/api/products/<int:product_id>/image/<int:slot>")
def product_image(product_id, slot=1):
    if slot not in range(1, len(PRODUCT_IMAGE_COLUMNS) + 1):
        return api_error("Foto não encontrada.", 404)
    image_column = PRODUCT_IMAGE_COLUMNS[slot - 1]
    if not DATABASE_URL:
        return api_error("Foto indisponível.", 503)
    with connect() as connection:
        ensure_product_image_column(connection)
        row = connection.execute(
            f"SELECT {image_column}, active FROM bunnini_products WHERE id = %s", (product_id,)
        ).fetchone()
        if row is None or not row[image_column]:
            return api_error("Foto não encontrada.", 404)
        if not row["active"] and require_admin(connection) is None:
            return api_error("Foto não encontrada.", 404)
    image_data, message = validated_product_image(row[image_column])
    if message or not image_data:
        return api_error("Foto não encontrada.", 404)
    header, encoded = image_data.split(",", 1)
    content_type = header.removeprefix("data:").removesuffix(";base64")
    response = Response(base64.b64decode(encoded), content_type=content_type)
    response.headers["Cache-Control"] = (
        "public, max-age=86400, immutable" if row["active"] else "private, no-store"
    )
    return response


@app.delete("/api/admin/products/<int:product_id>")
def admin_delete_product(product_id):
    with connect() as connection:
        if require_admin(connection) is None:
            return api_error("Acesso restrito à administradora.", 403)
        row = connection.execute(
            "DELETE FROM bunnini_products WHERE id = %s RETURNING id", (product_id,)
        ).fetchone()
    if row is None:
        return api_error("Produto não encontrado.", 404)
    return jsonify(deleted=True)


if __name__ == "__main__":
    app.run()
