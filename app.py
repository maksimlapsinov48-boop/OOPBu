
import os
import re
import sqlite3
import secrets
from pathlib import Path
from functools import wraps

from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort
)
from PIL import Image

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "oopbu.db"
UPLOAD_DIR = ROOT / "static" / "uploads"

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
MAX_IMAGE_BYTES = 8 * 1024 * 1024

app = Flask(__name__)
app.config["SECRET_KEY"] = (
    os.environ.get("SECRET_KEY") or secrets.token_hex(32)
)
app.config["MAX_CONTENT_LENGTH"] = MAX_IMAGE_BYTES + 1024 * 1024

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


# ---------------- DATABASE ----------------

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS dossiers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL UNIQUE,
                codename TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'В АРХИВЕ',
                image TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS history_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_date TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS staff_members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                position TEXT NOT NULL,
                rank TEXT,
                awards TEXT,
                merits TEXT,
                image TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        existing = con.execute(
            "SELECT id FROM dossiers WHERE code='OOPB-001'"
        ).fetchone()

        if not existing:
            con.execute(
                """INSERT INTO dossiers
                (code, codename, reason, status, image)
                VALUES (?, ?, ?, ?, ?)""",
                (
                    "OOPB-001",
                    "БАРД",
                    "Дезертирство",
                    "В РОЗЫСКЕ",
                    "bard.png"
                )
            )

        admin_hash = con.execute(
            "SELECT value FROM settings WHERE key='admin_hash'"
        ).fetchone()

        if not admin_hash:
            initial_password = os.environ.get("ADMIN_PASSWORD")
            if initial_password:
                con.execute(
                    "INSERT INTO settings(key, value) VALUES(?, ?)",
                    (
                        "admin_hash",
                        generate_password_hash(initial_password)
                    )
                )


init_db()


# ---------------- SECURITY ----------------

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapped


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_posts():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")

        if (
            not sent
            or not expected
            or not secrets.compare_digest(sent, expected)
        ):
            abort(
                400,
                "Проверка безопасности не пройдена. Обновите страницу."
            )


# ---------------- IMAGES ----------------

def save_image(file):
    if not file or not file.filename:
        return None

    ext = Path(secure_filename(file.filename)).suffix.lower()

    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("Поддерживаются PNG, JPG, JPEG и WEBP.")

    name = secrets.token_hex(16) + ext
    target = UPLOAD_DIR / name

    file.save(target)

    try:
        with Image.open(target) as im:
            im.verify()
    except Exception:
        target.unlink(missing_ok=True)
        raise ValueError("Файл не является корректным изображением.")

    return name


def remove_image(name):
    if name and name != "bard.png":
        path = UPLOAD_DIR / name
        if path.exists():
            path.unlink()


# ---------------- MAIN PAGES ----------------

@app.route("/")
def home():
    return render_template("home.html")


@app.route("/registry")
def registry():
    with db() as con:
        records = con.execute(
            "SELECT * FROM dossiers ORDER BY id DESC"
        ).fetchall()

    return render_template("registry.html", records=records)


@app.route("/history")
def history():
    with db() as con:
        entries = con.execute(
            """SELECT * FROM history_entries
            ORDER BY event_date DESC, id DESC"""
        ).fetchall()

    return render_template("history.html", entries=entries)


@app.route("/staff")
def staff():
    with db() as con:
        members = con.execute(
            "SELECT * FROM staff_members ORDER BY id DESC"
        ).fetchall()

    return render_template("staff.html", members=members)


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        with db() as con:
            row = con.execute(
                "SELECT value FROM settings WHERE key='admin_hash'"
            ).fetchone()

        if not row:
            flash(
                "Администратор ещё не настроен. "
                "Задайте ADMIN_PASSWORD в переменных окружения.",
                "error"
            )

        elif check_password_hash(
            row["value"],
            request.form.get("password", "")
        ):
            session.clear()
            session["admin"] = True
            session["_csrf"] = secrets.token_urlsafe(32)
            return redirect(url_for("admin"))

        else:
            flash("Неверный пароль.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@admin_required
def logout():
    session.clear()
    return redirect(url_for("home"))


# ---------------- ADMIN PANEL ----------------

@app.route("/admin")
@admin_required
def admin():
    with db() as con:
        records = con.execute(
            "SELECT * FROM dossiers ORDER BY id DESC"
        ).fetchall()

        entries = con.execute(
            "SELECT * FROM history_entries ORDER BY event_date DESC, id DESC"
        ).fetchall()

        members = con.execute(
            "SELECT * FROM staff_members ORDER BY id DESC"
        ).fetchall()

    return render_template(
        "admin.html",
        records=records,
        entries=entries,
        members=members
    )


# ---------------- REGISTRY MANAGEMENT ----------------

@app.route("/admin/add", methods=["POST"])
@admin_required
def add_record():
    code = request.form.get("code", "").strip().upper()
    codename = request.form.get("codename", "").strip()
    reason = request.form.get("reason", "").strip()
    status = request.form.get("status", "В АРХИВЕ").strip()

    if (
        not re.fullmatch(r"[A-ZА-Я0-9-]{3,24}", code)
        or not codename
        or not reason
    ):
        flash("Проверьте номер дела, кодовое имя и основание.", "error")
        return redirect(url_for("admin"))

    try:
        image_name = save_image(request.files.get("photo"))

        with db() as con:
            con.execute(
                """INSERT INTO dossiers
                (code, codename, reason, status, image)
                VALUES (?, ?, ?, ?, ?)""",
                (code, codename, reason, status, image_name)
            )

        flash("Карточка добавлена.", "success")

    except (ValueError, sqlite3.IntegrityError) as e:
        flash(str(e) or "Не удалось добавить карточку.", "error")

    return redirect(url_for("admin"))


@app.route("/admin/delete/<int:record_id>", methods=["POST"])
@admin_required
def delete_record(record_id):
    with db() as con:
        row = con.execute(
            "SELECT image FROM dossiers WHERE id=?",
            (record_id,)
        ).fetchone()

        con.execute("DELETE FROM dossiers WHERE id=?", (record_id,))

    if row:
        remove_image(row["image"])

    flash("Карточка удалена.", "success")
    return redirect(url_for("admin"))


# ---------------- HISTORY MANAGEMENT ----------------

@app.route("/admin/history/add", methods=["POST"])
@admin_required
def add_history():
    event_date = request.form.get("event_date", "").strip()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()

    if not event_date or not title or not description:
        flash("Заполните все поля истории.", "error")
        return redirect(url_for("admin"))

    if len(title) > 150 or len(description) > 5000:
        flash("Слишком длинное название или описание.", "error")
        return redirect(url_for("admin"))

    with db() as con:
        con.execute(
            """INSERT INTO history_entries
            (event_date, title, description)
            VALUES (?, ?, ?)""",
            (event_date, title, description)
        )

    flash("Событие добавлено в историю.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/history/edit/<int:entry_id>", methods=["POST"])
@admin_required
def edit_history(entry_id):
    event_date = request.form.get("event_date", "").strip()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()

    if not event_date or not title or not description:
        flash("Заполните все поля истории.", "error")
        return redirect(url_for("admin"))

    if len(title) > 150 or len(description) > 5000:
        flash("Слишком длинное название или описание.", "error")
        return redirect(url_for("admin"))

    with db() as con:
        con.execute(
            """UPDATE history_entries
            SET event_date=?, title=?, description=?
            WHERE id=?""",
            (event_date, title, description, entry_id)
        )

    flash("Событие обновлено.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/history/delete/<int:entry_id>", methods=["POST"])
@admin_required
def delete_history(entry_id):
    with db() as con:
        con.execute(
            "DELETE FROM history_entries WHERE id=?",
            (entry_id,)
        )

    flash("Событие удалено.", "success")
    return redirect(url_for("admin"))


# ---------------- STAFF MANAGEMENT ----------------

@app.route("/admin/staff/add", methods=["POST"])
@admin_required
def add_staff():
    name = request.form.get("name", "").strip()
    position = request.form.get("position", "").strip()
    rank = request.form.get("rank", "").strip()
    awards = request.form.get("awards", "").strip()
    merits = request.form.get("merits", "").strip()

    if not name or not position:
        flash("Укажите имя и должность сотрудника.", "error")
        return redirect(url_for("admin"))

    if (
        len(name) > 100
        or len(position) > 120
        or len(rank) > 120
        or len(awards) > 1000
        or len(merits) > 3000
    ):
        flash("Некоторые поля слишком длинные.", "error")
        return redirect(url_for("admin"))

    try:
        image_name = save_image(request.files.get("photo"))

        with db() as con:
            con.execute(
                """INSERT INTO staff_members
                (name, position, rank, awards, merits, image)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (name, position, rank, awards, merits, image_name)
            )

        flash("Сотрудник добавлен.", "success")

    except ValueError as e:
        flash(str(e), "error")

    return redirect(url_for("admin"))


@app.route("/admin/staff/edit/<int:member_id>", methods=["POST"])
@admin_required
def edit_staff(member_id):
    name = request.form.get("name", "").strip()
    position = request.form.get("position", "").strip()
    rank = request.form.get("rank", "").strip()
    awards = request.form.get("awards", "").strip()
    merits = request.form.get("merits", "").strip()

    if not name or not position:
        flash("Укажите имя и должность сотрудника.", "error")
        return redirect(url_for("admin"))

    if (
        len(name) > 100
        or len(position) > 120
        or len(rank) > 120
        or len(awards) > 1000
        or len(merits) > 3000
    ):
        flash("Некоторые поля слишком длинные.", "error")
        return redirect(url_for("admin"))

    try:
        new_image = save_image(request.files.get("photo"))

        with db() as con:
            old = con.execute(
                "SELECT image FROM staff_members WHERE id=?",
                (member_id,)
            ).fetchone()

            if not old:
                if new_image:
                    remove_image(new_image)
                flash("Сотрудник не найден.", "error")
                return redirect(url_for("admin"))

            image_name = new_image if new_image else old["image"]

            con.execute(
                """UPDATE staff_members
                SET name=?, position=?, rank=?, awards=?, merits=?, image=?
                WHERE id=?""",
                (
                    name, position, rank, awards,
                    merits, image_name, member_id
                )
            )

        if new_image and old["image"]:
            remove_image(old["image"])

        flash("Данные сотрудника обновлены.", "success")

    except ValueError as e:
        flash(str(e), "error")

    return redirect(url_for("admin"))


@app.route("/admin/staff/delete/<int:member_id>", methods=["POST"])
@admin_required
def delete_staff(member_id):
    with db() as con:
        row = con.execute(
            "SELECT image FROM staff_members WHERE id=?",
            (member_id,)
        ).fetchone()

        con.execute(
            "DELETE FROM staff_members WHERE id=?",
            (member_id,)
        )

    if row:
        remove_image(row["image"])

    flash("Сотрудник удалён.", "success")
    return redirect(url_for("admin"))


# ---------------- ERRORS ----------------

@app.errorhandler(413)
def too_large(_):
    return "Файл слишком большой. Максимальный размер изображения — 8 МБ.", 413


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=False
    )
