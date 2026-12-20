import os
import sqlite3
from functools import wraps
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


def create_app() -> Flask:
    app = Flask(__name__)

    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-in-prod")
    app.config["DB_PATH"] = os.environ.get("DB_PATH", os.path.join(os.getcwd(), "klinik.db"))
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    def get_db() -> sqlite3.Connection:
        if "db" not in g:
            db_path = app.config["DB_PATH"]
            parent_dir = os.path.dirname(db_path)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            g.db = conn
        return g.db

    @app.teardown_appcontext
    def close_db(error=None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def init_db() -> None:
        db = get_db()
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER'))
            );

            CREATE TABLE IF NOT EXISTS jadwal_klinik (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama_pasien TEXT NOT NULL,
                nama_dokter TEXT NOT NULL,
                poli TEXT NOT NULL,
                tanggal TEXT NOT NULL,
                jam TEXT NOT NULL,
                keluhan TEXT
            );
            """
        )

        admin_user = os.environ.get("ADMIN_USERNAME", "admin_klinik").strip()
        admin_pass = os.environ.get("ADMIN_PASSWORD", "PasswordAdmin123!")
        normal_user = os.environ.get("USER_USERNAME", "resepsionis_user").strip()
        normal_pass = os.environ.get("USER_PASSWORD", "PasswordUser123!")

        seed_accounts = [
            (admin_user, generate_password_hash(admin_pass), "ADMIN"),
            (normal_user, generate_password_hash(normal_pass), "USER"),
        ]

        for uname, pw_hash, role in seed_accounts:
            if uname:
                db.execute(
                    """
                    INSERT OR IGNORE INTO users (username, password_hash, role)
                    VALUES (?, ?, ?)
                    """,
                    (uname, pw_hash, role),
                )
        db.commit()

    with app.app_context():
        init_db()

    def login_required(view_func):
        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            if not session.get("user_id"):
                return redirect(url_for("login"))
            return view_func(*args, **kwargs)

        return wrapped_view

    def roles_required(*allowed_roles):
        def decorator(view_func):
            @wraps(view_func)
            def wrapped_view(*args, **kwargs):
                role = session.get("role")
                if role not in allowed_roles:
                    db = get_db()
                    jadwal = db.execute(
                        "SELECT * FROM jadwal_klinik ORDER BY tanggal ASC, jam ASC, id ASC"
                    ).fetchall()
                    return (
                        render_template(
                            "dashboard.html",
                            jadwal=jadwal,
                            access_denied=True,
                        ),
                        403,
                    )
                return view_func(*args, **kwargs)

            return wrapped_view

        return decorator

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                flash("Username atau password salah. Akses ditolak.", "danger")
                return render_template("login.html"), 401

            db = get_db()
            user = db.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user and check_password_hash(user["password_hash"], password):
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                flash(f"Berhasil login sebagai {user['username']}.", "success")
                return redirect(url_for("dashboard"))

            flash("Username atau password salah. Akses ditolak.", "danger")
            return render_template("login.html"), 401

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        session.clear()
        flash("Anda telah keluar dari sesi aplikasi.", "info")
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def dashboard():
        db = get_db()
        jadwal = db.execute(
            "SELECT * FROM jadwal_klinik ORDER BY tanggal ASC, jam ASC, id ASC"
        ).fetchall()
        return render_template("dashboard.html", jadwal=jadwal, access_denied=False)

    @app.route("/jadwal/tambah", methods=["GET", "POST"])
    @login_required
    @roles_required("ADMIN")
    def tambah_jadwal():
        if request.method == "POST":
            nama_pasien = request.form.get("nama_pasien", "").strip()
            nama_dokter = request.form.get("nama_dokter", "").strip()
            poli = request.form.get("poli", "").strip()
            tanggal = request.form.get("tanggal", "").strip()
            jam = request.form.get("jam", "").strip()
            keluhan = request.form.get("keluhan", "").strip()

            if not all([nama_pasien, nama_dokter, poli, tanggal, jam]):
                flash("Semua field wajib diisi kecuali keluhan.", "danger")
                return render_template("jadwal_form.html", mode="tambah", item=request.form), 400

            db = get_db()
            db.execute(
                """
                INSERT INTO jadwal_klinik (nama_pasien, nama_dokter, poli, tanggal, jam, keluhan)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (nama_pasien, nama_dokter, poli, tanggal, jam, keluhan),
            )
            db.commit()
            flash("Jadwal kunjungan pasien berhasil ditambahkan.", "success")
            return redirect(url_for("dashboard"))

        return render_template("jadwal_form.html", mode="tambah", item=None)

    @app.route("/jadwal/edit/<int:jadwal_id>", methods=["GET", "POST"])
    @login_required
    @roles_required("ADMIN")
    def edit_jadwal(jadwal_id: int):
        db = get_db()
        item = db.execute(
            "SELECT * FROM jadwal_klinik WHERE id = ?", (jadwal_id,)
        ).fetchone()

        if item is None:
            flash("Data jadwal tidak ditemukan.", "danger")
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            nama_pasien = request.form.get("nama_pasien", "").strip()
            nama_dokter = request.form.get("nama_dokter", "").strip()
            poli = request.form.get("poli", "").strip()
            tanggal = request.form.get("tanggal", "").strip()
            jam = request.form.get("jam", "").strip()
            keluhan = request.form.get("keluhan", "").strip()

            if not all([nama_pasien, nama_dokter, poli, tanggal, jam]):
                flash("Semua field wajib diisi kecuali keluhan.", "danger")
                return render_template("jadwal_form.html", mode="edit", item=item), 400

            db.execute(
                """
                UPDATE jadwal_klinik
                SET nama_pasien = ?, nama_dokter = ?, poli = ?, tanggal = ?, jam = ?, keluhan = ?
                WHERE id = ?
                """,
                (nama_pasien, nama_dokter, poli, tanggal, jam, keluhan, jadwal_id),
            )
            db.commit()
            flash("Jadwal kunjungan pasien berhasil diperbarui.", "success")
            return redirect(url_for("dashboard"))

        return render_template("jadwal_form.html", mode="edit", item=item)

    @app.route("/jadwal/hapus/<int:jadwal_id>", methods=["POST"])
    @login_required
    @roles_required("ADMIN")
    def hapus_jadwal(jadwal_id: int):
        db = get_db()
        db.execute("DELETE FROM jadwal_klinik WHERE id = ?", (jadwal_id,))
        db.commit()
        flash("Jadwal kunjungan pasien berhasil dihapus.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/admin")
    @login_required
    @roles_required("ADMIN")
    def admin_panel():
        db = get_db()
        users = db.execute("SELECT id, username, role FROM users ORDER BY id ASC").fetchall()
        total_jadwal = db.execute("SELECT COUNT(*) AS cnt FROM jadwal_klinik").fetchone()["cnt"]
        return render_template("admin_panel.html", users=users, total_jadwal=total_jadwal)

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
