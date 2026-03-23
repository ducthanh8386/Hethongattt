"""
======================================
SECURE VAULT - Flask Web App v3
Phân quyền:
  admin (pass: 0909) - xem toàn bộ users, raw encrypted data, cấp/thu quyền
  user              - chỉ xem vault mình, cần admin cấp mới download được
======================================
"""
import os, io, json, base64, hashlib, logging, sqlite3, zipfile
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path
from typing import Optional, Tuple

import bcrypt
from flask import (Flask, render_template, request, redirect,
                   url_for, session, jsonify, send_file, flash)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

# ── Setup ──────────────────────────────────────────────────────────────
BASE_DIR      = Path(__file__).parent
UPLOAD_FOLDER = BASE_DIR / "encrypted_files"
UPLOAD_FOLDER.mkdir(exist_ok=True)
STATIC_FOLDER = BASE_DIR / "static"
STATIC_FOLDER.mkdir(exist_ok=True)

app = Flask(__name__, static_folder=str(STATIC_FOLDER))
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(32))
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DB_PATH = BASE_DIR / "instance" / "vault.db"
DB_PATH.parent.mkdir(exist_ok=True)

NONCE_SIZE    = 12
BCRYPT_ROUNDS = 12
PBKDF2_ITERS  = 310_000
KEY_LEN       = 32
SALT_LEN      = 16

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "0909"


# ══════════════════════════════════════════════════════════════════════
# DATABASE
# ══════════════════════════════════════════════════════════════════════
def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            username            TEXT UNIQUE NOT NULL,
            password_hash       BLOB NOT NULL,
            key_derivation_salt BLOB NOT NULL,
            can_download        INTEGER DEFAULT 0,
            created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS passwords (
            id                       INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id                  INTEGER NOT NULL,
            site                     TEXT NOT NULL,
            username                 TEXT NOT NULL,
            encrypted_password       BLOB NOT NULL,
            encrypted_password_nonce BLOB NOT NULL,
            created_at               TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS files (
            id                   INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id              INTEGER NOT NULL,
            file_name            TEXT NOT NULL,
            file_path            TEXT NOT NULL,
            file_hash_original   TEXT NOT NULL,
            file_hash_encrypted  TEXT NOT NULL,
            file_size_original   INTEGER,
            created_at           TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id   INTEGER,
            username  TEXT,
            action    TEXT NOT NULL,
            resource  TEXT,
            success   INTEGER DEFAULT 1,
            detail    TEXT,
            ip_addr   TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """)
        # Migration: thêm cột can_download nếu DB cũ chưa có
        try:
            db.execute("ALTER TABLE users ADD COLUMN can_download INTEGER DEFAULT 0")
            db.commit()
        except Exception:
            pass


init_db()


# ══════════════════════════════════════════════════════════════════════
# CRYPTO
# ══════════════════════════════════════════════════════════════════════
def hash_password(p: str) -> bytes:
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt(BCRYPT_ROUNDS))

def verify_password(p: str, stored: bytes) -> bool:
    try:
        if isinstance(stored, str): stored = stored.encode()
        return bcrypt.checkpw(p.encode(), stored)
    except Exception:
        return False

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN,
                     salt=salt, iterations=PBKDF2_ITERS,
                     backend=default_backend())
    return kdf.derive(password.encode())

def aes_encrypt(key: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_SIZE)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, None)

def aes_decrypt(key: bytes, nonce: bytes, ct: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ct, None)

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()

def b64d(s: str) -> bytes:
    return base64.b64decode(s)

def to_hex(b) -> str:
    if isinstance(b, memoryview): b = bytes(b)
    return b.hex().upper() if b else ""


# ══════════════════════════════════════════════════════════════════════
# AUDIT
# ══════════════════════════════════════════════════════════════════════
def audit(user_id, username, action, resource, success=True, detail=""):
    try:
        ip = request.remote_addr if request else "system"
        with get_db() as db:
            db.execute("""INSERT INTO audit_log
                (user_id,username,action,resource,success,detail,ip_addr)
                VALUES (?,?,?,?,?,?,?)""",
                (user_id, username, action, resource, 1 if success else 0, detail, ip))
            db.commit()
    except Exception as e:
        logger.error(f"audit error: {e}")


# ══════════════════════════════════════════════════════════════════════
# DECORATORS
# ══════════════════════════════════════════════════════════════════════
def login_required(f):
    @wraps(f)
    def d(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return d

def admin_required(f):
    @wraps(f)
    def d(*a, **kw):
        if session.get("role") != "admin":
            flash("❌ Chỉ admin mới có quyền truy cập", "error")
            return redirect(url_for("dashboard"))
        return f(*a, **kw)
    return d

def get_aes_key() -> Optional[bytes]:
    k = session.get("aes_key_b64")
    return b64d(k) if k else None


# ══════════════════════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════════════════════
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("admin_dashboard") if session.get("role") == "admin"
                        else url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Admin
        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session.permanent = True
            session.update({"user_id": 0, "username": ADMIN_USERNAME,
                            "role": "admin"})
            audit(0, ADMIN_USERNAME, "ADMIN_LOGIN", "system")
            return redirect(url_for("admin_dashboard"))

        # User thường
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE username=?",
                              (username,)).fetchone()
        if not user or not verify_password(password, user["password_hash"]):
            audit(None, username, "LOGIN", "users", False, "Bad credentials")
            flash("❌ Username hoặc password sai", "error")
            return render_template("login.html")

        key = derive_key(password, user["key_derivation_salt"])
        session.permanent = True
        session.update({
            "user_id": user["id"], "username": user["username"],
            "role": "user", "can_download": bool(user["can_download"]),
            "aes_key_b64": b64e(key)
        })
        audit(user["id"], username, "LOGIN", "users")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm", "")

        if username == ADMIN_USERNAME:
            flash("❌ Username này không được phép", "error")
            return render_template("register.html")
        if len(username) < 3:
            flash("❌ Username phải >= 3 ký tự", "error")
            return render_template("register.html")
        if len(password) < 8:
            flash("❌ Password phải >= 8 ký tự", "error")
            return render_template("register.html")
        if password != confirm:
            flash("❌ Password không khớp", "error")
            return render_template("register.html")

        with get_db() as db:
            if db.execute("SELECT id FROM users WHERE username=?",
                          (username,)).fetchone():
                flash("❌ Username đã tồn tại", "error")
                return render_template("register.html")
            db.execute(
                "INSERT INTO users (username,password_hash,key_derivation_salt)"
                " VALUES (?,?,?)",
                (username, hash_password(password), os.urandom(SALT_LEN)))
            db.commit()

        audit(None, username, "REGISTER", "users")
        flash("✅ Đăng ký thành công!", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    uid, uname = session.get("user_id"), session.get("username", "")
    session.clear()
    audit(uid, uname, "LOGOUT", "system")
    return redirect(url_for("login"))


# ══════════════════════════════════════════════════════════════════════
# USER DASHBOARD
# ══════════════════════════════════════════════════════════════════════
@app.route("/dashboard")
@login_required
def dashboard():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    uid = session["user_id"]
    with get_db() as db:
        n_pwd  = db.execute("SELECT COUNT(*) FROM passwords WHERE user_id=?", (uid,)).fetchone()[0]
        n_file = db.execute("SELECT COUNT(*) FROM files    WHERE user_id=?", (uid,)).fetchone()[0]
        n_log  = db.execute("SELECT COUNT(*) FROM audit_log WHERE user_id=?", (uid,)).fetchone()[0]
        can_dl = bool(db.execute("SELECT can_download FROM users WHERE id=?",
                                 (uid,)).fetchone()["can_download"])
    session["can_download"] = can_dl
    return render_template("dashboard.html",
                           n_pwd=n_pwd, n_file=n_file, n_log=n_log,
                           can_download=can_dl)


# ══════════════════════════════════════════════════════════════════════
# ADMIN
# ══════════════════════════════════════════════════════════════════════
@app.route("/admin")
@login_required
@admin_required
def admin_dashboard():
    with get_db() as db:
        users = db.execute("""
            SELECT u.id, u.username, u.can_download, u.created_at,
                   COUNT(DISTINCT p.id) AS n_pwd,
                   COUNT(DISTINCT f.id) AS n_file
            FROM users u
            LEFT JOIN passwords p ON p.user_id = u.id
            LEFT JOIN files     f ON f.user_id  = u.id
            GROUP BY u.id ORDER BY u.created_at DESC
        """).fetchall()
        stats = {
            "n_users": len(users),
            "n_pwd":   db.execute("SELECT COUNT(*) FROM passwords").fetchone()[0],
            "n_files": db.execute("SELECT COUNT(*) FROM files").fetchone()[0],
        }
        recent_logs = db.execute(
            "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT 30"
        ).fetchall()
    return render_template("admin_dashboard.html",
                           users=[dict(u) for u in users],
                           stats=stats,
                           recent_logs=[dict(r) for r in recent_logs])


@app.route("/admin/user/<int:uid>")
@login_required
@admin_required
def admin_user_detail(uid):
    """Xem raw encrypted data của 1 user."""
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not user:
            flash("❌ User không tồn tại", "error")
            return redirect(url_for("admin_dashboard"))

        raw_pwds = db.execute("""
            SELECT id, site, username,
                   encrypted_password, encrypted_password_nonce, created_at
            FROM passwords WHERE user_id=? ORDER BY created_at DESC
        """, (uid,)).fetchall()

        raw_files = db.execute("""
            SELECT id, file_name, file_size_original,
                   file_hash_original, file_hash_encrypted, created_at
            FROM files WHERE user_id=? ORDER BY created_at DESC
        """, (uid,)).fetchall()

    passwords = []
    for p in raw_pwds:
        ct    = bytes(p["encrypted_password"])
        nonce = bytes(p["encrypted_password_nonce"])
        passwords.append({
            "id":           p["id"],
            "site":         p["site"],
            "username":     p["username"],
            "created_at":   p["created_at"][:16],
            # Hex — chứng minh dữ liệu bị mã hóa
            "nonce_hex":    to_hex(nonce),
            "cipher_hex":   to_hex(ct)[:80] + "…" if len(ct) > 40 else to_hex(ct),
            # Base64 — ngắn gọn hơn
            "nonce_b64":    b64e(nonce),
            "cipher_b64":   b64e(ct)[:60] + "…" if len(ct) > 30 else b64e(ct),
            "cipher_len":   len(ct),
        })

    files = []
    for f in raw_files:
        sz = f["file_size_original"] or 0
        files.append({
            "id":            f["id"],
            "file_name":     f["file_name"],
            "file_size":     f"{sz/1024:.1f} KB" if sz < 1048576 else f"{sz/1048576:.1f} MB",
            "hash_original": f["file_hash_original"],
            "hash_encrypted":f["file_hash_encrypted"],
            "created_at":    f["created_at"][:16],
        })

    return render_template("admin_user_detail.html",
                           user=dict(user),
                           passwords=passwords,
                           files=files)


@app.route("/admin/grant/<int:uid>", methods=["POST"])
@login_required
@admin_required
def admin_grant(uid):
    with get_db() as db:
        db.execute("UPDATE users SET can_download=1 WHERE id=?", (uid,))
        db.commit()
        uname = db.execute("SELECT username FROM users WHERE id=?",
                           (uid,)).fetchone()["username"]
    audit(0, ADMIN_USERNAME, "GRANT_DOWNLOAD", uname)
    flash(f"✅ Đã cấp quyền download cho {uname}", "success")
    return redirect(request.referrer or url_for("admin_dashboard"))


@app.route("/admin/revoke/<int:uid>", methods=["POST"])
@login_required
@admin_required
def admin_revoke(uid):
    with get_db() as db:
        db.execute("UPDATE users SET can_download=0 WHERE id=?", (uid,))
        db.commit()
        uname = db.execute("SELECT username FROM users WHERE id=?",
                           (uid,)).fetchone()["username"]
    audit(0, ADMIN_USERNAME, "REVOKE_DOWNLOAD", uname)
    flash(f"✅ Đã thu hồi quyền download của {uname}", "success")
    return redirect(request.referrer or url_for("admin_dashboard"))


@app.route("/admin/delete_user/<int:uid>", methods=["POST"])
@login_required
@admin_required
def admin_delete_user(uid):
    with get_db() as db:
        row = db.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
        if not row:
            flash("❌ User không tồn tại", "error")
            return redirect(url_for("admin_dashboard"))
        uname = row["username"]
        for f in db.execute("SELECT file_path FROM files WHERE user_id=?",
                            (uid,)).fetchall():
            try: os.remove(f["file_path"])
            except Exception: pass
        db.execute("DELETE FROM users WHERE id=?", (uid,))
        db.commit()
    audit(0, ADMIN_USERNAME, "DELETE_USER", uname)
    flash(f"🗑 Đã xóa user {uname}", "success")
    return redirect(url_for("admin_dashboard"))


# ══════════════════════════════════════════════════════════════════════
# PASSWORDS (USER)
# ══════════════════════════════════════════════════════════════════════
@app.route("/passwords")
@login_required
def passwords():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    uid = session["user_id"]
    with get_db() as db:
        rows = db.execute(
            "SELECT id,site,username,created_at FROM passwords"
            " WHERE user_id=? ORDER BY created_at DESC", (uid,)).fetchall()
    return render_template("passwords.html",
                           passwords=[dict(r) for r in rows])


@app.route("/passwords/add", methods=["POST"])
@login_required
def add_password():
    uid  = session["user_id"]
    key  = get_aes_key()
    site = request.form.get("site", "").strip()
    user = request.form.get("username", "").strip()
    pwd  = request.form.get("password", "")
    if not site or not user or not pwd:
        flash("❌ Vui lòng nhập đầy đủ thông tin", "error")
        return redirect(url_for("passwords"))
    nonce, ct = aes_encrypt(key, pwd.encode())
    with get_db() as db:
        db.execute("""INSERT INTO passwords
            (user_id,site,username,encrypted_password,encrypted_password_nonce)
            VALUES (?,?,?,?,?)""", (uid, site, user, ct, nonce))
        db.commit()
    audit(uid, session["username"], "ADD_PASSWORD", site)
    flash(f"✅ Đã lưu mật khẩu cho {site}", "success")
    return redirect(url_for("passwords"))


@app.route("/passwords/<int:pid>/view")
@login_required
def view_password(pid):
    uid = session["user_id"]
    key = get_aes_key()
    with get_db() as db:
        row = db.execute("SELECT * FROM passwords WHERE id=? AND user_id=?",
                         (pid, uid)).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    try:
        plain = aes_decrypt(key, row["encrypted_password_nonce"],
                            row["encrypted_password"])
        audit(uid, session["username"], "VIEW_PASSWORD", row["site"])
        return jsonify({"password": plain.decode()})
    except Exception as e:
        audit(uid, session["username"], "VIEW_PASSWORD", row["site"], False, str(e))
        return jsonify({"error": "Decrypt failed"}), 500


@app.route("/passwords/<int:pid>/delete", methods=["POST"])
@login_required
def delete_password(pid):
    uid = session["user_id"]
    with get_db() as db:
        row = db.execute("SELECT site FROM passwords WHERE id=? AND user_id=?",
                         (pid, uid)).fetchone()
        if row:
            db.execute("DELETE FROM passwords WHERE id=?", (pid,))
            db.commit()
            audit(uid, session["username"], "DELETE_PASSWORD", row["site"])
    flash("🗑️ Đã xóa mật khẩu", "success")
    return redirect(url_for("passwords"))


# ══════════════════════════════════════════════════════════════════════
# FILES (USER)
# ══════════════════════════════════════════════════════════════════════
@app.route("/files")
@login_required
def files():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    uid = session["user_id"]
    with get_db() as db:
        rows = db.execute(
            "SELECT id,file_name,file_size_original,created_at"
            " FROM files WHERE user_id=? ORDER BY created_at DESC", (uid,)).fetchall()
        can_dl = bool(db.execute("SELECT can_download FROM users WHERE id=?",
                                 (uid,)).fetchone()["can_download"])
    session["can_download"] = can_dl
    return render_template("files.html",
                           files=[dict(r) for r in rows],
                           can_download=can_dl)


@app.route("/files/upload", methods=["POST"])
@login_required
def upload_file():
    uid = session["user_id"]
    key = get_aes_key()
    f   = request.files.get("file")
    if not f or f.filename == "":
        flash("❌ Chưa chọn file", "error")
        return redirect(url_for("files"))
    content   = f.read()
    h_orig    = sha256(content)
    nonce, ct = aes_encrypt(key, content)
    ts        = datetime.now().strftime("%Y%m%d%H%M%S")
    path      = UPLOAD_FOLDER / f"u{uid}_{ts}_{f.filename}.enc"
    with open(path, "wb") as fp:
        fp.write(nonce + ct)
    with get_db() as db:
        db.execute("""INSERT INTO files
            (user_id,file_name,file_path,file_hash_original,
             file_hash_encrypted,file_size_original)
            VALUES (?,?,?,?,?,?)""",
            (uid, f.filename, str(path), h_orig, sha256(ct), len(content)))
        db.commit()
    audit(uid, session["username"], "UPLOAD_FILE", f.filename,
          detail=f"{len(content)} bytes")
    flash(f"✅ Đã upload và mã hóa: {f.filename}", "success")
    return redirect(url_for("files"))


def _decrypt_file(fid, uid, key):
    with get_db() as db:
        row = db.execute("SELECT * FROM files WHERE id=? AND user_id=?",
                         (fid, uid)).fetchone()
    if not row: return None, None
    data = open(row["file_path"], "rb").read()
    nonce, ct = data[:NONCE_SIZE], data[NONCE_SIZE:]
    if sha256(ct) != row["file_hash_encrypted"]:
        raise ValueError("Hash mismatch — file bị chỉnh sửa")
    return aes_decrypt(key, nonce, ct), dict(row)


@app.route("/files/<int:fid>/preview")
@login_required
def preview_file(fid):
    import mimetypes
    uid = session["user_id"]
    INLINE = {"application/pdf","image/png","image/jpeg","image/gif",
               "image/webp","text/plain","text/csv","video/mp4","audio/mpeg"}
    try:
        plain, row = _decrypt_file(fid, uid, get_aes_key())
        if plain is None:
            flash("❌ File không tồn tại", "error")
            return redirect(url_for("files"))
        mime, _ = mimetypes.guess_type(row["file_name"])
        mime = mime or "application/octet-stream"
        audit(uid, session["username"], "PREVIEW_FILE", row["file_name"])
        return send_file(io.BytesIO(plain), download_name=row["file_name"],
                         as_attachment=(mime not in INLINE), mimetype=mime)
    except ValueError as e:
        flash(f"❌ {e}", "error")
        return redirect(url_for("files"))
    except Exception as e:
        logger.error(e)
        flash("❌ Không thể xem file", "error")
        return redirect(url_for("files"))


@app.route("/files/<int:fid>/download")
@login_required
def download_file(fid):
    uid = session["user_id"]
    with get_db() as db:
        can_dl = db.execute("SELECT can_download FROM users WHERE id=?",
                            (uid,)).fetchone()
    if not can_dl or not can_dl["can_download"]:
        audit(uid, session["username"], "DOWNLOAD_DENIED", f"fid={fid}", False)
        flash("⛔ Bạn chưa được cấp quyền download. Liên hệ admin.", "error")
        return redirect(url_for("files"))
    try:
        plain, row = _decrypt_file(fid, uid, get_aes_key())
        if plain is None:
            flash("❌ File không tồn tại", "error")
            return redirect(url_for("files"))
        audit(uid, session["username"], "DOWNLOAD_FILE", row["file_name"])
        return send_file(io.BytesIO(plain), download_name=row["file_name"],
                         as_attachment=True)
    except Exception as e:
        flash(f"❌ {e}", "error")
        return redirect(url_for("files"))


@app.route("/files/<int:fid>/delete", methods=["POST"])
@login_required
def delete_file(fid):
    uid = session["user_id"]
    with get_db() as db:
        row = db.execute("SELECT * FROM files WHERE id=? AND user_id=?",
                         (fid, uid)).fetchone()
        if row:
            try: os.remove(row["file_path"])
            except: pass
            db.execute("DELETE FROM files WHERE id=?", (fid,))
            db.commit()
            audit(uid, session["username"], "DELETE_FILE", row["file_name"])
    flash("🗑️ Đã xóa file", "success")
    return redirect(url_for("files"))


# ══════════════════════════════════════════════════════════════════════
# AUDIT LOG (USER)
# ══════════════════════════════════════════════════════════════════════
@app.route("/audit")
@login_required
def audit_log():
    uid = session["user_id"]
    with get_db() as db:
        rows = db.execute("""SELECT action,resource,success,detail,ip_addr,timestamp
            FROM audit_log WHERE user_id=?
            ORDER BY timestamp DESC LIMIT 200""", (uid,)).fetchall()
    return render_template("audit.html", logs=[dict(r) for r in rows])


# ══════════════════════════════════════════════════════════════════════
# EXPORT / IMPORT
# ══════════════════════════════════════════════════════════════════════
@app.route("/vault/export")
@login_required
def export_vault():
    uid, uname = session["user_id"], session["username"]
    with get_db() as db:
        pwds  = db.execute("SELECT site,username,encrypted_password,"
                           "encrypted_password_nonce FROM passwords WHERE user_id=?",
                           (uid,)).fetchall()
        frows = db.execute("SELECT file_name,file_path,file_hash_original,"
                           "file_hash_encrypted,file_size_original FROM files"
                           " WHERE user_id=?", (uid,)).fetchall()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("passwords.json", json.dumps([{
            "site": p["site"], "username": p["username"],
            "enc_pwd": b64e(bytes(p["encrypted_password"])),
            "nonce":   b64e(bytes(p["encrypted_password_nonce"])),
        } for p in pwds], indent=2))
        for fr in frows:
            if os.path.exists(fr["file_path"]):
                arc = f"files/{os.path.basename(fr['file_path'])}"
                zf.write(fr["file_path"], arc)
                zf.writestr(arc + ".meta.json", json.dumps({
                    "file_name": fr["file_name"],
                    "file_hash_original":  fr["file_hash_original"],
                    "file_hash_encrypted": fr["file_hash_encrypted"],
                    "file_size_original":  fr["file_size_original"],
                }, indent=2))
        zf.writestr("manifest.json", json.dumps({
            "export_by": uname, "export_at": datetime.utcnow().isoformat(),
            "vault_ver": "3.0-gcm"}, indent=2))
    buf.seek(0)
    audit(uid, uname, "EXPORT_VAULT", "vault")
    return send_file(buf, download_name=f"vault_{datetime.now():%Y%m%d_%H%M%S}.zip",
                     as_attachment=True, mimetype="application/zip")


@app.route("/vault/import", methods=["POST"])
@login_required
def import_vault():
    uid, uname, key = session["user_id"], session["username"], get_aes_key()
    f = request.files.get("vault_file")
    if not f:
        flash("❌ Chưa chọn file", "error")
        return redirect(url_for("dashboard"))
    src_pw = request.form.get("src_password", "")
    src_un = request.form.get("src_username", "").strip()
    try:
        with get_db() as db:
            src = db.execute("SELECT * FROM users WHERE username=?",
                             (src_un,)).fetchone()
        if not src or not verify_password(src_pw, src["password_hash"]):
            flash("❌ Thông tin nguồn không đúng", "error")
            return redirect(url_for("dashboard"))
        src_key = derive_key(src_pw, src["key_derivation_salt"])
        n_pwd = n_file = 0
        with zipfile.ZipFile(io.BytesIO(f.read())) as zf:
            if "passwords.json" in zf.namelist():
                with get_db() as db:
                    for p in json.loads(zf.read("passwords.json")):
                        try:
                            plain = aes_decrypt(src_key, b64d(p["nonce"]),
                                                b64d(p["enc_pwd"]))
                            nn, nc = aes_encrypt(key, plain)
                            db.execute("""INSERT INTO passwords
                                (user_id,site,username,encrypted_password,
                                 encrypted_password_nonce) VALUES (?,?,?,?,?)""",
                                (uid, p["site"], p["username"], nc, nn))
                            n_pwd += 1
                        except: pass
                    db.commit()
            for name in zf.namelist():
                if name.startswith("files/") and not name.endswith(".meta.json"):
                    mn = name + ".meta.json"
                    if mn not in zf.namelist(): continue
                    meta = json.loads(zf.read(mn))
                    raw  = zf.read(name)
                    try:
                        plain = aes_decrypt(src_key, raw[:NONCE_SIZE], raw[NONCE_SIZE:])
                        nn, nc = aes_encrypt(key, plain)
                        ts   = datetime.now().strftime("%Y%m%d%H%M%S")
                        path = UPLOAD_FOLDER / f"u{uid}_{ts}_{meta['file_name']}.enc"
                        open(path, "wb").write(nn + nc)
                        with get_db() as db:
                            db.execute("""INSERT INTO files
                                (user_id,file_name,file_path,file_hash_original,
                                 file_hash_encrypted,file_size_original)
                                VALUES (?,?,?,?,?,?)""",
                                (uid, meta["file_name"], str(path),
                                 sha256(plain), sha256(nc),
                                 meta["file_size_original"]))
                            db.commit()
                        n_file += 1
                    except: pass
        audit(uid, uname, "IMPORT_VAULT", "vault",
              detail=f"pwd={n_pwd} files={n_file}")
        flash(f"✅ Import thành công: {n_pwd} mật khẩu, {n_file} file", "success")
    except Exception as e:
        audit(uid, uname, "IMPORT_VAULT", "vault", False, str(e))
        flash("❌ Import thất bại", "error")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
