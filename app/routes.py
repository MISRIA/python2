from flask import Blueprint, render_template, request, redirect, url_for, send_file, flash, current_app, jsonify
from flask_login import login_user, current_user, logout_user, login_required
from sqlalchemy import select
from datetime import datetime, timedelta
from io import BytesIO
from .models import User, Blob, UserFile, ShareLink, PowChallenge
from .security import hash_password, verify_password, encrypt_convergent, decrypt_convergent, sha256_hex, make_pow_challenge, random_token, safe_compare
import os

bp = Blueprint("main", __name__)


def _s():
    return current_app.db()


@bp.route("/")
def index():
    if current_user.is_authenticated:
        with _s() as s:
            files = s.scalars(select(UserFile).where(UserFile.user_id == current_user.id).order_by(UserFile.created_at.desc())).all()
        return render_template("dashboard.html", files=files)
    return render_template("index.html")


def _require_admin():
    if not current_user.is_authenticated or current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("main.index"))
    return None


@bp.route("/admin")
@login_required
def admin_home():
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("main.index"))
    with _s() as s:
        users = s.scalars(select(User).order_by(User.created_at.desc())).all()
        shares = s.scalars(select(ShareLink).order_by(ShareLink.created_at.desc())).all()
        files = s.scalars(select(UserFile).order_by(UserFile.created_at.desc())).all()
    return render_template("admin.html", users=users, shares=shares, files=files)


@bp.post("/admin/user/role/<int:user_id>")
@login_required
def admin_set_role(user_id: int):
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("main.index"))
    role = request.form.get("role", "user")
    if role not in {"user", "admin"}:
        flash("Invalid role", "error")
        return redirect(url_for("main.admin_home"))
    with _s() as s:
        u = s.get(User, user_id)
        if not u:
            flash("User not found", "error")
            return redirect(url_for("main.admin_home"))
        u.role = role
        s.commit()
    flash("Role updated", "success")
    return redirect(url_for("main.admin_home"))


@bp.post("/admin/share/delete/<int:share_id>")
@login_required
def admin_delete_share(share_id: int):
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("main.index"))
    with _s() as s:
        sl = s.get(ShareLink, share_id)
        if sl:
            s.delete(sl)
            s.commit()
            flash("Share deleted", "success")
    return redirect(url_for("main.admin_home"))


@bp.post("/admin/userfile/delete/<int:userfile_id>")
@login_required
def admin_delete_userfile(userfile_id: int):
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("main.index"))
    with _s() as s:
        uf = s.get(UserFile, userfile_id)
        if uf:
            s.delete(uf)
            s.commit()
            flash("File reference removed", "success")
    return redirect(url_for("main.admin_home"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not email or not password:
            flash("Email and password required", "error")
            return redirect(url_for("main.register"))
        with _s() as s:
            if s.scalar(select(User).where(User.email == email)):
                flash("Email already registered", "error")
                return redirect(url_for("main.register"))
            user = User(email=email, password_hash=hash_password(password))
            s.add(user)
            s.commit()
        flash("Registered, please login", "success")
        return redirect(url_for("main.login"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        with _s() as s:
            user = s.scalar(select(User).where(User.email == email))
            if not user or not verify_password(user.password_hash, password):
                flash("Invalid credentials", "error")
                return redirect(url_for("main.login"))
        login_user(user)
        return redirect(url_for("main.index"))
    return render_template("login.html")


@bp.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("main.index"))


@bp.route("/upload", methods=["POST"])
@login_required
def upload():
    f = request.files.get("file")
    if not f:
        flash("No file", "error")
        return redirect(url_for("main.index"))
    data = f.read()
    key, nonce, ciphertext = encrypt_convergent(data)
    content_hash = sha256_hex(data)
    with _s() as s:
        blob = s.scalar(select(Blob).where(Blob.content_hash == content_hash))
        if not blob:
            blob = Blob(content_hash=content_hash, size_bytes=len(data), data=nonce + ciphertext)
            s.add(blob)
            s.flush()
        if s.scalar(select(UserFile).where(UserFile.user_id == current_user.id, UserFile.filename == f.filename)):
            flash("A file with that name already exists in your drive", "error")
            return redirect(url_for("main.index"))
        s.add(UserFile(user_id=current_user.id, blob_id=blob.id, filename=f.filename))
        s.commit()
    flash("Uploaded with convergent encryption", "success")
    _backup_blob(blob)
    return redirect(url_for("main.index"))


def _backup_blob(blob: Blob):
    backup_dir = os.path.abspath("backups")
    os.makedirs(backup_dir, exist_ok=True)
    path = os.path.join(backup_dir, blob.content_hash + ".bin")
    if not os.path.exists(path):
        with open(path, "wb") as w:
            w.write(blob.data)
    # Optional S3
    if os.environ.get("S3_BUCKET"):
        try:
            import boto3
            s3 = boto3.client("s3")
            s3.put_object(Bucket=os.environ["S3_BUCKET"], Key=f"blobs/{blob.content_hash}.bin", Body=blob.data)
        except Exception:
            pass


@bp.route("/download/<int:file_id>")
@login_required
def download(file_id: int):
    with _s() as s:
        uf = s.get(UserFile, file_id)
        if not uf or (uf.user_id != current_user.id and current_user.role != "admin"):
            flash("Not allowed", "error")
            return redirect(url_for("main.index"))
        blob = uf.blob
    # We cannot decrypt server-side without plaintext key; return encrypted data
    # Client proves ownership via PoW if requested in share flow. For owner download, allow raw.
    payload = blob.data
    return send_file(BytesIO(payload), as_attachment=True, download_name=uf.filename + ".enc")


@bp.route("/pow/request/<int:blob_id>")
@login_required
def pow_request(blob_id: int):
    nonce = random_token(12)
    token = random_token(18)
    with _s() as s:
        s.add(PowChallenge(blob_id=blob_id, nonce=nonce, token=token))
        s.commit()
    return jsonify({"token": token, "nonce": nonce})


@bp.route("/pow/verify", methods=["POST"])
@login_required
def pow_verify():
    token = request.json.get("token")
    proof = request.json.get("proof")
    with _s() as s:
        ch = s.scalar(select(PowChallenge).where(PowChallenge.token == token))
        if not ch:
            return jsonify({"ok": False, "error": "invalid"}), 400
        blob = s.get(Blob, ch.blob_id)
        expected = make_pow_challenge(blob.content_hash, ch.nonce)
        s.delete(ch)
        s.commit()
    if safe_compare(proof, expected):
        return jsonify({"ok": True})
    return jsonify({"ok": False}), 403


@bp.route("/share/<int:file_id>", methods=["POST"])
@login_required
def share(file_id: int):
    password = request.form.get("share_password") or None
    hours = int(request.form.get("hours", 24))
    with _s() as s:
        uf = s.get(UserFile, file_id)
        if not uf or uf.user_id != current_user.id:
            flash("Not allowed", "error")
            return redirect(url_for("main.index"))
        token = random_token(18)
        sl = ShareLink(
            token=token,
            blob_id=uf.blob_id,
            owner_id=current_user.id,
            password_hash=hash_password(password) if password else None,
            expires_at=datetime.utcnow() + timedelta(hours=hours),
        )
        s.add(sl)
        s.commit()
    url = url_for("main.share_access", token=token, _external=True)
    flash(f"Share link: {url}", "success")
    return redirect(url_for("main.index"))


@bp.route("/s/<token>", methods=["GET", "POST"])
def share_access(token: str):
    with _s() as s:
        sl = s.scalar(select(ShareLink).where(ShareLink.token == token))
        if not sl or sl.expires_at < datetime.utcnow():
            return render_template("share_expired.html"), 410
        blob = s.get(Blob, sl.blob_id)
    if request.method == "POST":
        password = request.form.get("password") or ""
        if sl.password_hash and not verify_password(sl.password_hash, password):
            flash("Wrong password", "error")
            return render_template("share_enter.html", token=token)
        # Optionally require PoW via AJAX in client; here we allow download after password.
        return send_file(BytesIO(blob.data), as_attachment=True, download_name="shared.enc")
    return render_template("share_enter.html", token=token)


