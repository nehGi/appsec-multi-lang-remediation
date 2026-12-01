from functools import wraps
import os
import re
import sqlite3

from flask import Flask, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# Load secret from environment in production; avoid a hardcoded key
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(32))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Enable SESSION_COOKIE_SECURE=True when serving over HTTPS
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Unauthorized"}), 401
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Unauthorized"}), 401
        if session.get("role") != "admin":
            return jsonify({"error": "Forbidden"}), 403
        return fn(*args, **kwargs)

    return wrapper


@app.route("/login", methods=["POST"])
def login():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    if not username or not password:
        return jsonify({"error": "Invalid credentials"}), 401

    with get_db() as db:
        user = db.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid credentials"}), 401

    session.clear()
    session["user_id"] = user["id"]
    session["role"] = user["role"]
    return jsonify({"message": "Logged in"})


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return jsonify({"message": "Logged out"})


@app.route("/profile")
@login_required
def profile():
    current_user_id = session["user_id"]
    requested_id = request.args.get("id")

    if requested_id is not None:
        try:
            target_id = int(requested_id)
        except ValueError:
            return jsonify({"error": "Invalid user ID"}), 400
    else:
        target_id = current_user_id

    # Prevent IDOR: non-admins can only view their own profile
    if session.get("role") != "admin" and target_id != current_user_id:
        return jsonify({"error": "Forbidden"}), 403

    with get_db() as db:
        user = db.execute(
            "SELECT id, username, email, role FROM users WHERE id = ?",
            (target_id,),
        ).fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify(dict(user))


@app.route("/update-email", methods=["POST"])
@login_required
def update_email():
    new_email = (request.form.get("email") or "").strip().lower()

    if not new_email or len(new_email) > 254 or not EMAIL_REGEX.match(new_email):
        return jsonify({"error": "Invalid email address"}), 400

    # Derive target account from the authenticated session, not request input
    current_user_id = session["user_id"]

    with get_db() as db:
        cursor = db.execute(
            "UPDATE users SET email = ? WHERE id = ?",
            (new_email, current_user_id),
        )
        db.commit()

    if cursor.rowcount == 0:
        return jsonify({"error": "User not found"}), 404

    return jsonify({"message": "Email updated"})


@app.route("/admin/delete-user", methods=["POST"])
@admin_required
def delete_user():
    raw_id = request.form.get("id")
    try:
        target_id = int(raw_id)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid user ID"}), 400

    if target_id == session["user_id"]:
        return jsonify({"error": "Cannot delete your own active account"}), 400

    with get_db() as db:
        # Match table name consistently ("users")
        cursor = db.execute("DELETE FROM users WHERE id = ?", (target_id,))
        db.commit()

    if cursor.rowcount == 0:
        return jsonify({"error": "User not found"}), 404

    return jsonify({"message": "Deleted"})


if __name__ == "__main__":
    # Never enable debug=True in production
    app.run(host="127.0.0.1", port=5000, debug=False)
